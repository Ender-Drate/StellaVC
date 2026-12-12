// Package sub 负责把 StellaVC 的订阅信息渲染为 Nextin（Clash Meta / mihomo 内核）
// 可导入的 Clash/Mihomo YAML。
//
// 背景（见 docs/04-nextin.md）：Nextin 只识别 Clash/Mihomo 配置，无法导入
// StellaVC/1 自定义协议。因此本包只承担两条“桥接路径”的订阅渲染，绝不把 StellaVC
// 流量伪装成其他协议：
//
//  1. 局域网桥：stellavc-bridge 在常开主机上监听 SOCKS5，Nextin 用 type: socks5
//     节点指向该主机（同一局域网）。
//  2. 服务端兼容平面：服务端额外提供 Trojan over TLS 1.3 平面，Nextin 用
//     type: trojan 节点连接。该平面身份为 Trojan 口令认证，弱于 StellaVC 的 mTLS，
//     仅在兼容模式下使用。
//
// 安全约束：
//   - 输出中只包含 Nextin 连接代理平面所必需的字段，不包含任何服务端管理
//     凭据（订阅令牌、后台口令、Passkey/TOTP 秘密、CA 私钥等）。本包结构体
//     刻意不提供承载这些凭据的字段。
//   - 节点名去重，避免策略组或规则引用冲突。
//   - 所有字符串字段经由 yaml.v3 编码，特殊字符（中文、标点、引号、#、: 等）
//     一律安全转义，输出可被标准 YAML 解析器回读。
package sub

import (
	"bytes"
	"errors"
	"fmt"
	"regexp"
	"strings"

	"gopkg.in/yaml.v3"
)

// NodeType 是 Nextin（mihomo 内核）出站代理类型。
type NodeType string

const (
	// NodeSocks5 对应局域网桥：Nextin -> 常开主机上的 stellavc-bridge SOCKS5 监听。
	NodeSocks5 NodeType = "socks5"
	// NodeTrojan 对应服务端兼容平面：Trojan over TLS 1.3。
	NodeTrojan NodeType = "trojan"
)

// 默认值与固定名称。策略组名固定为 PROXY，rules 默认全部走该组。
const (
	DefaultMixedPort = 7890
	DefaultLogLevel  = "info"
	DefaultMode      = "rule"

	ProxyGroupName = "PROXY"
	ProxyDirect    = "DIRECT"
	DefaultRule    = "MATCH," + ProxyGroupName
)

// 哨兵错误，便于调用方与测试用 errors.Is 判定。
var (
	ErrNoNodes            = errors.New("sub: 至少需要一个节点")
	ErrEmptyNodeName      = errors.New("sub: 节点名不能为空")
	ErrInvalidNodeName    = errors.New("sub: 节点名含控制字符")
	ErrMissingServer      = errors.New("sub: 节点缺少 server")
	ErrInvalidServer      = errors.New("sub: server 不能包含空白字符")
	ErrInvalidPort        = errors.New("sub: port 必须在 1..65535 之间")
	ErrMissingPassword    = errors.New("sub: 缺少 password")
	ErrMissingUsername    = errors.New("sub: 缺少 username")
	ErrUnknownNodeType    = errors.New("sub: 不支持的节点类型")
	ErrUnsupportedField   = errors.New("sub: 该节点类型不支持此字段")
	ErrInvalidFingerprint = errors.New("sub: fingerprint 必须是 SHA-256 证书指纹（64 位十六进制）")
	ErrInvalidMixedPort   = errors.New("sub: mixed-port 必须在 1..65535 之间")
	ErrInvalidLogLevel    = errors.New("sub: 不支持的 log-level")
	ErrInvalidMode        = errors.New("sub: 不支持的 mode")
	ErrInvalidRule        = errors.New("sub: rules 中存在空规则")
)

var (
	validLogLevels = map[string]bool{
		"silent": true, "error": true, "warning": true, "info": true, "debug": true,
	}
	validModes = map[string]bool{
		"rule": true, "global": true, "direct": true,
	}
	fingerprintHex = regexp.MustCompile(`^[0-9A-Fa-f]{64}$`)
)

// Node 描述一个 Nextin 出站节点。Type 决定哪些字段生效：
//
//   - NodeSocks5：Server、Port 必填；Username/Password 可选（两者必须成对）；
//     UDP 可选。Fingerprint/SNI/SkipCertVerify 不适用（SOCKS5 本身无 TLS）。
//   - NodeTrojan：Server、Port、Password 必填；SNI、SkipCertVerify、
//     Fingerprint、UDP 可选。Username 不适用。
//
// 本结构体刻意不包含订阅令牌、后台口令、CA 私钥等管理凭据字段。
type Node struct {
	Type   NodeType
	Name   string
	Server string
	Port   int

	// 以下字段用于 type: socks5（局域网桥的 SOCKS5 认证）。
	Username string
	Password string

	// 以下字段用于 type: trojan（服务端兼容平面）。
	SNI            string
	SkipCertVerify bool
	Fingerprint    string

	// UDP 对 socks5 与 trojan 均有效。
	UDP bool
}

// Config 是一次订阅渲染的输入。
//
// MixedPort/LogLevel/Mode 为 Clash 全局字段；取零值时使用默认值。
// Rules 为空时使用 DefaultRule（MATCH,PROXY），否则按给定顺序输出。
// 注意：Nextin 以 VPN（TUN）方式接管流量，mixed-port 等入站字段主要是配置
// 完整性所需，实际入站由 App 自身控制；保留它们可保证标准 Clash 客户端也能
// 直接使用同一份 YAML。
type Config struct {
	Nodes     []Node
	MixedPort int
	LogLevel  string
	Mode      string
	Rules     []string
}

// Render 校验配置并渲染为 Clash/Mihomo YAML 字节流。
func (c Config) Render() ([]byte, error) {
	file, err := c.build()
	if err != nil {
		return nil, err
	}
	body, err := yaml.Marshal(file)
	if err != nil {
		return nil, fmt.Errorf("sub: YAML 编码失败: %w", err)
	}

	var buf bytes.Buffer
	buf.WriteString("# StellaVC/1 订阅（Clash/Mihomo YAML，供 Nextin 导入）\n")
	buf.WriteString("# 由 stellavc-server 生成；仅含代理平面连接参数，不含任何管理凭据。\n")
	buf.Write(body)
	return buf.Bytes(), nil
}

// 以下为仅用于 YAML 编码的私有结构体。字段顺序即输出顺序，保证结果确定。
type clashFile struct {
	MixedPort   int          `yaml:"mixed-port"`
	LogLevel    string       `yaml:"log-level"`
	Mode        string       `yaml:"mode"`
	Proxies     []any        `yaml:"proxies"`
	ProxyGroups []proxyGroup `yaml:"proxy-groups"`
	Rules       []string     `yaml:"rules"`
}

type proxyGroup struct {
	Name    string   `yaml:"name"`
	Type    string   `yaml:"type"`
	Proxies []string `yaml:"proxies"`
}

type socks5Proxy struct {
	Name     string `yaml:"name"`
	Type     string `yaml:"type"`
	Server   string `yaml:"server"`
	Port     int    `yaml:"port"`
	Username string `yaml:"username,omitempty"`
	Password string `yaml:"password,omitempty"`
	UDP      bool   `yaml:"udp,omitempty"`
}

type trojanProxy struct {
	Name           string `yaml:"name"`
	Type           string `yaml:"type"`
	Server         string `yaml:"server"`
	Port           int    `yaml:"port"`
	Password       string `yaml:"password"`
	SNI            string `yaml:"sni,omitempty"`
	SkipCertVerify bool   `yaml:"skip-cert-verify,omitempty"`
	Fingerprint    string `yaml:"fingerprint,omitempty"`
	UDP            bool   `yaml:"udp,omitempty"`
}

func (c Config) build() (*clashFile, error) {
	if len(c.Nodes) == 0 {
		return nil, ErrNoNodes
	}

	mixedPort := c.MixedPort
	if mixedPort == 0 {
		mixedPort = DefaultMixedPort
	}
	if mixedPort < 1 || mixedPort > 65535 {
		return nil, fmt.Errorf("%w: %d", ErrInvalidMixedPort, mixedPort)
	}

	logLevel := strings.ToLower(strings.TrimSpace(c.LogLevel))
	if logLevel == "" {
		logLevel = DefaultLogLevel
	}
	if !validLogLevels[logLevel] {
		return nil, fmt.Errorf("%w: %q", ErrInvalidLogLevel, c.LogLevel)
	}

	mode := strings.ToLower(strings.TrimSpace(c.Mode))
	if mode == "" {
		mode = DefaultMode
	}
	if !validModes[mode] {
		return nil, fmt.Errorf("%w: %q", ErrInvalidMode, c.Mode)
	}

	rules, err := normalizedRules(c.Rules)
	if err != nil {
		return nil, err
	}

	names, err := uniqueNodeNames(c.Nodes)
	if err != nil {
		return nil, err
	}

	proxies := make([]any, 0, len(c.Nodes))
	for i, n := range c.Nodes {
		p, err := buildProxy(names[i], n)
		if err != nil {
			return nil, fmt.Errorf("node[%d] %q: %w", i, names[i], err)
		}
		proxies = append(proxies, p)
	}

	// 策略组：PROXY 为手动选择，包含全部节点 + DIRECT。
	groupProxies := make([]string, 0, len(names)+1)
	groupProxies = append(groupProxies, names...)
	groupProxies = append(groupProxies, ProxyDirect)

	return &clashFile{
		MixedPort:   mixedPort,
		LogLevel:    logLevel,
		Mode:        mode,
		Proxies:     proxies,
		ProxyGroups: []proxyGroup{{Name: ProxyGroupName, Type: "select", Proxies: groupProxies}},
		Rules:       rules,
	}, nil
}

// normalizedRules 返回去除首尾空白后的规则列表；为空时使用默认 MATCH,PROXY。
func normalizedRules(in []string) ([]string, error) {
	if len(in) == 0 {
		return []string{DefaultRule}, nil
	}
	out := make([]string, 0, len(in))
	for i, r := range in {
		r = strings.TrimSpace(r)
		if r == "" {
			return nil, fmt.Errorf("%w: rules[%d]", ErrInvalidRule, i)
		}
		out = append(out, r)
	}
	return out, nil
}

// uniqueNodeNames 为节点生成互不冲突的名称。
//
// 节点名是 Clash 配置里引用节点的唯一键（proxies[*].name、proxy-groups、
// rules 都用它），重名会导致导入后节点无法选择或被覆盖。这里对重复名称按
// “原名 (2)”“原名 (3)”… 追加后缀，并保证后缀本身不与已有名称冲突。
// 调用方拿到的顺序与 c.Nodes 一致。
func uniqueNodeNames(nodes []Node) ([]string, error) {
	used := make(map[string]bool, len(nodes))
	names := make([]string, len(nodes))
	for i, n := range nodes {
		base := strings.TrimSpace(n.Name)
		if base == "" {
			return nil, fmt.Errorf("%w: node[%d]", ErrEmptyNodeName, i)
		}
		for _, r := range base {
			if r < 0x20 || r == 0x7f {
				return nil, fmt.Errorf("%w: node[%d] %q", ErrInvalidNodeName, i, base)
			}
		}
		candidate := base
		for suffix := 2; used[candidate]; suffix++ {
			candidate = fmt.Sprintf("%s (%d)", base, suffix)
		}
		used[candidate] = true
		names[i] = candidate
	}
	return names, nil
}

// buildProxy 校验单个节点并转换为对应类型的 YAML 结构。
func buildProxy(name string, n Node) (any, error) {
	server := strings.TrimSpace(n.Server)
	if server == "" {
		return nil, ErrMissingServer
	}
	if strings.ContainsAny(server, " \t\r\n") {
		return nil, fmt.Errorf("%w: %q", ErrInvalidServer, server)
	}
	if n.Port < 1 || n.Port > 65535 {
		return nil, fmt.Errorf("%w: %d", ErrInvalidPort, n.Port)
	}

	switch n.Type {
	case NodeSocks5:
		return buildSocks5(name, server, n)
	case NodeTrojan:
		return buildTrojan(name, server, n)
	default:
		return nil, fmt.Errorf("%w: %q", ErrUnknownNodeType, n.Type)
	}
}

func buildSocks5(name, server string, n Node) (any, error) {
	// SOCKS5 出站没有 TLS，因此 Trojan 的 TLS 相关字段在此无意义。
	if n.SNI != "" || n.Fingerprint != "" || n.SkipCertVerify {
		return nil, fmt.Errorf("%w: socks5 不支持 sni/fingerprint/skip-cert-verify", ErrUnsupportedField)
	}
	username := strings.TrimSpace(n.Username)
	password := n.Password
	switch {
	case username != "" && password == "":
		return nil, fmt.Errorf("%w: socks5 提供 username 时必须同时提供 password", ErrMissingPassword)
	case username == "" && password != "":
		return nil, fmt.Errorf("%w: socks5 提供 password 时必须同时提供 username", ErrMissingUsername)
	}
	return socks5Proxy{
		Name:     name,
		Type:     string(NodeSocks5),
		Server:   server,
		Port:     n.Port,
		Username: username,
		Password: password,
		UDP:      n.UDP,
	}, nil
}

func buildTrojan(name, server string, n Node) (any, error) {
	if strings.TrimSpace(n.Username) != "" {
		return nil, fmt.Errorf("%w: trojan 不使用 username", ErrUnsupportedField)
	}
	if strings.TrimSpace(n.Password) == "" {
		return nil, fmt.Errorf("%w: trojan 必须提供 password", ErrMissingPassword)
	}
	fingerprint := ""
	if n.Fingerprint != "" {
		normalized, err := normalizeFingerprint(n.Fingerprint)
		if err != nil {
			return nil, err
		}
		fingerprint = normalized
	}
	return trojanProxy{
		Name:           name,
		Type:           string(NodeTrojan),
		Server:         server,
		Port:           n.Port,
		Password:       n.Password,
		SNI:            strings.TrimSpace(n.SNI),
		SkipCertVerify: n.SkipCertVerify,
		Fingerprint:    fingerprint,
		UDP:            n.UDP,
	}, nil
}

// normalizeFingerprint 校验并规范化 SHA-256 证书指纹。
//
// mihomo 的 fingerprint 字段是完整证书的 SHA-256 指纹（不是公钥指纹），格式
// 与 `openssl x509 -noout -fingerprint -sha256` 一致。这里接受带冒号/不带冒号、
// 大小写混写，统一输出为大写冒号分隔形式（AA:BB:...），避免下游解析歧义。
func normalizeFingerprint(fp string) (string, error) {
	clean := strings.ReplaceAll(strings.TrimSpace(fp), ":", "")
	clean = strings.ReplaceAll(clean, " ", "")
	if !fingerprintHex.MatchString(clean) {
		return "", fmt.Errorf("%w: %q", ErrInvalidFingerprint, fp)
	}
	clean = strings.ToUpper(clean)
	pairs := make([]string, 0, len(clean)/2)
	for i := 0; i < len(clean); i += 2 {
		pairs = append(pairs, clean[i:i+2])
	}
	return strings.Join(pairs, ":"), nil
}
