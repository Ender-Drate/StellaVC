package sub

import (
	"errors"
	"fmt"
	"log"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

// clashDoc 是用标准 YAML 解析器回读渲染结果时使用的结构。
type clashDoc struct {
	MixedPort   int              `yaml:"mixed-port"`
	LogLevel    string           `yaml:"log-level"`
	Mode        string           `yaml:"mode"`
	Proxies     []map[string]any `yaml:"proxies"`
	ProxyGroups []struct {
		Name    string   `yaml:"name"`
		Type    string   `yaml:"type"`
		Proxies []string `yaml:"proxies"`
	} `yaml:"proxy-groups"`
	Rules []string `yaml:"rules"`
}

func mustParseDoc(t *testing.T, data []byte) clashDoc {
	t.Helper()
	var doc clashDoc
	if err := yaml.Unmarshal(data, &doc); err != nil {
		t.Fatalf("渲染结果不是合法 YAML: %v\n--- 输出 ---\n%s", err, data)
	}
	return doc
}

func validSocks5() Node {
	return Node{Type: NodeSocks5, Name: "局域网桥", Server: "192.168.1.10", Port: 1080}
}

func validTrojan() Node {
	return Node{Type: NodeTrojan, Name: "兼容平面", Server: "vpn.example.com", Port: 443, Password: "trojan-pass"}
}

// 64 位十六进制的示例指纹（SHA-256 长度）。
func sampleFingerprintHex() string { return strings.Repeat("abcdef01", 8) }

func wantSampleFingerprint() string {
	return strings.TrimSuffix(strings.Repeat("AB:CD:EF:01:", 8), ":")
}

func stringField(t *testing.T, m map[string]any, key string) string {
	t.Helper()
	v, ok := m[key]
	if !ok {
		t.Fatalf("缺少字段 %q；实际字段: %v", key, keysOf(m))
	}
	s, ok := v.(string)
	if !ok {
		t.Fatalf("字段 %q 不是字符串，而是 %T (%v)", key, v, v)
	}
	return s
}

func intField(t *testing.T, m map[string]any, key string) int {
	t.Helper()
	v, ok := m[key]
	if !ok {
		t.Fatalf("缺少字段 %q；实际字段: %v", key, keysOf(m))
	}
	n, ok := v.(int)
	if !ok {
		t.Fatalf("字段 %q 不是整数，而是 %T (%v)", key, v, v)
	}
	return n
}

func boolField(t *testing.T, m map[string]any, key string) bool {
	t.Helper()
	v, ok := m[key]
	if !ok {
		t.Fatalf("缺少字段 %q；实际字段: %v", key, keysOf(m))
	}
	b, ok := v.(bool)
	if !ok {
		t.Fatalf("字段 %q 不是布尔值，而是 %T (%v)", key, v, v)
	}
	return b
}

func keysOf(m map[string]any) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	return keys
}

func assertKeySet(t *testing.T, label string, m map[string]any, want ...string) {
	t.Helper()
	if len(m) != len(want) {
		t.Fatalf("%s 字段数不符：want %d (%v)，got %d (%v)", label, len(want), want, len(m), keysOf(m))
	}
	for _, k := range want {
		if _, ok := m[k]; !ok {
			t.Fatalf("%s 缺少字段 %q；实际字段: %v", label, k, keysOf(m))
		}
	}
}

func TestRenderRoundTrip(t *testing.T) {
	cfg := Config{
		MixedPort: 7891,
		LogLevel:  "debug",
		Mode:      "rule",
		Nodes: []Node{
			{
				Type: NodeSocks5, Name: "局域网桥", Server: "192.168.1.10", Port: 1080,
				Username: "bridge", Password: "bridge-pass", UDP: true,
			},
			{
				Type: NodeTrojan, Name: "兼容平面", Server: "vpn.example.com", Port: 443,
				Password: "trojan-pass", SNI: "vpn.example.com", UDP: true,
				Fingerprint: sampleFingerprintHex(),
			},
		},
	}

	data, err := cfg.Render()
	if err != nil {
		t.Fatalf("Render 失败: %v", err)
	}
	doc := mustParseDoc(t, data)

	if doc.MixedPort != 7891 {
		t.Errorf("mixed-port = %d, want 7891", doc.MixedPort)
	}
	if doc.LogLevel != "debug" {
		t.Errorf("log-level = %q, want debug", doc.LogLevel)
	}
	if doc.Mode != "rule" {
		t.Errorf("mode = %q, want rule", doc.Mode)
	}
	if len(doc.Proxies) != 2 {
		t.Fatalf("proxies 数量 = %d, want 2", len(doc.Proxies))
	}

	// socks5 节点：桥接字段逐一映射。
	socks := doc.Proxies[0]
	if got := stringField(t, socks, "type"); got != "socks5" {
		t.Errorf("proxies[0].type = %q, want socks5", got)
	}
	if got := stringField(t, socks, "name"); got != "局域网桥" {
		t.Errorf("proxies[0].name = %q", got)
	}
	if got := stringField(t, socks, "server"); got != "192.168.1.10" {
		t.Errorf("proxies[0].server = %q", got)
	}
	if got := intField(t, socks, "port"); got != 1080 {
		t.Errorf("proxies[0].port = %d", got)
	}
	if got := stringField(t, socks, "username"); got != "bridge" {
		t.Errorf("proxies[0].username = %q", got)
	}
	if got := stringField(t, socks, "password"); got != "bridge-pass" {
		t.Errorf("proxies[0].password = %q", got)
	}
	if !boolField(t, socks, "udp") {
		t.Error("proxies[0].udp 应为 true")
	}

	// trojan 节点：TLS 字段与指纹规范化。
	trojan := doc.Proxies[1]
	if got := stringField(t, trojan, "type"); got != "trojan" {
		t.Errorf("proxies[1].type = %q, want trojan", got)
	}
	if got := stringField(t, trojan, "password"); got != "trojan-pass" {
		t.Errorf("proxies[1].password = %q", got)
	}
	if got := stringField(t, trojan, "sni"); got != "vpn.example.com" {
		t.Errorf("proxies[1].sni = %q", got)
	}
	if got := stringField(t, trojan, "fingerprint"); got != wantSampleFingerprint() {
		t.Errorf("proxies[1].fingerprint = %q, want %q", got, wantSampleFingerprint())
	}

	// 策略组必须包含全部节点（保持顺序）+ DIRECT。
	if len(doc.ProxyGroups) != 1 {
		t.Fatalf("proxy-groups 数量 = %d, want 1", len(doc.ProxyGroups))
	}
	group := doc.ProxyGroups[0]
	if group.Name != ProxyGroupName {
		t.Errorf("proxy-groups[0].name = %q, want %q", group.Name, ProxyGroupName)
	}
	if group.Type != "select" {
		t.Errorf("proxy-groups[0].type = %q, want select", group.Type)
	}
	wantGroup := []string{"局域网桥", "兼容平面", "DIRECT"}
	if fmt.Sprint(group.Proxies) != fmt.Sprint(wantGroup) {
		t.Errorf("proxy-groups[0].proxies = %v, want %v", group.Proxies, wantGroup)
	}

	if len(doc.Rules) != 1 || doc.Rules[0] != DefaultRule {
		t.Errorf("rules = %v, want [%s]", doc.Rules, DefaultRule)
	}
}

func TestRenderDefaults(t *testing.T) {
	cfg := Config{Nodes: []Node{validSocks5()}}
	data, err := cfg.Render()
	if err != nil {
		t.Fatalf("Render 失败: %v", err)
	}
	doc := mustParseDoc(t, data)
	if doc.MixedPort != DefaultMixedPort {
		t.Errorf("默认 mixed-port = %d, want %d", doc.MixedPort, DefaultMixedPort)
	}
	if doc.LogLevel != DefaultLogLevel {
		t.Errorf("默认 log-level = %q, want %q", doc.LogLevel, DefaultLogLevel)
	}
	if doc.Mode != DefaultMode {
		t.Errorf("默认 mode = %q, want %q", doc.Mode, DefaultMode)
	}
	if len(doc.Rules) != 1 || doc.Rules[0] != DefaultRule {
		t.Errorf("默认 rules = %v, want [%s]", doc.Rules, DefaultRule)
	}
}

func TestRenderCustomRules(t *testing.T) {
	cfg := Config{
		Nodes: []Node{validSocks5()},
		Rules: []string{"DOMAIN-SUFFIX,example.com,PROXY", "GEOIP,CN,DIRECT", "MATCH,DIRECT"},
	}
	data, err := cfg.Render()
	if err != nil {
		t.Fatalf("Render 失败: %v", err)
	}
	doc := mustParseDoc(t, data)
	want := []string{"DOMAIN-SUFFIX,example.com,PROXY", "GEOIP,CN,DIRECT", "MATCH,DIRECT"}
	if fmt.Sprint(doc.Rules) != fmt.Sprint(want) {
		t.Errorf("rules = %v, want %v", doc.Rules, want)
	}
}

func TestRenderNoNodes(t *testing.T) {
	for _, cfg := range []Config{{}, {Nodes: []Node{}}} {
		if _, err := cfg.Render(); !errors.Is(err, ErrNoNodes) {
			t.Errorf("空节点应返回 ErrNoNodes，实际: %v", err)
		}
	}
}

// TestRenderNoManagementCredentials 保证输出中没有任何管理凭据或多余字段：
// 顶层键、代理字段集合都必须与预期完全一致（多一个字段就失败）。
func TestRenderNoManagementCredentials(t *testing.T) {
	trojanPassword := "trojan-pass"
	cfg := Config{
		Nodes: []Node{
			{
				Type: NodeSocks5, Name: "局域网桥", Server: "192.168.1.10", Port: 1080,
				Username: "bridge", Password: "bridge-pass",
			},
			{
				Type: NodeTrojan, Name: "兼容平面", Server: "vpn.example.com", Port: 443,
				Password: trojanPassword, SNI: "vpn.example.com",
				SkipCertVerify: true, Fingerprint: sampleFingerprintHex(), UDP: true,
			},
		},
	}
	data, err := cfg.Render()
	if err != nil {
		t.Fatalf("Render 失败: %v", err)
	}

	var raw map[string]any
	if err := yaml.Unmarshal(data, &raw); err != nil {
		t.Fatalf("回读失败: %v", err)
	}
	assertKeySet(t, "顶层", raw, "mixed-port", "log-level", "mode", "proxies", "proxy-groups", "rules")

	var typed struct {
		Proxies []map[string]any `yaml:"proxies"`
	}
	if err := yaml.Unmarshal(data, &typed); err != nil {
		t.Fatalf("回读 proxies 失败: %v", err)
	}
	assertKeySet(t, "socks5 节点", typed.Proxies[0],
		"name", "type", "server", "port", "username", "password")
	assertKeySet(t, "trojan 节点", typed.Proxies[1],
		"name", "type", "server", "port", "password", "sni", "skip-cert-verify", "fingerprint", "udp")

	// 管理平面凭据相关词一律不得出现在订阅中。
	lower := strings.ToLower(string(data))
	for _, forbidden := range []string{"token", "passkey", "pass_key", "totp", "admin", "secret", "cookie", "webauthn"} {
		if strings.Contains(lower, forbidden) {
			t.Errorf("输出包含管理凭据相关词 %q，不应出现在订阅中:\n%s", forbidden, data)
		}
	}
}

func TestRenderDeterministic(t *testing.T) {
	cfg := Config{
		Nodes: []Node{validSocks5(), validTrojan()},
	}
	first, err := cfg.Render()
	if err != nil {
		t.Fatalf("Render 失败: %v", err)
	}
	for i := 0; i < 5; i++ {
		next, err := cfg.Render()
		if err != nil {
			t.Fatalf("Render 失败: %v", err)
		}
		if string(first) != string(next) {
			t.Fatalf("第 %d 次渲染结果不一致，输出必须确定", i+2)
		}
	}
}

func TestValidateRequiredFields(t *testing.T) {
	socks := func(mut func(*Node)) func() Config {
		return func() Config {
			n := validSocks5()
			mut(&n)
			return Config{Nodes: []Node{n}}
		}
	}
	trojan := func(mut func(*Node)) func() Config {
		return func() Config {
			n := validTrojan()
			mut(&n)
			return Config{Nodes: []Node{n}}
		}
	}

	cases := []struct {
		name  string
		build func() Config
		want  error
	}{
		{name: "节点名空白", build: socks(func(n *Node) { n.Name = "   " }), want: ErrEmptyNodeName},
		{name: "节点名含控制字符", build: socks(func(n *Node) { n.Name = "bad\x00name" }), want: ErrInvalidNodeName},
		{name: "缺少 server", build: socks(func(n *Node) { n.Server = "" }), want: ErrMissingServer},
		{name: "server 含空格", build: socks(func(n *Node) { n.Server = "192.168.1.10 x" }), want: ErrInvalidServer},
		{name: "port 为 0", build: socks(func(n *Node) { n.Port = 0 }), want: ErrInvalidPort},
		{name: "port 越界", build: socks(func(n *Node) { n.Port = 70000 }), want: ErrInvalidPort},
		{name: "未知节点类型", build: socks(func(n *Node) { n.Type = "vmess" }), want: ErrUnknownNodeType},
		{name: "socks5 只有 username", build: socks(func(n *Node) { n.Username = "bridge" }), want: ErrMissingPassword},
		{name: "socks5 只有 password", build: socks(func(n *Node) { n.Password = "bridge-pass" }), want: ErrMissingUsername},
		{name: "socks5 带 sni 字段", build: socks(func(n *Node) { n.SNI = "example.com" }), want: ErrUnsupportedField},
		{name: "socks5 带 fingerprint", build: socks(func(n *Node) { n.Fingerprint = sampleFingerprintHex() }), want: ErrUnsupportedField},
		{name: "socks5 带 skip-cert-verify", build: socks(func(n *Node) { n.SkipCertVerify = true }), want: ErrUnsupportedField},
		{name: "trojan 缺 password", build: trojan(func(n *Node) { n.Password = "" }), want: ErrMissingPassword},
		{name: "trojan password 全是空白", build: trojan(func(n *Node) { n.Password = "   " }), want: ErrMissingPassword},
		{name: "trojan 带 username", build: trojan(func(n *Node) { n.Username = "user" }), want: ErrUnsupportedField},
		{name: "trojan 指纹非法", build: trojan(func(n *Node) { n.Fingerprint = "not-a-fingerprint" }), want: ErrInvalidFingerprint},
		{
			name: "mixed-port 越界",
			build: func() Config {
				return Config{Nodes: []Node{validSocks5()}, MixedPort: -1}
			},
			want: ErrInvalidMixedPort,
		},
		{
			name: "log-level 非法",
			build: func() Config {
				return Config{Nodes: []Node{validSocks5()}, LogLevel: "verbose"}
			},
			want: ErrInvalidLogLevel,
		},
		{
			name: "mode 非法",
			build: func() Config {
				return Config{Nodes: []Node{validSocks5()}, Mode: "tun"}
			},
			want: ErrInvalidMode,
		},
		{
			name: "rules 含空规则",
			build: func() Config {
				return Config{Nodes: []Node{validSocks5()}, Rules: []string{"MATCH,PROXY", "  "}}
			},
			want: ErrInvalidRule,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := tc.build().Render(); !errors.Is(err, tc.want) {
				t.Fatalf("错误 = %v, want errors.Is(..., %v)", err, tc.want)
			}
		})
	}
}

func TestDuplicateNodeNames(t *testing.T) {
	mk := func(name string) Node {
		n := validSocks5()
		n.Name = name
		return n
	}
	cfg := Config{
		Nodes: []Node{
			mk("香港 01"),
			mk("香港 01"),
			mk("香港 01 (2)"),
			mk("香港 01"),
			mk("  两端空格  "),
		},
	}
	data, err := cfg.Render()
	if err != nil {
		t.Fatalf("Render 失败: %v", err)
	}
	doc := mustParseDoc(t, data)

	wantNames := []string{
		"香港 01",
		"香港 01 (2)",
		"香港 01 (2) (2)",
		"香港 01 (3)",
		"两端空格",
	}
	if len(doc.Proxies) != len(wantNames) {
		t.Fatalf("proxies 数量 = %d, want %d", len(doc.Proxies), len(wantNames))
	}
	seen := make(map[string]bool, len(wantNames))
	for i, want := range wantNames {
		got := stringField(t, doc.Proxies[i], "name")
		if got != want {
			t.Errorf("proxies[%d].name = %q, want %q", i, got, want)
		}
		if seen[got] {
			t.Errorf("节点名 %q 重复", got)
		}
		seen[got] = true
	}
	// 策略组必须引用去重后的名称，否则导入后节点不可选。
	wantGroup := append(append([]string{}, wantNames...), "DIRECT")
	if fmt.Sprint(doc.ProxyGroups[0].Proxies) != fmt.Sprint(wantGroup) {
		t.Errorf("proxy-groups[0].proxies = %v, want %v", doc.ProxyGroups[0].Proxies, wantGroup)
	}
}

func TestSpecialCharacterNames(t *testing.T) {
	names := []string{
		`香港 · 节点 #1 "主力"`,
		`a: b`,
		`[方括号] & *星号*`,
		`true`,
		`123`,
		`null`,
		`- dash`,
		`单引号'与双引号"`,
		`{花括号} |管道 >大于 <小于`,
		`100% @home 反引号` + "`",
		`🚀 Emoji 节点`,
		`含 # 与 : 混排，以及 逗号,分号;`,
	}
	nodes := make([]Node, 0, len(names))
	for _, name := range names {
		n := validSocks5()
		n.Name = name
		nodes = append(nodes, n)
	}

	data, err := Config{Nodes: nodes}.Render()
	if err != nil {
		t.Fatalf("Render 失败: %v", err)
	}
	doc := mustParseDoc(t, data)
	if len(doc.Proxies) != len(names) {
		t.Fatalf("proxies 数量 = %d, want %d", len(doc.Proxies), len(names))
	}
	for i, want := range names {
		if got := stringField(t, doc.Proxies[i], "name"); got != want {
			t.Errorf("proxies[%d].name = %q, want %q（特殊字符未正确转义）", i, got, want)
		}
		if got := doc.ProxyGroups[0].Proxies[i]; got != want {
			t.Errorf("proxy-groups[0].proxies[%d] = %q, want %q", i, got, want)
		}
	}
}

func TestTrojanFieldMapping(t *testing.T) {
	cfg := Config{
		Nodes: []Node{
			{
				Type: NodeTrojan, Name: "兼容平面", Server: "vpn.example.com", Port: 443,
				Password: "trojan-pass", SNI: "sni.example.com", SkipCertVerify: true,
				Fingerprint: sampleFingerprintHex(), UDP: true,
			},
		},
	}
	data, err := cfg.Render()
	if err != nil {
		t.Fatalf("Render 失败: %v", err)
	}
	doc := mustParseDoc(t, data)
	proxy := doc.Proxies[0]

	if got := stringField(t, proxy, "type"); got != "trojan" {
		t.Errorf("type = %q, want trojan", got)
	}
	if got := stringField(t, proxy, "server"); got != "vpn.example.com" {
		t.Errorf("server = %q", got)
	}
	if got := intField(t, proxy, "port"); got != 443 {
		t.Errorf("port = %d", got)
	}
	if got := stringField(t, proxy, "password"); got != "trojan-pass" {
		t.Errorf("password = %q", got)
	}
	if got := stringField(t, proxy, "sni"); got != "sni.example.com" {
		t.Errorf("sni = %q", got)
	}
	if !boolField(t, proxy, "skip-cert-verify") {
		t.Error("skip-cert-verify 应为 true")
	}
	if got := stringField(t, proxy, "fingerprint"); got != wantSampleFingerprint() {
		t.Errorf("fingerprint = %q, want %q", got, wantSampleFingerprint())
	}
	if !boolField(t, proxy, "udp") {
		t.Error("udp 应为 true")
	}

	if _, ok := proxy["username"]; ok {
		t.Error("trojan 节点不应包含 username 字段")
	}

	// 未设置的可选字段必须省略，而不是写出零值。
	minimal, err := Config{Nodes: []Node{validTrojan()}}.Render()
	if err != nil {
		t.Fatalf("Render 失败: %v", err)
	}
	minimalProxy := mustParseDoc(t, minimal).Proxies[0]
	for _, absent := range []string{"sni", "skip-cert-verify", "fingerprint", "udp", "username"} {
		if _, ok := minimalProxy[absent]; ok {
			t.Errorf("未设置时不应输出字段 %q", absent)
		}
	}
}

func TestFingerprintValidation(t *testing.T) {
	valid := []string{
		sampleFingerprintHex(),
		strings.ToUpper(sampleFingerprintHex()),
		"  " + sampleFingerprintHex() + "  ",
		wantSampleFingerprint(),
		strings.ToLower(wantSampleFingerprint()),
	}
	for _, fp := range valid {
		t.Run("valid/"+fp, func(t *testing.T) {
			n := validTrojan()
			n.Fingerprint = fp
			data, err := Config{Nodes: []Node{n}}.Render()
			if err != nil {
				t.Fatalf("Render 失败: %v", err)
			}
			got := stringField(t, mustParseDoc(t, data).Proxies[0], "fingerprint")
			if got != wantSampleFingerprint() {
				t.Errorf("fingerprint = %q, want 规范形式 %q", got, wantSampleFingerprint())
			}
		})
	}

	invalid := []string{
		strings.Repeat("ab", 20),       // SHA-1 长度（40）
		strings.Repeat("zz", 32),       // 非十六进制
		strings.Repeat("ab", 31) + "a", // 63
		strings.Repeat("ab", 32) + "a", // 65
		"not-a-fingerprint",            // 任意字符串
		"sha256:AB:CD:EF",              // 带前缀
	}
	for _, fp := range invalid {
		t.Run("invalid/"+fp, func(t *testing.T) {
			n := validTrojan()
			n.Fingerprint = fp
			if _, err := (Config{Nodes: []Node{n}}).Render(); !errors.Is(err, ErrInvalidFingerprint) {
				t.Fatalf("错误 = %v, want ErrInvalidFingerprint", err)
			}
		})
	}
}

// TestSocks5BridgeOptionalAuth 覆盖局域网桥最常见的两种形态：无认证与
// 用户名+密码认证。
func TestSocks5BridgeOptionalAuth(t *testing.T) {
	noAuth := validSocks5()
	data, err := Config{Nodes: []Node{noAuth}}.Render()
	if err != nil {
		t.Fatalf("Render 失败: %v", err)
	}
	proxy := mustParseDoc(t, data).Proxies[0]
	for _, absent := range []string{"username", "password", "udp"} {
		if _, ok := proxy[absent]; ok {
			t.Errorf("无认证的 socks5 不应输出 %q", absent)
		}
	}

	withAuth := validSocks5()
	withAuth.Username = "bridge"
	withAuth.Password = "bridge-pass"
	data, err = Config{Nodes: []Node{withAuth}}.Render()
	if err != nil {
		t.Fatalf("Render 失败: %v", err)
	}
	proxy = mustParseDoc(t, data).Proxies[0]
	if got := stringField(t, proxy, "username"); got != "bridge" {
		t.Errorf("username = %q", got)
	}
	if got := stringField(t, proxy, "password"); got != "bridge-pass" {
		t.Errorf("password = %q", got)
	}
}

// ExampleConfig_Render 是渲染结果的黄金样例：它同时是一份可直接给用户看的
// 订阅示例，并锁定字段顺序与转义行为。
func ExampleConfig_Render() {
	cfg := Config{
		Nodes: []Node{
			{Type: NodeSocks5, Name: "家庭桥接", Server: "192.168.1.10", Port: 1080},
			{Type: NodeTrojan, Name: "兼容平面", Server: "vpn.example.com", Port: 443,
				Password: "示例口令-勿用", SNI: "vpn.example.com"},
		},
	}
	out, err := cfg.Render()
	if err != nil {
		log.Fatal(err)
	}
	fmt.Print(string(out))
	// Output:
	// # StellaVC/1 订阅（Clash/Mihomo YAML，供 Nextin 导入）
	// # 由 stellavc-server 生成；仅含代理平面连接参数，不含任何管理凭据。
	// mixed-port: 7890
	// log-level: info
	// mode: rule
	// proxies:
	//     - name: 家庭桥接
	//       type: socks5
	//       server: 192.168.1.10
	//       port: 1080
	//     - name: 兼容平面
	//       type: trojan
	//       server: vpn.example.com
	//       port: 443
	//       password: 示例口令-勿用
	//       sni: vpn.example.com
	// proxy-groups:
	//     - name: PROXY
	//       type: select
	//       proxies:
	//         - 家庭桥接
	//         - 兼容平面
	//         - DIRECT
	// rules:
	//     - MATCH,PROXY
}
