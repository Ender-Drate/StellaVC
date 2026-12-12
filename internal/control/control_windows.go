//go:build windows

package control

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net"
	"path/filepath"
	"strings"

	"github.com/Microsoft/go-winio"
	"golang.org/x/sys/windows"
)

// controlSDDL admits Administrators (BA), SYSTEM (SY) and the account running
// the server (appended at runtime). Local users and remote principals are
// implicitly denied.
const controlSDBody = "D:P(A;;GA;;;SY)(A;;GA;;;BA)"

func controlSDDL() (string, error) {
	sid, err := currentUserSID()
	if err != nil {
		return "", err
	}
	return controlSDBody + "(A;;GA;;;" + sid + ")", nil
}

func currentUserSID() (string, error) {
	tok, err := windows.OpenCurrentProcessToken()
	if err != nil {
		return "", err
	}
	defer tok.Close()
	u, err := tok.GetTokenUser()
	if err != nil {
		return "", err
	}
	return u.User.Sid.String(), nil
}

func platformEndpoint(stateDir string) string {
	sum := sha256.Sum256([]byte(strings.ToLower(filepath.Clean(stateDir))))
	return `\\.\pipe\stellavc-control-` + hex.EncodeToString(sum[:8])
}

// Listen creates the control named pipe.
func Listen(ctx context.Context, endpoint string) (net.Listener, error) {
	name := strings.TrimPrefix(endpoint, `\\.\pipe\`)
	if !strings.HasPrefix(endpoint, `\\.\pipe\`) {
		return nil, fmt.Errorf("control: unsupported endpoint %q", endpoint)
	}
	sd, err := controlSDDL()
	if err != nil {
		return nil, err
	}
	return winio.ListenPipe(`\\.\pipe\`+name, &winio.PipeConfig{
		SecurityDescriptor: sd,
		MessageMode:        false,
		InputBufferSize:    64 * 1024,
		OutputBufferSize:   64 * 1024,
	})
}

// Dial connects to the control pipe.
func Dial(ctx context.Context, endpoint string) (net.Conn, error) {
	conn, err := winio.DialPipeContext(ctx, endpoint)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrNotRunning, err)
	}
	return conn, nil
}
