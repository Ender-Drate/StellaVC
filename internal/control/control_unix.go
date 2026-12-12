//go:build !windows

package control

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"golang.org/x/sys/unix"
)

func platformEndpoint(stateDir string) string {
	return "unix:" + filepath.Join(stateDir, "control.sock")
}

// Listen creates the Unix domain socket with 0600 permissions.
func Listen(ctx context.Context, endpoint string) (net.Listener, error) {
	path := strings.TrimPrefix(endpoint, "unix:")
	if !strings.HasPrefix(endpoint, "unix:") {
		return nil, fmt.Errorf("control: unsupported endpoint %q", endpoint)
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return nil, err
	}
	// Remove a stale socket left by a crashed process.
	if fi, err := os.Lstat(path); err == nil && fi.Mode()&os.ModeSocket != 0 {
		_ = os.Remove(path)
	}
	ln, err := net.Listen("unix", path)
	if err != nil {
		return nil, err
	}
	if err := os.Chmod(path, 0o600); err != nil {
		ln.Close()
		return nil, err
	}
	return &peerCheckedListener{Listener: ln, ownerUID: uint32(os.Getuid())}, nil
}

// Dial connects to the control socket.
func Dial(ctx context.Context, endpoint string) (net.Conn, error) {
	path := strings.TrimPrefix(endpoint, "unix:")
	d := net.Dialer{Timeout: 5 * time.Second}
	conn, err := d.DialContext(ctx, "unix", path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, ErrNotRunning
		}
		return nil, fmt.Errorf("%w: %v", ErrNotRunning, err)
	}
	return conn, nil
}

// peerCheckedListener verifies SO_PEERCRED on Linux: only root or the socket
// owner may issue control commands, even if the socket mode is loosened by a
// misconfiguration.
type peerCheckedListener struct {
	net.Listener
	ownerUID uint32
}

func (l *peerCheckedListener) Accept() (net.Conn, error) {
	for {
		conn, err := l.Listener.Accept()
		if err != nil {
			return nil, err
		}
		if ok := l.peerAllowed(conn); ok {
			return conn, nil
		}
		conn.Close()
	}
}

func (l *peerCheckedListener) peerAllowed(conn net.Conn) bool {
	if runtime.GOOS != "linux" {
		return true
	}
	uc, ok := conn.(*net.UnixConn)
	if !ok {
		return false
	}
	raw, err := uc.SyscallConn()
	if err != nil {
		return false
	}
	var cred *unix.Ucred
	var credErr error
	if err := raw.Control(func(fd uintptr) {
		cred, credErr = unix.GetsockoptUcred(int(fd), unix.SOL_SOCKET, unix.SO_PEERCRED)
	}); err != nil {
		return false
	}
	if credErr != nil || cred == nil {
		return false
	}
	return cred.Uid == 0 || cred.Uid == l.ownerUID
}
