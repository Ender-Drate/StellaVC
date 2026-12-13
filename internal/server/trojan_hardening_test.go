package server

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestTrojanPerDevicePasswordsAndRender(t *testing.T) {
	srv, _ := newQuicTestServer(t, func(c *Config) {
		c.TrojanEnable = true
		c.TrojanListen = "0.0.0.0:4443"
		c.TrojanPassword = "" // device-only credentials
	})
	devs, err := srv.Store().ListDevices()
	if err != nil || len(devs) == 0 {
		t.Fatalf("list devices: %v (%d)", err, len(devs))
	}
	if len(devs) < 2 {
		user, err := srv.Store().CreateUser("trojan-user")
		if err != nil {
			t.Fatal(err)
		}
		if _, err := srv.IssueDevice(user.ID, "trojan-device-2", 0); err != nil {
			t.Fatal(err)
		}
		devs, _ = srv.Store().ListDevices()
	}
	pw1 := srv.TrojanPasswordForDevice(devs[0])
	pw2 := srv.TrojanPasswordForDevice(devs[1])
	if pw1 == "" || pw2 == "" {
		t.Fatal("empty per-device Trojan password")
	}
	if pw1 == pw2 {
		t.Fatal("two devices share the same Trojan password")
	}
	out, err := srv.renderClash(devs[0])
	if err != nil {
		t.Fatalf("renderClash: %v", err)
	}
	if !strings.Contains(string(out), pw1) {
		t.Fatalf("subscription does not carry the device password:\n%s", out)
	}
	if strings.Contains(string(out), pw2) {
		t.Fatal("subscription leaked another device's Trojan password")
	}
	if srv.cfg.TrojanPassword != "" && strings.Contains(string(out), srv.cfg.TrojanPassword) {
		t.Fatal("subscription still uses the shared Trojan password")
	}
}

func TestRevokeClosesCompatConnections(t *testing.T) {
	srv, prof := newQuicTestServer(t, nil)
	var closedDevice string
	srv.SetCompatCloser(func(deviceID string) int {
		closedDevice = deviceID
		return 2
	})
	devs, err := srv.Store().ListDevices()
	if err != nil || len(devs) == 0 {
		t.Fatal("no devices")
	}
	if n := srv.RevokeSessionsForDevice(devs[0].ID); n < 2 {
		t.Fatalf("revocation count = %d, want >= 2 (compat connections included)", n)
	}
	if closedDevice != devs[0].ID {
		t.Fatalf("compat closer got %q, want %q", closedDevice, devs[0].ID)
	}
	_ = prof
}

func TestCoverSiteHTMLFromDir(t *testing.T) {
	srv, _ := newQuicTestServer(t, nil)
	if got := string(srv.CoverSiteHTML()); !strings.Contains(strings.ToLower(got), "<!doctype html>") {
		t.Fatalf("builtin cover page = %q", got[:min(len(got), 80)])
	}
	dir := t.TempDir()
	want := "<html><body>real site</body></html>"
	if err := os.WriteFile(filepath.Join(dir, "index.html"), []byte(want), 0o600); err != nil {
		t.Fatal(err)
	}
	srv.Config().CoverDir = dir
	if got := string(srv.CoverSiteHTML()); got != want {
		t.Fatalf("cover page = %q, want %q", got, want)
	}
	_ = time.Second
}
