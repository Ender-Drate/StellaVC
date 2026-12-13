package store

import (
	"errors"
	"testing"
	"time"
)

func TestRenewDeviceCert(t *testing.T) {
	s := newTestStore(t)
	u, err := s.CreateUser("renew-user")
	if err != nil {
		t.Fatal(err)
	}
	dev, err := s.CreateDevice(u.ID, "laptop", "serial-old", []byte("cert-old"), []byte("key-old"), time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.GetDeviceBySerial("serial-old"); err != nil {
		t.Fatalf("old serial should exist: %v", err)
	}
	renewed, err := s.RenewDeviceCert(dev.ID, "serial-new", []byte("cert-new"), []byte("key-new"), 2*time.Hour)
	if err != nil {
		t.Fatalf("renew: %v", err)
	}
	if renewed.ID != dev.ID || renewed.Serial != "serial-new" || string(renewed.CertPEM) != "cert-new" {
		t.Fatalf("unexpected renewed device: %+v", renewed)
	}
	if time.Until(renewed.ExpiresAt) < time.Hour {
		t.Fatalf("expiry was not extended: %v", renewed.ExpiresAt)
	}
	if _, err := s.GetDeviceBySerial("serial-old"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("old serial must stop authenticating, got %v", err)
	}
	if _, err := s.GetDeviceBySerial("serial-new"); err != nil {
		t.Fatalf("new serial missing: %v", err)
	}
	key, err := s.DeviceKey(dev.ID)
	if err != nil {
		t.Fatal(err)
	}
	if string(key) != "key-new" {
		t.Fatalf("private key was not replaced: %q", key)
	}

	// Revoked devices cannot be renewed.
	if err := s.RevokeDevice(dev.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := s.RenewDeviceCert(dev.ID, "serial-3", []byte("c3"), []byte("k3"), time.Hour); !errors.Is(err, ErrNotFound) {
		t.Fatalf("renew of revoked device = %v, want ErrNotFound", err)
	}
	// Unknown devices cannot be renewed.
	if _, err := s.RenewDeviceCert("missing", "serial-4", []byte("c4"), []byte("k4"), time.Hour); !errors.Is(err, ErrNotFound) {
		t.Fatalf("renew of unknown device = %v, want ErrNotFound", err)
	}
}
