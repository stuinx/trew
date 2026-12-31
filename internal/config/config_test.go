package config

import (
	"os"
	"path/filepath"
	"testing"
)

func TestDefaultsAreValid(t *testing.T) {
	for _, preset := range []string{PresetFull, PresetLanding, PresetRelay} {
		if err := DefaultServerConfig(preset).Validate(); err != nil {
			t.Fatalf("default server %s invalid: %v", preset, err)
		}
	}
	if err := DefaultClientConfig().Validate(); err != nil {
		t.Fatalf("default client invalid: %v", err)
	}
}

func TestRouteConflictRejected(t *testing.T) {
	cfg := DefaultServerConfig(PresetFull)
	cfg.Server.Domain = "edge.example.com"
	cfg.Server.Inbounds = append(cfg.Server.Inbounds, Inbound{
		ID:       "dup",
		Enabled:  true,
		Protocol: InboundVLESSXHTTP,
		UUID:     newUUIDv4(),
		Path:     cfg.Server.Inbounds[0].Path,
	})
	if err := cfg.Validate(); err == nil {
		t.Fatal("expected duplicate HTTP route conflict")
	}

	cfg.Server.Inbounds[1].Path = "/dq"
	if err := cfg.Validate(); err == nil {
		t.Fatal("expected /dq conflict with built-in DoH")
	}
}

func TestAtomicSaveAndPrevSlot(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "config.json")

	c1 := DefaultServerConfig(PresetFull)
	c1.Server.Domain = "first.example.com"
	if err := Save(path, c1); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("expected 0600 mode, got %o", info.Mode().Perm())
	}

	c2 := DefaultServerConfig(PresetFull)
	c2.Server.Domain = "second.example.com"
	if err := Save(path, c2); err != nil {
		t.Fatal(err)
	}
	loaded, err := Load(path)
	if err != nil || loaded.Server.Domain != "second.example.com" {
		t.Fatalf("unexpected current config: %+v, err=%v", loaded, err)
	}
	prev, err := Load(path + ".prev")
	if err != nil || prev.Server.Domain != "first.example.com" {
		t.Fatalf("unexpected prev config: %+v, err=%v", prev, err)
	}
}
