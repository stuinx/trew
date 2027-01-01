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
	if err := SaveAppliedSnapshot(path, c1); err != nil {
		t.Fatal(err)
	}

	c2 := DefaultServerConfig(PresetFull)
	c2.Server.Domain = "second.example.com"
	if err := Save(path, c2); err != nil {
		t.Fatal(err)
	}
	c3 := DefaultServerConfig(PresetFull)
	c3.Server.Domain = "third.example.com"
	if err := Save(path, c3); err != nil {
		t.Fatal(err)
	}
	loaded, err := Load(path)
	if err != nil || loaded.Server.Domain != "third.example.com" {
		t.Fatalf("unexpected current config: %+v, err=%v", loaded, err)
	}
	prev, err := Load(path + ".prev")
	if err != nil || prev.Server.Domain != "first.example.com" {
		t.Fatalf("Save should not overwrite applied .prev snapshot: %+v, err=%v", prev, err)
	}
}

func TestValidationDomainRealityAndPortConflicts(t *testing.T) {
	full := DefaultServerConfig(PresetFull)
	full.Server.Domain = ""
	if err := full.Validate(); err == nil {
		t.Fatal("expected empty full server domain to fail")
	}

	landing := DefaultServerConfig(PresetLanding)
	if landing.Server.Inbounds[0].PrivateKey == "" || landing.Server.Inbounds[0].PublicKey == "" {
		t.Fatal("expected landing preset to generate X25519 key pair")
	}
	landing.Server.Inbounds[0].PrivateKey = ""
	if err := landing.Validate(); err == nil {
		t.Fatal("expected empty reality private_key to fail")
	}

	conflict := DefaultServerConfig(PresetFull)
	conflict.Server.L4Relays = []L4Relay{{
		ID:         "bad-relay",
		Enabled:    true,
		Engine:     "nginx",
		Network:    "tcp",
		ListenPort: 443,
		TargetHost: "192.0.2.1",
		TargetPort: 443,
	}}
	if err := conflict.Validate(); err == nil {
		t.Fatal("expected L4 relay port 443 conflict with server HTTPS")
	}
}

func TestServerXHTTPExtraValidation(t *testing.T) {
	cfg := DefaultServerConfig(PresetFull)
	cfg.Server.Domain = "edge.example.com"
	if err := cfg.Validate(); err != nil {
		t.Fatalf("legacy config should remain valid: %v", err)
	}
	cfg.Server.Inbounds[0].Mode = "packet-up"
	cfg.Server.Inbounds[0].Extra = `{"noGRPCHeader":true}`
	if err := cfg.Validate(); err != nil {
		t.Fatalf("valid xhttp mode/extra should pass: %v", err)
	}
	for _, bad := range []string{`{`, `null`, `[]`, `"text"`, `{"a":1}{"b":2}`} {
		cfg.Server.Inbounds[0].Extra = bad
		if err := cfg.Validate(); err == nil {
			t.Fatalf("expected server extra=%q to fail validation", bad)
		}
	}
}
