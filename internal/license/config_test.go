package license

import (
	"crypto/ed25519"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestBuildDefaultsAndEndpointOverride(t *testing.T) {
	const base = "https://rosorigin.svenprotech.com"
	if got := strings.TrimSpace(embeddedEndpoint); got != base || !Configured(got) {
		t.Fatalf("embedded endpoint = %q", got)
	}
	if pub, err := EmbeddedPublicKey(); err != nil || len(pub) != ed25519.PublicKeySize {
		t.Fatalf("embedded key: %d bytes, err=%v", len(pub), err)
	}
	t.Setenv("ROSORIGIN_LICENSE_URL", " https://test.example.org/ ")
	if got := Endpoint(); got != "https://test.example.org" {
		t.Fatalf("endpoint override = %q", got)
	}
	t.Setenv("ROSORIGIN_LICENSE_URL", "https://license.example.com")
	if Configured(Endpoint()) {
		t.Fatal("placeholder endpoint is configured")
	}
}

func TestUserTokenCache(t *testing.T) {
	tmp := t.TempDir()
	for _, key := range []string{"HOME", "XDG_CONFIG_HOME", "AppData"} {
		t.Setenv(key, tmp)
	}
	configDir, err := os.UserConfigDir()
	if err != nil {
		t.Fatal(err)
	}
	if err := WriteToken("receipt"); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(configDir, "ROS Origin Portable", "license.json")
	if _, err := os.Stat(path); err != nil || ReadToken() != "receipt" {
		t.Fatalf("expected a readable cached receipt at %s: %v", path, err)
	}
	if err := WriteToken(""); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) || ReadToken() != "" {
		t.Fatalf("expected revoked receipt to be removed: %v", err)
	}
}
