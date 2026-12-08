package license

import (
	"crypto/ed25519"
	_ "embed"
	"os"
	"path/filepath"
	"ros-origin-portable/internal/securehttp"
	"strings"
)

//go:embed endpoint.txt
var embeddedEndpoint string

//go:embed public_key.txt
var embeddedPublic string

// Endpoint is the license server base URL. A file named license-endpoint.txt
// beside the executable, or ROSORIGIN_LICENSE_URL, replaces the embedded value.
func Endpoint() string {
	if v := strings.TrimSpace(os.Getenv("ROSORIGIN_LICENSE_URL")); v != "" {
		return strings.TrimRight(v, "/")
	}
	if exe, err := os.Executable(); err == nil {
		b, err := os.ReadFile(filepath.Join(filepath.Dir(exe), "license-endpoint.txt"))
		if err == nil {
			line := strings.TrimSpace(string(b))
			if line != "" && !strings.HasPrefix(line, "#") {
				return strings.TrimRight(line, "/")
			}
		}
	}
	return strings.TrimRight(strings.TrimSpace(embeddedEndpoint), "/")
}

// Configured reports whether endpoint points at a real server.
func Configured(endpoint string) bool {
	endpoint = strings.TrimSpace(endpoint)
	if endpoint == "" {
		return false
	}
	return securehttp.HTTPS(endpoint) && !strings.Contains(endpoint, "license.example.com")
}

// EmbeddedPublicKey verifies tokens issued by this build's license server.
func EmbeddedPublicKey() (ed25519.PublicKey, error) {
	return ParsePublic(embeddedPublic)
}
