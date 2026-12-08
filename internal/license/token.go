// Package license signs and verifies location-license tokens.
// The Windows app embeds only the public key. The private key stays on the license server.
package license

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"strings"
	"time"
)

const (
	StateFree         = "free"
	StateTrialActive  = "trial_active"
	StateTrialExpired = "trial_expired"
	StateLicensed     = "licensed"
	OfflineCopy       = "Connect to the internet once to start your 5-day Pro trial, or activate a location license."
	TrialLength       = 5 * 24 * time.Hour
	tokenVersion      = 1
)

// Claims is the signed body of a Pro trial or paid location license.
type Claims struct {
	Version    int    `json:"v"`
	State      string `json:"state"`
	MachineID  string `json:"machineId"`
	Expires    int64  `json:"exp"`
	KeyID      string `json:"keyId,omitempty"`
	Location   string `json:"location,omitempty"`
	GatewayMAC string `json:"gateway_mac,omitempty"`
	Issued     int64  `json:"iat,omitempty"`
}

// View is the entitlement the launcher displays and enforces.
type View struct {
	ShowTrial bool   `json:"showTrial,omitempty"`
	State     string `json:"state"`
	Pro       bool   `json:"pro"`
	Expires   int64  `json:"expires,omitempty"`
	Location  string `json:"location,omitempty"`
	Message   string `json:"message,omitempty"`
	Token     string `json:"token,omitempty"`
}

func (v View) AllowsPro() bool {
	if !v.Pro {
		return false
	}
	if v.Expires > 0 && time.Now().Unix() >= v.Expires {
		return false
	}
	return v.State == StateTrialActive || v.State == StateLicensed
}

// Sign returns a token of payload.signature, both base64url without padding.
func Sign(priv ed25519.PrivateKey, c Claims) (string, error) {
	if len(priv) != ed25519.PrivateKeySize {
		return "", errors.New("invalid license signing key")
	}
	c.Version = tokenVersion
	if c.State != StateTrialActive && c.State != StateLicensed {
		return "", errors.New("unsupported license state")
	}
	if c.MachineID == "" || c.Expires <= 0 {
		return "", errors.New("incomplete license claims")
	}
	c.GatewayMAC = normalizeMAC(c.GatewayMAC)
	body, err := json.Marshal(c)
	if err != nil {
		return "", err
	}
	sig := ed25519.Sign(priv, body)
	return base64.RawURLEncoding.EncodeToString(body) + "." + base64.RawURLEncoding.EncodeToString(sig), nil
}

// Verify checks the signature and returns the claims. It does not check expiry.
func Verify(pub ed25519.PublicKey, token string) (Claims, error) {
	parts := strings.Split(token, ".")
	if len(parts) != 2 || len(pub) != ed25519.PublicKeySize {
		return Claims{}, errors.New("invalid license token")
	}
	body, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		return Claims{}, errors.New("invalid license token")
	}
	sig, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil || !ed25519.Verify(pub, body, sig) {
		return Claims{}, errors.New("invalid license token")
	}
	var c Claims
	if json.Unmarshal(body, &c) != nil || c.Version != tokenVersion || c.MachineID == "" {
		return Claims{}, errors.New("invalid license token")
	}
	if c.State != StateTrialActive && c.State != StateLicensed {
		return Claims{}, errors.New("invalid license token")
	}
	return c, nil
}

// ViewFromClaims classifies a verified token at the given time.
func ViewFromClaims(c Claims, now time.Time) View {
	v := View{State: c.State, Expires: c.Expires, Location: c.Location}
	if now.Unix() >= c.Expires {
		if c.State == StateTrialActive {
			v.State = StateTrialExpired
			v.Message = "Your 5-day Pro trial has ended. Activate a location license to continue using Pro."
		} else {
			v.State = StateFree
			v.Message = "This location license has expired. Connect to renew it or activate a location license."
		}
		v.Pro = false
		return v
	}
	v.Pro = true
	if c.State == StateTrialActive {
		v.Message = "Pro trial active."
	} else {
		v.Message = "Location license active."
	}
	return v
}

func ParsePublic(s string) (ed25519.PublicKey, error) {
	b, err := base64.StdEncoding.DecodeString(strings.TrimSpace(s))
	if err != nil || len(b) != ed25519.PublicKeySize {
		return nil, errors.New("invalid license public key")
	}
	return ed25519.PublicKey(b), nil
}

func ParsePrivate(s string) (ed25519.PrivateKey, error) {
	b, err := base64.StdEncoding.DecodeString(strings.TrimSpace(s))
	if err != nil || len(b) != ed25519.PrivateKeySize {
		return nil, errors.New("invalid license private key")
	}
	return ed25519.PrivateKey(b), nil
}
