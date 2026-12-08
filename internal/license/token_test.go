package license

import (
	"crypto/ed25519"
	"crypto/rand"
	"testing"
	"time"
)

func TestSignVerifyAndExpiry(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	exp := time.Now().Add(time.Hour).Unix()
	token, err := Sign(priv, Claims{State: StateTrialActive, MachineID: "pc-1", Expires: exp})
	if err != nil {
		t.Fatal(err)
	}
	claims, err := Verify(pub, token)
	if err != nil || claims.MachineID != "pc-1" || claims.State != StateTrialActive {
		t.Fatalf("claims = %+v, err = %v", claims, err)
	}
	if _, err = Verify(pub, token+"x"); err == nil {
		t.Fatal("tampered token was accepted")
	}
	active := ViewFromClaims(claims, time.Unix(exp-1, 0))
	if !active.AllowsPro() || active.State != StateTrialActive {
		t.Fatalf("active view = %+v", active)
	}
	expired := ViewFromClaims(claims, time.Unix(exp+1, 0))
	if expired.AllowsPro() || expired.State != StateTrialExpired {
		t.Fatalf("expired view = %+v", expired)
	}
}

func TestLicensedView(t *testing.T) {
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	exp := time.Now().Add(365 * 24 * time.Hour).Unix()
	token, err := Sign(priv, Claims{State: StateLicensed, MachineID: "pc-2", Expires: exp, Location: "Shop", KeyID: "ROSO-ABCD-EFGH-JKLM-NPQR"})
	if err != nil {
		t.Fatal(err)
	}
	claims, err := Verify(pub, token)
	if err != nil {
		t.Fatal(err)
	}
	view := ViewFromClaims(claims, time.Now())
	if !view.AllowsPro() || view.Location != "Shop" {
		t.Fatalf("view = %+v", view)
	}
}
