package license

import (
	"crypto/ed25519"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func TestSyncStartsTrialAndFallsBackOffline(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	var issued string
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/api/auto-activate" {
			http.NotFound(w, r)
			return
		}
		if r.URL.Path != "/api/trial" {
			t.Errorf("unexpected %s", r.URL.Path)
		}
		token, err := Sign(priv, Claims{State: StateTrialActive, MachineID: "m1", Expires: now.Add(48 * time.Hour).Unix()})
		if err != nil {
			t.Error(err)
		}
		issued = token
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"state":"trial_active","token":"` + token + `"}`))
	}))
	defer srv.Close()
	view, err := syncLAN(t.Context(), srv.Client(), srv.URL, pub, "m1", "AA:BB:CC:11:22:33", "", now)
	if err != nil || !view.AllowsPro() || view.Token != issued {
		t.Fatalf("view=%+v err=%v", view, err)
	}
	offline, err := syncLAN(t.Context(), srv.Client(), "https://127.0.0.1:1", pub, "m1", "AA:BB:CC:11:22:33", issued, now)
	if err != nil || !offline.AllowsPro() || offline.Message != NetworkError {
		t.Fatalf("offline=%+v err=%v", offline, err)
	}
}

func TestRevoked403ClearsToFree(t *testing.T) {
	pub, priv, _ := ed25519.GenerateKey(nil)
	now := time.Now()
	token, err := Sign(priv, Claims{State: StateLicensed, MachineID: "m1", Expires: now.Add(24 * time.Hour).Unix()})
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "License revoked", http.StatusForbidden)
	}))
	defer srv.Close()
	view, err := syncLAN(t.Context(), srv.Client(), srv.URL, pub, "m1", "AA:BB:CC:11:22:33", token, now)
	if err != nil || view.State != StateFree || view.AllowsPro() || view.Token != "" {
		t.Fatalf("revoked sync = %+v err=%v", view, err)
	}
}

func TestUnconfiguredEndpointStaysFree(t *testing.T) {
	pub, _, _ := ed25519.GenerateKey(nil)
	view, err := Sync(t.Context(), "https://license.example.com", pub, "m", "", time.Now())
	if err != nil || view.State != StateFree || view.AllowsPro() || view.Message != OfflineCopy {
		t.Fatalf("view=%+v err=%v", view, err)
	}
}

func TestPaidLANReplacesTrialWithoutTrialRequest(t *testing.T) {
	pub, priv, _ := ed25519.GenerateKey(nil)
	now := time.Now()
	const mac = "AA:BB:CC:11:22:33"
	trial, _ := Sign(priv, Claims{State: StateTrialActive, MachineID: "pc", Expires: now.Add(time.Hour).Unix()})
	paid, _ := Sign(priv, Claims{State: StateLicensed, MachineID: "pc", GatewayMAC: mac, Expires: now.Add(time.Hour).Unix()})
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/auto-activate" {
			t.Errorf("unexpected path %s", r.URL.Path)
		}
		json.NewEncoder(w).Encode(serverBody{Token: paid})
	}))
	defer srv.Close()
	for _, cached := range []string{"", trial} {
		v, err := syncLAN(t.Context(), srv.Client(), srv.URL, pub, "pc", mac, cached, now)
		if err != nil || v.State != StateLicensed || v.Token != paid || v.ShowTrial {
			t.Fatalf("LAN upgrade = %+v, %v", v, err)
		}
	}
}
