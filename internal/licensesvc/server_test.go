package licensesvc

import (
	"crypto/ed25519"
	"encoding/json"
	"fmt"
	"math"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"ros-origin-portable/internal/license"
	"ros-origin-portable/internal/licensestore"
)

func testServer(t *testing.T) (*httptest.Server, ed25519.PublicKey, *licensestore.Store) {
	t.Helper()
	store, err := licensestore.Open(filepath.Join(t.TempDir(), "licenses.db"))
	if err != nil {
		t.Fatal(err)
	}
	// Registered after t.TempDir, so (LIFO) it runs before the directory is removed.
	t.Cleanup(func() { _ = store.Close() })
	pub, priv, _ := ed25519.GenerateKey(nil)
	srv := &Server{
		Store:      store,
		Private:    priv,
		AdminToken: "test-token",
		Auth:       AdminAuth{AllowedEmails: []string{"admin@example.com"}, PublicBase: "https://rosorigin.example.com"},
		Now:        func() time.Time { return time.Date(2026, 12, 3, 12, 0, 0, 0, time.UTC) },
	}
	return httptest.NewServer(srv.Handler()), pub, store
}

func call(t *testing.T, method, url, token, body string) (int, map[string]any) {
	t.Helper()
	req, err := http.NewRequest(method, url, strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	if body != "" {
		req.Header.Set("Content-Type", "application/json")
	}
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	var out map[string]any
	_ = json.NewDecoder(res.Body).Decode(&out)
	return res.StatusCode, out
}

func TestAdminAuthAndRevokeFlow(t *testing.T) {
	base, pub, store := testServer(t)
	defer base.Close()

	if code, _ := call(t, "GET", base.URL+"/api/admin/licenses", "", ""); code != http.StatusUnauthorized {
		t.Fatalf("unauthenticated admin API = %d", code)
	}
	if code, _ := call(t, "GET", base.URL+"/api/admin/licenses", "wrong", ""); code != http.StatusUnauthorized {
		t.Fatalf("wrong token = %d", code)
	}

	code, created := call(t, "POST", base.URL+"/admin/keys", "test-token", `{"label":"Paid Shop","amountPaid":900,"paymentNote":"GCash 42"}`)
	key, _ := created["key"].(string)
	if code != http.StatusOK || key == "" {
		t.Fatalf("create = %d %+v", code, created)
	}

	code, act := call(t, "POST", base.URL+"/api/activate", "", `{"gateway_mac":"AA:BB:CC:11:22:33","device_id":"`+strings.Repeat("a", 64)+`","license_key":"`+key+`"}`)
	token, _ := act["token"].(string)
	if code != http.StatusOK || token == "" {
		t.Fatalf("activate = %d %+v", code, act)
	}
	if _, err := license.Verify(pub, token); err != nil {
		t.Fatal(err)
	}

	if code, _ := call(t, "POST", base.URL+"/api/admin/licenses/"+key+"/revoke", "test-token", `{"reason":"Customer refund","refunded":true}`); code != http.StatusOK {
		t.Fatalf("revoke = %d", code)
	}

	_, renewed := call(t, "POST", base.URL+"/api/heartbeat", "", `{"gateway_mac":"AA:BB:CC:11:22:33","device_id":"`+strings.Repeat("a", 64)+`","token":"`+token+`"}`)
	if renewed["state"] != license.StateFree || renewed["message"] != "License revoked" || renewed["token"] != nil {
		t.Fatalf("revoked status = %+v", renewed)
	}

	_, stats := call(t, "GET", base.URL+"/api/admin/stats", "test-token", "")
	if stats["netSales"] != float64(0) || stats["paidLicenses"] != float64(0) {
		t.Fatalf("stats after refund = %+v", stats)
	}

	if code, _ := call(t, "POST", base.URL+"/api/admin/licenses/"+key+"/restore", "test-token", ""); code != http.StatusOK {
		t.Fatalf("restore = %d", code)
	}
	_, renewed = call(t, "POST", base.URL+"/api/heartbeat", "", `{"gateway_mac":"AA:BB:CC:11:22:33","device_id":"`+strings.Repeat("a", 64)+`","token":"`+token+`"}`)
	if renewed["state"] != license.StateLicensed {
		t.Fatalf("restored status = %+v", renewed)
	}

	keys, err := store.ListKeys(time.Now())
	if err != nil || len(keys) != 1 || keys[0].AmountPaid != 900 {
		t.Fatalf("keys = %+v %v", keys, err)
	}
}

func TestAdminPageGatesOnGoogle(t *testing.T) {
	base, _, _ := testServer(t)
	defer base.Close()
	res, err := http.Get(base.URL + "/admin")
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	body := make([]byte, 4096)
	n, _ := res.Body.Read(body)
	page := string(body[:n])
	if !strings.Contains(page, "not configured") && !strings.Contains(page, "Continue with Google") {
		t.Fatalf("admin page = %s", page)
	}
	if strings.Contains(page, "Admin token") {
		t.Fatal("admin page still shows a token field")
	}
	code, health := call(t, "GET", base.URL+"/v1/health", "", "")
	if code != http.StatusOK || health["ok"] != true {
		t.Fatalf("health = %+v", health)
	}
}

func TestSessionCookieRoundTrip(t *testing.T) {
	srv := &Server{
		AdminToken: "test-token",
		Auth:       AdminAuth{AllowedEmails: []string{"admin@example.com"}},
		Now:        func() time.Time { return time.Date(2026, 12, 3, 12, 0, 0, 0, time.UTC) },
	}
	req := httptest.NewRequest("GET", "/api/admin/stats", nil)
	req.AddCookie(&http.Cookie{Name: adminCookie, Value: srv.sessionValue("admin@example.com", srv.now())})
	if _, ok := srv.sessionEmail(req); !ok {
		t.Fatal("valid session cookie was rejected")
	}
	req2 := httptest.NewRequest("GET", "/api/admin/stats", nil)
	req2.AddCookie(&http.Cookie{Name: adminCookie, Value: srv.sessionValue("other@example.com", srv.now())})
	if _, ok := srv.sessionEmail(req2); ok {
		t.Fatal("non-admin session cookie was accepted")
	}
}

func TestAutomaticLANSeatsAndReset(t *testing.T) {
	base, pub, store := testServer(t)
	defer base.Close()
	key, err := store.CreateKey("Shop", 0, "")
	if err != nil {
		t.Fatal(err)
	}
	const mac = "AA:BB:CC:11:22:33"
	device := func(id, router string) string {
		return `{"device_id":"` + strings.Repeat(id, 64) + `","gateway_mac":"` + router + `"}`
	}
	code, _ := call(t, "POST", base.URL+"/api/activate", "", strings.TrimSuffix(device("a", " aa-bb-cc-11-22-33 "), "}")+`,"license_key":"`+key+`"}`)
	if code != 200 {
		t.Fatalf("key redemption = %d", code)
	}
	for _, id := range []string{"b", "c", "d", "d", "e", "f"} {
		code, reply := call(t, "POST", base.URL+"/api/auto-activate", "", device(id, mac))
		token, _ := reply["token"].(string)
		c, err := license.Verify(pub, token)
		if code != 200 || err != nil || c.GatewayMAC != mac || c.MachineID != strings.Repeat(id, 64) || c.State != license.StateLicensed {
			t.Fatalf("auto = %d %+v %v", code, c, err)
		}
	}
	if code, _ := call(t, "POST", base.URL+"/api/auto-activate", "", device("b", "AA:BB:CC:11:22:34")); code != 404 {
		t.Fatalf("other router = %d", code)
	}
	if err := store.UnbindDevices(key); err != nil {
		t.Fatal(err)
	}
	if code, _ := call(t, "POST", base.URL+"/api/auto-activate", "", device("b", mac)); code != 404 {
		t.Fatalf("reset = %d", code)
	}
}

func TestTrialEndpointPrefersPaidLANAfterAnotherPCActivates(t *testing.T) {
	base, pub, store := testServer(t)
	defer base.Close()
	key, err := store.CreateKey("Shop", 0, "")
	if err != nil {
		t.Fatal(err)
	}
	const mac = "AA:BB:CC:11:22:33"
	guest := strings.Repeat("b", 64)
	main := strings.Repeat("a", 64)
	trialBody := `{"device_id":"` + guest + `","gateway_mac":"` + mac + `"}`
	if code, reply := call(t, "POST", base.URL+"/api/trial", "", trialBody); code != http.StatusOK || reply["state"] != license.StateTrialActive {
		t.Fatalf("initial trial = %d %+v", code, reply)
	}
	if code, _ := call(t, "POST", base.URL+"/api/activate", "", `{"device_id":"`+main+`","gateway_mac":"`+mac+`","license_key":"`+key+`"}`); code != http.StatusOK {
		t.Fatalf("paid activation = %d", code)
	}
	code, reply := call(t, "POST", base.URL+"/api/trial", "", trialBody)
	token, _ := reply["token"].(string)
	claims, verifyErr := license.Verify(pub, token)
	if code != http.StatusOK || verifyErr != nil || claims.State != license.StateLicensed || reply["state"] != license.StateLicensed {
		t.Fatalf("trial upgrade = %d %+v claims=%+v err=%v", code, reply, claims, verifyErr)
	}
}

func TestAdminResellerBatch(t *testing.T) {
	srv, _, store := testServer(t)
	defer srv.Close()
	for _, q := range []int{0, -1, 51} {
		code, _ := call(t, "POST", srv.URL+"/admin/keys", "test-token", fmt.Sprintf(`{"label":"Shop","quantity":%d}`, q))
		if code != 400 {
			t.Fatalf("quantity %d = %d", q, code)
		}
	}
	code, response := call(t, "POST", srv.URL+"/admin/keys", "test-token", `{"label":"Shop","quantity":50,"amountPaid":33.13}`)
	keys, ok := response["keys"].([]any)
	if code != 200 || !ok || len(keys) != 50 {
		t.Fatalf("batch response %d, %d keys", code, len(keys))
	}
	stats, err := store.Stats(time.Now())
	if err != nil || math.Abs(stats.NetSales-33.13) > 0.000001 {
		t.Fatalf("batch sales %+v, %v", stats, err)
	}
}
