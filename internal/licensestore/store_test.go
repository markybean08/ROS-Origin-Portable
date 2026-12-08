package licensestore

import (
	"crypto/ed25519"
	"errors"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"testing"
	"time"

	"ros-origin-portable/internal/license"
)

func TestTrialOnceAndLocationDeviceCeiling(t *testing.T) {
	dir := t.TempDir()
	store, err := Open(filepath.Join(dir, "licenses.json"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Close() })
	now := time.Date(2026, 12, 3, 12, 0, 0, 0, time.UTC)
	if license.TrialLength != 5*24*time.Hour {
		t.Fatalf("trial length = %v, want 5 days", license.TrialLength)
	}
	if deviceSafetyCeiling != 50 {
		t.Fatalf("device ceiling = %d, want 50", deviceSafetyCeiling)
	}
	claims, state, err := store.Trial("pc-a", now)
	if err != nil || state != license.StateTrialActive || claims.Expires != now.Add(license.TrialLength).Unix() {
		t.Fatalf("trial = %+v %s %v", claims, state, err)
	}
	again, state, err := store.Trial("pc-a", now.Add(time.Hour))
	if err != nil || state != license.StateTrialActive || again.Expires != claims.Expires {
		t.Fatalf("second trial = %+v %s %v", again, state, err)
	}
	_, state, err = store.Trial("pc-a", now.Add(license.TrialLength+time.Minute))
	if err != nil || state != license.StateTrialExpired {
		t.Fatalf("expired trial state = %s %v", state, err)
	}
	key, err := store.CreateKey("Downtown Shop", 0, "")
	if err != nil || !regexp.MustCompile(`^ROSO(-[A-Z2-9]{4}){4}$`).MatchString(key) {
		t.Fatal(err, key)
	}
	const mac = "AA:BB:CC:11:22:33"
	const ip = "192.0.2.2"
	for i := 1; i <= 50; i++ {
		id := "m" + strconv.Itoa(i)
		got, err := store.ActivateLAN(key, id, mac, ip, now, i != 1)
		if err != nil || got.MachineID != id || got.State != license.StateLicensed {
			t.Fatalf("PC %d: %+v %v", i, got, err)
		}
	}
	if _, err = store.ActivateLAN("", "extra", mac, ip, now, true); err == nil {
		t.Fatal("expected device safety ceiling")
	}
	if _, err = store.ActivateLAN("", "other", "AA:BB:CC:11:22:44", ip, now, true); !errors.Is(err, ErrNoLAN) {
		t.Fatalf("other router: %v", err)
	}
	againLicensed, err := store.ActivateLAN("", "m1", mac, ip, now, true)
	if err != nil || againLicensed.KeyID != keyID(key) || againLicensed.Expires != now.Add(7*24*time.Hour).Unix() {
		t.Fatalf("reactivate = %+v %v", againLicensed, err)
	}
	legacy := againLicensed
	legacy.KeyID = key
	if renewed, _, err := store.RenewLAN("m1", legacy, mac, ip, now); err != nil || renewed.KeyID != keyID(key) {
		t.Fatal("could not renew legacy receipt")
	}
	pub, priv, _ := ed25519.GenerateKey(nil)
	token, err := license.Sign(priv, againLicensed)
	if err != nil {
		t.Fatal(err)
	}
	verified, err := license.Verify(pub, token)
	if err != nil {
		t.Fatal(err)
	}
	status, state, err := store.RenewLAN("m1", verified, mac, ip, now)
	if err != nil || state != license.StateLicensed || status.Location != "Downtown Shop" {
		t.Fatalf("status = %+v %s %v", status, state, err)
	}
}

func TestLegacyJSONImport(t *testing.T) {
	dir := t.TempDir()
	legacy := `{"keys":[{"key":"ROSO-AAAA-BBBB-CCCC-DDDD","label":"Old Shop","created":1700000000,"machines":["pc-1"]}],"trials":[{"machineId":"pc-9","expires":1999999999}]}`
	if err := os.WriteFile(filepath.Join(dir, "licenses.json"), []byte(legacy), 0o600); err != nil {
		t.Fatal(err)
	}
	store, err := Open(filepath.Join(dir, "licenses.json"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Close() })
	now := time.Date(2026, 12, 3, 12, 0, 0, 0, time.UTC)
	claims, err := store.Activate("ROSO-AAAA-BBBB-CCCC-DDDD", "pc-1", now)
	if err != nil || claims.Location != "Old Shop" {
		t.Fatalf("imported activation = %+v %v", claims, err)
	}
	keys, err := store.ListKeys(now)
	if err != nil || len(keys) != 1 || keys[0].Label != "Old Shop" {
		t.Fatalf("imported keys = %+v %v", keys, err)
	}
}

func TestRevokeRestoreAndStats(t *testing.T) {
	dir := t.TempDir()
	store, err := Open(filepath.Join(dir, "licenses.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Close() })
	now := time.Date(2026, 12, 3, 12, 0, 0, 0, time.UTC)
	key, err := store.CreateKey("Paid Shop", 1500, "GCash ref 123")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.ActivateLAN(key, "pc-1", "AA:BB:CC:11:22:33", "192.0.2.2", now, false); err != nil {
		t.Fatal(err)
	}
	store.Checkin("pc-1", "203.0.113.7", now)
	st, err := store.Stats(now)
	if err != nil || st.NetSales != 1500 || st.PaidLicenses != 1 || st.ActivePCs7d != 1 || st.OnlineToday != 1 {
		t.Fatalf("stats = %+v %v", st, err)
	}
	if err := store.Revoke(key, "Customer refund", true, now); err != nil {
		t.Fatal(err)
	}
	if _, err := store.ActivateLAN(key, "pc-2", "AA:BB:CC:11:22:33", "192.0.2.2", now, false); !Revoked(err) {
		t.Fatalf("revoked activate err = %v", err)
	}
	st, err = store.Stats(now)
	if err != nil || st.NetSales != 0 || st.PaidLicenses != 0 {
		t.Fatalf("stats after refund = %+v %v", st, err)
	}
	if err := store.Restore(key); err != nil {
		t.Fatal(err)
	}
	if _, err := store.ActivateLAN(key, "pc-2", "AA:BB:CC:11:22:33", "192.0.2.2", now, false); err != nil {
		t.Fatalf("restored activate = %v", err)
	}
	if err := store.UnbindDevices(key); err != nil {
		t.Fatal(err)
	}
	keys, err := store.ListKeys(now)
	if err != nil || len(keys) != 1 || keys[0].ActivePCs != 0 {
		t.Fatalf("keys after unbind = %+v %v", keys, err)
	}
}

func TestRevokedDeviceGetsNoTrial(t *testing.T) {
	store, err := Open(filepath.Join(t.TempDir(), "licenses.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Close() })
	now := time.Date(2026, 12, 3, 12, 0, 0, 0, time.UTC)
	key, err := store.CreateKey("Shop", 100, "")
	if err != nil {
		t.Fatal(err)
	}
	const mac = "AA:BB:CC:11:22:33"
	const ip = "192.0.2.9"
	if _, err := store.ActivateLAN(key, "revoked-pc", mac, ip, now, false); err != nil {
		t.Fatal(err)
	}
	if err := store.Revoke(key, "refund", true, now); err != nil {
		t.Fatal(err)
	}
	if _, state, err := store.TrialFromIP("revoked-pc", "198.51.100.1", now); !Revoked(err) || state != license.StateFree {
		t.Fatalf("revoked device trial = %s %v", state, err)
	}
}

func TestTrialDailyLimitAndExpiryCleanup(t *testing.T) {
	store, err := Open(filepath.Join(t.TempDir(), "licenses.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Close() })
	now := time.Now()
	const ip = "192.0.2.1"
	for i := 0; i < 10; i++ {
		if _, _, err = store.TrialFromIP(strconv.Itoa(i), ip, now); err != nil {
			t.Fatal(err)
		}
	}
	if _, _, err = store.TrialFromIP("10", ip, now); !errors.Is(err, ErrTrialQuota) {
		t.Fatalf("new trial above quota: %v", err)
	}
	if _, state, err := store.TrialFromIP("0", ip, now); err != nil || state != license.StateTrialActive {
		t.Fatalf("existing trial at quota: %s %v", state, err)
	}
	later := now.Add(40 * 24 * time.Hour)
	if err = store.CleanupTrials(later); err != nil {
		t.Fatal(err)
	}
	if _, state, err := store.TrialFromIP("0", ip, later); err != nil || state != license.StateTrialExpired {
		t.Fatalf("spent trial after cleanup: %s %v", state, err)
	}
	st, err := store.Stats(later)
	if err != nil || st.ActiveTrials != 0 || st.ExpiredApps != 10 {
		t.Fatalf("expired apps after cleanup = %+v %v", st, err)
	}
}

func TestResellerBatchAndRouterReplacement(t *testing.T) {
	s, err := Open(filepath.Join(t.TempDir(), "licenses.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.Close() })
	keys, err := s.CreateKeys("Reseller", 100.01, "receipt", 3)
	if err != nil || len(keys) != 3 {
		t.Fatalf("batch: %v, %v", keys, err)
	}
	now := time.Now()
	stats, err := s.Stats(now)
	if err != nil || math.Abs(stats.NetSales-100.01) > 0.000001 {
		t.Fatalf("total: %v, %v", stats, err)
	}
	const router = "AA:01:02:03:04:05"
	const next = "AA:01:02:03:04:06"
	const ip = "192.0.2.1"
	if _, err = s.Activate(keys[0], "legacy", now); err == nil {
		t.Fatal("unbound key accepted without a router")
	}
	for i, key := range keys {
		address := fmt.Sprintf("192.0.2.%d", i+1)
		if _, err = s.ActivateLAN(key, "original", router, address, now, false); err != nil {
			t.Fatal(err)
		}
		c, err := s.ActivateLAN("", "guest", router, address, now, true)
		if err != nil || c.KeyID != keyID(key) {
			t.Fatalf("batch LAN binding %d: %v", i, err)
		}
	}
	if _, err = s.ActivateLAN(keys[0], "guest", next, ip, now, false); err == nil {
		t.Fatal("guest moved location")
	}
	if _, err = s.ActivateLAN(keys[0], "original", next, "192.0.2.99", now, false); err == nil {
		t.Fatal("router and IP changed together")
	}
	if _, err = s.ActivateLAN(keys[0], "original", next, ip, now, false); err != nil {
		t.Fatal(err)
	}
	if _, err = s.ActivateLAN("", "guest", router, ip, now, true); !errors.Is(err, ErrNoLAN) {
		t.Fatal("old router still active")
	}
	if _, err = s.ActivateLAN(keys[0], "original", router, ip, now.Add(30*24*time.Hour-time.Second), false); err == nil {
		t.Fatal("early second replacement")
	}
	if _, err = s.ActivateLAN(keys[0], "original", router, ip, now.Add(30*24*time.Hour), false); err != nil {
		t.Fatal(err)
	}
}

func TestBatchRollsBackOnInsertFailure(t *testing.T) {
	s, err := Open(filepath.Join(t.TempDir(), "licenses.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.Close() })
	_, err = s.db.Exec(`CREATE TRIGGER fail_second BEFORE INSERT ON licenses WHEN (SELECT COUNT(*) FROM licenses)=1 BEGIN SELECT RAISE(ABORT,'fixture'); END`)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = s.CreateKeys("Shop", 150, "", 3); err == nil {
		t.Fatal("expected batch failure")
	}
	keys, err := s.ListKeys(time.Now())
	if err != nil || len(keys) != 0 {
		t.Fatalf("partial batch: %v %v", keys, err)
	}
}
