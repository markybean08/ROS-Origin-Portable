package update

import (
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestCompareAndCheck(t *testing.T) {
	if Compare("2.0.1", "2.0.0") != 1 || Compare("2.0.0", "2.0.0") != 0 || Compare("0.1.18", "2.0.0") != -1 {
		t.Fatal(Compare("2.0.1", "2.0.0"), Compare("2.0.0", "2.0.0"), Compare("0.1.18", "2.0.0"))
	}
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"version":"2.0.1","notes":"Fixes"}`))
	}))
	defer srv.Close()
	got, err := Check(srv.Client(), srv.URL, "2.0.0")
	if err != nil || got.Phase != "available" || got.Version != "2.0.1" || got.Notes != "Fixes" {
		t.Fatalf("%+v %v", got, err)
	}
	if got.Message == "" || got.Message == "Could not check for updates" {
		t.Fatalf("available message = %q", got.Message)
	}
	current, err := Check(srv.Client(), srv.URL, "2.0.1")
	if err != nil || current.Phase != "current" || current.Message != "You're on the latest version (v2.0.1)" {
		t.Fatalf("%+v %v", current, err)
	}
}
