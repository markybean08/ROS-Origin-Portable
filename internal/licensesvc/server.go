// Package licensesvc is the HTTP API for trials, activation, and the update manifest.
package licensesvc

import (
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"os"
	"strconv"
	"strings"
	"time"

	"ros-origin-portable/internal/license"
	"ros-origin-portable/internal/licensestore"
)

type Server struct {
	Store      *licensestore.Store
	Private    ed25519.PrivateKey
	AdminToken string
	Auth       AdminAuth
	Updates    string
	Now        func() time.Time
}

func (s *Server) now() time.Time {
	if s.Now != nil {
		return s.Now()
	}
	return time.Now()
}

func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("POST /api/auto-activate", s.activate)
	mux.HandleFunc("POST /api/activate", s.activate)
	mux.HandleFunc("POST /api/trial", s.trial)
	mux.HandleFunc("POST /api/heartbeat", s.status)
	mux.HandleFunc("POST /v1/trial", s.trial)
	mux.HandleFunc("POST /v1/activate", s.activate)
	mux.HandleFunc("POST /v1/status", s.status)
	mux.HandleFunc("GET /api/updates/latest.json", s.updates)
	mux.HandleFunc("GET /admin", s.adminPage)
	mux.HandleFunc("GET /admin/oauth/start", s.oauthStart)
	mux.HandleFunc("GET /admin/oauth/callback", s.oauthCallback)
	mux.HandleFunc("POST /admin/signout", s.signOut)
	mux.HandleFunc("POST /admin/keys", s.requireAdmin(s.createKey))
	mux.HandleFunc("GET /api/admin/stats", s.requireAdmin(s.adminStats))
	mux.HandleFunc("GET /api/admin/licenses", s.requireAdmin(s.adminLicenses))
	mux.HandleFunc("GET /api/admin/licenses.csv", s.requireAdmin(s.adminLicensesCSV))
	mux.HandleFunc("POST /api/admin/licenses/{key}/revoke", s.requireAdmin(s.adminRevoke))
	mux.HandleFunc("POST /api/admin/licenses/{key}/restore", s.requireAdmin(s.adminRestore))
	mux.HandleFunc("POST /api/admin/licenses/{key}/reset-router", s.requireAdmin(s.adminResetRouter))
	mux.HandleFunc("GET /{$}", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = w.Write([]byte(rootHTML))
	})
	mux.HandleFunc("GET /v1/health", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"ok":true}`))
	})
	return s.guard(mux)
}

func (s *Server) requireAdmin(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if !s.authorized(r) {
			http.Error(w, "admin sign-in required", http.StatusUnauthorized)
			return
		}
		next(w, r)
	}
}

func (s *Server) trial(w http.ResponseWriter, r *http.Request) {
	var body identity
	if !decode(w, r, &body) || !body.valid(r, w) {
		return
	}
	// A legacy or already-running client may reach /api/trial directly while
	// another PC has just activated a paid LAN key. Re-check the LAN entitlement
	// here as well, so a cached trial can never win over a matching PRO lease.
	ip := clientIP(r)
	claims, err := s.Store.ActivateLAN("", body.Device, body.MAC, ip, s.now(), true)
	if err == nil {
		s.Store.Checkin(body.Device, ip, s.now())
		s.writeState(w, claims, license.StateLicensed, "")
		return
	}
	if !errors.Is(err, licensestore.ErrNoLAN) {
		if licensestore.Revoked(err) {
			s.revoked(w)
			return
		}
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	claims, state, err := s.Store.TrialFromIP(body.Device, ip, s.now())
	if errors.Is(err, licensestore.ErrTrialQuota) {
		http.Error(w, err.Error(), 429)
		return
	}
	if licensestore.Revoked(err) {
		s.revoked(w)
		return
	}
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	s.Store.Checkin(body.Device, clientIP(r), s.now())
	s.writeState(w, claims, state, "")
}

func (s *Server) activate(w http.ResponseWriter, r *http.Request) {
	var body struct {
		identity
		Key       string `json:"license_key"`
		LegacyKey string `json:"key"`
	}
	if !decode(w, r, &body) || !body.valid(r, w) {
		return
	}
	automatic := r.URL.Path == "/api/auto-activate"
	if r.URL.Path == "/v1/activate" {
		body.Key = body.LegacyKey
	}
	body.Key = strings.ToUpper(strings.TrimSpace(body.Key))
	if !automatic && !keyFormat.MatchString(body.Key) {
		http.Error(w, "invalid license key format", 400)
		return
	}
	claims, err := s.Store.ActivateLAN(body.Key, body.Device, body.MAC, clientIP(r), s.now(), automatic)
	if errors.Is(err, licensestore.ErrNoLAN) {
		http.Error(w, "no active LAN license", 404)
		return
	}
	if licensestore.Revoked(err) {
		s.revoked(w)
		return
	}
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	s.Store.Checkin(body.Device, clientIP(r), s.now())
	s.writeState(w, claims, license.StateLicensed, "")
}

func (s *Server) status(w http.ResponseWriter, r *http.Request) {
	var body struct {
		identity
		Token string `json:"token"`
	}
	if !decode(w, r, &body) || !body.valid(r, w) {
		return
	}
	pub := s.Private.Public().(ed25519.PublicKey)
	claims, err := license.Verify(pub, body.Token)
	if err != nil {
		writeJSON(w, map[string]string{"state": license.StateFree, "message": license.OfflineCopy})
		return
	}
	next, state, err := s.Store.RenewLAN(body.Device, claims, body.MAC, clientIP(r), s.now())
	if licensestore.Revoked(err) {
		s.revoked(w)
		return
	}
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	s.Store.Checkin(body.Device, clientIP(r), s.now())
	s.writeState(w, next, state, "")
}

// revoked answers with no token so every shipped client drops its cached
// lease and returns to free mode on this check-in. The launcher handles Launch Game.
func (s *Server) revoked(w http.ResponseWriter) {
	writeJSON(w, map[string]string{"state": license.StateFree, "message": "License revoked"})
}

func (s *Server) writeState(w http.ResponseWriter, claims license.Claims, state, message string) {
	if state == license.StateTrialActive || state == license.StateLicensed {
		token, err := license.Sign(s.Private, claims)
		if err != nil {
			http.Error(w, "could not sign license", http.StatusInternalServerError)
			return
		}
		writeJSON(w, map[string]string{"state": state, "token": token, "message": message})
		return
	}
	if message == "" {
		message = license.OfflineCopy
	}
	if state == "" {
		state = license.StateFree
	}
	writeJSON(w, map[string]string{"state": state, "message": message})
}

func (s *Server) updates(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-cache")
	b, err := os.ReadFile(s.Updates)
	if err != nil {
		http.Error(w, "update manifest unavailable", http.StatusNotFound)
		return
	}
	_, _ = w.Write(b)
}

func (s *Server) createKey(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Label       string  `json:"label"`
		AmountPaid  float64 `json:"amountPaid"`
		PaymentNote string  `json:"paymentNote"`
		Quantity    int     `json:"quantity"`
	}
	body.Quantity = 1
	form := strings.Contains(r.Header.Get("Content-Type"), "application/x-www-form-urlencoded")
	if form {
		if err := r.ParseForm(); err != nil {
			http.Error(w, "invalid request", 400)
			return
		}
		body.Label = r.PostForm.Get("label")
		body.PaymentNote = r.PostForm.Get("paymentNote")
		var err error
		if amount := r.PostForm.Get("amountPaid"); amount != "" {
			body.AmountPaid, err = strconv.ParseFloat(amount, 64)
		}
		if err != nil {
			http.Error(w, "invalid payment", 400)
			return
		}
		if r.PostForm.Has("quantity") {
			body.Quantity, err = strconv.Atoi(r.PostForm.Get("quantity"))
		}
		if err != nil {
			http.Error(w, "invalid quantity", 400)
			return
		}
	} else if !decode(w, r, &body) {
		return
	}
	keys, err := s.Store.CreateKeys(body.Label, body.AmountPaid, body.PaymentNote, body.Quantity)
	if err != nil {
		http.Error(w, err.Error(), 400)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	if form {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = io.WriteString(w, "<h1>Location keys</h1><pre>"+strings.Join(keys, "\n")+"</pre><a href='/admin'>Back to dashboard</a>")
		return
	}
	reply := map[string]any{"label": body.Label, "keys": keys}
	if len(keys) == 1 {
		reply["key"] = keys[0]
	}
	writeJSON(w, reply)
}

func decode(w http.ResponseWriter, r *http.Request, dest any) bool {
	decoder := json.NewDecoder(r.Body)
	if err := decoder.Decode(dest); err != nil || decoder.Decode(new(any)) != io.EOF {
		http.Error(w, "invalid request", http.StatusBadRequest)
		return false
	}
	return true
}

func writeJSON(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(v)
}

const rootHTML = `<!doctype html>
<html lang="en"><head><meta charset="utf-8"><title>ROS Origin Portable license server</title>
<style>body{font-family:Segoe UI,sans-serif;background:#121418;color:#f1f4f8;margin:40px auto;max-width:520px}a{color:#c4f477}</style>
</head><body><h1>ROS Origin Portable license server</h1>
<p>This server issues Pro trials and location keys for ROS Origin Portable. It is running.</p>
<p><a href="/admin">Admin dashboard</a> · <a href="/v1/health">Health check</a></p>
<p>Shops do not need this page. Open the ROS Origin Portable launcher, choose License Activation, and enter the location key.</p>
</body></html>`
