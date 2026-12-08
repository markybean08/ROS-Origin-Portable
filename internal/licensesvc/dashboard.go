package licensesvc

import (
	"encoding/csv"
	"encoding/json"
	"io"
	"net/http"
	"strconv"
	"time"
)

func (s *Server) adminPage(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	if email, ok := s.sessionEmail(r); ok {
		_, _ = w.Write([]byte(dashboardHTML(email)))
		return
	}
	_, _ = w.Write([]byte(loginHTML(s.Auth.configured())))
}

func (s *Server) adminStats(w http.ResponseWriter, r *http.Request) {
	st, err := s.Store.Stats(s.now())
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	writeJSON(w, st)
}

func (s *Server) adminLicenses(w http.ResponseWriter, r *http.Request) {
	keys, err := s.Store.ListKeys(s.now())
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	if keys == nil {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte("[]"))
		return
	}
	writeJSON(w, keys)
}

func (s *Server) adminLicensesCSV(w http.ResponseWriter, r *http.Request) {
	keys, err := s.Store.ListKeys(s.now())
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "text/csv")
	w.Header().Set("Content-Disposition", `attachment; filename="licenses.csv"`)
	out := csv.NewWriter(w)
	_ = out.Write([]string{"license_key", "shop_name", "amount_paid", "payment_note", "refunded", "status", "active_pcs_7d", "last_seen", "last_ip", "created_at", "revoked_reason", "revoked_at"})
	for _, k := range keys {
		_ = out.Write([]string{
			k.Key, k.Label, strconv.FormatFloat(k.AmountPaid, 'f', 2, 64), k.PaymentNote,
			boolText(k.Refunded), k.Status, strconv.Itoa(k.ActivePCs),
			isoTime(k.LastSeen), k.LastIP, isoTime(k.Created), k.RevokedReason, isoTime(k.RevokedAt),
		})
	}
	out.Flush()
}

func boolText(b bool) string {
	if b {
		return "yes"
	}
	return "no"
}

func isoTime(unix int64) string {
	if unix <= 0 {
		return ""
	}
	return time.Unix(unix, 0).UTC().Format(time.RFC3339)
}

func (s *Server) adminRevoke(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Reason   string `json:"reason"`
		Refunded bool   `json:"refunded"`
	}
	if !decodeOptional(r, &body) {
		http.Error(w, "invalid request", 400)
		return
	}
	if err := s.Store.Revoke(r.PathValue("key"), body.Reason, body.Refunded, s.now()); err != nil {
		http.Error(w, "unknown license key", http.StatusNotFound)
		return
	}
	writeJSON(w, map[string]bool{"ok": true})
}

func (s *Server) adminRestore(w http.ResponseWriter, r *http.Request) {
	if err := s.Store.Restore(r.PathValue("key")); err != nil {
		http.Error(w, "unknown license key", http.StatusNotFound)
		return
	}
	writeJSON(w, map[string]bool{"ok": true})
}

// Release the router binding and seats together.
func (s *Server) adminResetRouter(w http.ResponseWriter, r *http.Request) {
	if err := s.Store.UnbindDevices(r.PathValue("key")); err != nil {
		http.Error(w, "unknown license key", http.StatusNotFound)
		return
	}
	writeJSON(w, map[string]bool{"ok": true})
}

func decodeOptional(r *http.Request, dest any) bool {
	raw, err := io.ReadAll(io.LimitReader(r.Body, 1<<16))
	if err != nil {
		return false
	}
	if len(raw) == 0 {
		return true
	}
	return json.Unmarshal(raw, dest) == nil
}
