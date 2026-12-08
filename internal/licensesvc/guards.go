package licensesvc

import (
	"bytes"
	"errors"
	"io"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"sync"
	"time"
)

var deviceFormat = regexp.MustCompile("^[0-9a-f]{64}$")
var macFormat = regexp.MustCompile("^([0-9A-F]{2}:){5}[0-9A-F]{2}$")
var keyFormat = regexp.MustCompile("^ROSO(-[A-Z2-9]{4}){4}$")

func normalizeMAC(mac string) string {
	return strings.ToUpper(strings.ReplaceAll(strings.TrimSpace(mac), "-", ":"))
}

type identity struct {
	Device string `json:"device_id"`
	Legacy string `json:"machineId"`
	MAC    string `json:"gateway_mac"`
}

func (i *identity) valid(r *http.Request, w http.ResponseWriter) bool {
	legacy := strings.HasPrefix(r.URL.Path, "/v1/")
	if legacy {
		i.Device = i.Legacy
	}
	i.MAC = normalizeMAC(i.MAC)
	if !deviceFormat.MatchString(i.Device) || ((!legacy || i.MAC != "") &&
		(!macFormat.MatchString(i.MAC) || i.MAC == "00:00:00:00:00:00" || i.MAC == "FF:FF:FF:FF:FF:FF")) {
		http.Error(w, "invalid device or router identifier", 400)
		return false
	}
	return true
}

func clientIP(r *http.Request) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		host = r.RemoteAddr
	}
	peer := net.ParseIP(host)
	if peer == nil {
		return ""
	}
	if peer.IsLoopback() {
		// nginx overwrites X-Real-IP and appends its direct peer at the right of XFF.
		if ip := net.ParseIP(r.Header.Get("X-Real-IP")); ip != nil {
			return ip.String()
		}
		chain := strings.Split(r.Header.Get("X-Forwarded-For"), ",")
		if ip := net.ParseIP(strings.TrimSpace(chain[len(chain)-1])); ip != nil {
			return ip.String()
		}
	}
	return peer.String()
}

type bucket struct {
	tokens  float64
	updated time.Time
}
type limits struct {
	sync.Mutex
	entries map[string]bucket
	swept   time.Time
}

func (l *limits) allow(key string, limit int, now time.Time) bool {
	l.Lock()
	defer l.Unlock()
	if now.Sub(l.swept) >= time.Minute {
		for k, b := range l.entries {
			if now.Sub(b.updated) >= time.Minute {
				delete(l.entries, k)
			}
		}
		l.swept = now
	}
	b, ok := l.entries[key]
	if !ok {
		if len(l.entries) >= 8192 {
			return false
		}
		b.tokens = float64(limit)
	} else {
		b.tokens = min(float64(limit), b.tokens+now.Sub(b.updated).Minutes()*float64(limit))
	}
	b.updated = now
	allowed := b.tokens >= 1
	if allowed {
		b.tokens--
	}
	l.entries[key] = b
	return allowed
}

func (s *Server) guard(next http.Handler) http.Handler {
	l := limits{entries: make(map[string]bucket)}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("X-Frame-Options", "DENY")
		if r.Method == "POST" {
			path := r.URL.Path
			limit := 0
			var group string
			switch path {
			case "/v1/activate", "/api/activate":
				group = "activate"
				limit = 5
			case "/v1/trial", "/api/trial":
				group = "trial"
				limit = 10
			case "/api/auto-activate":
				group = "lan"
				limit = 10
			case "/v1/status", "/api/heartbeat":
				group = "heartbeat"
				limit = 30
			}
			if limit != 0 && !l.allow(group+"/"+clientIP(r), limit, s.now()) {
				w.Header().Set("Retry-After", "60")
				http.Error(w, "too many requests", 429)
				return
			}
			if strings.HasPrefix(path, "/admin/") || strings.HasPrefix(path, "/api/admin/") {
				origin := r.Header.Get("Origin")
				if origin == "" {
					origin = r.Referer()
				}
				if origin != "" || !s.validBearer(r) {
					u, err := url.Parse(origin)
					if err != nil || u == nil || u.Scheme+"://"+u.Host != s.Auth.PublicBase {
						http.Error(w, "invalid admin request origin", 403)
						return
					}
				}
			}
		}
		r.Body = http.MaxBytesReader(w, r.Body, 8192)
		if r.Method == "POST" {
			data, err := io.ReadAll(r.Body)
			if err != nil {
				var tooLarge *http.MaxBytesError
				if errors.As(err, &tooLarge) {
					http.Error(w, "request too large", 413)
				} else {
					http.Error(w, "invalid body", 400)
				}
				return
			}
			r.Body = io.NopCloser(bytes.NewReader(data))
		}
		next.ServeHTTP(w, r)
	})
}
