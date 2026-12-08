package licensesvc

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"
)

// AdminAuth holds the Google OAuth and session settings for /admin.
type AdminAuth struct {
	ClientID      string
	ClientSecret  string
	AllowedEmails []string
	PublicBase    string // e.g. https://rosorigin.svenprotech.com
}

const (
	adminCookie  = "rosorigin_admin_session"
	oauthStateCk = "rosorigin_oauth_state"
	sessionTTL   = 30 * 24 * time.Hour
)

// AdminAuthFromEnv reads the OAuth configuration from the environment.
// ADMIN_EMAIL is accepted as a single-address alias of ADMIN_ALLOWED_EMAILS.
func AdminAuthFromEnv() AdminAuth {
	allowed := splitEmails(os.Getenv("ADMIN_ALLOWED_EMAILS"))
	if single := strings.TrimSpace(os.Getenv("ADMIN_EMAIL")); single != "" {
		allowed = append(allowed, strings.ToLower(single))
	}
	base := strings.TrimRight(os.Getenv("PUBLIC_BASE_URL"), "/")
	if base == "" {
		base = "https://rosorigin.svenprotech.com"
	}
	return AdminAuth{
		ClientID:      strings.TrimSpace(os.Getenv("GOOGLE_CLIENT_ID")),
		ClientSecret:  strings.TrimSpace(os.Getenv("GOOGLE_CLIENT_SECRET")),
		AllowedEmails: allowed,
		PublicBase:    base,
	}
}

func splitEmails(s string) []string {
	var out []string
	for _, part := range strings.FieldsFunc(s, func(r rune) bool { return r == ',' || r == ' ' || r == '\n' || r == '\t' }) {
		if e := strings.ToLower(strings.TrimSpace(part)); e != "" {
			out = append(out, e)
		}
	}
	return out
}

func (a AdminAuth) configured() bool {
	return a.ClientID != "" && a.ClientSecret != "" && len(a.AllowedEmails) > 0
}

func (a AdminAuth) allowed(email string) bool {
	email = strings.ToLower(strings.TrimSpace(email))
	for _, e := range a.AllowedEmails {
		if e == email {
			return true
		}
	}
	return false
}

func (a AdminAuth) redirectURI() string { return a.PublicBase + "/admin/oauth/callback" }

// --- signed session cookie -------------------------------------------------

func (s *Server) sessionValue(email string, now time.Time) string {
	payload := email + "|" + strconv.FormatInt(now.Add(sessionTTL).Unix(), 10)
	mac := hmac.New(sha256.New, []byte(s.AdminToken))
	mac.Write([]byte(payload))
	return base64.RawURLEncoding.EncodeToString([]byte(payload)) + "." +
		base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
}

func (s *Server) sessionEmail(r *http.Request) (string, bool) {
	c, err := r.Cookie(adminCookie)
	if err != nil || s.AdminToken == "" {
		return "", false
	}
	body, sig, ok := strings.Cut(c.Value, ".")
	if !ok {
		return "", false
	}
	payload, err := base64.RawURLEncoding.DecodeString(body)
	if err != nil {
		return "", false
	}
	got, err := base64.RawURLEncoding.DecodeString(sig)
	if err != nil {
		return "", false
	}
	mac := hmac.New(sha256.New, []byte(s.AdminToken))
	mac.Write(payload)
	if !hmac.Equal(got, mac.Sum(nil)) {
		return "", false
	}
	email, expText, ok := strings.Cut(string(payload), "|")
	if !ok {
		return "", false
	}
	exp, err := strconv.ParseInt(expText, 10, 64)
	if err != nil || s.now().Unix() > exp {
		return "", false
	}
	if !s.Auth.allowed(email) {
		return "", false
	}
	return email, true
}

// authorized accepts the session cookie or the bearer admin token, so the
// dashboard and scripted callers (licensectl) share one check.
func (s *Server) authorized(r *http.Request) bool {
	if _, ok := s.sessionEmail(r); ok {
		return true
	}
	return s.validBearer(r)
}

func (s *Server) validBearer(r *http.Request) bool {
	header, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
	if !ok {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(header), []byte(s.AdminToken)) == 1 && s.AdminToken != ""
}

func setCookie(w http.ResponseWriter, name, value string, maxAge int) {
	http.SetCookie(w, &http.Cookie{
		Name:     name,
		Value:    value,
		Path:     "/",
		HttpOnly: true,
		Secure:   true,
		SameSite: http.SameSiteLaxMode,
		MaxAge:   maxAge,
	})
}

// --- OAuth flow --------------------------------------------------------------

func (s *Server) oauthStart(w http.ResponseWriter, r *http.Request) {
	if !s.Auth.configured() {
		http.Error(w, "Google sign-in is not configured. Set GOOGLE_CLIENT_ID, GOOGLE_CLIENT_SECRET, and ADMIN_ALLOWED_EMAILS (or ADMIN_EMAIL) on the server.", http.StatusServiceUnavailable)
		return
	}
	var raw [16]byte
	if _, err := rand.Read(raw[:]); err != nil {
		http.Error(w, "could not start sign-in", http.StatusInternalServerError)
		return
	}
	state := hex.EncodeToString(raw[:])
	setCookie(w, oauthStateCk, state, 600)
	q := url.Values{
		"client_id":     {s.Auth.ClientID},
		"redirect_uri":  {s.Auth.redirectURI()},
		"response_type": {"code"},
		"scope":         {"openid email profile"},
		"access_type":   {"online"},
		"prompt":        {"select_account"},
		"state":         {state},
	}
	http.Redirect(w, r, "https://accounts.google.com/o/oauth2/v2/auth?"+q.Encode(), http.StatusFound)
}

func (s *Server) oauthCallback(w http.ResponseWriter, r *http.Request) {
	fail := func(msg string, code int) { http.Error(w, msg, code) }
	stateCookie, err := r.Cookie(oauthStateCk)
	if err != nil || stateCookie.Value == "" || r.URL.Query().Get("state") != stateCookie.Value {
		fail("sign-in state mismatch; start again from /admin", http.StatusBadRequest)
		return
	}
	setCookie(w, oauthStateCk, "", -1)
	code := r.URL.Query().Get("code")
	if code == "" {
		fail("Google did not return an authorization code", http.StatusBadRequest)
		return
	}
	email, err := s.exchangeCode(r.Context(), code)
	if err != nil {
		fail("could not verify the Google sign-in", http.StatusBadGateway)
		return
	}
	if !s.Auth.allowed(email) {
		fail("Forbidden: this Google account is not the admin account.", http.StatusForbidden)
		return
	}
	setCookie(w, adminCookie, s.sessionValue(email, s.now()), int(sessionTTL/time.Second))
	http.Redirect(w, r, "/admin", http.StatusFound)
}

func (s *Server) exchangeCode(ctx context.Context, code string) (string, error) {
	form := url.Values{
		"code":          {code},
		"client_id":     {s.Auth.ClientID},
		"client_secret": {s.Auth.ClientSecret},
		"redirect_uri":  {s.Auth.redirectURI()},
		"grant_type":    {"authorization_code"},
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost,
		"https://oauth2.googleapis.com/token", strings.NewReader(form.Encode()))
	if err != nil {
		return "", err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		return "", err
	}
	defer res.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(res.Body, 1<<20))
	if err != nil {
		return "", err
	}
	var tok struct {
		IDToken string `json:"id_token"`
	}
	if json.Unmarshal(raw, &tok) != nil || tok.IDToken == "" {
		return "", errNoIDToken
	}
	return verifyIDToken(ctx, tok.IDToken, s.Auth.ClientID)
}

var errNoIDToken = errorString("Google response had no id_token")

type errorString string

func (e errorString) Error() string { return string(e) }

// verifyIDToken checks the token with Google's tokeninfo endpoint and
// returns the verified email.
func verifyIDToken(ctx context.Context, idToken, clientID string) (string, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet,
		"https://oauth2.googleapis.com/tokeninfo?id_token="+url.QueryEscape(idToken), nil)
	if err != nil {
		return "", err
	}
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		return "", err
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		return "", errNoIDToken
	}
	var info struct {
		Aud           string `json:"aud"`
		Email         string `json:"email"`
		EmailVerified string `json:"email_verified"`
		Exp           string `json:"exp"`
	}
	if err := json.NewDecoder(io.LimitReader(res.Body, 1<<20)).Decode(&info); err != nil {
		return "", err
	}
	exp, _ := strconv.ParseInt(info.Exp, 10, 64)
	if info.Aud != clientID || info.Email == "" || info.EmailVerified != "true" || time.Now().Unix() > exp {
		return "", errNoIDToken
	}
	return strings.ToLower(info.Email), nil
}

func (s *Server) signOut(w http.ResponseWriter, r *http.Request) {
	setCookie(w, adminCookie, "", -1)
	http.Redirect(w, r, "/admin", http.StatusFound)
}
