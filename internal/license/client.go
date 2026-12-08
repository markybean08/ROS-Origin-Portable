package license

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"ros-origin-portable/internal/securehttp"
	"strings"
	"time"
)

const NetworkError = "Could not reach licensing server. Check your internet connection."

var errRouter = errors.New("Could not identify the physical Ethernet or Wi-Fi router. Check your LAN connection.")
var ErrNoLAN = errors.New("no active LAN license")
var ErrUnreachable = errors.New(NetworkError)

type noLANError struct{ mac string }

func (e noLANError) Error() string {
	return fmt.Sprintf("No active LAN license found for router [%s]. Activate one PC with a license key first.", e.mac)
}
func (e noLANError) Unwrap() error { return ErrNoLAN }

var httpClient = func() *http.Client {
	transport := http.DefaultTransport.(*http.Transport).Clone()
	dialer := net.Dialer{Timeout: 5 * time.Second, KeepAlive: 30 * time.Second}
	transport.Proxy = nil // Use this PC's IPv4 egress for the LAN binding.
	transport.DialContext = func(ctx context.Context, _, addr string) (net.Conn, error) {
		return dialer.DialContext(ctx, "tcp4", addr)
	}
	return securehttp.Client(&http.Client{Transport: transport, Timeout: 8 * time.Second})
}()

func normalizeMAC(mac string) string {
	return strings.ToUpper(strings.ReplaceAll(strings.TrimSpace(mac), "-", ":"))
}
func identity(machine, mac string) map[string]string {
	return map[string]string{"device_id": strings.ToLower(strings.TrimSpace(machine)), "gateway_mac": normalizeMAC(mac)}
}

func autoActivate(ctx context.Context, client *http.Client, endpoint string, pub ed25519.PublicKey, machine, mac string, now time.Time) (View, error) {
	v, err := post(ctx, client, endpoint+"/api/auto-activate", pub, machine, identity(machine, mac), now)

	if err == nil && (v.State != StateLicensed || !v.Pro) {
		err = errors.New("The server did not return a valid paid LAN license.")
	}
	return v, err
}

func Recheck(ctx context.Context, endpoint string, pub ed25519.PublicKey, machine string, now time.Time) (View, error) {
	if !Configured(endpoint) {
		return View{}, ErrUnreachable
	}
	mac, err := getGatewayMAC(ctx)
	if err != nil {
		return View{}, err
	}
	v, err := autoActivate(ctx, httpClient, endpoint, pub, machine, mac, now)
	if errors.Is(err, ErrNoLAN) {
		return View{}, noLANError{mac}
	}
	return v, err
}

// Sync uses the signed issue time for heartbeat scheduling. A trial is issued
// only after the server explicitly reports that the physical LAN is unlicensed.
func Sync(ctx context.Context, endpoint string, pub ed25519.PublicKey, machine, cached string, now time.Time) (View, error) {
	fallback := cachedView(pub, machine, cached, now)
	if !Configured(endpoint) {
		return fallback, nil
	}
	if fallback.State == StateLicensed {
		claims, _ := Verify(pub, cached)
		if claims.GatewayMAC != "" && claims.Issued > 0 && now.Sub(time.Unix(claims.Issued, 0)) < 24*time.Hour {
			return fallback, nil
		}
	}
	mac, err := getGatewayMAC(ctx)
	if err != nil {
		fallback.Message = err.Error()
		return fallback, nil
	}
	return syncLAN(ctx, httpClient, endpoint, pub, machine, mac, cached, now)
}

func syncLAN(ctx context.Context, client *http.Client, endpoint string, pub ed25519.PublicKey, machine, mac, cached string, now time.Time) (View, error) {
	fallback := cachedView(pub, machine, cached, now)
	data := identity(machine, mac)
	if fallback.State == StateLicensed {
		data["token"] = cached
		v, err := post(ctx, client, endpoint+"/api/heartbeat", pub, machine, data, now)
		if err == nil {
			return v, nil
		}
		fallback.Message = err.Error()
		return fallback, nil
	}
	v, err := autoActivate(ctx, client, endpoint, pub, machine, mac, now)
	if errors.Is(err, ErrNoLAN) {
		v, err = post(ctx, client, endpoint+"/api/trial", pub, machine, data, now)
		if err == nil {
			v.ShowTrial = v.State == StateTrialActive
			return v, nil
		}
	}
	if err != nil {
		fallback.Message = err.Error()
		return fallback, nil
	}
	return v, nil
}

func cachedView(pub ed25519.PublicKey, machineID, cached string, now time.Time) View {
	if cached == "" {
		return View{State: StateFree, Message: OfflineCopy}
	}
	claims, err := Verify(pub, cached)
	if err != nil || claims.MachineID != machineID {
		return View{State: StateFree, Message: OfflineCopy}
	}
	view := ViewFromClaims(claims, now)
	view.Token = cached
	return view
}

type serverBody struct {
	State   string `json:"state"`
	Token   string `json:"token"`
	Message string `json:"message"`
}

func post(ctx context.Context, client *http.Client, url string, pub ed25519.PublicKey, machineID string, payload map[string]string, now time.Time) (View, error) {
	body, err := json.Marshal(payload)
	if err != nil {
		return View{}, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, url, bytes.NewReader(body))
	if err != nil {
		return View{}, err
	}
	req.Header.Set("Content-Type", "application/json")
	res, err := client.Do(req)
	if err != nil {
		return View{}, ErrUnreachable
	}
	defer res.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(res.Body, 1<<16))
	if err != nil {
		return View{}, err
	}
	if res.StatusCode >= 300 {
		if res.StatusCode == 404 {
			return View{}, ErrNoLAN
		}
		if res.StatusCode == 429 {
			return View{}, errors.New("Too many licensing requests. Please try again later.")
		}
		if res.StatusCode == 400 && len(raw) < 256 {
			return View{}, errors.New(strings.TrimSpace(string(raw)))
		}

		// A revoked key must clear the cached lease, not look like a network
		// failure (which keeps a still-valid cached token).
		if res.StatusCode == http.StatusForbidden && strings.Contains(string(raw), "revoked") {
			return View{State: StateFree, Message: "License revoked"}, nil
		}
		return View{}, errors.New("license server rejected the request")
	}
	var parsed serverBody
	if json.Unmarshal(raw, &parsed) != nil {
		return View{}, errors.New("license server returned an unreadable response")
	}
	if parsed.Token == "" {
		if parsed.State != StateFree && parsed.State != StateTrialExpired {
			return View{}, errors.New("missing signed entitlement")
		}
		if parsed.State == StateTrialExpired {
			return View{State: StateTrialExpired, Message: "Your 5-day Pro trial has ended. Activate a location license to continue using Pro."}, nil
		}
		state := parsed.State
		if state == "" {
			state = StateFree
		}
		message := parsed.Message
		if message == "" {
			message = OfflineCopy
		}
		return View{State: state, Message: message}, nil
	}
	claims, err := Verify(pub, parsed.Token)
	if err != nil || claims.MachineID != machineID {
		return View{}, errors.New("license server returned a token this app cannot verify")
	}
	if claims.State == StateLicensed && claims.GatewayMAC != normalizeMAC(payload["gateway_mac"]) {
		return View{}, errors.New("License receipt does not match this router.")
	}
	view := ViewFromClaims(claims, now)
	view.Token = parsed.Token
	if parsed.Message != "" && view.State != StateTrialActive && view.State != StateLicensed {
		view.Message = parsed.Message
	}
	return view, nil
}

// Activate exchanges a location key for a signed token.
func Activate(ctx context.Context, endpoint string, pub ed25519.PublicKey, machineID, key string, now time.Time) (View, error) {
	if !Configured(endpoint) {
		return View{State: StateFree, Message: OfflineCopy}, errors.New(OfflineCopy)
	}
	mac, err := getGatewayMAC(ctx)
	if err != nil {
		return View{}, err
	}
	data := identity(machineID, mac)
	data["license_key"] = strings.ToUpper(strings.TrimSpace(key))
	return post(ctx, httpClient, endpoint+"/api/activate", pub, machineID, data, now)
}
