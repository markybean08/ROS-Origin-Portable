package update

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"ros-origin-portable/internal/securehttp"
	"strconv"
	"strings"
	"time"
)

// Manifest is the static update document served by the license host.
// Installers are distributed outside the app (for example Google Drive or
// MediaFire); this file only announces a newer version and release notes.
type Manifest struct {
	Version   string              `json:"version"`
	Notes     string              `json:"notes"`
	PubDate   string              `json:"pub_date"`
	Platforms map[string]Platform `json:"platforms,omitempty"`
}

// Platform is retained for older manifests; the app no longer downloads from it.
type Platform struct {
	Signature string `json:"signature,omitempty"`
	URL       string `json:"url,omitempty"`
}

type Status struct {
	Phase   string `json:"phase"`
	Version string `json:"version,omitempty"`
	Notes   string `json:"notes,omitempty"`
	Percent int    `json:"percent,omitempty"`
	Message string `json:"message,omitempty"`
}

func Check(client *http.Client, manifestURL, current string) (Status, error) {
	if client == nil {
		client = &http.Client{Timeout: 12 * time.Second}
	}
	if !securehttp.HTTPS(manifestURL) {
		return Status{Phase: "error"}, errors.New("update manifest requires HTTPS")
	}
	res, err := securehttp.Client(client).Get(manifestURL)
	if err != nil {
		return Status{Phase: "error", Message: "Could not check for updates"}, err
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		return Status{Phase: "error", Message: "Could not check for updates"}, errors.New("update manifest unavailable")
	}
	var manifest Manifest
	if json.NewDecoder(io.LimitReader(res.Body, 1<<20)).Decode(&manifest) != nil || manifest.Version == "" {
		return Status{Phase: "error", Message: "Could not check for updates"}, errors.New("update manifest is unreadable")
	}
	if Compare(manifest.Version, current) <= 0 {
		return Status{Phase: "current", Version: current, Message: "You're on the latest version (v" + current + ")"}, nil
	}
	message := "Update available: v" + manifest.Version + ". Download the new installer from the usual download link."
	if manifest.Notes != "" {
		message = "Update available: v" + manifest.Version + " — " + manifest.Notes
	}
	return Status{Phase: "available", Version: manifest.Version, Notes: manifest.Notes, Message: message}, nil
}

// Compare returns 1 when a is newer than b, 0 when equal, and -1 when older.
func Compare(a, b string) int {
	as, bs := strings.Split(a, "."), strings.Split(b, ".")
	n := len(as)
	if len(bs) > n {
		n = len(bs)
	}
	for i := 0; i < n; i++ {
		av, bv := 0, 0
		if i < len(as) {
			av, _ = strconv.Atoi(as[i])
		}
		if i < len(bs) {
			bv, _ = strconv.Atoi(bs[i])
		}
		if av > bv {
			return 1
		}
		if av < bv {
			return -1
		}
	}
	return 0
}
