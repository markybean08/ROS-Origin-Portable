// Package securehttp enforces TLS for licensing and update manifest requests.
package securehttp

import (
	"errors"
	"net/http"
	"net/url"
)

func HTTPS(raw string) bool {
	u, err := url.Parse(raw)
	return err == nil && u.Scheme == "https" && u.Hostname() != "" && u.User == nil
}

func Client(base *http.Client) *http.Client {
	c := *base
	c.CheckRedirect = func(req *http.Request, via []*http.Request) error {
		if !HTTPS(req.URL.String()) || len(via) >= 10 {
			return errors.New("invalid HTTPS redirect")
		}
		if base.CheckRedirect != nil {
			return base.CheckRedirect(req, via)
		}
		return nil
	}
	return &c
}
