package main

import (
	"crypto/ed25519"
	"encoding/base64"
	"flag"
	"fmt"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"time"

	"ros-origin-portable/internal/license"
	"ros-origin-portable/internal/licensestore"
	"ros-origin-portable/internal/licensesvc"
)

func main() {
	addr := flag.String("addr", env("LICENSE_ADDR", "127.0.0.1:8096"), "listen address")
	db := flag.String("db", env("LICENSE_DB", "license-server/data/licenses.db"), "database file")
	keyFile := flag.String("key", env("LICENSE_KEY_FILE", "license-server/license.key"), "Ed25519 private key")
	admin := flag.String("admin-token", os.Getenv("ADMIN_TOKEN"), "token required to create keys")
	updates := flag.String("updates", env("UPDATES_FILE", "license-server/updates/latest.json"), "update manifest")
	flag.Parse()
	if *admin == "" {
		log.Fatal("ADMIN_TOKEN is required")
	}
	priv, err := loadOrCreate(*keyFile)
	if err != nil {
		log.Fatal(err)
	}
	store, err := licensestore.Open(*db)
	if err != nil {
		log.Fatal(err)
	}
	srv := &licensesvc.Server{Store: store, Private: priv, AdminToken: *admin, Auth: licensesvc.AdminAuthFromEnv(), Updates: *updates}
	log.Printf("license server listening on %s", *addr)
	go func() {
		ticker := time.NewTicker(24 * time.Hour)
		defer ticker.Stop()
		for {
			if err := store.CleanupTrials(time.Now()); err != nil {
				log.Printf("trial cleanup: %v", err)
			}
			<-ticker.C
		}
	}()
	server := http.Server{Addr: *addr, Handler: srv.Handler(), ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 10 * time.Second, WriteTimeout: 15 * time.Second, IdleTimeout: 15 * time.Second, MaxHeaderBytes: 16 << 10}
	log.Fatal(server.ListenAndServe())
}

func env(name, fallback string) string {
	if v := os.Getenv(name); v != "" {
		return v
	}
	return fallback
}

func loadOrCreate(path string) (ed25519.PrivateKey, error) {
	if b, err := os.ReadFile(path); err == nil {
		return license.ParsePrivate(string(b))
	} else if !os.IsNotExist(err) {
		return nil, err
	}
	_, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		return nil, err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil && filepath.Dir(path) != "." {
		return nil, err
	}
	encoded := base64.StdEncoding.EncodeToString(priv)
	if err := os.WriteFile(path, []byte(encoded+"\n"), 0o600); err != nil {
		return nil, err
	}
	pub := base64.StdEncoding.EncodeToString(priv.Public().(ed25519.PublicKey))
	log.Printf("created a new signing key at %s", path)
	log.Printf("public key: %s", pub)
	fmt.Fprintf(os.Stderr, "Put that public key in internal/license/public_key.txt and rebuild the Windows app before issuing tokens.\n")
	return priv, nil
}
