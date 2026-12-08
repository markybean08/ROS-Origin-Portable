package main

import (
	"bytes"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"time"

	"ros-origin-portable/internal/licensestore"
	"ros-origin-portable/internal/securehttp"
	"ros-origin-portable/internal/update"
)

func main() {
	if len(os.Args) < 2 {
		usage()
	}
	switch os.Args[1] {
	case "create":
		create(os.Args[2:])
	case "announce-update", "sign-update":
		announceUpdate(os.Args[2:])
	default:
		usage()
	}
}

func usage() {
	fmt.Fprintf(os.Stderr, "usage:\n  licensectl create --label \"Shop name\" [--db path | --server URL --token TOKEN]\n  licensectl announce-update --version 1.0.1 --notes \"...\" [--out latest.json]\n")
	os.Exit(2)
}

func create(args []string) {
	fs := flag.NewFlagSet("create", flag.ExitOnError)
	label := fs.String("label", "", "shop name")
	amount := fs.Float64("amount", 0, "donation / amount paid")
	note := fs.String("note", "", "payment reference / note")
	db := fs.String("db", "", "local database file")
	server := fs.String("server", "", "license server base URL")
	token := fs.String("token", os.Getenv("ADMIN_TOKEN"), "admin token")
	_ = fs.Parse(args)
	if *label == "" {
		fmt.Fprintln(os.Stderr, "a shop label is required")
		os.Exit(2)
	}
	if *server != "" {
		if !securehttp.HTTPS(*server) {
			fmt.Fprintln(os.Stderr, "remote administration requires HTTPS")
			os.Exit(2)
		}
		body, _ := json.Marshal(map[string]any{"label": *label, "amountPaid": *amount, "paymentNote": *note})
		req, err := http.NewRequest(http.MethodPost, *server+"/admin/keys", bytes.NewReader(body))
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Authorization", "Bearer "+*token)
		res, err := securehttp.Client(&http.Client{Timeout: 15 * time.Second}).Do(req)
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		defer res.Body.Close()
		raw, _ := io.ReadAll(io.LimitReader(res.Body, 8192))
		if res.StatusCode >= 300 {
			fmt.Fprintf(os.Stderr, "create failed: %s\n", raw)
			os.Exit(1)
		}
		fmt.Println(string(raw))
		return
	}
	if *db == "" {
		*db = "license-server/data/licenses.db"
	}
	store, err := licensestore.Open(*db)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	defer store.Close()
	key, err := store.CreateKey(*label, *amount, *note)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	fmt.Println(key)
}

func announceUpdate(args []string) {
	fs := flag.NewFlagSet("announce-update", flag.ExitOnError)
	version := fs.String("version", "", "version")
	notes := fs.String("notes", "", "release notes shown in the app")
	out := fs.String("out", "license-server/updates/latest.json", "manifest path")
	_ = fs.Parse(args)
	if *version == "" {
		fmt.Fprintln(os.Stderr, "--version is required")
		os.Exit(2)
	}
	manifest := update.Manifest{
		Version: *version,
		Notes:   *notes,
		PubDate: time.Now().UTC().Format(time.RFC3339),
	}
	body, _ := json.MarshalIndent(manifest, "", "  ")
	if err := os.WriteFile(*out, append(body, '\n'), 0o644); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	fmt.Println(*out)
}
