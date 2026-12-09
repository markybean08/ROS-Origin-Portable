//go:build windows

package main

// Version is the portable app release. Override at build time with:
//
//	go build -ldflags "-X main.Version=1.1"
var Version = "1.4"
