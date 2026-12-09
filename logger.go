//go:build windows

package main

import (
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"time"
)

var (
	logMu      sync.Mutex
	logPath    string
	debugPath  string
	logSession string
)

func initLogger(root string) {
	logMu.Lock()
	defer logMu.Unlock()
	dir := filepath.Join(root, "logs")
	_ = os.MkdirAll(dir, 0755)
	logSession = time.Now().Format("20060102-150405")
	logPath = filepath.Join(dir, "wrapper.log")
	debugPath = filepath.Join(dir, "debug-"+logSession+".log")
	// Also keep a rolling pointer for the latest session.
	_ = os.WriteFile(filepath.Join(dir, "debug-latest.txt"), []byte(debugPath+"\n"), 0644)
}

func logf(format string, args ...any) {
	writeLog(logPath, format, args...)
	writeLog(debugPath, format, args...)
}

func debugf(format string, args ...any) {
	writeLog(debugPath, "DEBUG "+format, args...)
}

func writeLog(path, format string, args ...any) {
	if path == "" {
		return
	}
	logMu.Lock()
	defer logMu.Unlock()
	_ = os.MkdirAll(filepath.Dir(path), 0755)
	f, err := os.OpenFile(path, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0644)
	if err != nil {
		return
	}
	defer f.Close()
	_, _ = fmt.Fprintf(f, "%s %s\n", time.Now().Format("2006-01-02T15:04:05.000-07:00"), fmt.Sprintf(format, args...))
}
