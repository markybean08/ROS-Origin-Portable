//go:build windows

package license

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"regexp"
	"strings"
	"time"

	"golang.org/x/sys/windows/registry"
)

// MachineID is a stable hash of the Windows MachineGuid.
func MachineID() (string, error) {
	key, err := registry.OpenKey(registry.LOCAL_MACHINE, `SOFTWARE\Microsoft\Cryptography`, registry.QUERY_VALUE|registry.WOW64_64KEY)
	if err != nil {
		return fallbackID()
	}
	defer key.Close()
	guid, _, err := key.GetStringValue("MachineGuid")
	if err != nil || !validGUID.MatchString(strings.TrimSpace(guid)) || genericID(guid) {
		return fallbackID()
	}
	sum := sha256.Sum256([]byte(strings.ToLower(strings.TrimSpace(guid))))
	return hex.EncodeToString(sum[:]), nil
}

var validGUID = regexp.MustCompile(`(?i)^[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$`)

func genericID(s string) bool {
	v := strings.ToLower(strings.TrimSpace(s))
	flat := strings.ReplaceAll(v, "-", "")
	return v == "" || strings.Trim(flat, "0") == "" || strings.Trim(flat, "f") == "" || v == "to be filled by o.e.m." || v == "default string" || v == "unknown"
}

func fallbackID() (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()
	raw, err := runIdentityQuery(ctx, `$ErrorActionPreference='Stop'
 (Get-NetAdapter -Physical | Where-Object {$_.MacAddress} | Sort-Object InterfaceGuid | Select-Object -First 1).MacAddress
 (Get-CimInstance Win32_Processor | Select-Object -First 1).ProcessorId
 (Get-Partition -DriveLetter $env:SystemDrive[0] | Get-Disk).SerialNumber`)
	if err != nil {
		return "", err
	}
	var parts []string
	for _, p := range strings.Split(raw, "\n") {
		if !genericID(p) {
			parts = append(parts, strings.ToUpper(strings.TrimSpace(p)))
		}
	}
	if len(parts) < 2 {
		return "", errors.New("could not identify physical PC")
	}
	sum := sha256.Sum256([]byte("rosorigin|" + strings.Join(parts, "|")))
	return hex.EncodeToString(sum[:]), nil
}
