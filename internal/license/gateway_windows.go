//go:build windows

package license

import (
	"context"
	"encoding/binary"
	"encoding/json"
	"net"
	"os/exec"
	"strings"
	"syscall"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

// Get-NetAdapter -Physical excludes virtual NICs even when a VPN installs its
// own default route. Use the combined IPv4 route/interface metric and send
// ARP from that interface, including when the neighbor cache is cold.
const physicalRoute = `
$ErrorActionPreference='Stop'
$adapters=@{}
Get-NetAdapter -Physical | Where-Object {
 $_.Status -eq 'Up' -and $_.InterfaceType -in 6,71 -and
 ($_.Name+' '+$_.InterfaceDescription) -notmatch '(?i)radmin|zerotier|hamachi|tailscale|openvpn|wireguard|hyper-v|vmware|virtualbox|vEthernet|\b(tap|tun|vpn)\b'
} | ForEach-Object { $adapters[[int]$_.InterfaceIndex]=$_ }
$r=Get-NetRoute -AddressFamily IPv4 -DestinationPrefix '0.0.0.0/0' -PolicyStore ActiveStore |
 Where-Object { $adapters.ContainsKey([int]$_.InterfaceIndex) -and $_.NextHop -ne '0.0.0.0' } |
 Sort-Object @{Expression={[int]$_.RouteMetric+[int]$_.InterfaceMetric}},InterfaceIndex | Select-Object -First 1
if ($r) {
 $src=Get-NetIPAddress -InterfaceIndex $r.InterfaceIndex -AddressFamily IPv4 | Where-Object { !$_.SkipAsSource -and $_.AddressState -eq 'Preferred' } | Select-Object -First 1
 if ($src) { @{gateway=$r.NextHop;source=$src.IPAddress} | ConvertTo-Json -Compress }
}`

func runIdentityQuery(ctx context.Context, script string) (string, error) {
	cmd := exec.CommandContext(ctx, "powershell.exe", "-NoProfile", "-NonInteractive", "-Command", script)
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true}
	out, err := cmd.Output()
	return strings.TrimSpace(string(out)), err
}

func getGatewayMAC(ctx context.Context) (string, error) {
	ctx, cancel := context.WithTimeout(ctx, 8*time.Second)
	defer cancel()
	raw, err := runIdentityQuery(ctx, physicalRoute)
	var route struct{ Gateway, Source string }
	if err != nil || json.Unmarshal([]byte(raw), &route) != nil {
		return "", errRouter
	}
	gw, src := net.ParseIP(route.Gateway).To4(), net.ParseIP(route.Source).To4()
	if gw == nil || src == nil {
		return "", errRouter
	}
	var addr [8]byte
	length := uint32(len(addr))
	arp := windows.NewLazySystemDLL("iphlpapi.dll").NewProc("SendARP")
	status, _, _ := arp.Call(uintptr(binary.LittleEndian.Uint32(gw)), uintptr(binary.LittleEndian.Uint32(src)), uintptr(unsafe.Pointer(&addr[0])), uintptr(unsafe.Pointer(&length)))
	if status != 0 || length != 6 {
		return "", errRouter
	}
	mac := normalizeMAC(net.HardwareAddr(addr[:6]).String())
	if mac == "00:00:00:00:00:00" || mac == "FF:FF:FF:FF:FF:FF" {
		return "", errRouter
	}
	return mac, nil
}
