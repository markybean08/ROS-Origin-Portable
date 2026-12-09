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

// Resolve the default gateway and its MAC in one PowerShell pass.
// Prefer physical Ethernet/Wi-Fi NICs, and also accept Windows LBFO team
// NICs (Microsoft Network Adapter Multiplexor Driver) used on Server shops.
// Still exclude VPN/Hyper-V/virtual adapters. Prefer Get-NetNeighbor (and a
// quick ping) before falling back to SendARP.
const physicalRoute = `
$ErrorActionPreference='Stop'
$exclude='(?i)radmin|zerotier|hamachi|tailscale|openvpn|wireguard|hyper-v|vmware|virtualbox|vEthernet|\b(tap|tun|vpn)\b'
$adapters=@{}
function Add-Adapter($a) {
 if ($a -and $a.Status -eq 'Up' -and [int]$a.InterfaceType -in 6,71 -and
  (($a.Name+' '+$a.InterfaceDescription) -notmatch $exclude)) {
  $adapters[[int]$a.InterfaceIndex]=$a
 }
}
Get-NetAdapter -Physical -ErrorAction SilentlyContinue | ForEach-Object { Add-Adapter $_ }
# LBFO / NIC team interfaces own the default route on many Server 2022 hosts.
Get-NetAdapter -ErrorAction SilentlyContinue | Where-Object {
 $_.InterfaceDescription -match '(?i)Network Adapter Multiplexor|\bLBFO\b|\bTeam\b'
} | ForEach-Object { Add-Adapter $_ }
if (Get-Command Get-NetLbfoTeamTeamNic -ErrorAction SilentlyContinue) {
 Get-NetLbfoTeamTeamNic -ErrorAction SilentlyContinue | ForEach-Object {
  Add-Adapter (Get-NetAdapter -Name $_.Name -ErrorAction SilentlyContinue)
 }
}
$r=Get-NetRoute -AddressFamily IPv4 -DestinationPrefix '0.0.0.0/0' -PolicyStore ActiveStore |
 Where-Object { $adapters.ContainsKey([int]$_.InterfaceIndex) -and $_.NextHop -ne '0.0.0.0' } |
 Sort-Object @{Expression={[int]$_.RouteMetric+[int]$_.InterfaceMetric}},InterfaceIndex | Select-Object -First 1
if (-not $r) { return }
$src=Get-NetIPAddress -InterfaceIndex $r.InterfaceIndex -AddressFamily IPv4 |
 Where-Object { !$_.SkipAsSource -and $_.AddressState -in 'Preferred','Deprecated','Duplicate' } |
 Select-Object -First 1
if (-not $src) {
 $src=Get-NetIPAddress -InterfaceIndex $r.InterfaceIndex -AddressFamily IPv4 |
  Where-Object { !$_.SkipAsSource } | Select-Object -First 1
}
if (-not $src) { return }
$mac=(Get-NetNeighbor -InterfaceIndex $r.InterfaceIndex -IPAddress $r.NextHop -ErrorAction SilentlyContinue |
 Select-Object -First 1 -ExpandProperty LinkLayerAddress)
if (-not $mac) {
 ping.exe -n 1 -w 800 $r.NextHop | Out-Null
 $mac=(Get-NetNeighbor -InterfaceIndex $r.InterfaceIndex -IPAddress $r.NextHop -ErrorAction SilentlyContinue |
  Select-Object -First 1 -ExpandProperty LinkLayerAddress)
}
@{gateway=$r.NextHop;source=$src.IPAddress;mac=$mac} | ConvertTo-Json -Compress
`

func runIdentityQuery(ctx context.Context, script string) (string, error) {
	cmd := exec.CommandContext(ctx, "powershell.exe", "-NoProfile", "-NonInteractive", "-Command", script)
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true, CreationFlags: 0x08000000}
	out, err := cmd.Output()
	return strings.TrimSpace(string(out)), err
}

func getGatewayMAC(ctx context.Context) (string, error) {
	ctx, cancel := context.WithTimeout(ctx, 25*time.Second)
	defer cancel()
	raw, err := runIdentityQuery(ctx, physicalRoute)
	var route struct {
		Gateway string `json:"gateway"`
		Source  string `json:"source"`
		MAC     string `json:"mac"`
	}
	if err != nil || raw == "" || json.Unmarshal([]byte(raw), &route) != nil {
		return "", errRouter
	}
	if mac := normalizeMAC(route.MAC); validGatewayMAC(mac) {
		return mac, nil
	}
	gw, src := net.ParseIP(route.Gateway).To4(), net.ParseIP(route.Source).To4()
	if gw == nil || src == nil {
		return "", errRouter
	}
	if mac, ok := sendARP(gw, src); ok {
		return mac, nil
	}
	return "", errRouter
}

func validGatewayMAC(mac string) bool {
	return mac != "" && mac != "00:00:00:00:00:00" && mac != "FF:FF:FF:FF:FF:FF"
}

func sendARP(gw, src net.IP) (string, bool) {
	var addr [8]byte
	length := uint32(len(addr))
	// On little-endian Windows hosts, SendARP accepts host-order DWORD IPs.
	destIP := binary.LittleEndian.Uint32(gw)
	srcIP := binary.LittleEndian.Uint32(src)
	arp := windows.NewLazySystemDLL("iphlpapi.dll").NewProc("SendARP")
	status, _, _ := arp.Call(uintptr(destIP), uintptr(srcIP), uintptr(unsafe.Pointer(&addr[0])), uintptr(unsafe.Pointer(&length)))
	if status != 0 || length != 6 {
		return "", false
	}
	mac := normalizeMAC(net.HardwareAddr(addr[:6]).String())
	if !validGatewayMAC(mac) {
		return "", false
	}
	return mac, true
}
