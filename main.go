//go:build windows

package main

import (
	"bytes"
	_ "embed"
	"encoding/json"
	"fmt"
	"image"
	"image/png"
	"os"
	"os/exec"
	"path/filepath"
	"syscall"
	"time"
	"unsafe"

	xdraw "golang.org/x/image/draw"
	"golang.org/x/sys/windows"
)

//go:embed "splash image.png"
var splashPNG []byte

const (
	launcherRoot          = `C:\ObsidianGames\Launcher`
	createNoWindow        = 0x08000000
	smCXScreen            = 0
	smCYScreen            = 1
	wsCaption             = 0x00C00000
	wsSysMenu             = 0x00080000
	wsMinimizeBox         = 0x00020000
	wsVisible             = 0x10000000
	wsExAppWindow         = 0x00040000
	wsExWindowEdge        = 0x00000100
	swShow                = 5
	wmDestroy             = 0x0002
	wmSize                = 0x0005
	wmPaint               = 0x000F
	wmClose               = 0x0010
	wmEraseBkgnd          = 0x0014
	wmUser                = 0x0400
	wmSetStatus           = wmUser + 1
	wmForceClose          = wmUser + 2
	dibRGBColors          = 0
	srcCopy               = 0x00CC0020
	seeMaskNoCloseProcess = 0x00000040
	dtLeft                = 0x00000000
	dtWordBreak           = 0x00000010
	dtEndEllipsis         = 0x00008000
	statusBarH            = 48
	splashStyle           = wsCaption | wsSysMenu | wsMinimizeBox | wsVisible
)

var (
	user32               = windows.NewLazySystemDLL("user32.dll")
	gdi32                = windows.NewLazySystemDLL("gdi32.dll")
	procCreateWindowExW  = user32.NewProc("CreateWindowExW")
	procDefWindowProcW   = user32.NewProc("DefWindowProcW")
	procDestroyWindow    = user32.NewProc("DestroyWindow")
	procDispatchMessageW = user32.NewProc("DispatchMessageW")
	procGetClientRect    = user32.NewProc("GetClientRect")
	procGetMessageW      = user32.NewProc("GetMessageW")
	procInvalidateRect   = user32.NewProc("InvalidateRect")
	procLoadCursorW      = user32.NewProc("LoadCursorW")
	procPeekMessageW     = user32.NewProc("PeekMessageW")
	procPostMessageW     = user32.NewProc("PostMessageW")
	procPostQuitMessage  = user32.NewProc("PostQuitMessage")
	procRegisterClassExW    = user32.NewProc("RegisterClassExW")
	procShowWindow          = user32.NewProc("ShowWindow")
	procTranslateMessage    = user32.NewProc("TranslateMessage")
	procUpdateWindow        = user32.NewProc("UpdateWindow")
	procGetSystemMetrics    = user32.NewProc("GetSystemMetrics")
	procBeginPaint          = user32.NewProc("BeginPaint")
	procEndPaint            = user32.NewProc("EndPaint")
	procFillRect            = user32.NewProc("FillRect")
	procDrawTextW           = user32.NewProc("DrawTextW")
	procGetDC               = user32.NewProc("GetDC")
	procReleaseDC           = user32.NewProc("ReleaseDC")
	procSetForegroundWindow = user32.NewProc("SetForegroundWindow")
	procAdjustWindowRectEx  = user32.NewProc("AdjustWindowRectEx")
	procBitBlt              = gdi32.NewProc("BitBlt")
	procCreateCompatibleDC  = gdi32.NewProc("CreateCompatibleDC")
	procCreateDIBSection    = gdi32.NewProc("CreateDIBSection")
	procDeleteDC            = gdi32.NewProc("DeleteDC")
	procDeleteObject        = gdi32.NewProc("DeleteObject")
	procSelectObject        = gdi32.NewProc("SelectObject")
	procSetBkMode           = gdi32.NewProc("SetBkMode")
	procSetTextColor        = gdi32.NewProc("SetTextColor")
	procCreateFontW         = gdi32.NewProc("CreateFontW")
	procGetStockObject      = gdi32.NewProc("GetStockObject")
)

type install struct {
	Dir        string `json:"dir"`
	Version    string `json:"version,omitempty"`
	Executable string `json:"executable"`
	Bytes      int64  `json:"bytes,omitempty"`
}

type wndClassEx struct {
	Size       uint32
	Style      uint32
	WndProc    uintptr
	ClsExtra   int32
	WndExtra   int32
	Instance   windows.Handle
	Icon       windows.Handle
	Cursor     windows.Handle
	Background windows.Handle
	MenuName   *uint16
	ClassName  *uint16
	IconSm     windows.Handle
}

type paintStruct struct {
	HDC         windows.Handle
	Erase       int32
	RcPaint     rect
	Restore     int32
	IncUpdate   int32
	RgbReserved [32]byte
}

type rect struct {
	Left, Top, Right, Bottom int32
}

type bitmapInfoHeader struct {
	Size          uint32
	Width         int32
	Height        int32
	Planes        uint16
	BitCount      uint16
	Compression   uint32
	SizeImage     uint32
	XPelsPerMeter int32
	YPelsPerMeter int32
	ClrUsed       uint32
	ClrImportant  uint32
}

type bitmapInfo struct {
	Header bitmapInfoHeader
	Colors [1]uint32
}

type shellExecuteInfo struct {
	Size       uint32
	Mask       uint32
	Hwnd       windows.HWND
	Verb       *uint16
	File       *uint16
	Parameters *uint16
	Directory  *uint16
	Show       int32
	InstApp    windows.Handle
	IDList     uintptr
	Class      *uint16
	KeyClass   windows.Handle
	HotKey     uint32
	Icon       windows.Handle
	Process    windows.Handle
}

type splashState struct {
	hwnd   windows.HWND
	status string
	bmp    windows.Handle
	bmpW   int32
	bmpH   int32
	font   windows.Handle
}

var splash = &splashState{status: "Preparing launcher..."}
var logPath string

func main() {
	exe, err := os.Executable()
	if err != nil {
		os.Exit(1)
	}
	exe, err = filepath.Abs(exe)
	if err != nil {
		os.Exit(1)
	}
	root := filepath.Dir(exe)
	logPath = filepath.Join(root, "logs", "wrapper.log")
	_ = os.MkdirAll(filepath.Dir(logPath), 0755)
	logf("starting exe=%s", exe)

	if !hasArg("--elevated") && !isElevated() {
		logf("requesting elevation")
		if err := elevateSelf(exe, root); err != nil {
			logf("ERROR elevation failed: %v", err)
			messageBox("ROS Origin Portable", "Administrator permission is required to prepare the portable launcher.")
			os.Exit(1)
		}
		return
	}

	go splashPump()
	time.Sleep(80 * time.Millisecond)
	setSplashStatus("Preparing launcher...")

	game := filepath.Join(root, "RosOrigin")
	agc := filepath.Join(game, "x64", "alphaguard", "agc.exe")
	if _, err = os.Stat(agc); err != nil {
		fail(fmt.Errorf("ROS Origin game is missing at %s: %w", agc, err))
	}
	logf("game ok: %s", game)

	if err = os.MkdirAll(filepath.Join(root, "Data", "ObsidianGames"), 0755); err != nil {
		fail(err)
	}

	setSplashStatus("Copying Origin Games Launcher...")
	if err = seedLauncher(root); err != nil {
		fail(err)
	}
	logf("launcher folder ready")

	setSplashStatus("Linking C:\\ObsidianGames\\Launcher...")
	portableLauncher := filepath.Join(root, "Launcher")
	if err = junction(launcherRoot, portableLauncher); err != nil {
		fail(err)
	}
	logf("junction %s -> %s", launcherRoot, portableLauncher)

	setSplashStatus("Preparing AppData...")
	app := filepath.Join(os.Getenv("APPDATA"), "ObsidianGames")
	if err = migrateAndJunction(app, filepath.Join(root, "Data", "ObsidianGames")); err != nil {
		fail(err)
	}
	logf("junction %s -> Data\\ObsidianGames", app)

	secure := filepath.Join(os.Getenv("APPDATA"), "Origin Games", "Origin Games Launcher")
	localSecure := filepath.Join(os.Getenv("LOCALAPPDATA"), "ROS Origin Portable", "Origin Games Launcher")
	if err = os.MkdirAll(localSecure, 0755); err != nil {
		fail(err)
	}
	if err = migrateSecure(secure, localSecure); err != nil {
		fail(err)
	}
	logf("secure storage -> %s", localSecure)

	setSplashStatus("Updating install paths...")
	if err = writeInstall(root, game); err != nil {
		fail(err)
	}
	version := gameVersion(game)
	if err = regInstall(game, version); err != nil {
		fail(err)
	}
	_ = refreshUninstallPaths(game)
	logf("InstallPath=%s Version=%s", game, version)

	setSplashStatus("Starting Origin Games Launcher...")
	launcherExe := filepath.Join(launcherRoot, "obs_launcher.exe")
	if _, err = os.Stat(launcherExe); err != nil {
		fail(fmt.Errorf("launcher missing at %s: %w", launcherExe, err))
	}
	cmd := hiddenCommand(launcherExe)
	cmd.Dir = launcherRoot
	if err = cmd.Start(); err != nil {
		fail(fmt.Errorf("failed to start obs_launcher.exe: %w", err))
	}
	logf("started %s pid=%d", launcherExe, cmd.Process.Pid)

	time.Sleep(600 * time.Millisecond)
	closeSplash()
	logf("done")
}

func seedLauncher(root string) error {
	dst := filepath.Join(root, "Launcher")
	if _, err := os.Stat(filepath.Join(dst, "obs_launcher.exe")); err == nil {
		return nil
	}
	if _, err := os.Stat(filepath.Join(launcherRoot, "obs_launcher.exe")); err != nil {
		return fmt.Errorf("launcher not found at %s", launcherRoot)
	}
	logf("copying launcher from %s to %s", launcherRoot, dst)
	return copyDir(launcherRoot, dst)
}

func copyDir(src, dst string) error {
	cmd := hiddenCommand("robocopy", src, dst, "/E", "/NFL", "/NDL", "/NJH", "/NJS", "/R:1", "/W:1")
	err := cmd.Run()
	if err == nil {
		return nil
	}
	if x, ok := err.(*exec.ExitError); ok && x.ExitCode() <= 7 {
		return nil
	}
	return err
}

func migrateAndJunction(src, dst string) error {
	if info, err := os.Lstat(src); err == nil {
		if isJunction(src) {
			_ = os.Remove(src)
		} else if info.IsDir() {
			if err := os.MkdirAll(dst, 0755); err != nil {
				return err
			}
			if err := copyDir(src, dst); err != nil {
				return err
			}
			backup := src + ".local-backup"
			if _, e := os.Stat(backup); e == nil {
				backup += "." + time.Now().Format("20060102150405")
			}
			if err := os.Rename(src, backup); err != nil {
				return err
			}
		}
	}
	return junction(src, dst)
}

func migrateSecure(src, dst string) error {
	if err := os.MkdirAll(dst, 0755); err != nil {
		return err
	}
	srcFile := filepath.Join(src, "flutter_secure_storage.dat")
	dstFile := filepath.Join(dst, "flutter_secure_storage.dat")
	if _, err := os.Stat(dstFile); err != nil {
		if _, err := os.Stat(srcFile); err == nil && !isJunction(src) {
			if err := os.Rename(srcFile, dstFile); err != nil {
				_ = copyFile(srcFile, dstFile)
			}
		}
	}
	if info, err := os.Lstat(src); err == nil {
		if isJunction(src) {
			_ = os.Remove(src)
		} else if info.IsDir() {
			backup := src + ".local-backup"
			if _, e := os.Stat(backup); e == nil {
				backup += "." + time.Now().Format("20060102150405")
			}
			_ = os.Rename(src, backup)
		}
	}
	return junction(src, dst)
}

func copyFile(src, dst string) error {
	in, err := os.ReadFile(src)
	if err != nil {
		return err
	}
	return os.WriteFile(dst, in, 0644)
}

func isJunction(path string) bool {
	cmd := hiddenCommand("fsutil", "reparsepoint", "query", path)
	return cmd.Run() == nil
}

func junction(link, target string) error {
	link = filepath.Clean(link)
	target = filepath.Clean(target)
	if link == target {
		return nil
	}
	if abs, err := filepath.Abs(target); err == nil {
		target = abs
	}
	if _, err := os.Lstat(link); err == nil {
		if isJunction(link) {
			if e := os.Remove(link); e != nil {
				return e
			}
		} else {
			backup := link + ".local-backup"
			if _, e := os.Stat(backup); e == nil {
				backup += "." + time.Now().Format("20060102150405")
			}
			if e := os.Rename(link, backup); e != nil {
				return e
			}
		}
	}
	if err := os.MkdirAll(filepath.Dir(link), 0755); err != nil {
		return err
	}
	cmd := hiddenCommand("cmd", "/c", "mklink", "/J", link, target)
	out, err := cmd.CombinedOutput()
	if err != nil {
		return fmt.Errorf("mklink %s -> %s: %w (%s)", link, target, err, string(out))
	}
	return nil
}

func gameVersion(game string) string {
	v := "2.06"
	if b, err := os.ReadFile(filepath.Join(game, ".obsidian", "install.json")); err == nil {
		var x struct {
			Version string `json:"version"`
		}
		if json.Unmarshal(b, &x) == nil && x.Version != "" {
			v = x.Version
		}
	}
	return v
}

func writeInstall(root, game string) error {
	p := filepath.Join(root, "Data", "ObsidianGames", "installs.json")
	v := gameVersion(game)
	m := map[string]install{}
	if b, err := os.ReadFile(p); err == nil {
		_ = json.Unmarshal(b, &m)
	}
	cur := m["ros-origin"]
	cur.Dir = game
	cur.Version = v
	cur.Executable = `x64/alphaguard/agc.exe`
	m["ros-origin"] = cur
	b, err := json.MarshalIndent(m, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(p, append(b, '\n'), 0644)
}

func regInstall(game, version string) error {
	if err := hiddenCommand("reg", "add", `HKCU\Software\Obsidian Games\Games\ros-origin`, "/v", "InstallPath", "/t", "REG_SZ", "/d", game, "/f").Run(); err != nil {
		return err
	}
	return hiddenCommand("reg", "add", `HKCU\Software\Obsidian Games\Games\ros-origin`, "/v", "Version", "/t", "REG_SZ", "/d", version, "/f").Run()
}

func refreshUninstallPaths(game string) error {
	key := `HKCU\Software\Microsoft\Windows\CurrentVersion\Uninstall\{3F6B2E91-7C4A-4D5E-A8B1-52C9E0D47A13}_is1`
	_ = hiddenCommand("reg", "add", key, "/v", "InstallLocation", "/t", "REG_SZ", "/d", game+`\`, "/f").Run()
	_ = hiddenCommand("reg", "add", key, "/v", "Inno Setup: App Path", "/t", "REG_SZ", "/d", game, "/f").Run()
	return nil
}

func hiddenCommand(name string, args ...string) *exec.Cmd {
	cmd := exec.Command(name, args...)
	cmd.SysProcAttr = &syscall.SysProcAttr{
		HideWindow:    true,
		CreationFlags: createNoWindow,
	}
	return cmd
}

func elevateSelf(exe, root string) error {
	verb, err := windows.UTF16PtrFromString("runas")
	if err != nil {
		return err
	}
	file, err := windows.UTF16PtrFromString(exe)
	if err != nil {
		return err
	}
	params, err := windows.UTF16PtrFromString("--elevated")
	if err != nil {
		return err
	}
	dir, err := windows.UTF16PtrFromString(root)
	if err != nil {
		return err
	}
	info := shellExecuteInfo{
		Mask:       seeMaskNoCloseProcess,
		Verb:       verb,
		File:       file,
		Parameters: params,
		Directory:  dir,
		Show:       swShow,
	}
	info.Size = uint32(unsafe.Sizeof(info))
	shell32 := windows.NewLazySystemDLL("shell32.dll")
	proc := shell32.NewProc("ShellExecuteExW")
	r1, _, e1 := proc.Call(uintptr(unsafe.Pointer(&info)))
	if r1 == 0 {
		if e1 != nil {
			return e1
		}
		return fmt.Errorf("ShellExecuteEx failed")
	}
	if info.Process != 0 {
		_ = windows.CloseHandle(info.Process)
	}
	return nil
}

func isElevated() bool {
	var token windows.Token
	err := windows.OpenProcessToken(windows.CurrentProcess(), windows.TOKEN_QUERY, &token)
	if err != nil {
		return false
	}
	defer token.Close()
	return token.IsElevated()
}

func hasArg(want string) bool {
	for _, arg := range os.Args[1:] {
		if arg == want {
			return true
		}
	}
	return false
}

func logf(format string, args ...any) {
	if logPath == "" {
		return
	}
	_ = os.MkdirAll(filepath.Dir(logPath), 0755)
	f, err := os.OpenFile(logPath, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0644)
	if err != nil {
		return
	}
	defer f.Close()
	_, _ = fmt.Fprintf(f, "%s %s\n", time.Now().Format(time.RFC3339), fmt.Sprintf(format, args...))
}

func fail(err error) {
	logf("ERROR %v", err)
	setSplashStatus("Error: " + err.Error())
	messageBox("ROS Origin Portable", err.Error())
	closeSplash()
	os.Exit(1)
}

func messageBox(title, text string) {
	windows.MessageBox(0, windows.StringToUTF16Ptr(text), windows.StringToUTF16Ptr(title), windows.MB_OK|windows.MB_ICONERROR)
}

func setSplashStatus(s string) {
	splash.status = s
	if splash.hwnd != 0 {
		_, _, _ = procPostMessageW.Call(uintptr(splash.hwnd), wmSetStatus, 0, 0)
	}
}

func closeSplash() {
	if splash.hwnd != 0 {
		_, _, _ = procPostMessageW.Call(uintptr(splash.hwnd), wmForceClose, 0, 0)
		time.Sleep(100 * time.Millisecond)
	}
}

func splashPump() {
	if err := createSplashWindow(); err != nil {
		logf("splash unavailable: %v", err)
		return
	}
	var msg struct {
		Hwnd    windows.HWND
		Message uint32
		WParam  uintptr
		LParam  uintptr
		Time    uint32
		Pt      struct{ X, Y int32 }
	}
	for {
		r, _, _ := procGetMessageW.Call(uintptr(unsafe.Pointer(&msg)), 0, 0, 0)
		if int32(r) <= 0 {
			break
		}
		_, _, _ = procTranslateMessage.Call(uintptr(unsafe.Pointer(&msg)))
		_, _, _ = procDispatchMessageW.Call(uintptr(unsafe.Pointer(&msg)))
	}
}

func createSplashWindow() error {
	img, err := png.Decode(bytes.NewReader(splashPNG))
	if err != nil {
		return err
	}
	bounds := img.Bounds()
	srcW, srcH := bounds.Dx(), bounds.Dy()

	sx, _, _ := procGetSystemMetrics.Call(smCXScreen)
	sy, _, _ := procGetSystemMetrics.Call(smCYScreen)
	maxW := int(sx) * 70 / 100
	maxH := int(sy) * 70 / 100
	if maxW < 640 {
		maxW = 640
	}
	if maxH < 360 {
		maxH = 360
	}
	w, h := srcW, srcH
	if w > maxW {
		h = h * maxW / w
		w = maxW
	}
	if h > maxH-statusBarH {
		limit := maxH - statusBarH
		w = w * limit / h
		h = limit
	}

	rgba := image.NewRGBA(image.Rect(0, 0, w, h))
	xdraw.CatmullRom.Scale(rgba, rgba.Bounds(), img, bounds, xdraw.Over, nil)
	bmp, err := rgbaToHBITMAP(rgba)
	if err != nil {
		return err
	}
	splash.bmp = bmp
	splash.bmpW = int32(w)
	splash.bmpH = int32(h)

	className, _ := windows.UTF16PtrFromString("ROSOriginPortableSplash")
	kernel32 := windows.NewLazySystemDLL("kernel32.dll")
	rInstance, _, _ := kernel32.NewProc("GetModuleHandleW").Call(0)
	instance := windows.Handle(rInstance)
	cursor, _, _ := procLoadCursorW.Call(0, 32512)
	wc := wndClassEx{
		Size:       uint32(unsafe.Sizeof(wndClassEx{})),
		WndProc:    windows.NewCallback(splashWndProc),
		Instance:   instance,
		Cursor:     windows.Handle(cursor),
		Background: windows.Handle(4), // BLACK_BRUSH stock index via COLOR? use COLOR_WINDOWFRAME-ish; paint fills black
		ClassName:  className,
	}
	_, _, _ = procRegisterClassExW.Call(uintptr(unsafe.Pointer(&wc)))

	client := rect{Left: 0, Top: 0, Right: int32(w), Bottom: int32(h + statusBarH)}
	_, _, _ = procAdjustWindowRectEx.Call(uintptr(unsafe.Pointer(&client)), splashStyle, 0, wsExAppWindow|wsExWindowEdge)
	winW := client.Right - client.Left
	winH := client.Bottom - client.Top
	x := (int32(sx) - winW) / 2
	y := (int32(sy) - winH) / 2
	title, _ := windows.UTF16PtrFromString("ROS Origin Portable")
	hwnd, _, err2 := procCreateWindowExW.Call(
		wsExAppWindow|wsExWindowEdge,
		uintptr(unsafe.Pointer(className)),
		uintptr(unsafe.Pointer(title)),
		splashStyle,
		uintptr(x), uintptr(y), uintptr(winW), uintptr(winH),
		0, 0, uintptr(instance), 0,
	)
	if hwnd == 0 {
		return fmt.Errorf("CreateWindowEx: %v", err2)
	}
	splash.hwnd = windows.HWND(hwnd)
	font, _, _ := procCreateFontW.Call(16, 0, 0, 0, 600, 0, 0, 0, 1, 0, 0, 0, 0, uintptr(unsafe.Pointer(windows.StringToUTF16Ptr("Segoe UI"))))
	splash.font = windows.Handle(font)
	_, _, _ = procShowWindow.Call(hwnd, swShow)
	_, _, _ = procUpdateWindow.Call(hwnd)
	_, _, _ = procSetForegroundWindow.Call(hwnd)
	return nil
}

func splashWndProc(hwnd windows.HWND, msg uint32, wParam, lParam uintptr) uintptr {
	switch msg {
	case wmSetStatus:
		_, _, _ = procInvalidateRect.Call(uintptr(hwnd), 0, 1)
		return 0
	case wmForceClose, wmClose:
		_, _, _ = procDestroyWindow.Call(uintptr(hwnd))
		return 0
	case wmDestroy:
		if splash.bmp != 0 {
			_, _, _ = procDeleteObject.Call(uintptr(splash.bmp))
			splash.bmp = 0
		}
		if splash.font != 0 {
			_, _, _ = procDeleteObject.Call(uintptr(splash.font))
			splash.font = 0
		}
		splash.hwnd = 0
		_, _, _ = procPostQuitMessage.Call(0)
		return 0
	case wmEraseBkgnd:
		return 1
	case wmPaint:
		var ps paintStruct
		hdc, _, _ := procBeginPaint.Call(uintptr(hwnd), uintptr(unsafe.Pointer(&ps)))
		if hdc != 0 {
			paintSplash(windows.Handle(hdc))
			_, _, _ = procEndPaint.Call(uintptr(hwnd), uintptr(unsafe.Pointer(&ps)))
		}
		return 0
	}
	r, _, _ := procDefWindowProcW.Call(uintptr(hwnd), uintptr(msg), wParam, lParam)
	return r
}

func paintSplash(hdc windows.Handle) {
	var rc rect
	_, _, _ = procGetClientRect.Call(uintptr(splash.hwnd), uintptr(unsafe.Pointer(&rc)))
	brush, _, _ := procGetStockObject.Call(4) // BLACK_BRUSH
	_, _, _ = procFillRect.Call(uintptr(hdc), uintptr(unsafe.Pointer(&rc)), brush)

	clientW := rc.Right - rc.Left
	if splash.bmp != 0 {
		imgX := (clientW - splash.bmpW) / 2
		if imgX < 0 {
			imgX = 0
		}
		memDC, _, _ := procCreateCompatibleDC.Call(uintptr(hdc))
		old, _, _ := procSelectObject.Call(memDC, uintptr(splash.bmp))
		_, _, _ = procBitBlt.Call(uintptr(hdc), uintptr(imgX), 0, uintptr(splash.bmpW), uintptr(splash.bmpH), memDC, 0, 0, srcCopy)
		_, _, _ = procSelectObject.Call(memDC, old)
		_, _, _ = procDeleteDC.Call(memDC)
	}

	statusRect := rect{Left: 12, Top: splash.bmpH + 8, Right: clientW - 12, Bottom: rc.Bottom - 6}
	_, _, _ = procSetBkMode.Call(uintptr(hdc), 1) // TRANSPARENT
	_, _, _ = procSetTextColor.Call(uintptr(hdc), 0x00E0E0E0)
	if splash.font != 0 {
		_, _, _ = procSelectObject.Call(uintptr(hdc), uintptr(splash.font))
	}
	text, _ := windows.UTF16PtrFromString(splash.status)
	_, _, _ = procDrawTextW.Call(
		uintptr(hdc),
		uintptr(unsafe.Pointer(text)),
		uintptr(^uint32(0)),
		uintptr(unsafe.Pointer(&statusRect)),
		dtLeft|dtWordBreak|dtEndEllipsis,
	)
}

func rgbaToHBITMAP(img *image.RGBA) (windows.Handle, error) {
	w := img.Bounds().Dx()
	h := img.Bounds().Dy()
	bi := bitmapInfo{
		Header: bitmapInfoHeader{
			Size:     uint32(unsafe.Sizeof(bitmapInfoHeader{})),
			Width:    int32(w),
			Height:   -int32(h),
			Planes:   1,
			BitCount: 32,
		},
	}
	screenDC, _, _ := procGetDC.Call(0)
	defer procReleaseDC.Call(0, screenDC)
	var bits unsafe.Pointer
	hbmp, _, err := procCreateDIBSection.Call(screenDC, uintptr(unsafe.Pointer(&bi)), dibRGBColors, uintptr(unsafe.Pointer(&bits)), 0, 0)
	if hbmp == 0 || bits == nil {
		return 0, fmt.Errorf("CreateDIBSection: %v", err)
	}
	dst := unsafe.Slice((*byte)(bits), w*h*4)
	for y := 0; y < h; y++ {
		for x := 0; x < w; x++ {
			i := img.PixOffset(x, y)
			o := (y*w + x) * 4
			dst[o+0] = img.Pix[i+2]
			dst[o+1] = img.Pix[i+1]
			dst[o+2] = img.Pix[i+0]
			dst[o+3] = img.Pix[i+3]
		}
	}
	return windows.Handle(hbmp), nil
}
