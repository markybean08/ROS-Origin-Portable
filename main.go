//go:build windows

package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	_ "embed"
	"encoding/json"
	"fmt"
	"image"
	"image/png"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"syscall"
	"time"
	"unsafe"

	xdraw "golang.org/x/image/draw"
	"golang.org/x/sys/windows"

	"ros-origin-portable/internal/license"
	"ros-origin-portable/internal/update"
)

//go:embed "splash image.png"
var splashPNG []byte

const (
	launcherRoot = `C:\ObsidianGames\Launcher`
	shopHint     = "One key unlocks every PC on this shop's router."
	createNoWindow        = 0x08000000
	smCXScreen            = 0
	smCYScreen            = 1
	wsCaption             = 0x00C00000
	wsSysMenu             = 0x00080000
	wsMinimizeBox         = 0x00020000
	wsVisible             = 0x10000000
	wsChild               = 0x40000000
	wsClipChildren        = 0x02000000
	wsDisabled            = 0x08000000
	wsTabStop             = 0x00010000
	wsBorder              = 0x00800000
	bsDefPushButton       = 1
	bsPushButton          = 0
	esAutoHScroll         = 0x0080
	idLaunch              = 1001
	idActivate            = 1002
	idKey                 = 1003
	bnClicked             = 0
	wsExAppWindow         = 0x00040000
	wsExWindowEdge        = 0x00000100
	swShow                = 5
	wmDestroy             = 0x0002
	wmCommand             = 0x0111
	wmSetFont             = 0x0030
	emSetCueBanner        = 0x1501
	wmPaint               = 0x000F
	wmClose               = 0x0010
	wmEraseBkgnd          = 0x0014
	wmSetStatus           = 0x8001 // WM_APP + 1 (outside the dialog manager's range)
	dibRGBColors          = 0
	srcCopy               = 0x00CC0020
	seeMaskNoCloseProcess = 0x00000040
	dtLeft                = 0x00000000
	dtWordBreak           = 0x00000010
	dtEndEllipsis         = 0x00008000
	dtNoPrefix            = 0x00000800
	statusBarH            = 132
	splashStyle           = wsCaption | wsSysMenu | wsMinimizeBox | wsVisible | wsClipChildren
)

var (
	user32                   = windows.NewLazySystemDLL("user32.dll")
	gdi32                    = windows.NewLazySystemDLL("gdi32.dll")
	procCreateWindowExW      = user32.NewProc("CreateWindowExW")
	procDefWindowProcW       = user32.NewProc("DefWindowProcW")
	procDestroyWindow        = user32.NewProc("DestroyWindow")
	procDispatchMessageW     = user32.NewProc("DispatchMessageW")
	procGetClientRect        = user32.NewProc("GetClientRect")
	procGetMessageW          = user32.NewProc("GetMessageW")
	procInvalidateRect       = user32.NewProc("InvalidateRect")
	procLoadCursorW          = user32.NewProc("LoadCursorW")
	procEnableWindow         = user32.NewProc("EnableWindow")
	procGetWindowTextW       = user32.NewProc("GetWindowTextW")
	procGetWindowTextLengthW = user32.NewProc("GetWindowTextLengthW")
	procIsDialogMessageW     = user32.NewProc("IsDialogMessageW")
	procSendMessageW         = user32.NewProc("SendMessageW")
	procPostMessageW         = user32.NewProc("PostMessageW")
	procPostQuitMessage      = user32.NewProc("PostQuitMessage")
	procRegisterClassExW     = user32.NewProc("RegisterClassExW")
	procShowWindow           = user32.NewProc("ShowWindow")
	procTranslateMessage     = user32.NewProc("TranslateMessage")
	procUpdateWindow         = user32.NewProc("UpdateWindow")
	procGetSystemMetrics     = user32.NewProc("GetSystemMetrics")
	procBeginPaint           = user32.NewProc("BeginPaint")
	procEndPaint             = user32.NewProc("EndPaint")
	procFillRect             = user32.NewProc("FillRect")
	procDrawTextW            = user32.NewProc("DrawTextW")
	procGetDC                = user32.NewProc("GetDC")
	procReleaseDC            = user32.NewProc("ReleaseDC")
	procSetForegroundWindow  = user32.NewProc("SetForegroundWindow")
	procAdjustWindowRectEx   = user32.NewProc("AdjustWindowRectEx")
	procBitBlt               = gdi32.NewProc("BitBlt")
	procCreateCompatibleDC   = gdi32.NewProc("CreateCompatibleDC")
	procCreateDIBSection     = gdi32.NewProc("CreateDIBSection")
	procDeleteDC             = gdi32.NewProc("DeleteDC")
	procDeleteObject         = gdi32.NewProc("DeleteObject")
	procSelectObject         = gdi32.NewProc("SelectObject")
	procSetBkMode            = gdi32.NewProc("SetBkMode")
	procSetTextColor         = gdi32.NewProc("SetTextColor")
	procCreateFontW          = gdi32.NewProc("CreateFontW")
	procGetStockObject       = gdi32.NewProc("GetStockObject")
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
	hwnd                  windows.HWND
	launch, activate, key windows.HWND
	status                string
	update                string
	bmp                   windows.Handle
	bmpW                  int32
	bmpH                  int32
	font                  windows.Handle
}

// Only the window thread touches splash. Workers publish state under app.mu,
// then wake the window without passing Go pointers through the message queue.
var splash = &splashState{status: "Checking license..."}
var app struct {
	mu                                     sync.Mutex
	notifyWindow                           windows.HWND
	root                                   string
	view                                   license.View
	activationReady, activating, showTrial bool
	launching, launched                    bool
	progress, licenseError, update         string
	activate                               chan string
	launchWork                             sync.WaitGroup
}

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
	initLogger(root)
	logf("starting v%s exe=%s elevated=%v session=%s", Version, exe, isElevated(), logSession)
	debugf("args=%v cwd=%s APPDATA=%s LOCALAPPDATA=%s USERNAME=%s", os.Args, mustGetwd(), os.Getenv("APPDATA"), os.Getenv("LOCALAPPDATA"), os.Getenv("USERNAME"))

	if !hasArg("--elevated") && !isElevated() {
		logf("requesting elevation")
		if err := elevateSelf(exe, root); err != nil {
			logf("ERROR elevation failed: %v", err)
			messageBox("ROS Origin Portable", "Administrator permission is required to prepare the portable launcher.")
			os.Exit(1)
		}
		return
	}

	app.root = root
	app.activate = make(chan string, 1)
	app.view = license.View{State: license.StateFree, Message: "Checking license..."}
	done := make(chan error, 1)
	go func() { done <- splashPump() }()
	if err := <-done; err != nil {
		logf("ERROR splash: %v", err)
		messageBox("ROS Origin Portable", err.Error())
	}
	// If closed during setup, finish that user-initiated launch. Never wait for
	// or terminate obs_launcher.exe itself.
	app.launchWork.Wait()
}

func prepareAndLaunch(root string) error {
	game := filepath.Join(root, "RosOrigin")
	agc := filepath.Join(game, "x64", "alphaguard", "agc.exe")
	if _, err := os.Stat(agc); err != nil {
		return fmt.Errorf("ROS Origin game is missing at %s: %w", agc, err)
	}
	logf("game ok: %s", game)

	if err := os.MkdirAll(filepath.Join(root, "Data", "ObsidianGames"), 0755); err != nil {
		return err
	}

	setSplashStatus("Copying Origin Games Launcher...")
	if err := seedLauncher(root); err != nil {
		return err
	}
	logf("launcher folder ready")

	setSplashStatus("Linking C:\\ObsidianGames\\Launcher...")
	portableLauncher := filepath.Join(root, "Launcher")
	if err := junction(launcherRoot, portableLauncher); err != nil {
		return err
	}
	logf("junction %s -> %s", launcherRoot, portableLauncher)

	setSplashStatus("Preparing AppData...")
	obsidianApp := filepath.Join(os.Getenv("APPDATA"), "ObsidianGames")
	if err := migrateAndJunction(obsidianApp, filepath.Join(root, "Data", "ObsidianGames")); err != nil {
		return err
	}
	logf("junction %s -> Data\\ObsidianGames", obsidianApp)

	secure := filepath.Join(os.Getenv("APPDATA"), "Origin Games", "Origin Games Launcher")
	localSecure := filepath.Join(os.Getenv("LOCALAPPDATA"), "ROS Origin Portable", "Origin Games Launcher")
	if err := os.MkdirAll(localSecure, 0755); err != nil {
		return err
	}
	if err := migrateSecure(secure, localSecure); err != nil {
		return err
	}
	logf("secure storage -> %s", localSecure)

	setSplashStatus("Updating install paths...")
	if err := writeInstall(root, game); err != nil {
		return err
	}
	version := gameVersion(game)
	if err := regInstall(game, version); err != nil {
		return err
	}
	_ = refreshUninstallPaths(game)
	logf("InstallPath=%s Version=%s", game, version)

	setSplashStatus("Starting Origin Games Launcher...")
	launcherExe := filepath.Join(launcherRoot, "obs_launcher.exe")
	info, err := os.Stat(launcherExe)
	if err != nil {
		return fmt.Errorf("launcher missing at %s: %w", launcherExe, err)
	}
	target, _ := filepath.EvalSymlinks(launcherExe)
	debugf("launcher exe=%s size=%d target=%s dir=%s", launcherExe, info.Size(), target, launcherRoot)
	if resolved, e := os.Readlink(launcherRoot); e == nil {
		debugf("launcherRoot reparse -> %s", resolved)
	}

	app.mu.Lock()
	ok := app.view.AllowsPro()
	state := app.view.State
	app.mu.Unlock()
	if !ok {
		return fmt.Errorf("a current trial or location license is required to launch")
	}
	if missing := missingVCRuntimeDLLs(); len(missing) > 0 {
		debugf("missing VC++ runtime DLLs: %v", missing)
		return fmt.Errorf("Microsoft Visual C++ Redistributable (x64) is required (missing %s). Install vc_redist.x64.exe on this PC's Windows image, then try Launch Game again", strings.Join(missing, ", "))
	}
	debugf("entitlement ok state=%s; VC++ runtime ok; starting launcher via ShellExecute", state)

	pid, err := startLauncherVisible(launcherExe, launcherRoot)
	if err != nil {
		return err
	}
	logf("started %s pid=%d", launcherExe, pid)

	// Confirm the GUI process stays up and creates a window before we close splash.
	var sawWindow bool
	for i := 0; i < 15; i++ {
		time.Sleep(400 * time.Millisecond)
		alive := processAlive(pid)
		wins := countWindowsForPid(pid)
		debugf("post-start watch[%d] pid=%d alive=%v windows=%d", i, pid, alive, wins)
		if !alive {
			hint := launchFailureHint()
			return fmt.Errorf("obs_launcher.exe exited right after start (pid %d). %s See logs\\debug-latest.txt", pid, hint)
		}
		if wins > 0 {
			sawWindow = true
			break
		}
	}
	if !sawWindow {
		hint := launchFailureHint()
		logf("launcher pid=%d alive but no window after wait; see logs\\debug-latest.txt", pid)
		return fmt.Errorf("obs_launcher.exe started (pid %d) but no window appeared. %s See logs\\debug-latest.txt", pid, hint)
	}
	debugf("launcher window detected for pid=%d", pid)
	return nil
}

func missingVCRuntimeDLLs() []string {
	required := []string{
		`C:\Windows\System32\vcruntime140.dll`,
		`C:\Windows\System32\vcruntime140_1.dll`,
		`C:\Windows\System32\msvcp140.dll`,
	}
	var missing []string
	for _, p := range required {
		if _, err := os.Stat(p); err != nil {
			missing = append(missing, filepath.Base(p))
		}
	}
	return missing
}

func launchFailureHint() string {
	if missing := missingVCRuntimeDLLs(); len(missing) > 0 {
		return "Usually missing Visual C++ x64 runtime (" + strings.Join(missing, ", ") + ")."
	}
	return "If Windows showed a missing DLL (for example VCRUNTIME140.dll), install Microsoft Visual C++ Redistributable x64 on this PC."
}

func startLauncherVisible(exe, dir string) (uint32, error) {
	verb, err := windows.UTF16PtrFromString("open")
	if err != nil {
		return 0, err
	}
	file, err := windows.UTF16PtrFromString(exe)
	if err != nil {
		return 0, err
	}
	directory, err := windows.UTF16PtrFromString(dir)
	if err != nil {
		return 0, err
	}
	info := shellExecuteInfo{
		Mask:      seeMaskNoCloseProcess,
		Verb:      verb,
		File:      file,
		Directory: directory,
		Show:      swShow,
	}
	info.Size = uint32(unsafe.Sizeof(info))
	shell32 := windows.NewLazySystemDLL("shell32.dll")
	r1, _, e1 := shell32.NewProc("ShellExecuteExW").Call(uintptr(unsafe.Pointer(&info)))
	if r1 == 0 {
		if e1 != nil {
			return 0, fmt.Errorf("ShellExecuteEx open failed: %w", e1)
		}
		return 0, fmt.Errorf("ShellExecuteEx open failed")
	}
	if info.Process == 0 {
		return 0, fmt.Errorf("ShellExecuteEx returned no process handle")
	}
	defer windows.CloseHandle(info.Process)
	pid, err := windows.GetProcessId(info.Process)
	if err != nil {
		return 0, fmt.Errorf("GetProcessId: %w", err)
	}
	return pid, nil
}

func processAlive(pid uint32) bool {
	h, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, pid)
	if err != nil {
		return false
	}
	defer windows.CloseHandle(h)
	var code uint32
	if err := windows.GetExitCodeProcess(h, &code); err != nil {
		return false
	}
	return code == 259 // STILL_ACTIVE
}

func countWindowsForPid(pid uint32) int {
	user32 := windows.NewLazySystemDLL("user32.dll")
	enumWindows := user32.NewProc("EnumWindows")
	getWindowThreadProcessId := user32.NewProc("GetWindowThreadProcessId")
	isWindowVisible := user32.NewProc("IsWindowVisible")
	getWindow := user32.NewProc("GetWindow")
	const gwOwner = 4
	count := 0
	cb := windows.NewCallback(func(hwnd windows.HWND, _ uintptr) uintptr {
		var winPid uint32
		getWindowThreadProcessId.Call(uintptr(hwnd), uintptr(unsafe.Pointer(&winPid)))
		if winPid != pid {
			return 1
		}
		vis, _, _ := isWindowVisible.Call(uintptr(hwnd))
		owner, _, _ := getWindow.Call(uintptr(hwnd), gwOwner)
		if vis != 0 && owner == 0 {
			count++
		}
		return 1
	})
	enumWindows.Call(cb, 0)
	return count
}

func mustGetwd() string {
	wd, err := os.Getwd()
	if err != nil {
		return err.Error()
	}
	return wd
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

func messageBox(title, text string) {
	windows.MessageBox(0, windows.StringToUTF16Ptr(text), windows.StringToUTF16Ptr(title), windows.MB_OK|windows.MB_ICONERROR)
}

// Caller holds app.mu so a worker cannot post to a destroyed/reused HWND.
func notifyLocked() {
	if app.notifyWindow != 0 {
		_, _, _ = procPostMessageW.Call(uintptr(app.notifyWindow), wmSetStatus, 0, 0)
	}
}

func setSplashStatus(s string) {
	app.mu.Lock()
	defer app.mu.Unlock()
	app.progress = s
	notifyLocked()
}

func launchClicked() {
	app.mu.Lock()
	defer app.mu.Unlock()
	if app.launching || app.launched || !app.view.AllowsPro() {
		notifyLocked()
		return
	}
	app.launching = true
	app.progress = "Preparing launcher..."
	notifyLocked()
	app.launchWork.Add(1)
	go func() {
		defer app.launchWork.Done()
		err := prepareAndLaunch(app.root)
		app.mu.Lock()
		app.launching = false
		if err != nil {
			logf("ERROR launch: %v", err)
			debugf("launch failed; debug log=%s", debugPath)
			app.launched = false
			app.progress = "Launch failed: " + err.Error()
			notifyLocked()
			app.mu.Unlock()
			return
		}
		app.launched = true
		app.progress = "Game launched."
		hwnd := app.notifyWindow
		notifyLocked()
		app.mu.Unlock()
		debugf("launch ok; closing splash; debug log=%s", debugPath)
		// Close the portable window so Origin Games Launcher is visible.
		if hwnd != 0 {
			_, _, _ = procPostMessageW.Call(uintptr(hwnd), wmClose, 0, 0)
		}
	}()
}

func activateClicked() {
	length, _, _ := procGetWindowTextLengthW.Call(uintptr(splash.key))
	buf := make([]uint16, length+1)
	n, _, _ := procGetWindowTextW.Call(uintptr(splash.key), uintptr(unsafe.Pointer(&buf[0])), uintptr(len(buf)))
	key := strings.TrimSpace(windows.UTF16ToString(buf[:n]))
	app.mu.Lock()
	defer app.mu.Unlock()
	if !app.activationReady || app.activating {
		return
	}
	if key == "" {
		app.licenseError = "Enter a license key to activate."
	} else {
		app.activating = true
		app.licenseError = ""
		app.activate <- key // Only one activation can be pending.
	}
	notifyLocked()
}

func localFree(message string) {
	app.mu.Lock()
	defer app.mu.Unlock()
	app.view = license.View{State: license.StateFree, Message: message}
	notifyLocked()
}

// One worker serializes initial sync, activation, heartbeats and cache writes;
// an older network response cannot overwrite a newer activation.
func runLicensing(ctx context.Context, endpoint string) {
	if !license.Configured(endpoint) {
		localFree(license.OfflineCopy)
		return
	}
	pub, err := license.EmbeddedPublicKey()
	if err != nil {
		logf("ERROR licensing: %v", err)
		localFree("Licensing unavailable: " + err.Error())
		return
	}
	machine, err := license.MachineID()
	if err != nil {
		logf("ERROR machine ID: %v", err)
		localFree("Could not identify this PC for licensing.")
		return
	}

	cached := license.ReadToken()
	saved := cached
	view := license.View{State: license.StateFree, Message: license.OfflineCopy}
	autoLaunched := false
	var key string
	var expiry *time.Timer
	defer func() {
		if expiry != nil {
			expiry.Stop()
		}
	}()
	for ctx.Err() == nil {
		var next license.View
		if key == "" {
			next, err = license.Sync(ctx, endpoint, pub, machine, cached, time.Now())
		} else {
			next, err = license.Activate(ctx, endpoint, pub, machine, key, time.Now())
		}
		var notice string
		if err != nil {
			// A mistyped key must not discard a valid trial or paid token.
			notice = err.Error()
			logf("license request failed: %v", err)
		} else {
			// Sync also returns ShowTrial for an existing server-side trial.
			// A cached identical receipt means this is not a new trial.
			next.ShowTrial = next.ShowTrial && next.Token != cached && next.AllowsPro()
			view, cached = next, next.Token
			if cached != saved {
				if e := license.WriteToken(cached); e != nil {
					logf("ERROR license cache: %v", e)
					notice = "Could not save the license on this PC."
				} else {
					saved = cached
				}
			}
			logf("license state: %s", view.State)
		}
		app.mu.Lock()
		app.view = view
		app.activationReady = true
		if key != "" {
			app.activating = false
		}
		app.licenseError = notice
		app.showTrial = app.showTrial || (err == nil && next.ShowTrial)
		notifyLocked()
		app.mu.Unlock()

		// Auto-launch once Pro is active: existing trial/license, paid key
		// activation, or another PC joining an already-activated shop LAN.
		// Only a brand-new trial (ShowTrial) stays manual for this session.
		if !autoLaunched && err == nil && view.AllowsPro() && !next.ShowTrial {
			autoLaunched = true
			logf("auto-launch: %s", view.State)
			launchClicked()
		}

		if expiry != nil {
			expiry.Stop()
		}
		if view.Pro {
			// Wake the UI at expiry even if an activation/heartbeat is blocked
			// on the network. The click handler checks wall-clock expiry too.
			expiry = time.AfterFunc(time.Until(time.Unix(view.Expires, 0)), func() {
				app.mu.Lock()
				defer app.mu.Unlock()
				notifyLocked()
			})
		}
		select {
		case <-ctx.Done():
			return
		case key = <-app.activate:
		case <-nextHeartbeat(pub, view):
			key = ""
		}
	}
}

func nextHeartbeat(pub ed25519.PublicKey, view license.View) <-chan time.Time {
	if view.State != license.StateLicensed || !view.AllowsPro() {
		return nil
	}
	claims, err := license.Verify(pub, view.Token)
	if err != nil {
		return nil
	}
	delay := time.Until(time.Unix(claims.Issued, 0).Add(24 * time.Hour))
	if delay <= 0 {
		// Sync kept an old but valid cached receipt (e.g. network offline).
		// Retry without spinning or extending the signed expiry.
		delay = 15 * time.Minute
	}
	return time.After(delay)
}

func pollUpdates(ctx context.Context, endpoint string) {
	if !license.Configured(endpoint) {
		return
	}
	for {
		status, err := update.Check(nil, endpoint+"/api/updates/latest.json", Version)
		if err != nil {
			logf("update check: %v", err)
		} else {
			app.mu.Lock()
			app.update = ""
			if status.Phase == "available" {
				app.update = status.Message
			}
			notifyLocked()
			app.mu.Unlock()
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(6 * time.Hour):
		}
	}
}

func splashPump() error {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	if err := createSplashWindow(); err != nil {
		return err
	}
	app.mu.Lock()
	app.notifyWindow = splash.hwnd
	app.mu.Unlock()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	endpoint := license.Endpoint()
	go runLicensing(ctx, endpoint)
	go pollUpdates(ctx, endpoint)
	var msg struct {
		Hwnd    windows.HWND
		Message uint32
		WParam  uintptr
		LParam  uintptr
		Time    uint32
		Pt      struct{ X, Y int32 }
		Private uint32
	}
	for {
		r, _, e := procGetMessageW.Call(uintptr(unsafe.Pointer(&msg)), 0, 0, 0)
		if int32(r) == -1 {
			return fmt.Errorf("GetMessage: %v", e)
		}
		if r == 0 {
			return nil
		}
		if handled, _, _ := procIsDialogMessageW.Call(uintptr(splash.hwnd), uintptr(unsafe.Pointer(&msg))); handled != 0 {
			continue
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

	clientW := max(w, 500)
	client := rect{Left: 0, Top: 0, Right: int32(clientW), Bottom: int32(h + statusBarH)}
	_, _, _ = procAdjustWindowRectEx.Call(uintptr(unsafe.Pointer(&client)), splashStyle, 0, wsExAppWindow|wsExWindowEdge)
	winW := client.Right - client.Left
	winH := client.Bottom - client.Top
	x := (int32(sx) - winW) / 2
	y := (int32(sy) - winH) / 2
	title, _ := windows.UTF16PtrFromString("ROS Origin Portable " + Version)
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
	control := func(class, text string, style, id uintptr, x, y, width, height int) (windows.HWND, error) {
		handle, _, e := procCreateWindowExW.Call(0, uintptr(unsafe.Pointer(windows.StringToUTF16Ptr(class))),
			uintptr(unsafe.Pointer(windows.StringToUTF16Ptr(text))), wsChild|wsVisible|wsTabStop|style,
			uintptr(x), uintptr(y), uintptr(width), uintptr(height), hwnd, id, uintptr(instance), 0)
		if handle == 0 {
			return 0, fmt.Errorf("create %s control: %v", class, e)
		}
		if font != 0 {
			procSendMessageW.Call(handle, wmSetFont, font, 1)
		}
		return windows.HWND(handle), nil
	}
	if splash.key, err = control("EDIT", "", wsBorder|esAutoHScroll, idKey, 12, h+65, clientW-132, 26); err == nil {
		procSendMessageW.Call(uintptr(splash.key), emSetCueBanner, 1, uintptr(unsafe.Pointer(windows.StringToUTF16Ptr("License key"))))
		splash.activate, err = control("BUTTON", "Activate", wsDisabled|bsPushButton, idActivate, clientW-112, h+65, 100, 26)
	}
	if err == nil {
		splash.launch, err = control("BUTTON", "Launch Game", wsDisabled|bsDefPushButton, idLaunch, clientW-132, h+96, 120, 29)
	}
	if err != nil {
		procDestroyWindow.Call(hwnd)
		return err
	}
	_, _, _ = procShowWindow.Call(hwnd, swShow)
	_, _, _ = procUpdateWindow.Call(hwnd)
	_, _, _ = procSetForegroundWindow.Call(hwnd)
	return nil
}

func refreshSplash() {
	app.mu.Lock()
	view := app.view
	allow := view.AllowsPro()
	if view.Pro && !allow {
		view = license.ViewFromClaims(license.Claims{State: view.State, Expires: view.Expires}, time.Now())
	}
	launch := allow && !app.launching && !app.launched
	activate := app.activationReady && !app.activating
	trial := app.showTrial && allow && view.State == license.StateTrialActive
	app.showTrial = false
	status := []string{}
	if app.activating {
		status = append(status, "Activating...")
	} else if app.licenseError != "" && app.licenseError != view.Message {
		status = append(status, app.licenseError)
	}
	if app.progress != "" {
		status = append(status, app.progress)
	}
	if view.Message != "" {
		status = append(status, view.Message)
	}
	splash.status = strings.Join(status, "  ")
	splash.update = app.update
	app.mu.Unlock()

	enable := func(hwnd windows.HWND, on bool) {
		var flag uintptr
		if on {
			flag = 1
		}
		procEnableWindow.Call(uintptr(hwnd), flag)
	}
	enable(splash.launch, launch)
	enable(splash.activate, activate)
	procInvalidateRect.Call(uintptr(splash.hwnd), 0, 0)
	if trial {
		windows.MessageBox(splash.hwnd, windows.StringToUTF16Ptr("Your 5-day Pro trial has started. Click Launch Game now. On the next startup it will launch automatically."),
			windows.StringToUTF16Ptr("ROS Origin Portable"), windows.MB_OK|windows.MB_ICONINFORMATION)
	}
}

func splashWndProc(hwnd windows.HWND, msg uint32, wParam, lParam uintptr) uintptr {
	switch msg {
	case wmCommand:
		if uint16(wParam>>16) == bnClicked {
			switch uint16(wParam) {
			case idLaunch:
				launchClicked()
			case idActivate:
				activateClicked()
			}
		}
		return 0
	case wmSetStatus:
		refreshSplash()
		return 0
	case wmClose:
		_, _, _ = procDestroyWindow.Call(uintptr(hwnd))
		return 0
	case wmDestroy:
		app.mu.Lock()
		app.notifyWindow = 0
		app.mu.Unlock()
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
			paintSplash(hwnd, windows.Handle(hdc))
			_, _, _ = procEndPaint.Call(uintptr(hwnd), uintptr(unsafe.Pointer(&ps)))
		}
		return 0
	}
	r, _, _ := procDefWindowProcW.Call(uintptr(hwnd), uintptr(msg), wParam, lParam)
	return r
}

func paintSplash(hwnd windows.HWND, hdc windows.Handle) {
	var rc rect
	_, _, _ = procGetClientRect.Call(uintptr(hwnd), uintptr(unsafe.Pointer(&rc)))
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

	_, _, _ = procSetBkMode.Call(uintptr(hdc), 1) // TRANSPARENT
	_, _, _ = procSetTextColor.Call(uintptr(hdc), 0x00E0E0E0)
	if splash.font != 0 {
		_, _, _ = procSelectObject.Call(uintptr(hdc), uintptr(splash.font))
	}
	draw := func(s string, top, bottom, right int32) {
		text, err := windows.UTF16PtrFromString(s)
		if err != nil || s == "" {
			return
		}
		r := rect{Left: 12, Top: splash.bmpH + top, Right: right, Bottom: splash.bmpH + bottom}
		procDrawTextW.Call(uintptr(hdc), uintptr(unsafe.Pointer(text)), uintptr(^uint32(0)), uintptr(unsafe.Pointer(&r)),
			dtLeft|dtWordBreak|dtEndEllipsis|dtNoPrefix)
	}
	draw(splash.status, 4, 43, clientW-12)
	draw(splash.update, 44, 64, clientW-12)
	draw(shopHint, 98, statusBarH, clientW-140)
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
