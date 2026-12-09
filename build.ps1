param(
    [string]$Version = ""
)

$ErrorActionPreference = "Stop"
Set-Location $PSScriptRoot

if (-not $Version) {
    if (Test-Path "VERSION") {
        $Version = (Get-Content "VERSION" -Raw).Trim()
    } else {
        $Version = "1.0"
    }
}
$Version | Set-Content -NoNewline "VERSION"

# Windows file resources want up to four numeric parts.
$parts = @($Version.Split('.') | Where-Object { $_ -match '^\d+$' })
while ($parts.Count -lt 4) { $parts += "0" }
$fileVersion = ($parts[0..3] -join ".")

Write-Host "Building ROS Origin Portable v$Version (file $fileVersion)"

$env:PATH = "$(go env GOPATH)\bin;$env:PATH"
if (-not (Get-Command go-winres -ErrorAction SilentlyContinue)) {
    go install github.com/tc-hib/go-winres@latest
}

go-winres simply `
    --icon "game icon.png" `
    --manifest gui `
    --product-version $fileVersion `
    --file-version $fileVersion `
    --product-name "ROS Origin Portable" `
    --file-description "ROS Origin Portable $Version" `
    --copyright "Origin Games"

go build -buildvcs=false -ldflags "-H=windowsgui -s -w -X main.Version=$Version" -o "ROS Origin Portable.exe" .
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

$exe = Get-Item "ROS Origin Portable.exe"
Write-Host ("Built {0} ({1:N0} bytes)" -f $exe.FullName, $exe.Length)

$dest = "V:\Online Games\ROS Origin Portable\ROS Origin Portable.exe"
if (Test-Path (Split-Path $dest -Parent)) {
    try {
        Copy-Item -LiteralPath $exe.FullName -Destination $dest -Force
        Write-Host "Deployed $dest"
    } catch {
        Write-Warning "Could not deploy to V: $($_.Exception.Message)"
    }
}
