[CmdletBinding()]
param(
    [string]$StateDir = (Join-Path $env:LOCALAPPDATA "IAOGPT\peer-state"),
    [string]$VenvDir = (Join-Path $env:LOCALAPPDATA "IAOGPT\venv"),
    [int]$Port = 4001,
    [int]$WebSocketPort = 4002
)
$ErrorActionPreference = "Stop"
$Root = Split-Path -Parent (Split-Path -Parent $MyInvocation.MyCommand.Path)
$Launcher = Get-Command py -ErrorAction SilentlyContinue
if ($Launcher) {
    $PythonCommand = "py"
    $PythonArgs = @("-3.12")
    & $PythonCommand @PythonArgs -c "import sys; raise SystemExit(0 if sys.version_info[:2] == (3,12) else 2)"
    if ($LASTEXITCODE -ne 0) { $PythonArgs = @("-3.13") }
}
else {
    $Launcher = Get-Command python -ErrorAction SilentlyContinue
    if (-not $Launcher) { throw "Python 3.12+ is required. Install it from python.org." }
    $PythonCommand = $Launcher.Source
    $PythonArgs = @()
}
& $PythonCommand @PythonArgs -c "import sys; raise SystemExit(0 if (3,12) <= sys.version_info[:2] < (3,14) else 2)"
if ($LASTEXITCODE -ne 0) { throw "Python 3.12 or 3.13 is required." }
& $PythonCommand @PythonArgs -m venv $VenvDir
if ($LASTEXITCODE -ne 0) { throw "Could not create the virtual environment." }
$VenvPython = Join-Path $VenvDir "Scripts\python.exe"
$Wheelhouse = if ($env:IAO_WHEELHOUSE_DIR) { $env:IAO_WHEELHOUSE_DIR } else { Join-Path $Root "wheelhouse" }
if (-not (Test-Path -LiteralPath $Wheelhouse -PathType Container) -or -not (Get-ChildItem -LiteralPath $Wheelhouse -Filter "*.whl" -File | Select-Object -First 1)) {
    throw "Peer-supplied offline wheelhouse is missing; no package-registry fallback is permitted."
}
& $VenvPython -m pip install --no-index --find-links $Wheelhouse setuptools==75.8.0 wheel==0.45.1
if ($LASTEXITCODE -ne 0) { throw "Offline build tools are missing from the peer bundle." }
& $VenvPython -m pip install --no-index --no-build-isolation --find-links $Wheelhouse "$Root[p2p]"
if ($LASTEXITCODE -ne 0) { throw "Offline P2P dependency closure is incomplete; no network fallback was attempted." }
& $VenvPython -m pip check
if ($LASTEXITCODE -ne 0) { throw "Offline peer dependency verification failed." }
Write-Host "Running local prerequisite checks; no membership is granted."
& $VenvPython (Join-Path $Root "tools\iao_peer_runtime.py") --state-dir $StateDir --port $Port --websocket-port $WebSocketPort
if ($LASTEXITCODE -ne 0) { throw "Local prerequisites failed; the peer was not started." }
$Consent = Read-Host "Start this device as an independently operated IAOGPT peer? Type YES"
if ($Consent -ceq "YES") {
    Write-Host "Starting persistent peer. Stop it with Ctrl+C."
    & $VenvPython (Join-Path $Root "tools\iao_peer_runtime.py") --state-dir $StateDir --port $Port --websocket-port $WebSocketPort --run --consent
    if ($LASTEXITCODE -ne 0) { throw "Peer process exited with an error." }
} else { Write-Host "Installed and checked. Peer remains stopped; no consent was granted." }
