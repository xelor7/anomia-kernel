# anomia-deploy-tool v1.0
# Windows companion: install the app, launch it, fetch every log to the PC.
# Companion to anomia-unlock-tool. Same rules: read/write over adb only, nothing flashed.
#
# Buttons:
#   CHECK PHONE    - device present? app installed? which version?
#   INSTALL APK    - pick an apk file, installs as UPDATE (keeps app data + switch states)
#   FRESH REINSTALL- uninstall (WIPES app data; switches reset) then install the picked apk
#   LAUNCH APP     - starts the app's main activity
#   FETCH LOGS     - pulls daemon log, app files (best effort) and full logcat into a
#                    timestamped folder on the Desktop, writes SUMMARY.txt
#
# RUN:  powershell -ExecutionPolicy Bypass -File .\AnomiaDeploy.ps1

$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $MyInvocation.MyCommand.Path
$adb  = Join-Path $root 'platform-tools\adb.exe'
if (-not (Test-Path $adb)) { $adb = Join-Path (Split-Path -Parent $root) 'platform-tools\adb.exe' }
$script:rtb = $null
$script:Pkg = 'df.root'

function Write-Log {
    param([string]$msg, [string]$color = 'White')
    if ($script:rtb) {
        $script:rtb.SelectionStart = $script:rtb.TextLength
        $script:rtb.SelectionColor = $color
        $script:rtb.AppendText("$msg`r`n")
        $script:rtb.SelectionColor = 'White'
        $script:rtb.ScrollToCaret()
    } else { Write-Host $msg }
}

function Adc {
    param([string[]]$argv)
    $prev = $ErrorActionPreference
    $ErrorActionPreference = 'Continue'
    try {
        $raw = & $adb @argv 2>&1
        $text = ($raw | Where-Object {
            $_ -notmatch '\* daemon' -and
            $_ -notmatch 'daemon started successfully' -and
            $_ -notmatch 'daemon started'
        } | Out-String)
        return $text.Trim()
    } catch {
        return ("ADBERROR: " + $_.Exception.Message)
    } finally {
        $ErrorActionPreference = $prev
    }
}

function Fetch-Adc {
    Write-Log 'Fetching official Google platform-tools (adb)...' 'Yellow'
    $zip = Join-Path $env:TEMP 'platform-tools.zip'
    try {
        [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
        Invoke-WebRequest -Uri 'https://dl.google.com/android/repository/platform-tools-latest-windows.zip' -OutFile $zip -UseBasicParsing
        $dest = $root
        if (-not (Test-Path (Join-Path $root 'platform-tools'))) { $dest = (Split-Path -Parent $root) }
        Expand-Archive -Path $zip -DestinationPath $dest -Force
        $script:adb = Join-Path $dest 'platform-tools\adb.exe'
        Write-Log 'adb fetched and extracted.' 'Green'
        return (Test-Path $adb)
    } catch {
        Write-Log "Fetch failed: $($_.Exception.Message)" 'Red'
        return $false
    }
}

function Require-Device {
    if (-not (Test-Path $adb)) { if (-not (Fetch-Adc)) { return $false } }
    $null = Adc @('start-server')
    $devs = Adc @('devices')
    if ($devs -notmatch [regex]::Escape("`tdevice")) {
        Write-Log 'NO PHONE DETECTED: USB debugging on, cable in, allow the prompt.' 'Red'
        return $false
    }
    return $true
}

function Get-Version {
    $out = Adc @('shell','dumpsys','package',$script:Pkg)
    $line = ($out -split "`r?`n" | Where-Object { $_ -match 'versionName=' } | Select-Object -First 1)
    if ($line) { return ($line.Trim() -replace '.*versionName=','') }
    return '(not installed)'
}

# --------------------------------------------------------------- actions
function Act-Check {
    try {
        if (-not (Require-Device)) { return }
        Write-Log '--- phone status ---' 'Cyan'
        Write-Log "package       : $script:Pkg"
        Write-Log "versionName   : $(Get-Version)"
        $model = Adc @('shell','getprop','ro.product.model')
        $spl   = Adc @('shell','getprop','ro.build.version.security_patch')
        Write-Log "model         : $model"
        Write-Log "security patch: $spl"
        Write-Log 'tip: the versionName should read 1.r18 (or newer) before a run.' 'DarkGray'
    } catch { Write-Log "ERROR: $($_.Exception.Message)" 'Red' }
}

function Install-Picked($fresh) {
    try {
        if (-not (Require-Device)) { return }
        $dlg = New-Object Windows.Forms.OpenFileDialog
        $dlg.Filter = 'Android package (*.apk)|*.apk'
        $dlg.Title   = 'pick the apk to install'
        if ($dlg.ShowDialog() -ne 'OK') { return }
        $apk = $dlg.FileName
        Write-Log "installing: $apk" 'Yellow'

        if ($fresh) {
            Write-Log "FRESH REINSTALL: uninstalling $script:Pkg (app data and switch states are WIPED)..." 'Red'
            $u = Adc @('uninstall',$script:Pkg)
            Write-Log "uninstall said: $($u -replace "`r`n",' | ')" 'DarkGray'
        }

        $res = Adc @('install','-r',$apk)
        Write-Log "install said: $($res -replace "`r`n",' | ')"
        if ($res -match 'INSTALL_FAILED_UPDATE_INCOMPATIBLE') {
            Write-Log 'signature mismatch: the installed build was signed by another key.' 'Red'
            Write-Log 'Use FRESH REINSTALL to uninstall first (app data will be wiped).' 'Yellow'
            return
        }
        if ($res -notmatch 'Success') {
            Write-Log 'install did not report Success - read the message above.' 'Red'
            return
        }
        Write-Log "installed OK. versionName now: $(Get-Version)" 'Green'
        Act-Launch
    } catch { Write-Log "ERROR: $($_.Exception.Message)" 'Red' }
}

function Act-Launch {
    try {
        if (-not (Require-Device)) { return }
        $m = Adc @('shell','monkey','-p',$script:Pkg,'-c','android.intent.category.LAUNCHER','1')
        if ($m -match 'Events injected: 1') {
            Write-Log 'app launched.' 'Green'
            Write-Log 'switch states survive updates; confirm both switches are ON, then press Run.' 'DarkGray'
        } else {
            Write-Log "launch failed: $($m -replace "`r`n",' | ')" 'Red'
            Write-Log 'check the package name field (top of the window).' 'Yellow'
        }
    } catch { Write-Log "ERROR: $($_.Exception.Message)" 'Red' }
}

function Act-Fetch {
    try {
        if (-not (Require-Device)) { return }
        $stamp = Get-Date -Format 'yyyyMMdd-HHmmss'
        $dir = Join-Path ([Environment]::GetFolderPath('Desktop')) "anomia-logs-$stamp"
        New-Item -ItemType Directory -Path $dir | Out-Null
        Write-Log "fetching logs into: $dir" 'Yellow'

        $summary = @()
        $summary += "anomia log fetch - $stamp - package $script:Pkg - version $(Get-Version)"
        $summary += ""

        # 1. the daemon mirror in Download (the one that always works)
        $p1 = Join-Path $dir 'df-daemon.log'
        $r1 = Adc @('pull','/sdcard/Download/df-daemon.log',$p1)
        $got1 = Test-Path $p1
        $summary += "df-daemon.log (Download mirror): $(if ($got1) {'OK'} else {'ABSENT - ' + ($r1 -replace "`r`n",' ')})"

        # 2. the app's external files dir (Android 13+ often blocks this; best effort)
        $r2 = Adc @('pull','/sdcard/Android/data/'+$script:Pkg+'/files', (Join-Path $dir 'appfiles'))
        $got2 = Test-Path (Join-Path $dir 'appfiles')
        $summary += "Android/data files dir: $(if ($got2) {'OK'} else {'blocked or absent (normal on Android 13+ without root)'})"

        # 3. the private logs dir (root only; works once root lands)
        $r3 = Adc @('pull','/data/user_de/0/'+$script:Pkg+'/files/logs', (Join-Path $dir 'privlogs'))
        $got3 = Test-Path (Join-Path $dir 'privlogs')
        $summary += "private logs dir (root only): $(if ($got3) {'OK - ROOT IS LIVE'} else {'blocked (expected without root)'})"

        # 4. full logcat dump (the engine's printf output lands here)
        $lc = Join-Path $dir 'logcat-full.txt'
        $raw = Adc @('logcat','-d')
        [IO.File]::WriteAllText($lc, $raw)
        $summary += "logcat-full.txt: OK ($([Math]::Round((Get-Item $lc).Length/1KB)) KB)"

        $summary += ""
        $summary += "send the whole folder (or df-daemon.log + logcat-full.txt) to the assistant."
        [IO.File]::WriteAllLines((Join-Path $dir 'SUMMARY.txt'), $summary)
        $summary | ForEach-Object { Write-Log $_ }
        Write-Log "done. folder: $dir" 'Green'
    } catch { Write-Log "ERROR: $($_.Exception.Message)" 'Red' }
}

# --------------------------------------------------------------- GUI
try {
    Add-Type -AssemblyName System.Windows.Forms
    Add-Type -AssemblyName System.Drawing

    $form          = New-Object Windows.Forms.Form
    $form.Text     = 'anomia deploy tool'
    $form.Size     = New-Object Drawing.Size(760, 560)
    $form.StartPosition = 'CenterScreen'
    $form.BackColor = [Drawing.Color]::FromArgb(24,24,28)
    $form.ForeColor = [Drawing.Color]::Gainsboro

    $title          = New-Object Windows.Forms.Label
    $title.Text     = 'ANOMIA DEPLOY TOOL  -  install, launch, fetch'
    $title.Font     = New-Object Drawing.Font('Consolas', 13, [Drawing.FontStyle]::Bold)
    $title.Location = New-Object Drawing.Point(16, 12)
    $title.AutoSize = $true
    $form.Controls.Add($title)

    $sub          = New-Object Windows.Forms.Label
    $sub.Text     = 'adb only. nothing flashed. install -r keeps app data; fresh reinstall wipes it.'
    $sub.Location = New-Object Drawing.Point(18, 40)
    $sub.AutoSize = $true
    $form.Controls.Add($sub)

    $lblPkg          = New-Object Windows.Forms.Label
    $lblPkg.Text     = 'package:'
    $lblPkg.Location = New-Object Drawing.Point(18, 76)
    $lblPkg.AutoSize = $true
    $form.Controls.Add($lblPkg)

    $txtPkg          = New-Object Windows.Forms.TextBox
    $txtPkg.Text     = $script:Pkg
    $txtPkg.Location = New-Object Drawing.Point(80, 72)
    $txtPkg.Width    = 140
    $form.Controls.Add($txtPkg)
    $txtPkg.Add_TextChanged({ $script:Pkg = $txtPkg.Text.Trim() })

    function MkBtn($text, $x, $y, $w, $handler) {
        $b = New-Object Windows.Forms.Button
        $b.Text = $text; $b.Location = New-Object Drawing.Point($x,$y); $b.Width = $w
        $b.Height = 34
        $b.FlatStyle = 'Flat'
        $b.BackColor = [Drawing.Color]::FromArgb(45,45,52)
        $b.ForeColor = [Drawing.Color]::White
        $b.Add_Click({ try { & $handler } catch { Write-Log "ERROR: $($_.Exception.Message)" 'Red' } }.GetNewClosure())
        $form.Controls.Add($b)
        return $b
    }

    MkBtn 'CHECK PHONE'      16 110 150 { Act-Check }                            | Out-Null
    MkBtn 'INSTALL APK'      174 110 150 { Install-Picked $false }                | Out-Null
    MkBtn 'FRESH REINSTALL'  332 110 170 { Install-Picked $true }                 | Out-Null
    MkBtn 'LAUNCH APP'       510 110 110 { Act-Launch }                           | Out-Null
    MkBtn 'FETCH LOGS'       16 152 150 { Act-Fetch }                             | Out-Null

    $rtb = New-Object Windows.Forms.RichTextBox
    $rtb.Location  = New-Object Drawing.Point(16, 200)
    $rtb.Size      = New-Object Drawing.Size(712, 320)
    $rtb.BackColor = [Drawing.Color]::FromArgb(12,12,14)
    $rtb.ForeColor = [Drawing.Color]::Gainsboro
    $rtb.Font      = New-Object Drawing.Font('Consolas', 9.5)
    $rtb.ReadOnly  = $true
    $script:rtb = $rtb
    $form.Controls.Add($rtb)

    if (-not (Test-Path $adb)) { Write-Log 'adb not found - it will be fetched on first use.' 'DarkGray' }
    Write-Log 'anomia deploy tool ready.' 'Green'
    Write-Log 'plug the phone (USB debugging on), press CHECK PHONE first.'
    [void]$form.ShowDialog()
} catch {
    Write-Host "tool error: $($_.Exception.Message)"
}
