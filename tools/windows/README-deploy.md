# anomia-deploy-tool

Windows companion for the anomia stack: install the app, launch it, fetch every log — the
whole cycle without typing a single adb command.

## Quick start

1. Put `AnomiaDeploy.ps1` in the same folder as your `platform-tools` (the anomia-unlock-tool
   folder already has adb; the tool finds it there, or fetches its own)
2. Right-click `AnomiaDeploy.ps1` → **Run with PowerShell**
3. Plug the phone (USB debugging on) → **CHECK PHONE**

## The buttons, and what they are for

| Button | What it does | When |
|---|---|---|
| CHECK PHONE | device present, app installed, **versionName** (must read `1.r18`), model, security patch | before every run |
| INSTALL APK | pick an apk → `adb install -r` — **update in place, app data and switch states kept** | every new release (r18 and later) |
| FRESH REINSTALL | uninstall first (WIPES app data; switches reset to OFF), then install | only when a signature mismatch is reported |
| LAUNCH APP | starts the app's main activity | after install |
| FETCH LOGS | pulls everything into `Desktop\anomia-logs-<timestamp>\` and writes `SUMMARY.txt` | after every run |

## What FETCH LOGS collects

1. `/sdcard/Download/df-daemon.log` — the daemon's mirror; works on every firmware
2. `/sdcard/Android/data/df.root/files/` — the app's external files (Android 13+ may block without root — normal)
3. `/data/user_de/0/df.root/files/logs/` — the private logs; works only once root is live (a success here means root landed)
4. `logcat-full.txt` — the full logcat buffer; the engine's printf output lives here

Send the whole folder after a run. `SUMMARY.txt` says what landed and what was blocked.

## The same thing as raw commands (for the command line)

```
adb install -r DirtyFrag-1.18-patched-r18-signed.apk
adb shell monkey -p df.root -c android.intent.category.LAUNCHER 1
adb pull /sdcard/Download/df-daemon.log
adb logcat -d > logcat.txt
```

Replace-with-data is `install -r`. Full wipe first is `adb uninstall df.root` before the install.
