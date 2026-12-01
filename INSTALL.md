# Installing anomia-kernel on the SM-G990E

**Prerequisite: an unlocked bootloader (or Magisk already installed).** Unlocking wipes the
phone — back up first. If Developer options has no **OEM unlocking** toggle on your firmware,
stop: no unlock path exists and none of this can load.

## 1. Magisk route (recommended, works with locked-after-unlock chain of trust intact)

1. Unlock BL (Download Mode → unlock prompt) → complete setup, enable USB debugging.
2. Get the stock `AP_*.tar.md5` for HZH4 (Samfw/Frija — match the exact firmware version).
3. Magisk app → **Install → Select and Patch a File** → pick `AP_*.tar.md5` → gives
   `magisk_patched-*.tar`.
4. Odin: AP = `magisk_patched-*.tar`, BL/CP/CSC = stock (CSC full wipe only on first flash).
5. Boot, install the Magisk app, grant root — verify with `adb shell su -c id` → `uid=0`.
6. Install **anomia-root-magisk-module-v1.0.0-HZH4.zip** (Magisk → Modules → Install from
   storage). This loads `kko-HZH4.ko` at every boot.
7. Install the KernelSU manager APK → open → it should report working ("su granted").

## 2. TWRP route (if a G990E TWRP build exists for your firmware)

1. Odin-flash TWRP `.tar` in the AP slot (or via unlocked Download Mode flow).
2. Boot TWRP → Install → `anomia-root-magisk-module-v1.0.0-HZH4.zip` (the module's installer
   script loads the LKM immediately and stages the boot hook).
3. Reboot → KernelSU manager → verify.

## 3. Manual load (debugging)

```sh
adb shell su -c "insmod /data/local/tmp/kko-HZH4.ko nokprobe=1 allow_shell=1 nopolicy=1 dpolicy_inject=1"
adb shell su -c "grep -E 'kko|kernelsu' /proc/modules"   # module live?
adb shell su -c "dmesg | tail -50"                       # load errors go here
```

If `insmod` returns **Operation not permitted**: SELinux denied `module_load` from `shell` —
load it from a Magisk `post-fs-data` context instead (that's what the module package does), or
`setenforce 0` once for a pure test, then report the result.
