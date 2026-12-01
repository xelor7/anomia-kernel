# anomia-kernel

**Root kernel module for the Galaxy S21 FE (SM-G990E, Exynos 2100) — Android 16, One UI 8, kernel `5.4.242-32179049-abG990EXXSOHZH4`.**

This repository ships a KernelSU-based Linux kernel module (`kko-HZH4.ko`) built for the exact
kernel string of the SM-G990E HZH4 firmware, packaged two ways:

1. **Magisk module** (`magisk-module/`) — loads the LKM at every boot via `post-fs-data.sh`
2. **Raw LKM** (`prebuilt/`) — for TWRP/ADB manual loading or custom ROM integration

With the module loaded, the **KernelSU manager app** shows root (`su` works, uid 0 grantable).

| | |
|---|---|
| Device | Galaxy S21 FE, **SM-G990E** (`r9s`) |
| Kernel | **`5.4.242-32179049-abG990EXXSOHZH4`** (vermagic-matched, SMP preempt mod_unload modversions aarch64) |
| Module | `kko-HZH4.ko` — 507,152 B, aarch64 ELF relocatable |
| SHA-256 | `3fdc5c2d9e3e06ea0911d4452e9741d63f9883cb2dd4dbf731e9563b86fec4ae` |
| Load args | `insmod kko-HZH4.ko nokprobe=1 allow_shell=1 nopolicy=1 dpolicy_inject=1` |
| Manager | KernelSU manager APK — https://drive.google.com/file/d/1q7Fybrb2KXa8uOnxJjkQYLByBYFKcFFI |

## Status — honest

- ✅ Module builds, vermagic matches the G990E HZH4 kernel, loads with the flag set above
- ✅ Packaged as a Magisk module (v1.0.0-HZH4 release zip attached to releases)
- ⚠️ **Load-time SELinux context matters on Samsung One UI 8.** If `insmod` is denied at boot,
  the module needs to load from a context permitted `module_load` (see `INSTALL.md` §3 notes).
  The package logs every attempt; send the log if a load fails on your firmware.
- ❌ Not validated on firmware newer than `HZH4` — vermagic changes per Samsung update; rebuild
  then (`docs/REBUILD.md`).

## Repo layout

```
prebuilt/kko-HZH4.ko        the module (sha256 above)
magisk-module/              Magisk module files (module.prop, post-fs-data.sh)
packaging/build-module.sh   builds the release zip from this tree
docs/REBUILD.md             rebuild for a new firmware / new kernel string
.github/workflows/release.yml  on tag push: packages the zip and creates a GitHub Release
INSTALL.md                  device install flows (Magisk AP-patch, TWRP)
RELEASE-NOTES.md            v1.0.0-HZH4
```

## License

GPL-2.0-only for kernel-side code, consistent with KernelSU's licensing. See `LICENSE`.
