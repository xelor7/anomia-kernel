# anomia-kernel v1.0.0-HZH4 — final release

**First public release.**

| File | What |
|---|---|
| `anomia-root-magisk-module-v1.0.0-HZH4.zip` | Magisk module: loads `kko-HZH4.ko` at boot, logs to `/data/local/tmp/anomia-kernel.log` |
| `SHA256SUMS.txt` | checksums of the above |

- Target: Galaxy S21 FE **SM-G990E**, kernel `5.4.242-32179049-abG990EXXSOHZH4` (HZH4)
- Requires Magisk (patched AP via Odin) or TWRP
- KernelSU manager: https://drive.google.com/file/d/1q7Fybrb2KXa8uOnxJjkQYLByBYFKcFFI
- Prebuilt LKM sha256: `3fdc5c2d9e3e06ea0911d4452e9741d63f9883cb2dd4dbf731e9563b86fec4ae`
- Known caveat: load-time SELinux on One UI 8 — if the boot insmod is denied, send
  `/data/local/tmp/anomia-kernel.log` + `dmesg | grep kko` (see INSTALL.md §3)
- Not valid for firmware past HZH4 — rebuild per `docs/REBUILD.md`
