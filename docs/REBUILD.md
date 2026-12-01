# Rebuilding kko-HZH4.ko for a new firmware

The module is vermagic-locked to `5.4.242-32179049-abG990EXXSOHZH4`. Any Samsung update that
changes the kernel string rejects the old module (`insmod: version magic mismatch`). Rebuild:

1. Identify the new vermagic:
   ```sh
   adb shell uname -a
   ```
2. Get kernel headers/source matching `5.4.242-<new>-abG990E...` (Samsung posts GPL kernel
   sources on opensource.samsung.com per model — search "SM-G990E").
3. Clone KernelSU at the release this module was built from, apply the G990E board config
   (syscalls: `finit_module`, KPM hooks disabled, `nokprobe/allow_shell/nopolicy` defaults),
   build with the Samsung arm64 toolchain (clang + aarch64-linux-android- / GNU ld, matching
   `CONFIG_MODVERSIONS` and `CONFIG_MODULE_COMPRESS` off).
4. Verify before shipping:
   ```sh
   modinfo kko.ko | grep vermagic        # must equal the phone string exactly
   file kko.ko                           # ELF 64-bit LSB relocatable, ARM aarch64
   sha256sum kko.ko                      # update README table + prebuilt/
   ```
5. Bump `magisk-module/module.prop` versionCode, tag `v1.1.0-<newver>`, push — the release
   workflow packages the zip automatically.

## Provenance of the current blob

`prebuilt/kko-HZH4.ko` was produced from the patched KernelSU module source for the HZH4
kernel during the anomia root program (2026-11). Kernel-side behavior: registers as a character
device policy shim + provides `su` to the KernelSU manager via the KernelSU ABI
(`allow_shell=1`, kprobe hooks disabled by build — the `nokprobe=1` load flag matches).
