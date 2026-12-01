# anomia-kernel

*A kernel wrought for the Galaxy S21 FE — SM-G990E, Exynos 2100 — for them that would have the machine serve them, and not the reverse.*

Samsung ships the S21 FE with a kernel tuned for the market, not for the hand. This repository
holds three works that change that: a tuning layer that may be had today, a root module wrought
for the exact firmware string of this phone, and a kitchen in which the full custom kernel is
built from Samsung's own published source.

| | |
|---|---|
| Device | Galaxy S21 FE, SM-G990E, house-name `r9s` |
| Firmware | Android 16, One UI 8, build `HZH4` |
| Kernel | `5.4.242-32179049-abG990EXXSOHZH4` (vermagic-matched) |
| SoC | Exynos 2100 (s5e9840) — one Cortex-X1, three A78, four A55 |

## What this repository holds

| Path | The work | When it serves |
|---|---|---|
| `tune/` | **anomia-tune** — zram, memory, storage, scheduler and network tuning for the stock kernel; every write guarded and logged | today, with Magisk root |
| `prebuilt/` + `magisk-module/` | **kko-HZH4.ko** — KernelSU kernel module for this exact kernel string; root without a custom kernel | today, with Magisk root |
| `kitchen/` | the full custom kernel: Samsung GPL source, the anomia defconfig fragment, AnyKernel3 packaging | on a Linux PC, for the unlocked chain |

## The state of the work, honestly told

- The tune module builds, installs, and writes only nodes it finds present. Nothing is forced.
- The root module is an ELF of the correct architecture with vermagic matching the HZH4 kernel.
  Load-time SELinux on One UI 8 may still refuse it from some contexts; the module logs every
  attempt so a failure can be read rather than guessed at.
- The kitchen is a complete build path that refuses to run until two facts of the phone's own
  firmware are pasted in. This is by design: a kernel built on guessed facts is a bricked phone
  waiting for its hour.

## Whence the craft came

`KERNEL-CRAFT.md` keeps the survey: which techniques were taken from the proven kernels of the
scene (BBR from Google, kyber from Facebook, the low-latency discipline of the mainline, the
zram work of Android), how each was changed rather than copied, and which were excluded on
purpose, with the reason written down. Nothing was included because it sounded powerful.

## Requirements, plainly

A custom kernel and the tune layer both want Magisk root, and root wants an unlocked
bootloader. If Settings and Developer options offer no **OEM unlocking** on this firmware, no
unlock exists and none of this can be installed; that is Samsung's law, not ours. See
`INSTALL.md` for the whole order of work.

## Downloads

Prepared artifacts ride with the [releases](../../releases): the tune module and the root
module as installable zips, checksummed. The kitchen builds the flashable kernel on your own
machine; like the projects this work descends from, no ready-made kernel image is distributed.

## Licence

GPL-2.0-only for kernel-side work, consistent with KernelSU and the Linux kernel. See `LICENSE`.
