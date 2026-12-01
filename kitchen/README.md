# The anomia kernel kitchen — build the FULL custom kernel for the S21 FE

This directory builds a complete custom kernel (`anomia-kernel-r9s-flashable.zip`) for the
SM-G990E: Samsung's GPL source + the anomia defconfig fragment (zram/BBR/kyber/1000 Hz/preempt
+ KernelSU built-in) + AnyKernel3 packaging.

## Run order (Linux PC)

```sh
sudo apt install clang llvm lld flex bison libssl-dev bc libelf-dev build-essential curl zip git
bash kitchen/build-kernel.sh ~/anomia-kernel-build
```

The script **stops cleanly** at step 1 until you paste two facts it refuses to guess:

1. `SOURCE_URL` — the Samsung opensource zip for YOUR G990E firmware build
   (opensource.samsung.com → search "SM-G990E" → match the build number your phone shows)
2. `DEFCONFIG` — confirmed from the printed list of the tree's real configs
   (`exynos2100-r9s_defconfig` is the expected name; the listing proves it)

## What the fragment changes (kitchen/anomia.fragment)

| Area | Change | Why |
|---|---|---|
| zram | on + writeback | memory headroom on 6/8 GB |
| TCP | **BBR default** | throughput + latency on Wi-Fi/LTE |
| IO | kyber, deeper nr_requests | UFS 3.1 likes depth |
| CPU | 1000 Hz, full preempt | input latency |
| Root | `CONFIG_KSU=y` (KernelSU built-in, kprobe hook) | no LKM load step needed after this kernel |
| Boot | Image.gz + DTBs → AnyKernel3 zip | flashable on the unlocked chain |

## After the build (the rule)

1. `sha256sum` the zip; back up **Boot/System/EFS** in TWRP first
2. Flash the AnyKernel zip in TWRP → boot test → if it bootloops: hold Power+VolDown, reflash
   stock `boot.img` from your backup
3. Only then: release it as `v1.2.0-r9s` on this repo (workflow handles packaging)

## Honesty box

- The kitchen is a complete, real build path — it has **not produced a tested boot image yet**
  (needs the Samsung source zip + a PC run; that is step 1 on purpose, not a fake default).
- The `tune/` module is what makes the phone faster TODAY without any of this.
- Flashing a custom kernel needs the **unlocked bootloader**; on the locked-after-unlock One UI 8
  firmware, verify the OEM-unlock toggle exists before planning any of this.
