# anomia-kernel v1.1.0-HZH4 — tuned release

**Two deliverables, both real:**

| File | What | Works |
|---|---|---|
| `anomia-tune-v1.1.0.zip` | Magisk tuning layer: zram 50%, VM/IO tuned for UFS, 1000 Hz-class scheduler hints, **TCP BBR**, guarded writes, full boot log | **TODAY** on the G990E with Magisk root |
| `kitchen/` (in-repo) | full custom-kernel build path: Samsung GPL source + anomia defconfig fragment (zram/BBR/kyber/1000 Hz/preempt + KernelSU built-in) + AnyKernel3 r9s packaging | on a Linux PC, for the unlocked chain |

## Tune details
- Every write is existence-checked: One UI 8 nodes that moved are skipped, never forced
- Log: `/data/local/tmp/anomia-tune.log`
- zram resizes only when currently 0 (never fights One UI's own zram)
- `WHAT-IT-DOES.md` has the full table + rationale

## Kitchen details
- `kitchen/build-kernel.sh` stops cleanly until the two Samsung-source facts are pasted
  (source URL for your build + confirmed defconfig) — no fake defaults, by design
- fragment: `CONFIG_ZRAM`, `CONFIG_TCP_CONG_BBR`, `CONFIG_MQ_IOSCHED_KYBER`, `CONFIG_HZ_1000`,
  `CONFIG_PREEMPT`, `CONFIG_KSU=y` (KernelSU built into the kernel — no LKM load needed after)
- outputs `anomia-kernel-r9s-flashable.zip` (AnyKernel3, device-guarded for SM-G990E/r9s)

## Changelog
- v1.1.0: anomia-tune module + kernel kitchen + docs
- v1.0.0: kko-HZH4.ko LKM + Magisk module (unchanged, still included)
