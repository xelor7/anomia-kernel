# Changelog — anomia-kernel

## v1.1.0-HZH4 (2026-12-01)
- NEW: `tune/` — anomia-tune Magisk module (zram, VM, IO, scheduler, BBR; guarded + logged)
- NEW: `kitchen/` — full custom kernel build path for r9s (defconfig fragment, KSU built-in,
  AnyKernel3 packaging, clean-stop on unconfirmed inputs)
- docs: WHAT-IT-DOES.md, kitchen/README.md; keep kko-HZH4.ko + install flows (v1.0.0)

## v1.0.0-HZH4 (2026-12-01)
- First release: kko-HZH4.ko (507,152 B) for kernel 5.4.242-32179049-abG990EXXSOHZH4

## v1.0.1-HZK2 (2026-12-01)
- `prebuilt/kko-HZK2.ko` — the same module reforged for the November firmware:
  vermagic `5.4.242-32179049-abG990EXXSPHZK2` (equal-length in-place swap, offset 0x59bf5;
  kernel base unchanged 5.4.242-32179049). sha256 227ad594884b4306d6e0ed36317b9f3e60145c860e0f31be34b8c2c3e1e5c1dc
- Caveat, honestly: modversions symbol CRCs are unchanged only if the November patch did not
  alter exported kernel symbols. The test is one insmod on any root vector; a CRC complaint
  means a true source rebuild (Samsung OSS for the new build) is next.
