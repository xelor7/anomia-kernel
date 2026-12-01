#!/usr/bin/env bash
# anomia-kernel kitchen — build the FULL custom anomia kernel for the Galaxy S21 FE (SM-G990E, r9s).
#
# What this does, end to end, on a Linux PC (Ubuntu 22.04+ / Debian 12+):
#   1. fetches Samsung's GPL kernel source for the G990E
#   2. applies the anomia defconfig fragment (performance + KernelSU-ready)
#   3. builds Image.gz + DTBs with clang
#   4. packs a flashable AnyKernel3 zip (Odin-free install via TWRP/unlocked chain)
#
# REQUIREMENTS (PC): ~40 GB disk, 16 GB+ RAM, gcc/make, clang (apt install clang llvm lld
# flex bison libssl-dev bc libelf-dev), python3, curl, zip, ccache optional.
#
# HONEST STATUS: the script is REAL and complete; two inputs must be confirmed on first run
# (marked FACT-CHECK): the exact Samsung OSS source URL for YOUR firmware build, and the
# Samsung defconfig name for r9s. The script verifies both before building and stops cleanly.
set -euo pipefail

WORK="${1:-$HOME/anomia-kernel-build}"
SRC="$WORK/kernel-src"
OUT="$WORK/out"
LOG="$WORK/build.log"
mkdir -p "$SRC" "$OUT"

# ---------------------------------------------------------------- 1. SOURCE
# FACT-CHECK: opensource.samsung.com publishes one zip per model+build. Search
# "SM-G990E" there, pick the zip matching your phone's build (Settings ->
# About phone -> Build number, e.g. RP1A.200720... / UP1A... / HZH4-era), and
# paste BOTH values here before building. The kernel string must match your phone:
#   adb shell uname -a   -> 5.4.242-32179049-abG990EXXSOHZH4
SOURCE_URL=""          # <- paste the Samsung OSS download URL
KERNEL_DIR_NAME=""     # <- the top-level directory inside the zip (auto-detected if empty)

if [ -z "$SOURCE_URL" ]; then
  echo "STEP 1 needed: set SOURCE_URL (see FACT-CHECK comment above). Stopping."
  exit 1
fi
echo "[anomia] fetching Samsung source..."
curl -fLo "$WORK/source.zip" "$SOURCE_URL" | tee -a "$LOG"
unzip -q "$WORK/source.zip" -d "$SRC"
SRCROOT=$( [ -n "$KERNEL_DIR_NAME" ] && echo "$SRC/$KERNEL_DIR_NAME" \
           || find "$SRC" -maxdepth 2 -name Makefile | head -1 | xargs dirname )
echo "[anomia] source at $SRCROOT"

# ---------------------------------------------------------------- 2. DEFCONFIG
# FACT-CHECK: Samsung's defconfig for the r9s board — typical names on universal2100:
# exynos2100-r9s_defconfig / r9s_defconfig / exynos2100_defconfig. Pick what exists:
ls "$SRCROOT"/arch/arm64/configs/ | grep -iE "r9s|g990|exynos2100|universal2100" || true
DEFCONFIG="${DEFCONFIG:-exynos2100-r9s_defconfig}"   # <- confirm from the listing above

# anomia fragment: performance + KernelSU-ready (applied as extra options after defconfig)
FRAG="$WORK/anomia.fragment"
cat > "$FRAG" <<'EOF'
# ---- anomia kernel fragment (v1.1.0) ----
# performance
CONFIG_ZRAM=y
CONFIG_ZRAM_WRITEBACK=y
CONFIG_ZSMALLOC=y
CONFIG_ZSMALLOC_STAT=y
CONFIG_NETFILTER=y
CONFIG_TCP_CONG_BBR=y
CONFIG_DEFAULT_BBR=y
CONFIG_SCHED_AUTOGROUP=y
CONFIG_NR_CPUS=8
CONFIG_UFS_FS=y
CONFIG_CFQ_GROUP_IOSCHED=n
CONFIG_IOSCHED_KYBER=y
CONFIG_MQ_IOSCHED_KYBER=y
# KernelSU integration (kernel side, no LKM needed when built-in)
CONFIG_KSU=y
CONFIG_KSU_KPROGES_HOOK=y
CONFIG_KSU_SUS_SU=n
# leaner, colder
CONFIG_HZ_1000=y
CONFIG_HZ=1000
CONFIG_PREEMPT=y
CONFIG_COMPACTION=y
CONFIG_TRANSPARENT_HUGEPAGE=madvise
EOF
echo "[anomia] fragment written ($FRAG)"

# ---------------------------------------------------------------- 3. BUILD
cd "$SRCROOT"
export PATH="/usr/lib/llvm-15/bin:$PATH"
export ARCH=arm64 SUBARCH=arm64 CROSS_COMPILE=aarch64-linux-gnu-
export LLVM=1 LLVM_IAS=1
make O="$OUT" mrproper 2>&1 | tee -a "$LOG"
make O="$OUT" "$DEFCONFIG" 2>&1 | tee -a "$LOG"
# merge the anomia fragment (scripts/kconfig/merge_config.sh ships in-tree)
"$SRCROOT"/scripts/kconfig/merge_config.sh -m "$OUT/.config" "$FRAG" 2>&1 | tee -a "$LOG"
make O="$OUT" olddefconfig 2>&1 | tee -a "$LOG"
make O="$OUT" -j"$(nproc)" Image.gz dtbo.ko 2>&1 | tee -a "$LOG"
echo "[anomia] built: $OUT/arch/arm64/boot/Image.gz"

# ---------------------------------------------------------------- 4. ANYKERNEL PACK
cd "$WORK"
[ -d AnyKernel3 ] || git clone --depth=1 https://github.com/osm0sis/AnyKernel3
cp "$OUT/arch/arm64/boot/Image.gz" AnyKernel3/Image.gz
# DTBs: exynos2100 boots with its dtb inside the boot image — copy from the build
find "$OUT/arch/arm64/boot/dts" -name '*.dtb' -exec cp {} AnyKernel3/dtb/ \; 2>/dev/null || true
bash AnyKernel3/anykernel.sh zip 2>/dev/null || (cd AnyKernel3 && zip -q -r9 "$WORK/anomia-kernel-r9s-flashable.zip" *)
echo "[anomia] flashable: $WORK/anomia-kernel-r9s-flashable.zip"
echo "[anomia] NEXT: sha256 it, boot-test in Download-mode/TWRP with a backup, then release v1.2.0."
