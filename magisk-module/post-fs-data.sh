#!/system/bin/sh
# anomia-kernel: load the KernelSU LKM for the G990E HZH4 kernel at boot.
MODDIR=${0%/*}
LOG=/data/local/tmp/anomia-kernel.log
{
  echo "[$(date)] anomia-kernel post-fs-data"
  if [ ! -f "$MODDIR/kko-HZH4.ko" ]; then echo "module file missing"; fi
  insmod "$MODDIR/kko-HZH4.ko" nokprobe=1 allow_shell=1 nopolicy=1 dpolicy_inject=1 \
    && echo "insmod OK" || echo "insmod FAILED rc=$? (see dmesg | grep kko)"
  grep kko /proc/modules || echo "not present in /proc/modules"
} >> "$LOG" 2>&1
exit 0
