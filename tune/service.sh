#!/system/bin/sh
# Anomia Tune — performance layer for SM-G990E (r9s, Exynos 2100, kernel 5.4.x)
# Runs at boot (service.sh, late_start). Every write is guarded: if the sysfs node
# does not exist on the running firmware, it is SKIPPED and logged — never forced.
LOG=/data/local/tmp/anomia-tune.log

log() { echo "[$(date '+%m-%d %H:%M:%S')] $*" >> "$LOG"; }
setv() { # setv <value> <node...>
  v="$1"; shift
  for n in "$@"; do
    if [ -w "$n" ]; then echo "$v" > "$n" && log "set $n = $v"; else log "skip $n (missing/ro)"; fi
  done
}

log "===== anomia-tune v1.1.0 boot ====="

# ---- 1. zram: give compressed RAM headroom (r9s: 6/8 GB LPDDR5) ----
if [ -e /sys/block/zram0 ]; then
  TOTAL_KB=$(cat /sys/devices/system/memory/block_size_bytes 2>/dev/null; true)
  RAM_KB=$(awk '/MemTotal/{print $2}' /proc/meminfo 2>/dev/null)
  if [ -n "$RAM_KB" ]; then
    ZS=$(( RAM_KB * 50 / 100 ))
    # r9s One UI ships zram unconditionally; resize only if currently 0
    CUR=$(cat /sys/block/zram0/disksize 2>/dev/null)
    if [ "$CUR" = "0" ] || [ -z "$CUR" ]; then
      setv "$ZS" /sys/block/zram0/disksize && log "zram sized ${ZS}KB (50% RAM)"
      mkswap /dev/block/zram0 >/dev/null 2>&1 && swapon /dev/block/zram0 >/dev/null 2>&1 && log "zram swapon OK"
    else
      log "zram already active (disksize=$CUR), left as-is"
    fi
  fi
else
  log "skip zram (no /sys/block/zram0)"
fi

# ---- 2. VM: lean memory pressure for a phone that wants snap ----
setv 160 /proc/sys/vm/swappiness
setv 40  /proc/sys/vm/vfs_cache_pressure
setv 200 /proc/sys/vm/dirty_expire_centisecs
setv 500 /proc/sys/vm/dirty_writeback_centisecs
setv 20  /proc/sys/vm/dirty_background_ratio
setv 50  /proc/sys/vm/dirty_ratio
setv 1   /proc/sys/vm/overcommit_memory
setv 0   /proc/sys/vm/oom_kill_allocating_task

# ---- 3. IO: readahead on the UFS block device + scheduler pick ----
for b in /sys/block/sda /sys/block/sde /sys/block/mmcblk0; do
  [ -e "$b" ] || continue
  setv 512 "$b/queue/read_ahead_kb"
  if [ -e "$b/queue/scheduler" ]; then
    for want in kyber mq-deadline; do
      if grep -q "$want" "$b/queue/scheduler" 2>/dev/null; then
        setv "$want" "$b/queue/scheduler"; break
      fi
    done
  fi
  # UFS likes deeper nr_requests
  setv 512 "$b/queue/nr_requests"
done

# ---- 4. CPU scheduler: faster wakeups on the X1/A78 cluster era ----
setv 3000000  /proc/sys/kernel/sched_migration_cost_ns
setv 800000   /proc/sys/kernel/sched_latency_ns 2>/dev/null || log "skip sched_latency_ns"
setv 1        /proc/sys/kernel/sched_autogroup_enabled
setv 1000000  /proc/sys/kernel/sched_rt_runtime_us 2>/dev/null || true

# ---- 5. Network: BBR where available, saner buffers ----
if grep -q bbr /proc/sys/net/ipv4/tcp_available_congestion_control 2>/dev/null; then
  setv bbr /proc/sys/net/ipv4/tcp_congestion_control && log "TCP BBR enabled"
fi
setv cubic /proc/sys/net/ipv4/tcp_congestion_control 2>/dev/null || true
setv 1     /proc/sys/net/ipv4/tcp_fastopen
setv 16777216 /proc/sys/net/core/rmem_max
setv 16777216 /proc/sys/net/core/wmem_max
setv 262144   /proc/sys/net/core/netdev_budget

# ---- 6. Misc: keep the ROM honest ----
setv 1 /proc/sys/fs/protect_regular
setv 1 /proc/sys/fs/protect_fifos

log "===== anomia-tune done ====="
exit 0
