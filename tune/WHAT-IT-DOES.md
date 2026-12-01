# Anomia Tune — what it touches, and why

_Target: SM-G990E (r9s), Exynos 2100, kernel 5.4.242 (HZH4). Applied via Magisk `service.sh`
(late_start), so One UI finishes its own boot first and nothing races init._

| Block | Setting | Effect |
|---|---|---|
| zram | 50% of RAM disksize + swapon | compressed-RAM headroom; apps stay resident longer |
| VM | swappiness 160 (Android norm), cache pressure 40, dirty ratios 20/50 | keeps page cache fat, flushes smooth, fewer janks |
| IO | readahead 512 KiB, kyber or mq-deadline, nr_requests 512 | tuned for UFS 3.1 queue depths |
| CPU sched | migration_cost 3 ms, autogroup on | faster task wakeup on the X1+A78+A55 layout |
| TCP | **BBR** if the kernel offers it (5.4 does), fastopen, 16 MB buffers | snappier Wi-Fi/LTE throughput |
| Safety | every write is existence-checked and logged | if One UI 8 renames a node, it is skipped, not forced |

Log: `/data/local/tmp/anomia-tune.log` — send it with any bug report.

**Honesty box:** this module tunes the STOCK kernel. It does not replace a custom kernel build —
that is `kitchen/` (build on a PC with Samsung's GPL source). The tune layer is the part that
works TODAY on the locked-after-unlock firmware with Magisk.
