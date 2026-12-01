# KERNEL-CRAFT.md — whence the techniques came, and what was changed

A kernel is not made powerful by piling every flag ever shipped. It is made powerful by taking
the proven work of others, understanding why it worked where it was born, and reshaping it for
the machine at hand. Below: what was taken, whence, how it was changed, and what was refused.

## Taken, and reshaped

| Technique | Whence | How anomia adapts it |
|---|---|---|
| **BBR** congestion control | Google, mainlined in Linux 4.9; the one TCP algorithm built for lossy mobile paths | Set as default (`CONFIG_DEFAULT_BBR`) with `CONFIG_NET_SCH_FQ` for its pacing; buffer sizes raised to match. Not copied as a slogan: `tune/service.sh` enables it only if the running kernel offers it |
| **kyber** I/O scheduler | Facebook's multiqueue scheduler, mainlined 4.12, built for fast NVMe-class devices — which is what UFS 3.1 is | Preferred scheduler on the UFS block device, with `mq-deadline` as the tested fallback and readahead raised to 512 KiB |
| **Writeback throttling (wbt)** | Block-core mainline craft; keeps dirty-page flushing from stalling reads | Left enabled by the kernel core; the tune layer sets dirty ratios (20/50) and shorter expiry so wbt sees steady work instead of bursts |
| **zram with LZ4** | Android's mainline compressed-RAM work | 50% of RAM, sized at boot only when empty, so Samsung's own zram never fights ours; swap-on guarded |
| **HZ_1000 + full preempt** | The low-latency discipline of the mainline and of every serious device kernel | In the kitchen fragment (`CONFIG_HZ_1000`, `CONFIG_PREEMPT`) — a build-time change, honest about its cost: a little more CPU overhead for faster wakeups |
| **schedutil** | ARM/Google mainlined governor, 4.7 | Optional in the fragment, guarded: Exynos 2100 carries Samsung's own DVFS/HM machinery above cpufreq, so the fragment does not presume to defeat it unmeasured |
| **IO_URING** | Mainline 5.4 and later; async I/O without syscall storms | Enabled (`CONFIG_IO_URING=y`) — cheap to carry, useful to userland |
| **KernelSU, wrought in** | The KernelSU project | In the kitchen fragment as `CONFIG_KSU=y` — root becomes part of the kernel itself, no module load left to fail |

## Refused, and why (this is half the craft)

| Technique | Whence | Why refused for this phone |
|---|---|---|
| **WireGuard in-kernel** | mainlined in 5.6 | This phone runs 5.4; carrying the out-of-tree backport adds attack surface for a VPN feature — left as a documented option, not a default |
| **MGLRU** | mainlined 5.15 | Does not exist in 5.4. Backporting a memory manager into a Samsung BSP is how phones bootloop. Refused. |
| **KCal / KLAPSE** | kdrag0n's display colour engine | Written for Qualcomm's MDSS display path. The S21 FE is Exynos with Samsung's DPU. Incompatible. Refused. |
| **clang thin-LTO** | mainline build craft | On a 5.4 Samsung BSP: hours of build, obscure boot failures, little gain on big cores. Excluded by default. |
| **Undervolting** | Exynos scene lore | Samsung's DMIP voltage tables have no public interface on this chip. Nothing public to tune. Refused rather than faked. |
| **"Gaming" boost hacks** | assorted kernels | Fixed-frequency input boosts fight the DVFS governor and burn battery for benchmark theatre. The tune layer tunes wakeups and I/O, not vanity clocks. |

## The rule

Every line in the fragment and the tune layer either (a) is measured on this phone, (b) is
guarded so it applies only where the node exists, or (c) is written down here as deliberately
excluded. A flag without a reason is not craft; it is clutter with ambitions.
