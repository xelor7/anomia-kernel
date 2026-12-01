# POLICY-MAP — the phone's own law-book, read and measured

Source: the compiled SELinux policy pulled from the phone itself (SM-G990E, Android 16,
One UI 8, SPL 2026-11-05), parsed with setools. No guesses; every row below was measured
either in the policy text or by a live run.

Policy: policydb v30, MLS enabled, 3,624 types, 75,844 allow rules.

## The roads, and what the law says

| Road | Verdict | Evidence |
|---|---|---|
| init loads a kernel module (`finit_module`) | **CLOSED** | `module_load` holders are scoped to read-only partition types only (hal_wifi_default, macloader, mfgloader, modprobe, ueventd, vendor_modprobe, vold). Live confirmation: r18 run, marker dfI1=1 (denied). |
| init changes its own label (`setcon`, dyntransition) | **CLOSED** | init holds no dyntransition. The only dyntransition rules in the whole policy: adbd to adbd_tradeinmode, app_zygote to isolated_app, runas to app domains. |
| init executes a foreign program (`execute_no_trans`) | **CLOSED** | No execute_no_trans on system_file; no read on app_data_file. Any exec-shaped payload is dead on arrival. |
| A normal app talks to init's sockets | **CLOSED** | untrusted_app holds no connectto to init unix_stream_socket. |
| init creates a socket node directly in /dev (`/dev/.sud`) | **CLOSED** | `init device:sock_file create` is absent from the policy; `bind()` on /dev/.sud fails (r22 run, marker dfE1, daemon alive to its last step). |
| init creates a socket node in /dev/socket | **OPEN, but the node is unreachable** | `allow init socket_device:sock_file { create setattr unlink }` (r23 proved it: bind succeeded, dfW3 fired). But sock_file write for adb is scoped to named socket types only (property_socket, logdr_socket, ...); a freshly created node (devtmpfs-default label) is covered by nothing, and init holds no relabelto on socket_device. Measured: client connect() = EACCES. |
| an abstract-namespace socket (@anomia.sud) | **OPEN — the r24 door** | No filesystem node exists, so no sock_file checks apply. The law then checks only `connectto` against the peer's label (init): `allow { shell adbd adbd_common } init:unix_stream_socket connectto` — granted verbatim. |
| adb (shell / adbd / adbd_common) talks to init's sockets | **OPEN** | `allow { adbd adbd_common shell } init:unix_stream_socket connectto`. Checked at the client label, so the session is full-duplex. This is the door r19 walks through. |
| vold writes its vendor module type | **CLOSED** | vendor_incremental_module is a dead type: no create or write rules anywhere in the policy. |
| Anybody relabels into a loadable type | **CLOSED** | No subject holds relabelto on vendor_file or system_file. |

## The r19 decision

Since the module road is closed by law and the law itself grants adb the right to knock on
init's door, the payload running inside init now spawns a small daemon (`raw_clone`,
CLONE_PARENT) that listens on `/dev/.sud` and serves root commands to adb only.
The daemon is pure syscall: it executes no external program, because the law gives init no
exec path worth risking.

Consequences, stated plainly:
- Clients must come from adb. No app can reach the daemon; the manager screen stays empty by design.
- The daemon lives inside init's world, so it dies at reboot: one run per boot, same as the mutex.
- The opset at v1 is mark (`M<name>` creates `/dev/<name>`) and identity (`I`).
