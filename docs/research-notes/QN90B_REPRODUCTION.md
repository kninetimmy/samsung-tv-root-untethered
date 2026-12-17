# QN90B root reproduction

> **Research note:** This file preserves implementation and reverse-engineering
> details. It is not an end-user setup guide and may contain dated,
> source-checkout-specific procedures. Start with the
> [quick start](../../QUICKSTART.md) for normal use.

## Additional firmware observations

On 2026-10-31, a `QN55QN90BAFXZA` running
`T-PTMAKUC-REL-202602250225` passed preflight as `compatible-untested`:
Tizen6/TV 6.5.0 (arm), Linux 5.4.77, ARMv7, with the expected FDET device and
PontusM memory layout. SDK metadata checks also confirmed the archive route's
effective capabilities, tar `--to-command` support, and an active .NET 3.1.3
runtime at `/usr/share/dotnet.tizen/netcoreapp`. Samsung's `dotnet` rejects
`--list-runtimes` on this firmware, so detection must resolve that active runtime
and check its runtime files.

These observations verify prerequisites only. Root acquisition, cleanup after
a root session, UEP changes, and untethered startup have not been tested on this
firmware. The tested root and UEP boundaries below refer to the older build.

## Target

- Samsung `QN55QN90BAFXZA`
- Tizen 6.5 build `T-PTMAKUC-REL-202310071804`
- Linux 5.4.77 armv7l
- SDK foothold `uid=901(sdk) gid=901(sdk)` with the Tizen System SMACK label

An exact build match is not required for the root attempt. Compatibility is
based on the `T-PTMAKUC` firmware family, Tizen 6.5, Linux 5.4 on ARMv7, the
PontusM `sdp_sparsemem` layout, and read/write access to
`/dev/sdp_pqe_fdet`. An untested compatible build receives one bounded attempt.
The payload discovers and validates its own task and credential objects, and a
missing object or failed structural check aborts the attempt.

## Chain

1. Using a Samsung `BN59-01199F` full-button IR remote, enter `12345` in App
   Settings, enable Developer Mode, and configure the development computer's
   IPv4 address.
2. Use `SVE-2025-50109` to execute a shell command as `sdk` through the package
   name passed to `0 appinstall tpk`.
3. Build `FdetProbe.dll` locally and upload it as data.
4. Ask Samsung's signed `/usr/bin/dotnet` to load the managed assembly.
5. Open world-writable `/dev/sdp_pqe_fdet` and use its unchecked `mmap2`
   page-frame offset as an arbitrary physical-memory mapping primitive.
6. Give the current thread a unique 15-byte `comm` tag and private credential
   object, scan validated RAM ranges, and locate the matching `task_struct`.
7. Validate PID, tag padding, adjacent `real_cred` and `cred` pointers, RAM
   bounds, credential reference count, and eight consecutive UID/GID values.
8. Replace only those eight identity words with zero. The current managed
   process immediately becomes UID/GID 0.
9. Launch the requested child command while the process is root.

The QN90B implementation modifies its own credential object. The managed
process exits after launching the bounded root command. Root does not persist
across reboot.

## Commands

From a source checkout, install the host dependencies and .NET 6 SDK described
in the [source instructions](../../README.md#run-from-source). These commands
use `uv`; standalone releases already contain the payloads.

```console
export TV_IP=192.0.2.50
export SDB=/absolute/path/to/tizen-studio/tools/sdb
uv sync --locked --all-groups
make qn90b-payload
uv run samsung-tv-root preflight qn90b "$TV_IP"
uv run samsung-tv-root qn90b root "$TV_IP" --command \
  'id; grep -E "^(Uid|Gid|CapEff):" /proc/self/status'
```

The scan is bounded to physical `0x20000000` through `0x69ffffff`, matching the
validated target's usable RAM. Every candidate receives structural validation
before a write.

## UEP

Samsung UEP remains a separate execution boundary after UID 0. The validated
kernel state word is physical `0x208c26c4`. The payload requires the surrounding
state to match and performs a compare-before-write transition from `1` to `0`:

```console
uv run samsung-tv-root qn90b uep "$TV_IP" status
uv run samsung-tv-root qn90b uep "$TV_IP" disable
```

The transition is volatile and is restored by rebooting the TV.
Unlike the root scan, this fixed UEP address is restricted to the exact tested
build.

### 2026 build verification

On 2026-11-08 the same gate was verified live on the exact
`QN55QN90BAFXZA` running `T-PTMAKUC-REL-202602250225` (2026 firmware,
Tizen 6.5, Linux 5.4.77, .NET 3.1.3) through the FDET physical-memory
primitive above, with a guarded, one-use packet: one CAS at a time, every
proposed write pinned against the observed neighbourhood, no retries and no
fallback addresses, and an immediate restore.

- The kernel state word validates at the same physical `0x208c26c4`. The
  running neighbourhood read `c07bd300 00000001 00000000 000004e2`, i.e.
  enforcing. Read faults at the older candidate `0x808c26c0` stalled under
  the build's own watchdog and must never be written.
- A compare-before-write clear from `1` to `0` succeeded after the full
  four-word fingerprint matched. `FdetProbe.dll`'s `write-words-if` prints
  the 24-word dump before and after the store, and the receipts showed
  exactly one word change. A hash-locked, deliberately unsigned
  [uep-probe](../../payloads/qn90b/uep-probe.c) (static, no libc; sha256
  `d1b87cbaf563e6a454fb85903727e497109ec219693e1ec0183cea817e5c266d`) then
  executed and exited 42. The separately approved denial control on the
  same day observed the same binary refused while enforcing: no success
  marker, exit 126, and the runtime's `Operation not permitted` message,
  with no errno identity (the wording was `Operation not permitted`, not
  e.g. `EACCES`) established by any test, so the cleared gate admits
  executables without revalidation rather than merely skipping a checksum.
- A second guarded CAS restored `1` and the follow-up read confirmed the
  enforcing fingerprint. Two single-word stores total, no reboot, and the
  protected-file hashes were unchanged before and after.

As above, the disable is volatile: the packaged default re-applies `1` at
every boot, so boot-time reapplication would have to be a separate
fingerprint-gated, fail-closed step and remains untested and unreleased.

This verification ran as a separately approved, one-use packet through a
self-built `FdetProbe.dll`; it does not add the 2026 build to the public
CLI's tested set. `qn90b uep status` and `qn90b uep disable` still require
`T-PTMAKUC-REL-202310071804` in their preflight and are rejected on the
2026 build before anything is staged. Reproducing this experiment
requires a new explicitly approved packet like the one recorded here, not
the public CLI commands.

## 1722 build kernel root and persistence (2026-12-16)

On 2026-12-16 the 1722 firmware build on the same model,
`QN55QN90BAFXZA` running `T-PTMAKUC-REL-202611061542` (Tizen 6.5.0,
Linux 5.4.77, .NET 3.1.3), was verified with kernel root from a
development-signed Tizen probe app and with a root service that
re-established itself after clean reboots. The verified root/persistence build
was `ProbeApp-068-signed.tpk` (manifest 0.2.66); the final cold-boot build
was `ProbeApp-072-signed.tpk` (manifest 0.2.70).

This is a separate research result from the 2026 archive-root/UEP work above.
The 1722 build did not have the archive-root/SDB package-name route available,
and this work adds no public CLI support. It is source-only and tied to fixed
kernel addresses on this exact build; do not infer results for other builds or
firmware versions. The sanitized standalone chain is in
[RootExploitRop.cs](../../payloads/qn90b/qn90b-1722/RootExploitRop.cs), with
build and run recipes in the
[payload README](../../payloads/qn90b/qn90b-1722/README.md).

### Verified root result

The development-signed probe app reached `uid=0` and `euid=0` with
`CapPrm`/`CapEff` `0000003fffffffff`. It opened `/etc/shadow`
(`OPEN_OK`; contents are not recorded here), recorded all seven ROP markers
`0xcafe0001`..`0xcafe0007`, and the trigger `ioctl` returned `rc=0`,
`err=0`.

### Methodology

The chain uses the `/dev/lwipc` stack/ROP pivot with `msg_msg`/`kmalloc-64`
heap grooming: a 1000-message flush queue, a 320-message mod-32 timing
calibration, and `msg2` plus 10 dummy messages in the FIFO receive. The ROP
payload has seven checkpoints/delays and performs a real `pt_regs` restore.

The credential patch is allocation-free and in-place. It calls
`get_task_cred` (`0xc004e8c0`) and `mmiocpy` (`0xc06a9440`), writing
eight identity fields (uid/gid/euid/egid/suid/sgid/fsuid/fsgid = 0) and the
capability permitted/effective/bset words (`0xffffffff`/`0x3f`) into
`cred+0x04..0x4f`. It does not use `prepare_kernel_cred` or
`commit_creds`.

Earlier real `prepare_kernel_cred`/`commit_creds` attempts stalled or
hung. Those earlier hangs were correlated with the watcher's `msync`/`fsync`
path, which could block while CPU0 interrupts were disabled. Removing sync
from the watcher and sending telemetry first let the chain return cleanly
(0.2.63 root proof). The exact cause beyond this observed watcher-sync
correlation was not established.

The working persistence setup was built in stages: 0.2.63 proved the returning
kernel root chain, 0.2.64 added the token-gated root service and boot guard,
and 0.2.66 added the vconf persistence keys; manifest 0.2.66 is the verified
persistence build.

### Persistence trial, result and rollback

Manifest `on-boot="true"` was not honored for this developer-signed
ui-app: the package database stored `app_onboot=false` and
`component_type=uiapp`. A ghservice-style profile experiment
(`tv/dotnet-inhouse`) also failed and could not launch.

The working persistence uses the vconf fallback through the root service. In
the trial, the root service saved the pre-change vconf keys to a baseline in
app data and set:

- `db/appfw/is_root_cold_boot=1` as an int32 value
- `db/appfw/home_appid=org.tvroot1722.probe3` as a string value; this
  replaced the original `com.samsung.tv.csfs`

After clean reboots the app auto-started as the cold-boot root app and
re-established the root service without a host launch. The result recorded a
new `boot_id`, `state=success`, and `uid=0` with full capabilities.

### Cold-boot auto-root reliability

The first cold boots after the old `com.samsung.tv.ghservice` boot manager was
disabled exposed a startup race: the bootstrap thread started at the top of
`OnCreate()` and called the heap-groom/ROP chain after only a 2 s sleep. Two
attempts hung after `calling RootExploitRopCmd telemetry=false` and the TV
watchdog rebooted; port 45734 `boottrigger` recovered root on both boots. A
diagnostic build that logged chain stages showed the timing calibration could
return `got=False` while `OnCreate()`/UI setup and early boot activity were
still active; the same chain succeeded when triggered after setup completed.

Builds 0.2.68-0.2.70 fix the sequencing. The bootstrap thread starts only
after `OnCreate()` finishes its server and UI setup, automatic attempts wait
until `/proc/uptime` is at least 25 s (plus 1 s), and a non-root return is
retried up to three times within the boot before the boot guard records
`halted`. Build 0.2.70 also adds root-service `delpath` (restricted to
`/home/owner/share/tmp/sdk_tools/`) and `sync` commands; because the direct
`reboot` command does not sync filesystem metadata, callers must issue
`sync` before reboot when writes or deletions must persist.

Cold-boot verification: eight consecutive clean software reboots
auto-started the app and re-established root without a host launch (four on
0.2.68, three on 0.2.69, and the final one on 0.2.70). Each produced a new
`boot_id`, `bootstatus state=success`, `ROOTPONG uid=0 euid=0
caps=0000003fffffffff`, `shadow=OPEN_OK`, and the token-gated root service
on port 45736 became ready about 29-30 s after the reboot command. The 0.2.70
boot also confirmed that the deleted `samtv_push_test*.txt`,
`samtv_testdir`, `profctl_probe.log` and `samtv_stage_test.sh` diagnostic
files stayed absent after `sync` and reboot.

The tradeoff is that `home_appid` originally pointed at
`com.samsung.tv.csfs`, so this replaces the TV's root/home app with ProbeApp.
Rollback is the root service's `vconfrestore` from the saved baseline, or
restoring the original vconf keys and uninstalling the app. No rootfs, systemd
or bootloader edits were made.

### Bootstrap safety and limits

Before starting the chain, a firmware guard checks that `/proc/version`
contains `5.4.77`. A persisted boot guard tracks `boot_id`, `pending`,
`success` and `halted` so a failed or hung attempt cannot cause a boot loop:
if a previous boot stayed `pending`, the next boot halts instead, with
recovery through port `45734` (`bootreset`/`boottrigger`). Automatic
re-arming after a halted boot is deliberately not enabled; the control port
is the recovery path, as verified on the two earlier hung boots. The
token-gated root service on port `45736` runs on the same root thread and
exposes `ping`, `status`, `rootproof`, `sysread`, `writefile`, `chmod`,
`delpath`, `sync`, `vconflist`, `vconfbaseline`, `vconfset`,
`vconfrestore` and `reboot`. Its token is supplied out of band and is not
recorded in this repository.

Limits: the result is for the exact model/build above. The fixed kernel
addresses and heap-grooming behavior are build-specific, the source-only
payload is not public CLI support and is not an archive-root/SDB route, and
persistence replaces the TV home app as described above. Repeated software
reboots are verified (eight consecutive clean boots), but hardware power
cycles, standby/wake, remote/HDMI input switching, daily TV UI behavior with
ProbeApp replacing the home app, and behavior after a halted boot beyond the
documented host recovery control path remain unverified.

### Novelty and public prior art

A public source search on 2026-12-16 found no earlier report or code for a
QN90B on firmware `T-PTMAKUC-REL-202611061542` (1722) reaching root through
`/dev/lwipc`, or for this heap-groom/ROP plus in-place
`get_task_cred`/`mmiocpy` credential patch on a Samsung TV. The public QN90B
material found instead covers older firmware through the SDB package-name
foothold and the world-writable `/dev/sdp_pqe_fdet` mmap physical-memory
route (chris-ritsen/samsung-tv-root). Vetro's firmware-update page and its
linked issue report a QN90B on 1722.1 as root unavailable with existing tools.
The [QNX1D Tizen 9 toolkit](QNX1D_TIZEN9_TOOLKIT_REVIEW.md) roots a different
2024 set through Chromium 120 plus the V4L2 `/dev/video*` physmap, not
`/dev/lwipc`.

So, as far as public sources show, this appears to be the first public root of
this exact build and the first public `/dev/lwipc` root route on a Samsung TV.
That is a statement about public disclosure searched on that date, not proof
that private or unpublished work does not exist. The primitives themselves are
not new: `msg_msg`/`kmalloc-64` heap grooming, kernel ROP and in-place cred
patching are standard public Linux kernel exploitation techniques; the
build-specific chain and the `lwipc` route are the new part here.

Sources checked:

- [chris-ritsen/samsung-tv-root QN90B reproduction](https://github.com/chris-ritsen/samsung-tv-root/blob/master/docs/research-notes/QN90B_REPRODUCTION.md)
- [Vetro: Will a Samsung TV firmware update remove root?](https://andrearicci93.github.io/vetro/updates/firmware-update-remove-root)
- [commit-regrets/samsung_tizen_tv_root](https://github.com/commit-regrets/samsung_tizen_tv_root)
- GitHub code search for `lwipc`, `Qn90b1722Rop`, `org.tvroot1722`,
  `is_root_cold_boot` and `mmiocpy get_task_cred`
