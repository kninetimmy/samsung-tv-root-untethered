# External QNX1D / Tizen 9 root toolkit review

> **External research:** This is a newly written summary of another owner's
> public repository, not results reproduced by this fork. It adds context and
> guarded update switches; it does not add the upstream root chain,
> payloads, debloat lists or CLI targets. Start with the
> [quick start](../../QUICKSTART.md) for this project's tooling.

## Provenance and scope

Source: **commit-regrets**, [samsung_tizen_tv_root][source], reviewed at
revision [`5cef1603d3b0ea1bb1bb81a518697247f894746c`][revision] on
2026-12-16. Upstream original work is MIT licensed; its
[NOTICE][notice] excludes third-party browser-chain files from that license.
No upstream source files, prose, scripts, binaries or debloat lists are copied
here — only attributed findings and independently verified observations.

The upstream target is a 2024 Neo QLED **QNX1D** (QTV T09) on **Tizen 9**,
firmware `T-PTMxxxx` (01400), Linux 5.4.249, Chromium 120.0.6099.5. It is a
different model, OS generation and kernel build from our QN90B, QN90F and
U8000 targets.

## What the toolkit does

- **Root:** Chromium 120 `CVE-2024-2887` (WasmGC type confusion) in the TV
  browser gives renderer code execution as uid 5001 with group `video`. An
  unchecked `vm_pgoff` in the `/dev/video40` (or `video30`/`video60`)
  V4L2 mmap handler then maps arbitrary physical pages. The payload locates the
  kernel Image and `init_task`, walks to its own task, and patches its cred.
- **Persistence:** replaces the IL assembly of the stock `dotnet-inhouse`
  on-boot app `com.samsung.tv.MultiControl-Service`; the replacement must
  carry the app's SMACK label (`User::Pkg::com.samsung.tv.MultiControl-Service::RO`)
  or the .NET host aborts before `Main`. The boot payload re-roots and serves a
  root command channel on TCP 31337.
- **Debloat:** per-model lists plus `apply.sh`/`restore.sh`/`mask.sh`,
  a package registry, per-line undo logs, vendor sentinel files and
  `tv_health.py` drift checks.

## Why the root chain does not transfer to our sets

- The browser gate requires Chromium ~120 with WasmGC; the V4L2 physmap is a
  driver property of that QNX1D build.
- The payload hardcodes that kernel's `PHYS_OFFSET`, `init_task` and four
  `task_struct` offsets; it is not portable across builds.
- Its channel on 31337 is unauthenticated on the LAN (optional allowlist).
  Our root services are token-gated; keep them that way.
- Its debloat package/unit lists are QNX1D/Tizen 9-specific; do not copy them
  to a different model or OS generation.
- Our QN90B 1722 already has a kernel root and vconf persistence; its
  `/dev/lwipc` route and persistence are separate work documented in
  [the QN90B reproduction note](QN90B_REPRODUCTION.md#1722-build-kernel-root-and-persistence-2026-12-16).

## Transferable findings

### Three independent update paths

The upstream note documents that disabling firmware auto-update does not stop
app updates; the paths use separate switches:

| Path | Switch | Upstream behaviour |
| --- | --- | --- |
| Firmware / OTA | `db/menu/support/softwareupdate/autoupdate = 0` (int32) | Re-asserted at boot by the payload |
| Store apps | `db/apps/auto_update = 0` (bool) | Read by the store app; no UI bypass needed |
| Built-in / preload apps | `db/built-in-app-upgrader/server_upgrade = 0` (bool) | Read by `was-builtinupgrade`; no UI, root channel needed |

The upstream repo also records that a **preload app update** resets the
disabler's work: the installer rewrites `package_app_info.app_disable` rows
in `/opt/dbspace/.pkgmgr_parser.db` and removes vendor sentinel files (for
example `/opt/usr/share/systemd/system/pisa-service`), so sentinel-gated
units start again at the next boot. Its boot payload therefore re-applies both
the disabled rows and the sentinels once its enforce marker is armed. This is
consistent with our existing [ad/telemetry module](../../modules/ad-telemetry-daemons-off/boot.sh)
re-touching the vendor opt-out files every boot, but our repo does not yet
disable package rows or re-disable them after a preload update.

**Checked live on our QN90B 1722 (2026-12-16)** through the existing root
service by reading `/opt/var/lib/buxton2/system.db` and
`/opt/var/lib/buxton2_backup/system.db`; no TV setting was changed during the
check:

- `db/menu/support/softwareupdate/autoupdate` exists (int32 type, decoded
  value 0).
- `db/apps/auto_update` exists (bool type, decoded value 1/true).
- `db/built-in-app-upgrader/server_upgrade` is **absent** on our Tizen 6.5
  build.
- `db/menu/smart_hub/ontvsetting/auto_start` exists (int32 type, value 0).

The update module now writes the first two switches (system and user layers)
and writes `server_upgrade` only on builds whose system key list contains it.
The guard matters because writing an unknown key could create a runtime key or
fail on Tizen 6.5.

### Samsung TV Plus autostart

The upstream note reports that stopping TV Plus opening at power-on on its
Tizen 9 unit needed **both** controls:

- `db/menu/autorun_tv_plus = 0` (bool; controls the vendor
  `tvplus_autorun_enable` marker), and
- `db/menu/smart_hub/ontvsetting/auto_start = 1` (int32; the Start Screen
  Option target read by `app-boot-manager`).

The autorun key alone was not enough when the last source was a TV Plus
channel; setting `auto_start=1` always starts on Smart Hub Home and gives up
resuming the last source/app. On our QN90B 1722 `system.db` the
`db/menu/autorun_tv_plus` bool is **absent** (only
`db/menu/autorun_tv_plus_state = "disable"` exists), while `auto_start`
exists with value 0. Do not apply the Tizen 9 pair blindly to Tizen 6.5;
treat this as a lead to verify on the target TV before changing either key.

### Debloat pattern

The upstream debloat tree is worth borrowing as a design, not as lists:

- `apply.sh` disables one app id per line with `pkgcmd -D --global`, keeps a
  hard denylist (carrier, ad/privacy UIs, Home, DRM, dependencies), records an
  undo line before each change and exits non-zero on any refused entry.
- `restore.sh` reverses the same list; `mask.sh`/provider sentinels handle
  services, with a reverse-dependency gate and a restart-loop check.
- `tv_health.py` checks applied rows, count, off-list entries and sentinel
  files after reboots; the upstream enforcement marker makes the boot payload
  repair rows reset by an app update.
- The explicit split between **root**, **debloat** and **TV behaviour** is a
  good boundary to keep for our open QN90B inventory/debloat tasks.

### Dead ends worth reading before retrying

The upstream [FAILED.md][failed] records negative results on its Tizen 9 unit:
sdb shell remains whitelist-only; sdbd `root:on` never works; UEP blocks
tmpfs exec, `LD_PRELOAD` and script-file arguments even as root (`cat file |
sh` is the escape hatch); systemd ignores units under `/opt`; the package
installer writes only new files; `core_pattern` is writable but did not run
a handler; Mali CVEs and `/dev/tzmem` do not apply there. Treat these as prior
attempts on a different build, not proof for our models, and do not repeat the
expensive ones without a build-specific reason.

### Kernel analysis notes

Its [KERNEL-DUMPS.md][dumps] separates three kernel artifacts (OTA extraction,
flash partition dump, live RAM dump) and warns that the TV may run a different
build from the downloaded package; offsets used by shellcode must be measured
from live RAM. No kallsyms were present on that kernel; exports were recovered
from `__ksymtab` instead. Useful methodology if another model's payload needs
new symbol addresses.

## Local changes made from this review

- [`modules/sw-update-off/boot.sh`](../../modules/sw-update-off/boot.sh)
  sets `db/menu/support/softwareupdate/autoupdate` and
  `db/apps/auto_update` to 0 in the system and user layers when the keys
  exist, and sets `db/built-in-app-upgrader/server_upgrade` only on builds
  that define it.
- No TV Plus key was changed here; the QN90B key absence is recorded above.

[source]: https://github.com/commit-regrets/samsung_tizen_tv_root
[revision]: https://github.com/commit-regrets/samsung_tizen_tv_root/tree/5cef1603d3b0ea1bb1bb81a518697247f894746c
[notice]: https://github.com/commit-regrets/samsung_tizen_tv_root/blob/5cef1603d3b0ea1bb1bb81a518697247f894746c/NOTICE.md
[failed]: https://github.com/commit-regrets/samsung_tizen_tv_root/blob/5cef1603d3b0ea1bb1bb81a518697247f894746c/docs/FAILED.md
[dumps]: https://github.com/commit-regrets/samsung_tizen_tv_root/blob/5cef1603d3b0ea1bb1bb81a518697247f894746c/docs/KERNEL-DUMPS.md
