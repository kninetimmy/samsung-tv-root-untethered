# External Tizen TV Control Center review

> **External research:** This is a review of another owner's public repository,
> not results reproduced by this fork. It adds reference material and follow-up
> leads; it does not add a supported root route, launcher, module or live TV
> configuration. A snapshot of the reviewed text and helper scripts is kept in
> [`docs/reference/tizen-tv-control-center`](../reference/tizen-tv-control-center/UPSTREAM.md).

## Provenance and scope

Source: **woo-jobradovic**,
[`tizen-tv-control-center`][source], reviewed at commit
[`1563e38066e92bef39459dfc27a1b19133cd3613`][revision] (2026-11-12).
The project is MIT licensed except the third-party logos and icons embedded in
its `index.html` and screenshots; the upstream license and file-selection
notes are in the [snapshot record](../reference/tizen-tv-control-center/UPSTREAM.md).

The upstream target is a **2024 Samsung S90D (Tizen 9, EU)**, with a root shell
obtained from a separate community tool. The repository contains no root
exploit and its recovery guide assumes the owner already has a root shell. It
replaces Samsung Home with a single HTML Control Center web app, disables
preinstalled apps and services, posts native notification pop-ups over any app,
fixes greyed-out picture settings on a custom home screen, and documents a
no-root privacy guide with a DNS blocklist.

Everything in the upstream repo was verified only on that S90D. App IDs,
service and unit names, D-Bus interfaces, vconf keys, SMACK labels, remote key
codes, menu paths and measured numbers must be checked on our exact QN90B
(Tizen 6.5), QN90F or U8000 build before use.

## Transferable findings

### Home-screen web app and control plumbing

- The home app is a plain web app, registered by hand in the package database
  and in `security-manager-cmd`, with SMACK rules loaded at boot and a
  `cyad` notification privilege grant. The upstream `config.xml` notes:
  `transparent.support` is true, and `homereturnsupport` metadata caused an
  endless loading circle and was removed.
- The page cannot call `tizen.application.launch()` without a partner
  privilege. Instead it writes an app ID to its private storage
  (`wgt-private/cc_launch`), and a root daemon polls the file and runs
  `app_launcher -s <appid>`. Because other apps can write that shared location,
  the daemon accepts only an app ID plus plain app-control words; anything else
  is rejected and logged.
- A hidden web app is suspended by the TV runtime. Launching it with
  `__K_BG_LAUNCH enable` resumes its JavaScript for about a minute without
  raising its window. The page still reports `document.hidden = false` when
  woken this way, so a daemon also writes the current full-screen app ID
  (`cc_fg`) for the page to decide whether it is really in the background.
- Returning to the Control Center after a streaming app or Settings exits is
  done by listening for `AppTerminate` on D-Bus. The daemon first checks the
  full-screen app ID two seconds later, so a background app update does not
  pull the Control Center over the app being watched.
- Remote keys are read from `/dev/input` after finding the remote's input
  device by name in `/proc/bus/input/devices`, not by a fixed `eventN`
  number; the number can change across boots. Their mapping: Home (63) and
  Back held / EXIT (174) open the Control Center, and Power (116) sends
  `org.tizen.system.deviced.power.PowerOff int32:1` for real instant-on
  standby. If `vconftool get memory/pm/state` already reports 3 or more, the
  Power press is the wake press, so no standby is sent. This overlaps our
  existing remote input, display and lifecycle code.
- OLED care: keep Samsung's screensavers enabled and prefer a wallpaper without
  large flat bright areas; the upstream repo also leaves panel-care settings
  untouched.

### Picture settings greyed out by a custom home screen

The AV-output daemon `avocd` keeps a `new_home` flag. Samsung Home sets it
to 1 while its UI is on screen to disable motion processing behind the home
screen and back to 0 when it hides. When Samsung Home is replaced or crashes,
nobody clears it, so *Picture Clarity*, *Picture Mode*, *Colour Booster* and
*Contrast Enhancer* stay greyed out.

- Read-only check: `org.tizen.tv.avoc.AvOutputControl.CheckAutoMotionPlus`
  should return `int32 1` when available.
- Fix: `org.tizen.tv.avoc.AvOutputControl.SetNewHome int32:0` on
  `org.tizen.tv.avoc /org/tizen/tv/avoc`; the flag is memory-only, so the
  upstream launcher re-sends it every 30 seconds.
- Rule out the ordinary causes first: input set to PC, Game Mode, Input Signal
  Plus with a high-frame-rate signal, mirroring, Multi View or photo mode.
- This is the most concrete new lead for our custom launcher work; it is not
  yet present anywhere in samtv. Verify the D-Bus method exists on the target
  build before relying on it.

### Native notifications over any app

The upstream page cannot use `tizen.notification`: the TV's web runtime does
not ship the module, hidden web apps are suspended, and UEP blocks unsigned
native helper binaries and script files. Their working chain:

1. A daemon watches data files (and a `cc_push` queue) and wakes the hidden
   Control Center page with `__K_BG_LAUNCH enable`.
2. The page appends `title|message|icon` lines to `cc_native` when it is in
   the background; the watcher daemon picks them up.
3. The daemon builds a Tizen bundle (`base64(md5hex(raw) + raw)` with
   little-endian length-prefixed strings) and calls
   `org.tizen.data_provider_noti_service.add_noti` on
   `org.tizen.data_provider_service /org/tizen/data_provider_service` with
   `gdbus`, first switching its SMACK label to the app's
   `User::Pkg::<pkgid>` so the `notification` privilege granted by `cyad`
   applies. Root's own label is denied.
4. A raw post does not start the viewer, so the daemon launches
   `com.samsung.tv.notification-app NOTIFICATION_PRIVATE_ID <id>` itself.
5. Icons must be readable by the viewer (label `_`); Samsung's 9-patch
   background sent as a sub-icon renders as an empty box; buttons only come
   from Samsung's own templates.

This is a new capability lead for our control API. All the D-Bus names,
notification viewer app ID, bundle keys and privilege rules are Tizen 9/S90D
specific and need verification on our models.

### Debloat method and traps

The upstream approach is three layers, each re-applied from
`/opt/etc/parseinfo.sh` at boot:

- **Disable apps in the package manager:**
  `pkgcmd -D -t app -n <appid>`; re-enable with `pkgcmd -A -t app -n <appid>`.
  From the root shell do not pass `--global`; from a systemd unit `--global`
  is required. The wrong form prints "ok" and changes nothing, so check
  `package_app_info.app_disable` afterwards. Never rename or delete app
  folders under `/opt/usr/apps`: the app stays registered and the system keeps
  relaunching it.
- **Block system programs** by bind-mounting `/bin/true` over files in
  `/usr/bin`, `/usr/sbin` and `/usr/apps/*/bin`. Kill already-running
  copies by path a few seconds later with `kill -9` (some processes ignore
  SIGTERM).
- **Mask restart-looping units** with
  `systemctl mask --runtime <unit>.service; systemctl stop <unit>.service`.
  Runtime masks live in `/run`, which works with read-only `/etc` and is
  reapplied every boot. After every block or disable, check
  `systemctl list-units --all --no-legend --plain | grep ' activating '`
  and expect zero matches.
- **App updates switch apps back on.** An app-store update of a disabled app
  clears its disabled flag, and a preload update can also remove vendor
  opt-out sentinel files. The upstream launcher checks every ~10 minutes and
  re-disables listed apps with `pkgcmd -D --global`; the installer history is
  in `/opt/var/log/appfw/app-installers/installation-history.log`.
- Keep list: Settings and the sidebar, `coba.setting*`, `settings-datafw`,
  `avocd`, the web runtime, DRM, Bluetooth, casting, screensavers, volume and
  input switching, and the App Store. Do not disable the AI picture/sound
  services; blocking them did not fix anything.

Our existing [`ad-telemetry-daemons-off`](../../modules/ad-telemetry-daemons-off/boot.sh),
[`samsung-telemetry-off`](../../modules/samsung-telemetry-off/boot.sh) and
[`sw-update-off`](../../modules/sw-update-off/boot.sh) modules already do
the sentinel, runtime-mask and process-kill layers. The clearest gap they
expose is package-row disabling plus a periodic re-disable guard after app or
preload updates, which our repo does not yet have. The upstream 41 app IDs,
33 programs and 15 loop units are S90D-specific and were not copied into any
module or list; use their read-only inventory method and verify each entry on
our build first.

### Update controls

Their firmware update blocking overlaps what we already landed from the
[QNX1D / Tizen 9 review](QNX1D_TIZEN9_TOOLKIT_REVIEW.md): the guarded Buxton
switches in `modules/sw-update-off`. This repo adds no new update key; its
useful addition is the app-update drift guard described above.

### No-root privacy guide

The no-root portion gives per-year menu paths for Viewing Information
Services (ACR), Interest-Based Advertisement plus Reset Advertising ID, Voice
Recognition Services, Autorun Smart Hub / Last App and Samsung TV Plus.

- Its DNS list is small (14 domains) with a 4-hostname allow list and optional
  groups for voice, SmartThings, TV Plus, HDMI identification and streaming-app
  analytics. The TV also falls back to hard-coded `8.8.8.8`, so outbound port
  53/853 to other resolvers must be blocked separately if the router supports
  it.
- Signing out of the Samsung account did not stop device-registration traffic
  and put every app behind a sign-in wall; revoking Smart Hub terms made apps
  stop. Both were reverted upstream.
- Treat the list and menu paths as leads for the QN90B privacy/network tasks
  and verify against our own TV traffic. The upstream hostnames are derived
  from one S90D's router log.

### Performance measurement

Their sampler (`cc-perf.awk`) reads `/proc/stat`, the Mali driver's
`dvfs_utilization`, `MemAvailable` from `/proc/meminfo` and
`/proc/pressure/cpu`. It repeats the warning from our earlier review: load
average is misleading on these TVs; use CPU pressure and relaunch counts.
Their measured numbers (crash launches 55 per 40 s to 0, CPU pressure about
6% to about 3%, free memory about 460 MB to about 780 MB, Home key to Control
Center about 0.45 s warm) are from the S90D and are not a baseline for our
TVs.

## Why this does not close our open work

- **Home-app conflict on QN90B 1722.** The 1722 cold-boot root persistence
  uses the vconf `home_appid` key to launch ProbeApp. A web home screen using
  the same key would conflict with that route. The upstream boot hook also
  assumes a writable and executed `/opt/etc/parseinfo.sh`, which is not our
  established persistence mechanism.
- **No HDMI input switching, game controller or quick settings.** The upstream
  guide explicitly leaves a specific HDMI input unsolved; its `tv-viewer`
  app-control attempts did not switch inputs.
- **Model-specific data.** App IDs, unit names, SMACK rules, D-Bus methods,
  vconf keys, remote key codes and menu paths are verified only on a Tizen 9
  S90D. Our QN90B is Tizen 6.5, and our QN90F/U8000 builds differ as well.
- **Root chain.** The repo provides no root and does not touch our root,
  bridge or boot-manager work.
- **No code or lists imported.** The snapshot is reference material only. The
  app-disable list, service list and launcher page were not adopted.

## Follow-up leads

The offline steps and design are in the [TV Control Center adoption plan](../TV-CONTROL-CENTER-ADOPTION.md).
The concrete items are recorded in an open memhub task to:

- verify `CheckAutoMotionPlus` and `SetNewHome` on a target TV before wiring
  the picture-settings fix into a custom launcher;
- check the notification D-Bus service, viewer app and privilege grant on our
  builds before designing a notifications feature;
- design a package-row disable plus re-disable guard for the telemetry modules;
- resolve the `home_appid` conflict on QN90B 1722 before using a web home
  screen;
- use the settings switches, DNS list and inventory method as references for
  the QN90B privacy and performance tasks, verifying each item against the
  exact build and our own traffic.

## Files added by this review

- This note.
- The pinned [reference snapshot](../reference/tizen-tv-control-center/UPSTREAM.md)
  under `docs/reference/tizen-tv-control-center/`.
- Index entries in [`README.md`](../../README.md) and
  [`docs/README.md`](../README.md).
- No module, payload, launcher, CLI or TV state was changed.

[source]: https://github.com/woo-jobradovic/tizen-tv-control-center
[revision]: https://github.com/woo-jobradovic/tizen-tv-control-center/tree/1563e38066e92bef39459dfc27a1b19133cd3613
