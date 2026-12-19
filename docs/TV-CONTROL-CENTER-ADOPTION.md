# TV Control Center adoption plan: verification checks and package-disable guard

Status: planning and read-only verification design (2026-12-18); QN90B
read-only probe results, route investigation and A1 result added 2026-12-19. Derived from
the [external Tizen TV Control Center review](research-notes/TIZEN_TV_CONTROL_CENTER_REVIEW.md)
and the snapshot in [docs/reference/tizen-tv-control-center](reference/tizen-tv-control-center/UPSTREAM.md).
This document does not authorize any change on a TV. Commands here are
templates to run only in a supervised session after the owner approves that
session; persistent changes are separate approvals.

The upstream identifiers below are from a Tizen 9 S90D. Every model/build
must confirm its own services, methods, app IDs, SMACK labels, package
database and result values. Stop at any unexpected result; do not guess an
alternate interface or retry a write with different arguments.

## QN90B 1722 read-only probe result (2026-12-19)

A supervised read-only session ran on `QN55QN90BAFXZA`, build
`T-PTMAKUC-REL-202611061542` (Tizen 6.5.0, Linux 5.4.77). No D-Bus calls,
settings, policy, package or persistent changes were made. Local evidence is
in `.memhub/evidence/tvcc-qn90b-20261219/read-only-probes.md` (machine-local).

Confirmed:

- The app control port answered `PONG`; the token-gated root service reported
  `uid=0 euid=0`, caps `0000003fffffffff`, and `/etc/shadow` `OPEN_OK`.
- The app label is `User::Pkg::org.tvroot1722.probe3`. Its package privileges
  do not include `http://tizen.org/privilege/notification`.
- `/usr/share/notification/notification.ini` sets
  `DefaultViewer=com.samsung.tv.notification-app;`.
- The package database `/opt/dbspace/.pkgmgr_parser.db` is a readable SQLite
  database; a snapshot was parsed read-only on the host and the temp copy was
  deleted. `package_info` records `com.samsung.tv.notification-app` 1.0.10 as
  system and preloaded, enabled, `package_disable=false`, root
  `/usr/apps/com.samsung.tv.notification-app`. `package_app_info` records it
  as `dotnet-inhouse`, `uiapp`, `app_disable=false`. The
  `package_app_info.app_disable` column exists and all 495 rows are `false`.
- `/opt/dbspace/.policy.db` has only `PREVENT_LIST` (0 rows) and
  `DISABLE_LIST` (1 row); no rule names our app label or the notification
  privilege.

Blocked on this build from the current app/root-service path:

- No shell or CLI tools were present in the visible rootfs: `/bin/sh`,
  `/usr/bin/bash`, `dbus-send`, `gdbus`, `sqlite3`, `pkgcmd`, `cyad`,
  `md5sum`, `base64`, `tr`, and `systemctl`.
- `/var/run/dbus/system_bus_socket` is absent, and `/proc/net/unix` shows no
  D-Bus socket path. `/usr/share/dbus-1/system.conf` expects that socket path.
  Therefore A1 (`CheckAutoMotionPlus` / `SetNewHome`) and B1 (service owner,
  introspection, `add_noti`) were not run and remain unconfirmed. The service
  file `org.tizen.data_provider_service.service` exists under
  `/usr/share/dbus-1/system-services/`.
- `pkgcmd` and `cyad` were not found, so package-disable flags, `--global`
  behavior, and the privilege policy path remain untested.

Remaining follow-ups:

- **F1 (investigated; A1 live result recorded):** QN90B 1722 has a kdbus
  system bus at `/sys/fs/kdbus/0-system/bus`, and the visible `libdbus` and
  `libgio` use kdbus as the default system bus transport. The missing
  `dbus-send`/`gdbus` binaries and `/run/dbus` socket are app-container
  masks, not evidence that D-Bus is absent. ProbeApp 0.2.71 added a read-only
  `dbusa1` command and the A1 check ran (see below); B1 is additionally blocked
  by the data-provider notification privilege policy. See the route
  investigation below.
- **F2 (investigated; route found):** the package-manager client libraries
  (`libpkgmgr-client`, `libcapi-appfw-package-manager`) are present and speak
  to `org.tizen.pkgmgr` over the kdbus system bus; `pkgcmd`/`cyad` binaries
  are hidden by the same container masks. A single-app disable test remains a
  separately approved W step; C2/C3 stay deferred until then. Do not edit the
  package database directly.
- **F3 (offline lead):** carry the other review leads in E into separate
  privacy/performance research tasks; no live change is authorized here.
- **D is decided:** the owner kept `home_appid=org.tvroot1722.probe3` for
  ProbeApp root persistence on 2026-12-19.

## QN90B 1722 route investigation (2026-12-19, tasks #122 and #123)

Read-only follow-up on the same QN55QN90BAFXZA build
`T-PTMAKUC-REL-202611061542` (Tizen 6.5.0, Linux 5.4.77). No D-Bus calls,
settings, package, policy or persistent changes were made.

### Command execution and D-Bus

- The probe app runs inside the `appzone` container mount namespace.
  `/proc/self/mountinfo` shows `/usr/bin`, `/usr/sbin`, `/usr/apps`,
  `/run/systemd`, `/etc/systemd`, `/etc/smack`, `/boot`, `/mnt` and
  `/zone` masked with empty or app-only dummy paths. The visible `/usr/bin`
  contains only `dotnet-launcher`, so the absence of `sh`, `dbus-send`,
  `gdbus`, `pkgcmd`, `cyad`, `systemctl` and `sqlite3` there is a
  container view, not proof that the host root filesystem lacks them.
- A D-Bus system bus is present through kdbus. `/sys/fs/kdbus` contains
  `0-system/bus`, `0-securezone/bus` and `5001-user/bus`; the system
  endpoint exists with world read/write permission bits. `/proc/net/unix`
  has no D-Bus socket because the visible `libdbus` and `libgio` list a
  kernel address first: `kernel:path=/sys/fs/kdbus/0-system/bus`,
  followed by the missing Unix socket fallback. Both libraries contain kdbus
  transport code.
- There is no general shell route in the container. The app control port 45734
  exposes `execfile` (fork and execve as uid 5001), but only
  `/usr/bin/dotnet-launcher` is a visible executable, no shell exists, and
  unsigned ELF execution stays blocked by UEP. The root service on port 45736
  has no exec command.
- The practical probe route is in-process code in a future signed ProbeApp
  build: call `libdbus` (or `libgio` GDBus) through P/Invoke from a new
  diagnostic command. That requires building and installing a new TPK, which
  is a separate live change requiring approval.
- Bus policy for the TV Control Center targets: no system bus policy file
  names `org.tizen.tv.avoc`, while the system default config permits method
  calls; A1 still needs a live introspection call. For B1,
  `/etc/dbus-1/system.d/data-provider-master.conf` denies method calls to
  `org.tizen.data_provider_service` by default and requires the Cynara
  `http://tizen.org/privilege/notification` privilege for
  `org.tizen.data_provider_noti_service`. The current app label lacks that
  privilege, and the root policy allows only the `notification_ex_reporter`
  path. B1/add_noti is therefore expected to be denied from the current app
  and root-service labels without a separately approved policy/privilege
  change.
- If a future notification change needs `cyad`, its underlying pieces are
  visible: `/usr/lib/libcynara-admin.so.0` and
  `/run/cynara/cynara-admin.socket`. Calling them is a persistent policy
  change (W) and needs its own approval.

### A1 live result (2026-12-19, ProbeApp 0.2.71)

The owner approved an update, and `ProbeApp-073-signed.tpk` (manifest 0.2.71,
same package `org.tvroot1722.probe3`) was built and installed. It adds a
read-only `dbusa1` command on both the app control port 45734 and the root
service port 45736. The command calls
`libdbus-1.so.3` through P/Invoke to connect to the system bus, introspect
`/org/tizen/tv/avoc`, and call `CheckAutoMotionPlus`; it does not call
`SetNewHome`.

Installation stopped the running app; launching the updated app re-established the
root service in the same boot (`boot_id` unchanged, `ROOTPONG uid=0 euid=0
caps=0000003fffffffff`, `bootstatus state=success`, vconf keys unchanged).
Results from both uid 5001 and uid 0 callers:

- system bus connect: OK (`DBUS_CONNECT_OK`), via kdbus;
- introspection: OK, 88,034-byte XML; `CheckAutoMotionPlus` (out `i ret`) and
  `SetNewHome` (in `i value`, out `i ret`) are both present;
- `CheckAutoMotionPlus`: returned `int32 0`.

Per A1, `int32 0` means picture processing reports forced off; it could be the
stale `new_home` flag, but known causes (PC input mode, Game Mode, high-frame-rate
Input Signal Plus, mirroring, Multi View, photo mode) were not ruled out in the TV
UI during this session. No A2 (`SetNewHome`) call, setting change or reboot was
made. Evidence: `.memhub/evidence/tvcc-qn90b-a1-20261219/`.

### Package-manager route

- The package-manager client libraries are visible under `/usr/lib`:
  `libpkgmgr-client.so.0.15.0`,
  `libcapi-appfw-package-manager.so.0.10.2`, `libpkgmgr-info.so.0.21.20`,
  `libpkgmgr-info-server.so.0.21.20`, `libpkgmgr_installer.so.0.15.0` and
  `libpkgmgr_parser.so.0.21.20`.
- `libpkgmgr-client` calls GDBus on the system bus with service
  `org.tizen.pkgmgr`, object path `/org/tizen/pkgmgr` and interface
  `org.tizen.pkgmgr`. It exports `pkgmgr_client_deactivate`,
  `pkgmgr_client_deactivate_packages` and
  `pkgmgr_client_deactivate_app`; its method strings include
  `disable_app`, `disable_pkgs`, `enable_app` and `enable_pkgs`.
- `/etc/dbus-1/system.d/org.tizen.pkgmgr.conf` allows user `root` to send
  to `org.tizen.pkgmgr` on interface `org.tizen.pkgmgr`; default callers
  need `http://tizen.org/privilege/packagemanager.admin`. The GDBus system
  bus in `libgio` uses the same kdbus endpoint described above.
- Read-only package information also has a direct path:
  `libpkgmgr-info.so` uses the Unix socket `/run/pkgmgr-info-server`
  (present, mode 0666), and `/run/pkgmgr/agent/5001` exists for installer
  signals.
- Supported next step: add an owner-approved in-process call through
  `libpkgmgr-client` (or direct GDBus) to the ProbeApp root-service thread,
  without `pkgcmd`/`cyad` binaries and without editing the package database.
  The exact disable method signature, root-service authorization and
  server-side privilege check remain unverified; they require a separately
  approved single-app supervised test (W) before C2/C3 can proceed.

## Stage labels and evidence

- **R (read-only):** observe only. No D-Bus state changes, app launches,
  policy writes, package changes or settings changes.
- **V (volatile or visible test):** changes memory-only state or shows
  something on screen, such as a test notification. Needs the owner watching
  and explicit approval for that test.
- **W (persistent):** changes package rows, SMACK/cynara policy, vconf,
  modules or installed files. Needs a separate scoped approval and a recorded
  rollback.

For every probe record: exact model/build, firmware version, date/time,
command, exit status, printable output and the TV UI state if relevant. Keep
evidence in the existing `selfroot-evidence` area (or the approved session
evidence directory); do not include serial numbers, addresses or account
details. Filter tool output with `tr -cd '[:print:]\n'` when the root-shell
transport mangles non-ASCII or backslashes.

## A. Picture-settings `new_home` probe

Upstream observed that a stale AVOC `new_home` flag disables Picture
Clarity and related picture settings when Samsung Home is replaced or
crashes. The flag is memory-only.

### A1. Read-only availability and interface check (R)

> **QN90B 1722 result (2026-12-19):** live A1 succeeded over the kdbus system
> bus through ProbeApp 0.2.71's read-only `dbusa1` command. Introspection found
> both `CheckAutoMotionPlus` and `SetNewHome`; `CheckAutoMotionPlus` returned
> `int32 0`. Known causes of 0 were not ruled out in the UI and A2 was not run.
> See the route investigation and A1 result above.

```sh
dbus-send --system --print-reply \
  --dest=org.tizen.tv.avoc /org/tizen/tv/avoc \
  org.tizen.tv.avoc.AvOutputControl.CheckAutoMotionPlus 2>&1 \
  | tr -cd '[:print:]\n'
```

Record the returned value and any error text:

- `int32 1`: picture processing reports available.
- `int32 0`: forced off; could be the stale `new_home` flag, but a known
  cause (PC input mode, Game Mode, high-frame-rate Input Signal Plus,
  mirroring, Multi View or photo mode) must be ruled out in the UI first.
- `UnknownMethod`, `ServiceUnknown` or another error: record the exact
  error and stop this probe; do not try a different path or interface.

Confirm the method exists before any state change:

```sh
dbus-send --system --print-reply \
  --dest=org.tizen.tv.avoc /org/tizen/tv/avoc \
  org.freedesktop.DBus.Introspectable.Introspect 2>&1 \
  | tr -cd '[:print:]\n'
```

Record whether `CheckAutoMotionPlus` and `SetNewHome` are in the output.
Also record whether Samsung Home or a custom home app is active, and whether
Picture Clarity is greyed in the UI. Do not change picture settings or
inputs for this check.

### A2. Volatile `SetNewHome` check (V, only after A1)

Run only when the A1 introspection shows `SetNewHome` exists, the baseline
`CheckAutoMotionPlus` result is `0`, and there is no known picture-setting
cause from the UI. The owner should have the Picture Clarity screen open
before and after.

1. Record the baseline `CheckAutoMotionPlus` result.
2. Send the documented upstream call once:

   ```sh
   dbus-send --system --print-reply \
     --dest=org.tizen.tv.avoc /org/tizen/tv/avoc \
     org.tizen.tv.avoc.AvOutputControl.SetNewHome int32:0 2>&1 \
     | tr -cd '[:print:]\n'
   ```

3. Wait a few seconds, repeat `CheckAutoMotionPlus`, and check the Picture
   Clarity screen.
4. Record the reply, the new availability value, the UI result and whether a
   reboot restores the old state.

Do not send `SetNewHome int32:1`. Do not install a repeating loop in this
test. If the call fails or the value does not change, record the result and
stop; do not try different argument types or other object paths.

**Follow-up if A2 succeeds:** a future custom-launcher module can re-assert
`SetNewHome int32:0` while it is home (upstream re-sends every ~30 s because
Samsung code can set the flag again). That module and its cadence need their
own approval after the launcher exists; it does not belong in the telemetry
modules.

## B. Notification path probe

Upstream posts to Samsung's data provider from a process running under an
app SMACK label, then launches Samsung's notification viewer. The exact
service, method, viewer app and policy must be confirmed on our builds.

### B1. Read-only D-Bus discovery (R)

> **QN90B 1722 result (2026-12-19):** blocked for the same reason. The service
> file exists on disk, but ownership and introspection were not tested.
> Follow-up route investigation confirmed the kdbus bus, but the data-provider
> bus policy requires the notification privilege, which the app label lacks;
> live B1 remains blocked without a separately approved privilege/policy
> change.

```sh
dbus-send --system --print-reply --dest=org.freedesktop.DBus \
  /org/freedesktop/DBus org.freedesktop.DBus.ListNames 2>&1 \
  | tr -cd '[:print:]\n' | grep -F org.tizen.data_provider_service

dbus-send --system --print-reply --dest=org.freedesktop.DBus \
  /org/freedesktop/DBus org.freedesktop.DBus.GetNameOwner \
  string:org.tizen.data_provider_service 2>&1

dbus-send --system --print-reply --dest=org.tizen.data_provider_service \
  /org/tizen/data_provider_service \
  org.freedesktop.DBus.Introspectable.Introspect 2>&1 \
  | tr -cd '[:print:]\n'
```

Record whether the service is owned, whether the object path exists, and
whether the interface `org.tizen.data_provider_noti_service` and method
`add_noti` appear in the introspection output. If the name, path or method is
missing, stop; there is no fallback notification path planned here.

### B2. Read-only viewer and tool check (R)

> **QN90B 1722 result (2026-12-19):** viewer config and package DB rows were
> confirmed; the listed tools are absent. See the read-only probe result above.

- Read the default notification viewer setting named by upstream:
  `cat /usr/share/notification/notification.ini`.
- Record the viewer app ID found there (upstream saw
  `com.samsung.tv.notification-app`) and check it is present and enabled by
  read-only package database query if `sqlite3` exists, or by listing
  `/opt/usr/apps`. Do not enable, install or launch it in this step.
- Check the tools available on the target: `command -v gdbus md5sum base64
  tr sqlite3`.
- Record the package database path and schema if `sqlite3` is available;
  this is also needed for part C.

### B3. Read-only label and privilege discovery (R)

> **QN90B 1722 result (2026-12-19):** app label confirmed; its package
> privileges do not include notification. No policy change was made.

Record which SMACK label a future notification-sending app would have
(`User::Pkg::<pkgid>`) and whether `http://tizen.org/privilege/notification`
is already granted to that label through the build's policy. Do not reuse
the upstream `User::Pkg::ClaudeTVCC0` label. Do not change cynara policy,
SMACK rules or process labels in the read-only stage.

For reference, the upstream boot script grants the privilege with a `cyad`
command shaped like:

```sh
cyad -s -k MANIFESTS_GLOBAL -c User::Pkg::<pkgid> -u '*' \
  -p http://tizen.org/privilege/notification -t 65535
```

That is a persistent policy change (W). It needs its own approval, the exact
command verified on our build, and a recorded erase/rollback procedure. Root's
own label is not accepted by the notification service; do not work around
that by granting the privilege broadly to `User` or `System`.

### B4. Controlled notification test (V/W depending on prerequisite)

Only after B1-B3 succeed, and only with explicit approval for one visible
test:

- If the chosen app label does not already hold the notification privilege,
  stop at B3. Granting it is a separate W approval, not part of a read-only
  probe.
- Post one fixed test notification with no user data, as the app label that
  was approved, using the upstream `add_noti` dict layout documented in the
  snapshot's [notifications guide](reference/tizen-tv-control-center/docs/05-notifications.md).
  The raw call does not start the viewer; launch the viewer app found in B2
  with the returned notification ID if needed for the test.
- Confirm the return value is a single numeric ID, observe the pop-up over a
  normal app, and confirm it is removed by its timeout. Record the ID, title
  text, result and any error. Do not include untrusted text or paths.

If a feature is implemented later, keep the sender under the least-privilege
app label, pass the variant and image path without shell interpolation of
untrusted values, validate icon names against a fixed set, and cap title and
message lengths. Use the existing authenticated control path rather than
copying the upstream awk daemon unchanged.

## C. Package-row re-disable guard design

This is a design only. No app list is approved and no package row was
changed. The approved list depends on the QN90B inventory and privacy tasks
(22 and 23); do not copy the S90D's 41 app IDs, units or service names.

### C1. Problem and scope

Disabling an app in the package database is persistent, but an app-store
update of that app, or a preload/update run, can reinstall it and clear the
`package_app_info.app_disable` flag. The optional telemetry modules already
reapply vendor opt-out files, runtime masks and process kills at boot. They
do not currently disable package rows or check for drift after an update.

The guard's single job: while enabled, if an app ID on the approved list is
present in the package database but not marked disabled, disable that app
again and verify the database row. It does not discover apps, remove files,
uninstall packages, alter updates or change any app outside the list.

### C2. Questions the read-only inventory must answer first

> **QN90B 1722 result (2026-12-19):** package DB path and schema confirmed;
> `pkgcmd`/`cyad` binaries are masked in the app container, but the
> package-manager client libraries and `org.tizen.pkgmgr` D-Bus path are
> present. Command flags and update behavior remain untested and need a
> separately approved supervised test. See the route investigation above.

Use the exact target build and existing inventory/permission rules:

- Package database path and relevant columns. Upstream uses
  `/opt/dbspace/.pkgmgr_parser.db` and `package_app_info.app_disable`;
  confirm the path, table, column name and value representation on our
  build. Do not assume the schema is identical.
- Whether `sqlite3` exists on the TV and can query the database read-only,
  including while an update is running (busy/locked behavior).
- The `pkgcmd` path and exact flags. Upstream observed that `pkgcmd -D -t app
  -n <id>` works without `--global` from a root shell but needs `--global`
  from a systemd unit, and that the wrong form prints "ok" without changing
  the row. Confirm this on our build in the first approved single-app test;
  pin the working form instead of trying both automatically.
- The exact approved app IDs, their dependencies/keep-list exclusions, and
  whether each ID exists in our build. This is an inventory and owner
  decision, not a guard default.
- What an update does to already disabled rows and opt-out sentinel files
  on our build, observed in a supervised test before claiming coverage.

### C3. Proposed module shape (later, if approved)

Keep package disabling as its own optional module rather than hiding it in
an existing telemetry module, so it can be enabled, audited and reverted
independently.

- `modules/package-disable-guard/`: `module.json`, `boot.sh`, a guard loop
  script, and an approved app-ID list that is empty until the owner approves
  entries.
- The list is root-owned and not writable by app labels; malformed or
  unknown entries are refused and logged. One ID per line, optional comment
  lines, no spaces or shell metacharacters. Treat only exact matching IDs as
  approved.
- Module disable state follows the existing convention: the module
  `disabled` marker and UI disabled override stop the guard. Re-enabling
  the module does not automatically re-enable apps; changing an app's state
  is an explicit undo action.
- Logging uses the existing evidence directory with one line per drift
  action or failure, not one line per healthy poll. Log rotation follows the
  existing evidence convention.

### C4. Guard loop behavior

- `boot.sh` follows the other modules: respect the disabled markers,
  install a supervised systemd unit under `/run/systemd/system` (tmpfs,
  rewritten every boot), verify the unit is active, and return. The unit
  runs the loop through `cat <script> | bash` if UEP requires it, with
  `Restart=always`, `RestartSec=5` and burst limits like the existing
  watchdogs. It must not hot-loop when the module is disabled.
- At startup and then every 120 seconds, the loop:
  1. Checks the disabled markers and sleeps if disabled.
  2. Reads the approved list and validates each ID. An empty list is a
     no-op. A malformed line is logged and skipped.
  3. Reads the installed-but-not-disabled IDs from the package database
     with a fixed read-only query, then compares them to the approved list
     using exact line matching. Build no SQL from app IDs.
  4. For each exact match, runs the single verified disable command for
     that one ID, then reads the row back. A printed "ok" without
     `app_disable='true'` is a failure and is logged; do not retry in a tight
     loop.
  5. Skipped or missing IDs are not created or guessed. Database errors and
     lock contention are logged once per state change and retried at the
     next interval; the loop never edits the database directly.
- The guard does not restore opt-out sentinel files removed mid-boot.
  Existing modules touch those files at boot and runtime masks survive until
  reboot; if a supervised update test shows an earlier exposure, add an
  explicit per-module sentinel list in a later approved design rather than
  guessing paths here.

### C5. Undo and validation (after inventory and implementation approval)

- **Undo the guard:** disable the module or stop its unit, then re-enable
  each approved app ID with the verified `pkgcmd -A` form and confirm the
  database rows. Keep the list and logs for evidence. No uninstall or app
  data deletion is part of this design.
- **Before enabling:** take a read-only database snapshot/export of the
  approved IDs' rows and record the starting values. Start with one
  noncritical approved app in a supervised session.
- **First single-app test (W, later approval):** confirm the command context
  and flag form, verify the row changes, show that the guard detects a
  simulated re-enabled row and restores it, check
  `systemctl list-units --all --no-legend --plain | grep ' activating '`
  stays at zero, and validate persistence across an approved reboot. Only
  then expand to the reviewed list.
- **Healthy-operation check:** confirm no repeated disable attempts when
  rows already match, no writes outside the approved IDs, and a clean log
  after one interval and after an approved standby/wake cycle.

## D. `home_appid` conflict on QN90B 1722

This is a decision gate before any web home screen replaces the home app on
1722. Current fork notes say 1722 cold-boot root persistence uses the vconf
`db/appfw/home_appid` key to launch ProbeApp, which starts the token-gated
root service; the root service stores the baseline for rollback. The upstream
S90D instead makes its web page the home app and relies on
`/opt/etc/parseinfo.sh` being writable and run as root at boot. That boot
hook is not our verified persistence mechanism on 1722. Setting `home_appid`
to a web launcher would displace ProbeApp's auto-start unless another
verified route is in place.

Options are recorded for a later decision; none is approved here:

1. Leave `home_appid` on ProbeApp and open the custom launcher from remote
   Home/Back/exit interception, with the existing boot-root chain untouched.
   This needs verification that Home routing, exit handling and boot UI work
   on 1722 without a home-app change.
2. Move 1722 boot-root persistence to a separately verified mechanism, then
   use `home_appid` for the web launcher. This requires fresh cold-boot proof
   and rollback before removing the current route.
3. Combine the launcher handoff into the existing ProbeApp package so one
   `home_appid` serves both purposes. Feasibility on the development-signed
   TPK is unverified.
4. Apply a web-home approach first on a target whose persistence does not
   use `home_appid`, after verifying that target's own boot path.

Gate: do not change `home_appid` on 1722 until a chosen option has an
approved rollback and is validated with the owner checks in task 115. No
launcher or home-app change is made by this plan.

## E. Other review leads (handoff, not part of this slice)

- No-root privacy switches, the S90D-derived DNS list and the read-only
  inventory method are inputs to tasks 22, 23 and 24. They must be checked
  against our own builds and traffic; no hostname was blocked and no TV
  setting was changed.
- `sw-update-off` validation stays separate in task 117. The package-row
  guard above is the only new update-related design here.
- This plan creates no TV code, module, list or live change. The read-only
  probes belong in the same supervised TV session as the owner checks in
  task 115; the volatile and persistent stages need their own approvals.
