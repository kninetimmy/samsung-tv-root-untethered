#!/bin/sh
# tvroot module: sw-update-off
# Kills Samsung's update machinery at every boot: firmware OTA
# (SWUAutoUpgrade, fw-update-service, USB update path) and app background
# updates (was_background_update). Owner policy: no updates, ever — an OTA
# would wipe the root (squatted app, DB rows, renamed binaries, preload).
#
# Layers (all re-applied every boot; nothing here touches ro partitions):
# - vendor opt-out: /mnt/backup/OS_UPGRADE_FLAG gates swu-auto-upgrade
#   via negated ConditionPathExists (persistent file on the backup volume;
#   delete it to revert this layer).
# - runtime mask + stop of the services and their .path watchers
#   (masks live in tmpfs /run, hence re-applied here).
# - kill sweep for stragglers (same self-exclusion discipline as the
#   telemetry module: PIDs first, skip $$, 1 and the launchpad pool).
#
# Disabled state: touch <module dir>/disabled
# Undo (run once as root): rm /mnt/backup/OS_UPGRADE_FLAG;
#   systemctl unmask --runtime <unit>; systemctl start <unit>
touch /mnt/backup/OS_UPGRADE_FLAG 2>/dev/null
for u in swu-auto-upgrade.service \
         swu-auto-upgrade.path \
         fw-update-service.service \
         fw-update-service.path \
         fw-usb-update-service.service \
         fw-usb-update-service.path \
         was-background-update.service \
         was-background-update.path; do
    systemctl mask --runtime "$u" >/dev/null 2>&1
    systemctl stop "$u" >/dev/null 2>&1
    systemctl reset-failed "$u" >/dev/null 2>&1
done

# Buxton switches: masking the daemons is not enough, because the store and
# built-in (preload) app updaters have their own settings. Only write keys
# that exist in the system layer: QN90B Tizen 6.5 has autoupdate and
# db/apps/auto_update but no server_upgrade; Tizen 9 QNX1D has all three.
if command -v buxton2ctl >/dev/null 2>&1; then
    BKEYS=$(buxton2ctl -d list-keys system 2>/dev/null)
    set_buxton_int() {
        if printf '%s\n' "$BKEYS" | grep -qx "$1"; then
            buxton2ctl set-int32 system "$1" "$2" >/dev/null 2>&1
            buxton2ctl set-int32 user "$1" "$2" >/dev/null 2>&1
        fi
    }
    set_buxton_bool() {
        if printf '%s\n' "$BKEYS" | grep -qx "$1"; then
            buxton2ctl set-bool system "$1" "$2" >/dev/null 2>&1
            buxton2ctl set-bool user "$1" "$2" >/dev/null 2>&1
        fi
    }
    set_buxton_int db/menu/support/softwareupdate/autoupdate 0
    set_buxton_bool db/apps/auto_update 0
    set_buxton_bool db/built-in-app-upgrader/server_upgrade 0
fi
for u in swu-auto-upgrade fw-update-service was-background-update; do
    printf '%s -> %s\n' "$u" "$(systemctl is-active "$u.service" 2>&1 | head -1)"
done
POOL=$(ps -ef | grep "launchpad-process-pool" | grep -v grep | tr -s " " | cut -d" " -f2 | head -1)
PIDS=$(ps -ef | grep -E "SWUAutoUpgrade|fw-update-service|was_background_update" | grep -v grep | tr -s " " | cut -d" " -f2)
for pid in $PIDS; do
    if [ "$pid" != "$$" ] && [ "$pid" != "1" ] && [ "$pid" != "$POOL" ]; then
        kill -9 "$pid" >/dev/null 2>&1 && echo "killed $pid"
    fi
done
exit 0
