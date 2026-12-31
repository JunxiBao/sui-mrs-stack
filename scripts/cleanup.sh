#!/bin/bash
# Periodic disk & log cleanup script (Ubuntu 24.04)
# Designed to run daily via cron

set -u

LOG_FILE="/var/log/cleanup.log"
TS="$(date '+%Y-%m-%d %H:%M:%S')"

log() {
    echo "[$TS] $1" >> "$LOG_FILE"
}

{
    echo "========== Cleanup Started ($TS) =========="

    # 1. Trim systemd journal logs (keep last 3 days, max 200M)
    if command -v journalctl >/dev/null 2>&1; then
        journalctl --vacuum-time=3d
        journalctl --vacuum-size=200M
    fi

    # 2. Prune dangling Docker images
    if command -v docker >/dev/null 2>&1 && systemctl is-active --quiet docker; then
        docker image prune -f
    fi

    # 3. Clean apt cache
    if command -v apt-get >/dev/null 2>&1; then
        apt-get clean
        apt-get autoclean
    fi

    # 4. Remove rotated logs older than 7 days
    find /var/log -type f \( -name '*.gz' -o -name '*.[0-9]' \) -mtime +7 -delete 2>/dev/null

    # 5. Remove temp files older than 7 days
    find /tmp -type f -mtime +7 -delete 2>/dev/null

    # 6. Remove crash dumps older than 7 days
    find /var/crash -type f -mtime +7 -delete 2>/dev/null

    echo "----- Disk Usage After Cleanup -----"
    df -h / | tail -1

    echo "========== Cleanup Completed =========="
} >> "$LOG_FILE" 2>&1

# Cap cleanup log size at 1 MB
tail -c 1048576 "$LOG_FILE" > "$LOG_FILE.tmp" 2>/dev/null && mv "$LOG_FILE.tmp" "$LOG_FILE"

exit 0
