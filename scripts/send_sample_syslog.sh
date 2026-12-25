#!/usr/bin/env bash
# Simulate realtime security detector syslog events (UDP 5514)
set -euo pipefail

TARGET_HOST="${1:-127.0.0.1}"
TARGET_PORT="${2:-5514}"
NOW_SYSLOG=$(date "+%b %d %H:%M:%S")
NOW_ISO=$(date "+%Y-%m-%d %H:%M:%S")

echo "[1/2] Sending simulated HIGH (filechange) event for host 10.0.0.11..."
echo "<14>${NOW_SYSLOG} sec-detector(10.0.0.11): ${NOW_ISO} filechange status=0 /var/www/html/index.jsp" > "/dev/udp/${TARGET_HOST}/${TARGET_PORT}"

sleep 1

echo "[2/2] Sending simulated CRITICAL (webshell) event for host 10.0.0.11..."
echo "<14>${NOW_SYSLOG} sec-detector(10.0.0.11): ${NOW_ISO} webshell status=0 /var/www/html/uploads/cmd_shell.jsp" > "/dev/udp/${TARGET_HOST}/${TARGET_PORT}"

echo "[OK] Sample syslog events sent to ${TARGET_HOST}:${TARGET_PORT}."
