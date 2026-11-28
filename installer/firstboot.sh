#!/usr/bin/env bash
# Local management credential enrollment. No daemon, QEMU instance or bridge is started.
set -euo pipefail
umask 077
[[ $EUID == 0 ]] || { echo 'Run this from the appliance console with sudo.' >&2; exit 2; }
[[ $# == 1 && ( $1 == status || $1 == enroll-console ) ]] || { echo "Usage: $0 {status|enroll-console}" >&2; exit 2; }
runtime=/opt/ngfw/runtime
state=/var/lib/ngfw/firstboot.state
[[ -f $state && ! -L $state && -d $runtime && ! -L $runtime ]] || exit 3
current=$(<"$state")
if [[ $1 == status ]]; then
  case $current in
    pending-local-enrollment|console-enrolled-runtime-locked) printf '%s\n' "$current";;
    *) echo 'Unrecognized appliance enrollment state.' >&2; exit 3;;
  esac
  exit 0
fi
local_console() {
  [[ -t 0 && -t 1 ]] || return 1
  # sudo's default use_pty option may put this script on a PTY. Check
  # the calling process chain for the actual text/serial login terminal.
  local pid=$$ term depth
  for ((depth=0; depth<16 && pid>1; depth++)); do
    term=$(ps -o tty= -p "$pid" | tr -d '[:space:]') || return 1
    [[ $term =~ ^(tty[0-9]+|ttyS[0-9]+|hvc[0-9]+)$ ]] && return 0
    pid=$(ps -o ppid= -p "$pid" | tr -d '[:space:]') || return 1
    [[ $pid =~ ^[0-9]+$ ]] || return 1
  done
  return 1
}
local_console || {
  echo 'Enrollment requires a local text or hypervisor serial console; SSH and desktop terminal multiplexers are not accepted.' >&2
  exit 4
}
exec 9>/run/ngfw-firstboot.lock
flock -n 9 || { echo 'Enrollment is already running.' >&2; exit 4; }
[[ $(<"$state") == pending-local-enrollment ]] || { echo 'Console enrollment already completed or is not permitted.' >&2; exit 4; }
test -f "$runtime/config/management/app.py"
# Refuse if a stock vendor listener has been activated by some other process.
for sidecar in alloy docker grafana-server loki prometheus prometheus-node-exporter squid zeek nfdump; do
  if systemctl is-active --quiet "$sidecar.service"; then
    printf 'Stop the active %s service before enrollment.\n' "$sidecar" >&2
    exit 4
  fi
done
if ! getent passwd ngfw-console >/dev/null; then
  useradd --system --user-group --no-create-home --home-dir /var/lib/ngfw-console --shell /usr/sbin/nologin ngfw-console
fi
test "$(getent passwd ngfw-console | cut -d: -f6-7)" = '/var/lib/ngfw-console:/usr/sbin/nologin'
[[ $(id -u ngfw-console) =~ ^[1-9][0-9]*$ ]] || exit 4
test ! -L /var/lib/ngfw-console
install -d -m 0700 -o ngfw-console -g ngfw-console /var/lib/ngfw-console
next=$(mktemp /var/lib/ngfw/.firstboot.XXXXXXXX)
trap 'rm -f -- "$next"' EXIT
printf '%s\n' console-enrolled-runtime-locked > "$next"
(
  cd "$runtime/config"
  if [[ ! -e /var/lib/ngfw-console/password-verifier.json ]]; then
    runuser -u ngfw-console -- python3 -B -m management.app --init --username admin --state-dir /var/lib/ngfw-console
  fi
  runuser -u ngfw-console -- python3 -B -c 'from pathlib import Path; from management.app import read_verifier; r=read_verifier(Path("/var/lib/ngfw-console/password-verifier.json")); assert r["username"]=="admin" and r["must_change_password"]'
)
mv -fT -- "$next" "$state"
printf '%s\n' 'Management credential enrolled. The firewall VM, vendor listeners and physical network remain locked. This step does not enable them.'
