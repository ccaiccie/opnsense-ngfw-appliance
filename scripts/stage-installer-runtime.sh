#!/usr/bin/env bash
# Copy only reviewed runtime source to the offline bundle; never start services.
set -euo pipefail
[[ $# == 1 ]] || { echo "Usage: $0 PAYLOAD-DIR" >&2; exit 2; }
payload=$(realpath -- "$1")
repo=$(cd -- "$(dirname -- "$0")/.." && pwd)
[[ -d $payload && $payload != / && -f $payload/runtime/opnsense.qcow2 ]]
if find "$payload" -type l -print -quit | grep -q .; then
  echo "Refusing a payload with symbolic links." >&2
  exit 3
fi
install -d -m 0755 "$payload/runtime/config/management" "$payload/runtime/config/opnsense"
install -m 0755 "$repo/installer/firstboot.sh" "$payload/runtime/firstboot.sh"
install -m 0755 "$repo/installer/install-payload.sh" "$payload/install-payload.sh"
for name in app.py apply_adapter.py audit.py model.py style.css telemetry.py; do
  install -m 0644 "$repo/management/$name" "$payload/runtime/config/management/$name"
done
install -m 0644 "$repo/opnsense/provision-dnsbl-catalog.php" "$payload/runtime/config/opnsense/provision-dnsbl-catalog.php"
(
  cd "$payload"
  list=$(mktemp)
  trap 'rm -f -- "$list"' EXIT
  find . -type f ! -name SHA256SUMS -print0 | sort -z | xargs -0 sha256sum > "$list"
  install -m 0644 "$list" SHA256SUMS
)
echo "Staged locked runtime and category catalog provisioning source; no lists downloaded."
