#!/usr/bin/env bash
# Run in the isolated Noble amd64 build VM. Download only; no package installs.
set -euo pipefail
[[ $EUID == 0 && $# == 3 ]] || {
  echo 'Usage: sudo stage-offline-apt.sh NEW-APT-DIR PRIVATE-GNUPGHOME SIGNER-FINGERPRINT' >&2
  exit 2
}
. /etc/os-release
[[ $ID == ubuntu && $VERSION_ID == 24.04 && $(dpkg --print-architecture) == amd64 ]]
destination=$(realpath -m -- "$1")
signing_home=$(realpath -- "$2")
fingerprint=$3
[[ ! -e "$destination" && ! -L "$destination" && -d "$signing_home" ]]
[[ $fingerprint =~ ^[A-Fa-f0-9]{40}$ ]]
[[ $(stat -c %a -- "$signing_home") == 700 ]]
repo=$(cd -- "$(dirname -- "$0")/.." && pwd)
readarray -t packages < "$repo/installer/packages.noble-amd64.txt"
(( ${#packages[@]} > 0 ))
for package in "${packages[@]}"; do [[ $package =~ ^[a-z0-9][a-z0-9+.-]+$ ]]; done
for tool in apt-get apt-ftparchive dpkg-deb gpg gpgv; do command -v "$tool" >/dev/null; done
gpg --homedir "$signing_home" --batch --list-secret-keys "$fingerprint" >/dev/null
tmp=$(mktemp -d /var/tmp/ngfw-apt.XXXXXXXX)
cleanup() { rm -rf -- "$tmp"; }
trap cleanup EXIT
chmod 0755 "$tmp"
install -d -m 0755 "$tmp/download" "$tmp/out/pool" "$tmp/out/dists/noble/main/binary-amd64"
base=(--no-install-recommends -o Dir::State::status=/dev/null)
proxy=()
if [[ -n ${NGFW_BUILD_PROXY:-} ]]; then
  proxy=(-o "Acquire::http::Proxy=$NGFW_BUILD_PROXY" -o "Acquire::https::Proxy=$NGFW_BUILD_PROXY")
fi
if [[ -n ${NGFW_BUILD_APT_CACHE:-} ]]; then
  cache=$(realpath -- "$NGFW_BUILD_APT_CACHE")
  [[ $(stat -c '%u %a' -- "$cache") =~ ^0[[:space:]](700|750|755)$ ]]
  apt-get "${base[@]}" -o "Dir::Cache::archives=$tmp/download" -y --print-uris --download-only \
    install "${packages[@]}" > "$tmp/uris"
  apt-cache dumpavail > "$tmp/available"
  python3 - "$tmp" "$cache" <<'PY'
from hashlib import file_digest
from pathlib import Path
import re
import shlex
import shutil
import subprocess
import sys

tmp, cache = map(Path, sys.argv[1:])
expected = {}
for para in (tmp / "available").read_text(errors="replace").split("\n\n"):
    fields = dict(line.split(": ", 1) for line in para.splitlines()
                  if re.match(r"^(Package|Version|Architecture|SHA256): ", line))
    try:
        expected[(fields["Package"], fields["Version"], fields["Architecture"])] = fields["SHA256"]
    except KeyError:
        pass
for line in (tmp / "uris").read_text().splitlines():
    if not line.startswith("'"):
        continue
    _, name, size, *_ = shlex.split(line)
    if Path(name).name != name or not name.endswith(".deb"):
        raise SystemExit("Unexpected APT cache filename")
    src = cache / name
    if not src.is_file() or src.is_symlink() or src.stat().st_size != int(size):
        continue
    key = tuple(subprocess.check_output(
        ["dpkg-deb", "--showformat=${Package}\\n${Version}\\n${Architecture}\\n", "-W", src],
        text=True).splitlines())
    with src.open("rb") as handle:
        if file_digest(handle, "sha256").hexdigest() != expected.get(key):
            continue
    shutil.copyfile(src, tmp / "download" / name)
PY
fi
# An empty status forces download of dependencies even when already in the build VM.
apt-get "${base[@]}" "${proxy[@]}" -o "Dir::Cache::archives=$tmp/download" \
  -o Acquire::Retries=2 -y --download-only install "${packages[@]}"
shopt -s nullglob
for deb in "$tmp/download/"*.deb; do install -m 0644 -- "$deb" "$tmp/out/pool/"; done
(
  cd "$tmp/out"
  index=dists/noble/main/binary-amd64/Packages
  apt-ftparchive packages pool > "$index"
  test -s "$index"
  gzip -n -9 < "$index" > "$index.gz"
  for package in "${packages[@]}"; do
    version=$(awk -v p="$package" '$1=="Package:" {ok=$2==p} ok && $1=="Version:" {print $2; n++} END{if(n!=1) exit 3}' "$index")
    printf '%s=%s\n' "$package" "$version"
  done > install-package-list.txt
  apt-ftparchive -o APT::FTPArchive::Release::Origin=NGFW \
    -o APT::FTPArchive::Release::Label=NGFW-Offline \
    -o APT::FTPArchive::Release::Suite=noble \
    -o APT::FTPArchive::Release::Codename=noble \
    -o APT::FTPArchive::Release::Architectures=amd64 \
    -o APT::FTPArchive::Release::Components=main release dists/noble > Release
  mv -- Release dists/noble/Release
  gpg --homedir "$signing_home" --batch --no-tty --local-user "$fingerprint" \
    --output dists/noble/InRelease --clearsign dists/noble/Release
  gpg --homedir "$signing_home" --batch --export "$fingerprint" > ngfw-repo.gpg
  gpgv --keyring "$PWD/ngfw-repo.gpg" dists/noble/InRelease
)
# Independently ask APT to solve the pinned package list using only the signed local repository.
install -d -m 0755 "$tmp/lists"
printf 'deb [signed-by=%s] file:%s noble main\n' "$tmp/out/ngfw-repo.gpg" "$tmp/out" > "$tmp/sources.list"
local_only=(-o "Dir::Etc::sourcelist=$tmp/sources.list" -o Dir::Etc::sourceparts=- -o "Dir::State::lists=$tmp/lists")
apt-get "${local_only[@]}" -o APT::Update::Error-Mode=any update
readarray -t pinned < "$tmp/out/install-package-list.txt"
apt-get "${base[@]}" "${local_only[@]}" -s install "${pinned[@]}" > "$tmp/solve.txt"
printf 'Offline APT solver accepted %s packages and dependencies.\n' "${#pinned[@]}"
mv -T --no-clobber -- "$tmp/out" "$destination"
[[ ! -e "$tmp/out" && -f "$destination/dists/noble/InRelease" ]]
printf 'Offline repository: %s\n' "$destination"
