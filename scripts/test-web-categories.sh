#!/usr/bin/env bash
# Smoke-test category policy without changing the appliance proxy or contacting the Internet.
set -euo pipefail
if [[ ${1:-} != --inside ]]; then
    [[ $# = 0 ]] || { echo "Usage: $0" >&2; exit 2; }
    exec unshare --user --map-root-user --net -- bash "$0" --inside
fi
[[ $(ip -o link show | wc -l) -eq 1 ]] || { echo "Requires a fresh network namespace" >&2; exit 2; }
if ! ip -o link show dev lo | grep -q '<[^>]*UP'; then ip link set lo up; fi
work=$(mktemp -d)
pids=()
cleanup() {
    if [[ ${#pids[@]} -gt 0 ]]; then kill "${pids[@]}" 2>/dev/null || true; wait "${pids[@]}" 2>/dev/null || true; fi
    rm -f -- "$work"/{hosts,social,gaming,threat,except,squid.conf,squid.log,origin.log,access.log,cache.log,squid.pid,index.html}
    rmdir -- "$work"
}
trap cleanup EXIT
cd "$work"
printf '127.0.0.1 allowed.ngfw.test social.ngfw.test exception.social.ngfw.test games.ngfw.test threat.ngfw.test\n' >hosts
printf '.social.ngfw.test\n' >social
printf '.games.ngfw.test\n' >gaming
printf '.threat.ngfw.test\n' >threat
printf 'exception.social.ngfw.test\n' >except
printf 'NGFW category test origin\n' >index.html
cat >squid.conf <<EOF
http_port 127.0.0.1:3130
visible_hostname ngfw-category-test
pid_filename $work/squid.pid
cache_log $work/cache.log
coredump_dir $work
hosts_file $work/hosts
logformat category %>a %>rm %ru %>Hs %{ngfw_category}note
access_log stdio:$work/access.log category
acl clients src 127.0.0.1/32
acl fixture_port port 18080
acl social dstdomain "$work/social"
acl gaming dstdomain "$work/gaming"
acl threat dstdomain "$work/threat"
acl exception dstdomain "$work/except"
acl tag_social annotate_transaction ngfw_category=social
acl tag_gaming annotate_transaction ngfw_category=gaming
acl tag_threat annotate_transaction ngfw_category=threat
acl tag_exception annotate_transaction ngfw_category=exception
http_access deny !clients
http_access deny !fixture_port
http_access deny threat tag_threat
http_access allow exception tag_exception
http_access deny social tag_social
http_access deny gaming tag_gaming
http_access allow clients
http_access deny all
cache deny all
EOF
python3 -m http.server 18080 --bind 127.0.0.1 >origin.log 2>&1 &
pids+=("$!")
squid -N -n "ngfwcategory$$" -f "$work/squid.conf" >squid.log 2>&1 &
pids+=("$!")
request() {
    curl --noproxy "" -sS --max-time 3 -o /dev/null -w '%{http_code}' \
        --proxy http://127.0.0.1:3130 "http://$1:18080/index.html"
}
ready=false
for i in {1..30}; do
    if [[ $(request allowed.ngfw.test 2>/dev/null) == 200 ]]; then ready=true; break; fi
    kill -0 "${pids[1]}" 2>/dev/null || break
    sleep .2
done
if ! "$ready"; then cat squid.log cache.log >&2; exit 1; fi
check() {
    local host=$1 expected=$2 label=$3 code
    code=$(request "$host")
    [[ $code == "$expected" ]] || { echo "$host expected $expected, got $code" >&2; exit 1; }
    if ! grep -Fq "http://$host:18080/index.html $expected $label" access.log; then
        echo "Missing category audit record for $host" >&2
        cat access.log >&2
        exit 1
    fi
    printf '%s HTTP %s (%s)\n' "$host" "$code" "$label"
}
check allowed.ngfw.test 200 -
check social.ngfw.test 403 social
check games.ngfw.test 403 gaming
check threat.ngfw.test 403 threat
check exception.social.ngfw.test 200 exception
