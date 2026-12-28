#!/usr/bin/env bash
set -euo pipefail

place=/world
python -m tests.lab.world write "$place"
while read -r address; do
  ip address add "$address/32" dev lo
done < "$place/addresses"
for group in root tops cloud owner refuses balancer fails; do
  nsd -c "$place/$group.conf" 2> /dev/null
done
cat > "$place/unbound.conf" << 'END'
server:
 interface: 127.0.0.1
 module-config: "iterator"
 do-ip6: no
 username: ""
 chroot: ""
 use-syslog: no
 local-data: "db.office.supplier.nl. A 10.1.2.3"
remote-control:
 control-enable: no
END
unbound -c "$place/unbound.conf"
python /tests/lab/servers.py 205.251.198.1 20.50.1.1 2> "$place/web.log" &
echo "nameserver 127.0.0.1" > /etc/resolv.conf
export NO_COLOR=1 XDG_CACHE_HOME=/cache
mkdir -p /cache/strayrecord
cp "$place/ranges.json" /cache/strayrecord/
cd "$place"
tcpdump -i lo -nn -w "$place/traffic" 2> "$place/tcpdump.log" &
watcher=$!
until grep -q listening "$place/tcpdump.log"; do sleep 0.1; done

if [ $# -gt 0 ]; then
  "$@"
  exit
fi

check=(strayrecord check winkel.nl.zone --mine 52.29.0.0/16 --mine '*.int.winkel.nl' --mine-is-complete --http)
code=0
"${check[@]}" --all || code=$?
test "$code" = 1
code=0
"${check[@]}" --json --output report.json || code=$?
test "$code" = 1
test "$(stat -c %a report.json)" = 600
python -m tests.lab.world compare report.json

sleep 1
kill "$watcher"
wait "$watcher" || true
echo "packets of the program to anything but DNS and the web:"
tcpdump -nn -r "$place/traffic" 'not port 53 and not port 80' 2> /dev/null | tee "$place/others"
test ! -s "$place/others"
echo "requests other than GET /:"
grep -v '"GET / HTTP/1.1"' "$place/web.log" | tee "$place/requests" || true
test ! -s "$place/requests"
test "$(grep -c GET "$place/web.log")" = 8
echo "lab passed"
