#!/bin/bash
# (44.1.2.3 stands for any website: dnsmasq filters answers from the reserved
# documentation ranges as DNS rebinding.)
# Boot OpenWrt (x86 container) with the rendered router config between a fake
# internet and fake LAN clients, and check that it behaves. Run on service as
# root, after build_image.yml. Touches nothing outside its own containers.
#   test_config.sh STAGE_DIR
set -uo pipefail
STAGE=$1; V=25.12.7; IMG=router-test:$V-2
fail=0
[ -s "$STAGE/etc/config/network" ] && [ -x "$STAGE/usr/sbin/router-apply" ] || { echo "no rendered config in $STAGE: run build_image.yml first"; exit 2; }
t() { local d=$1 want=$2; shift 2; local got; got=$("$@" 2>&1)
  if grep -qE -- "$want" <<<"$got"; then echo "PASS $d"; else echo "FAIL $d: wanted /$want/, got: ${got:0:300}"; fail=1; fi; }
clean() { docker rm -f rt-router rt-wan rt-pc rt-tv rt-svc >/dev/null 2>&1; }
trap clean EXIT; clean
if ! docker image inspect $IMG >/dev/null 2>&1; then
  printf 'FROM openwrt/rootfs:x86-64-v%s\nRUN mkdir -p /var/lock /var/run /tmp && apk update && apk add sqm-scripts prometheus-node-exporter-lua prometheus-node-exporter-lua-netstat && apk del odhcpd-ipv6only odhcp6c && rm -f /sbin/ujail\n' $V |
    docker build -q -t $IMG - || exit 1
fi
[ "${2:-}" = --build-only ] && exit
run() { docker run -d --network none --cap-add NET_ADMIN --cap-add NET_RAW --name "$@" >/dev/null; }
run rt-wan $IMG sleep 600
run rt-pc $IMG sleep 600
run rt-tv $IMG sleep 600
run rt-svc $IMG sleep 600
docker create --network none --cap-add NET_ADMIN --cap-add NET_RAW --sysctl net.ipv4.ip_forward=1 --name rt-router $IMG /sbin/init >/dev/null
tar -C "$STAGE" --owner=0 --group=0 --exclude=etc/ddwrt --exclude='*ddwrt-guard' -cf - etc usr | docker cp - rt-router:/
docker start rt-router >/dev/null
# tcp CONTAINER IP PORT, using the host's bash inside the container's network.
tcp() {
  nsenter -t "$(pid "$1")" -n timeout 2 bash -c "exec 3<>/dev/tcp/$2/$3" 2>&1
  case $? in 0) echo OPEN ;; 124) echo TIMEOUT ;; esac; }
pid() { docker inspect -f '{{.State.Pid}}' "$1"; }
link() { # router-port peer-container peer-mac
  ip link add "rt$1" type veth peer name "rp$1" || exit 1
  ip link set "rt$1" netns "$(pid rt-router)" name "$1"
  ip link set "rp$1" netns "$(pid "$2")" name eth0
  docker exec "$2" ip link set eth0 address "$3" up; }
link wan rt-wan 02:00:00:00:00:01
link lan1 rt-pc 10:ff:e0:89:9f:54
link lan2 rt-tv 00:7c:2d:ac:2b:3a
link lan3 rt-svc bc:24:11:52:91:25
ip link add rtl4 type dummy; ip link set rtl4 netns "$(pid rt-router)" name lan4
W="docker exec rt-wan" R="docker exec rt-router" PC="docker exec rt-pc" TV="docker exec rt-tv" SVC="docker exec rt-svc"
$W sh -c 'ip a add 198.51.100.1/24 dev eth0; for i in 1.1.1.1 8.8.8.8 44.1.2.3; do ip a add $i/32 dev lo; done; ip link set lo up
 dnsmasq --conf-file=/dev/null --no-resolv --no-hosts --address=/#/44.1.2.3 --address=/files.levantine.io/10.69.69.50 --address=/evil.example/10.69.69.50 --dhcp-range=198.51.100.50,198.51.100.60 --dhcp-leasefile=/tmp/l --log-dhcp --log-facility=/tmp/dns.log
 mkdir -p /tmp/w; echo internet > /tmp/w/index.html; uhttpd -h /tmp/w -p 80 -p 853'
for i in $(seq 40); do $R ip -4 a show wan 2>/dev/null | grep -q 198.51 && $R nft list ruleset 2>/dev/null | grep -q TV-DNS &&
  [ "$($R sh -c 'netstat -lnu | grep -cE ":(67|5354) "' 2>/dev/null)" -ge 2 ] && break; sleep 1; done
[ $i -lt 40 ] || { echo "FAIL: the router did not come up"; docker exec rt-router logread | tail -20; exit 1; }
# Clients: DHCP, then use what they were given. One after the other: dnsmasq
# pings a pool address for 3 s before offering it and answers nobody meanwhile,
# and busybox udhcpc gives up after 3 tries (real clients keep trying).
for c in rt-pc rt-tv rt-svc; do docker exec $c sh -c 'mkdir -p /tmp; cat > /tmp/s <<"S"
#!/bin/sh
[ "$1" = bound ] || exit 0
ip a add $ip/24 dev eth0; ip r add default via $router; echo "ip=$ip dns=$dns lease=$lease wpad=$wpad" > /tmp/lease
S
chmod +x /tmp/s; udhcpc -i eth0 -s /tmp/s -n -q -t 15 -T 1 -O 252 >/dev/null 2>&1'; done
t "wan uses DD-WRT's MAC" '24:f5:a2:2d:bd:a9' $R ip link show wan
t "wan DHCP seen with that MAC" '24:f5:a2:2d:bd:a9' $W cat /tmp/l
t "lan address" '10\.69\.69\.1/24' $R ip -4 a show br-lan
t "PC gets its static lease, the router as only DNS, 24h" 'ip=10.69.69.117 dns=10.69.69.1 lease=86400' $PC cat /tmp/lease
t "service keeps public DNS" 'ip=10.69.69.50 dns=1.1.1.1 8.8.8.8 lease' $SVC cat /tmp/lease
for n in immich livecam; do
  t "PC: $n is service at home" '10\.69\.69\.50' $PC nslookup -type=a $n.levantine.io 10.69.69.1
  t "TV: $n is service at home" '10\.69\.69\.50' $TV nslookup -type=a $n.levantine.io 1.1.1.1; done
t "PC: our public names may point home" '10\.69\.69\.50' $PC nslookup -type=a files.levantine.io 10.69.69.1
t "PC: nobody else's may (rebinding)" '^0$' $PC sh -c 'nslookup -type=a evil.example 10.69.69.1 | grep -c 10.69.69.50'
t "PC: other sites resolve via the router" '44.1.2.3' $PC nslookup example.com 10.69.69.1
t "Firefox told to keep the router's DNS" 'NXDOMAIN' $PC nslookup -type=a use-application-dns.net 10.69.69.1
t "TV gets a pool address" 'ip=10\.69\.69\.1([0-3][0-9]|4[0-9]) ' $TV cat /tmp/lease
t "PC reaches the internet (NAT)" internet $PC wget -T 5 -qO- http://44.1.2.3/
t "PC: samsung.com not blocked" '44.1.2.3' $PC nslookup samsung.com 1.1.1.1
t "PC: port 853 open" internet $PC wget -T 5 -qO- http://44.1.2.3:853/
t "TV: samsung.com blocked, asking 1.1.1.1" 'Address: 0.0.0.0' $TV nslookup samsung.com 1.1.1.1
t "TV: subdomain blocked, asking 8.8.8.8" 'Address: 0.0.0.0' $TV nslookup ads.samsungads.com 8.8.8.8
t "TV: other sites resolve" '44.1.2.3' $TV nslookup netflix.com 1.1.1.1
t "TV: livecam-lan is local" '10.69.69.50' $TV nslookup livecam-lan.levantine.io 1.1.1.1
t "TV reaches the internet" internet $TV wget -T 5 -qO- http://44.1.2.3/
t "TV: port 853 refused" 'refused' tcp rt-tv 44.1.2.3 853
t "router resolves names" '44.1.2.3' $R nslookup example.com 127.0.0.1
t "exporter has wan counters" 'node_network_receive_bytes_total\{device="wan"\} [0-9]' $PC wget -T 5 -qO- http://10.69.69.1:9100/metrics
WIP=$($R ip -4 -o a show wan | awk '{print $4}' | cut -d/ -f1)
for p in 22 53 80 9100; do 
  t "from the internet: port $p closed" TIMEOUT tcp rt-wan "$WIP" $p; done
for p in 22 53 9100; do t "from the LAN: port $p open" OPEN tcp rt-pc 10.69.69.1 $p; done
# LuCI only from service (firewall.j2 luci_only_service).
t "LuCI refused from a LAN client" 'refused' tcp rt-pc 10.69.69.1 80
t "LuCI open from service" OPEN tcp rt-svc 10.69.69.1 80
t "no IPv6 announcements" '^0$' $R sh -c 'ps w | grep -c "[o]dhcp"'
t "sqm upload shaper" 'cake .*bandwidth 100Mbit.*dual-srchost nat' $R tc qdisc show dev wan
t "sqm download shaper" 'cake .*bandwidth 600Mbit.*dual-dsthost nat.*ingress' $R tc qdisc show dev ifb4wan
t "no offloading" '^0$' $R sh -c 'nft list ruleset | grep -c flowtable'
t "root password set" '^root:\$6\$' $R grep ^root: /etc/shadow
# router-apply: unconfirmed change is undone, confirmed one stays, bad syntax refused.
$R sh -c 'rm -rf /tmp/s2; mkdir -p /tmp/s2/etc/config; sed "s/10.69.69.1.$/10.69.69.9'"'"'/" /etc/config/network > /tmp/s2/etc/config/network'
$R env ROUTER_APPLY_TIMEOUT=6 router-apply apply /tmp/s2 >/dev/null; sleep 5
t "apply: bad address live" '10.69.69.9/24' $R ip -4 a show br-lan
sleep 14
t "apply: undone by itself" '10.69.69.1/24' $R ip -4 a show br-lan
t "apply: nothing left pending" 'none' $R sh -c 'ls /etc/router-undo 2>/dev/null || echo none'
t "apply: internet still works after undo" internet $PC wget -T 5 -qO- http://44.1.2.3/
$R sh -c 'cp /etc/config/system /tmp/s2/etc/config/system; rm /tmp/s2/etc/config/network; sed -i s/256/128/ /tmp/s2/etc/config/system; ROUTER_APPLY_TIMEOUT=4 router-apply apply /tmp/s2; sleep 2; router-apply confirm' >/dev/null; sleep 5
t "apply: confirmed change stays" "128" $R uci get system.@system[0].log_size
$R sh -c "echo \"config 'broken\" > /tmp/s2/etc/config/system"
t "apply: bad syntax refused" 'bad syntax' $R router-apply apply /tmp/s2
[ $fail = 0 ] && echo "ALL PASS" || { echo "--- router log"; $R logread | grep -iE 'err|fail|warn' | tail -15; }
exit $fail
