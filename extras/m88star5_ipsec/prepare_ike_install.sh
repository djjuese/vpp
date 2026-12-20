#!/usr/bin/env bash
# Isolated lab only. Start a private build on an idle gateway.
# The existing VPP configuration must already include both NICs, linux-cp,
# an api-queue burst-us setting, IPsec fast paths and a dedicated crypto VF.
set -euo pipefail
umask 077
ulimit -c 0
case ${1:-} in
    initiator) wan=HundredGigabitEthernet5c/0/0; base=10; peer=b8:ce:f6:74:5c:d2 ;;
    responder) wan=HundredGigabitEthernet3e/0/0; base=40; peer=10:70:fd:a4:42:96 ;;
    *) echo "usage: $0 initiator|responder" >&2; exit 2 ;;
esac
if pgrep -x 'vpp_main|vpp|charon|charon-systemd' >/dev/null || ip link show wan0 &>/dev/null; then
    echo "Expected an idle lab gateway without VPP, charon or wan0" >&2
    exit 1
fi
cd /tmp/cps13
for path in . bin vpp_plugins; do
    [[ $(stat -c %u "$path") == 0 && -z $(find "$path" -maxdepth 0 -perm /022) ]]
done
for lib in libvlib.so.27.02 libvnet.so.27.02; do test -f "bin/$lib"; done
grep -q 'burst-us' /etc/vpp/startup.conf
grep -Eq 'dev 0000:(0b|64):0(2\.0|1\.7)$' /etc/vpp/startup.conf
# Keep VF 01.7 for VPP. The lab tssemgr allocates 01.0 and 02.0 first.
test -f vpp_plugins/ike_ring_plugin.so
# Use the two lab machines' existing hugepage, PCI and fast-path settings.
sed -e '/barrier-batch/d' -e '/burst-us/c\  burst-us 950\n  barrier-batch 128' \
    -e 's/:02\.0$/:01.7/' -e 's/corelist-workers 2-5/corelist-workers 2-2/' \
    -e 's/num-rx-queues 4 num-tx-queues 4/num-rx-queues 1 num-tx-queues 1 num-rx-desc 8192 num-tx-desc 2048/' \
    -e '/^plugins {/a\  add-path /tmp/cps13/vpp_plugins' \
    -e '/plugin ipip_plugin.so/a\  plugin ike_ring_plugin.so { enable }' \
    -e 's/spd-fast-path-num-buckets [0-9]*/spd-fast-path-num-buckets 131072/' \
    /etc/vpp/startup.conf >startup.ike20.conf
for setting in 'corelist-workers 2-2' 'num-rx-desc 8192' 'plugin ike_ring_plugin.so { enable }'; do
    grep -Fq "$setting" startup.ike20.conf
done
LD_PRELOAD=$PWD/bin/libvlib.so.27.02:$PWD/bin/libvnet.so.27.02 \
    /usr/bin/vpp -c "$PWD/startup.ike20.conf" >boot.log 2>&1
for i in {1..100}; do
    if vppctl show version &>/dev/null; then break; fi
    sleep .2
done
vppctl show ipsec installation | grep 'total_sa=0'
vppctl set ipsec async mode on
vppctl set int state "$wan" up
vppctl set int ip address "$wan" "192.168.1.$((base+1))/24"
vppctl lcp create "$wan" host-if wan0
sleep .4
ip link set wan0 up
vppctl ike-ring create queues 16
vppctl ike-ring set interface "$wan"
for i in {1..16}; do
    addr="192.168.1.$((base+i))/24"
    if ((i>1)); then vppctl set int ip address "$wan" "$addr"; fi
    ip addr replace "$addr" dev wan0
    vppctl ike-ring set queue "$((i-1))" local "${addr%/*}"
done
vppctl ipsec reserve 210000
vppctl ipsec spd add 901
for dir in inbound outbound; do
    for port in 500 4500; do
        vppctl ipsec policy add spd 901 "$dir" action bypass priority 1000 protocol 17 \
            local-port-range "$port-$port" remote-port-range "$port-$port"
    done
done
vppctl set interface ipsec spd "$wan" 901
vppctl show ipsec spd bindings | grep -F "901 -> $wan"
vppctl ike-ring set peer-mac "$peer"
vppctl ike-ring enable
vppctl show ike-ring | grep -F "ike-ring enabled 1 queues 16 workers 2"
vppctl show crypto engines | grep dpdk_cryptodev
