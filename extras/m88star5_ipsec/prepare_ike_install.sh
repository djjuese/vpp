#!/usr/bin/env bash
# Isolated lab only. Start a private build on an idle gateway.
# The existing VPP configuration must already include both NICs, linux-cp,
# an api-queue burst-us setting, IPsec fast paths and a dedicated crypto VF.
set -euo pipefail
umask 077
ulimit -c 0
case ${1:-} in
    initiator) wan=HundredGigabitEthernet5c/0/0; base=10 ;;
    responder) wan=HundredGigabitEthernet3e/0/0; base=20 ;;
    *) echo "usage: $0 initiator|responder" >&2; exit 2 ;;
esac
if pgrep -x 'vpp_main|vpp|charon|charon-systemd' >/dev/null || ip link show wan0 &>/dev/null; then
    echo "Expected an idle lab gateway without VPP, charon or wan0" >&2
    exit 1
fi
cd /tmp/cps13
for path in . bin; do
    [[ $(stat -c %u "$path") == 0 && -z $(find "$path" -maxdepth 0 -perm /022) ]]
done
for lib in libvlib.so.27.02 libvnet.so.27.02; do test -f "bin/$lib"; done
grep -q 'burst-us' /etc/vpp/startup.conf
grep -Eq 'dev 0000:(0b|64):0(2\.0|1\.7)$' /etc/vpp/startup.conf
# Keep VF 01.7 for VPP. The lab tssemgr allocates 01.0 and 02.0 first.
sed -e '/barrier-batch/d' -e '/burst-us/a\  barrier-batch 32' \
    -e 's/:02\.0$/:01.7/' /etc/vpp/startup.conf >startup.conf
LD_PRELOAD=$PWD/bin/libvlib.so.27.02:$PWD/bin/libvnet.so.27.02 \
    /usr/bin/vpp -c "$PWD/startup.conf" >boot.log 2>&1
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
for i in {1..8}; do
    addr="192.168.1.$((base+i))/24"
    if ((i>1)); then vppctl set int ip address "$wan" "$addr"; fi
    ip addr replace "$addr" dev wan0
done
vppctl ipsec spd add 901
for dir in inbound outbound; do
    for port in 500 4500; do
        vppctl ipsec policy add spd 901 "$dir" action bypass priority 1000 protocol 17 \
            local-port-range "$port-$port" remote-port-range "$port-$port"
    done
done
vppctl set interface ipsec spd "$wan" 901
vppctl show ipsec spd bindings | grep -F "901 -> $wan"
