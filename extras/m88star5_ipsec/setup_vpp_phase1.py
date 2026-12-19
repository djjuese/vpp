#!/usr/bin/env python3
"""
Phase 1 VPP + M88STAR5 (DPDK 26.07 crypto_tsse) static IPsec deployment script
for m97 (Gateway A) and m68 (Gateway B), matching m39 TRex bothway.py (32 flows).
"""
import argparse
import math
import subprocess
import sys

VPP_PREFIX = "/home/vpp-build/vpp/build-root/install-vpp-native/vpp"
VPP_BIN = f"{VPP_PREFIX}/bin/vpp"
VPPCTL = f"{VPP_PREFIX}/bin/vppctl"

# 32 RSS-balanced outer tunnel IP pairs (GW-A <-> GW-B) from ipsec_A_sm4_gcm.cfg
TUNNEL_PAIRS = [
    ("192.168.1.1", "192.168.1.97"),
    ("192.168.1.3", "192.168.1.28"),
    ("192.168.1.2", "192.168.1.45"),
    ("192.168.1.5", "192.168.1.42"),
    ("192.168.1.4", "192.168.1.43"),
    ("192.168.1.6", "192.168.1.73"),
    ("192.168.1.7", "192.168.1.103"),
    ("192.168.1.8", "192.168.1.70"),
    ("192.168.1.9", "192.168.1.75"),
    ("192.168.1.10", "192.168.1.119"),
    ("192.168.1.11", "192.168.1.132"),
    ("192.168.1.12", "192.168.1.111"),
    ("192.168.1.13", "192.168.1.153"),
    ("192.168.1.14", "192.168.1.90"),
    ("192.168.1.15", "192.168.1.80"),
    ("192.168.1.16", "192.168.1.174"),
    ("192.168.1.17", "192.168.1.109"),
    ("192.168.1.18", "192.168.1.117"),
    ("192.168.1.19", "192.168.1.135"),
    ("192.168.1.20", "192.168.1.168"),
    ("192.168.1.21", "192.168.1.162"),
    ("192.168.1.22", "192.168.1.157"),
    ("192.168.1.23", "192.168.1.126"),
    ("192.168.1.24", "192.168.1.167"),
    ("192.168.1.25", "192.168.1.164"),
    ("192.168.1.26", "192.168.1.165"),
    ("192.168.1.27", "192.168.1.176"),
    ("192.168.1.29", "192.168.1.193"),
    ("192.168.1.30", "192.168.1.171"),
    ("192.168.1.31", "192.168.1.187"),
    ("192.168.1.32", "192.168.1.198"),
    ("192.168.1.33", "192.168.1.205"),
]

# M88STAR5 Gen5 VF BDF lists (16 VFs per host, 4 QPs per VF)
def make_vf_bdfs(bus_hex, count):
    bdfs = []
    for idx in range(1, count + 1):
        dev = idx // 8
        fn = idx % 8
        bdfs.append(f"0000:{bus_hex}:{dev:02x}.{fn}")
    return bdfs

HOSTS = {
    "m97": {
        "mgmt_ip": "10.8.110.97",
        "role": "A",
        "wan_bdf": "0000:5c:00.0",
        "lan_bdf": "0000:5c:00.1",
        "tsse_bus": "0b",
        "wan_ip": "192.168.1.250/24",
        "lan_ip": "14.0.0.254/24",
        "peer_wan_mac": "b8:ce:f6:74:5c:d2",
        "trex_lan_ip": "14.0.0.1",
        "trex_lan_mac": "10:70:fd:a4:30:96",
        "local_net": ("14.0.0.0", "14.0.0.255"),
        "remote_net": ("15.0.0.0", "15.0.0.255"),
        "remote_cidr": "15.0.0.0/24",
        "default_gw_wan": "192.168.1.97",
    },
    "m68": {
        "mgmt_ip": "10.8.109.68",
        "role": "B",
        "wan_bdf": "0000:3e:00.0",
        "lan_bdf": "0000:3e:00.1",
        "tsse_bus": "64",
        "wan_ip": "192.168.1.251/24",
        "lan_ip": "15.0.0.254/24",
        "peer_wan_mac": "10:70:fd:a4:42:96",
        "trex_lan_ip": "15.0.0.1",
        "trex_lan_mac": "10:70:fd:a4:30:97",
        "local_net": ("15.0.0.0", "15.0.0.255"),
        "remote_net": ("14.0.0.0", "14.0.0.255"),
        "remote_cidr": "14.0.0.0/24",
        "default_gw_wan": "192.168.1.1",
    },
}

ALGO_SPECS = {
    "aes-gcm-256": {
        "crypto_alg": "aes-gcm-256",
        "crypto_key": "1112131421222324313233344142434451525354616263647172737481828384",
        "salt": "0xdeadbeef",
        "integ_alg": None,
        "integ_key": None,
    },
    "aes-gcm-128": {
        "crypto_alg": "aes-gcm-128",
        "crypto_key": "11121314212223243132333441424344",
        "salt": "0xdeadbeef",
        "integ_alg": None,
        "integ_key": None,
    },
    "aes-cbc-128-sha256": {
        "crypto_alg": "aes-cbc-128",
        "crypto_key": "11121314212223243132333441424344",
        "salt": None,
        "integ_alg": "sha-256-128",
        "integ_key": "a1a2a3a4b1b2b3b4c1c2c3c4d1d2d3d4e1e2e3e4f1f2f3f40102030411121314",
    },
    "aes-cbc-256-sha256": {
        "crypto_alg": "aes-cbc-256",
        "crypto_key": "1112131421222324313233344142434451525354616263647172737481828384",
        "salt": None,
        "integ_alg": "sha-256-128",
        "integ_key": "a1a2a3a4b1b2b3b4c1c2c3c4d1d2d3d4e1e2e3e4f1f2f3f40102030411121314",
    },
}


def gen_startup_conf(host_name, qps, workers, num_vfs, cli_path):
    h = HOSTS[host_name]
    txq = workers + 1
    vf_bdfs = make_vf_bdfs(h["tsse_bus"], num_vfs)
    vf_lines = "\n".join(f"  dev {bdf}" for bdf in vf_bdfs)
    return f"""unix {{
  cli-listen /run/vpp/cli.sock
  log /tmp/vpp_{host_name}.log
  full-coredump
}}
api-segment {{ gid root }}
cpu {{
  main-core 0
  corelist-workers 1-{workers}
}}
buffers {{
  buffers-per-numa 262144
}}
dpdk {{
  dev {h['wan_bdf']} {{ num-rx-queues {qps} num-tx-queues {txq} num-rx-desc 2048 num-tx-desc 2048 name wan0 }}
  dev {h['lan_bdf']} {{ num-rx-queues {qps} num-tx-queues {txq} num-rx-desc 2048 num-tx-desc 2048 name lan0 }}
{vf_lines}
  no-multi-seg
}}
plugins {{
  plugin dpdk_plugin.so {{ enable }}
  plugin ikev2_plugin.so {{ disable }}
}}
"""


def gen_vpp_cli(host_name, algo_name, qps, workers, num_flows=32, async_mode=True):
    h = HOSTS[host_name]
    alg = ALGO_SPECS[algo_name]
    lines = [
        "set interface mtu 9000 wan0",
        "set interface mtu 9000 lan0",
        "set interface state wan0 up",
        "set interface state lan0 up",
        f"set interface ip address wan0 {h['wan_ip']}",
        f"set interface ip address lan0 {h['lan_ip']}",
        f"set ip neighbor lan0 {h['trex_lan_ip']} {h['trex_lan_mac']} static",
    ]

    # Pin RX queues symmetrically: workers 0..(qps-1) poll wan0, workers qps..(2*qps-1) poll lan0
    if workers >= 2 * qps:
        for q in range(qps):
            lines.append(f"set interface rx-placement wan0 queue {q} worker {q}")
            lines.append(f"set interface rx-placement lan0 queue {q} worker {qps + q}")

    # Static neighbors for all peer outer tunnel IPs
    peer_ips = set()
    for a_ip, b_ip in TUNNEL_PAIRS[:num_flows]:
        peer_ip = b_ip if h["role"] == "A" else a_ip
        peer_ips.add(peer_ip)
    for pip in sorted(peer_ips):
        lines.append(f"set ip neighbor wan0 {pip} {h['peer_wan_mac']} static")

    # Route remote LAN out wan0 (triggers outbound SPD on wan0)
    lines.append(f"ip route add {h['remote_cidr']} via {h['default_gw_wan']} wan0")

    # Async mode
    lines.append(f"set ipsec async mode {'on' if async_mode else 'off'}")

    # SPD on wan0
    lines.append("ipsec spd add 1")
    lines.append("set interface ipsec spd wan0 1")
    # Bypass already-encapsulated outbound ESP packets
    lines.append("ipsec policy add spd 1 priority 100 outbound action bypass protocol 50")

    # 32 bidirectional SAs & policies matching bothway.py (dport 4000..4031)
    async_flag = " async" if async_mode else ""
    for i in range(num_flows):
        a_ip, b_ip = TUNNEL_PAIRS[i]
        dport = 4000 + i
        odd_spi = 17 + 2 * i   # A -> B
        even_spi = 18 + 2 * i  # B -> A
        if h["role"] == "A":
            out_spi, in_spi = odd_spi, even_spi
            my_outer, peer_outer = a_ip, b_ip
        else:
            out_spi, in_spi = even_spi, odd_spi
            my_outer, peer_outer = b_ip, a_ip

        alg_str = f"crypto-alg {alg['crypto_alg']} crypto-key {alg['crypto_key']}"
        if alg["salt"]:
            alg_str += f" salt {alg['salt']}"
        if alg["integ_alg"]:
            alg_str += f" integ-alg {alg['integ_alg']} integ-key {alg['integ_key']}"

        # Outbound SA & policy (protect UDP dport)
        lines.append(
            f"ipsec sa add {out_spi} spi {out_spi} esp {alg_str} "
            f"tunnel src {my_outer} dst {peer_outer}{async_flag}"
        )
        lines.append(
            f"ipsec policy add spd 1 priority 10 outbound action protect sa {out_spi} "
            f"protocol 17 local-ip-range {h['local_net'][0]}-{h['local_net'][1]} "
            f"remote-ip-range {h['remote_net'][0]}-{h['remote_net'][1]} "
            f"local-port-range 0-65535 remote-port-range {dport}-{dport}"
        )

        # Inbound SA & policy (protect ESP outer src/dst)
        lines.append(
            f"ipsec sa add {in_spi} spi {in_spi} esp {alg_str} "
            f"tunnel src {peer_outer} dst {my_outer} inbound{async_flag}"
        )
        lines.append(
            f"ipsec policy add spd 1 priority 10 inbound action protect sa {in_spi} "
            f"protocol 50 local-ip-range {my_outer}-{my_outer} "
            f"remote-ip-range {peer_outer}-{peer_outer}"
        )

    return "\n".join(lines) + "\n"


def deploy_host(host_name, algo_name, qps, workers, num_vfs, num_flows, async_mode):
    h = HOSTS[host_name]
    cli_path = f"/tmp/vpp_{host_name}_phase1.cli"
    conf_path = f"/tmp/vpp_{host_name}_phase1.conf"
    cli_text = gen_vpp_cli(host_name, algo_name, qps, workers, num_flows, async_mode)
    conf_text = gen_startup_conf(host_name, qps, workers, num_vfs, cli_path)

    remote_script = f"""set -e
pkill -9 -x vpp_main 2>/dev/null || true
sleep 1
mkdir -p /run/vpp
cat > {cli_path} << 'EOF_CLI'
{cli_text}EOF_CLI
cat > {conf_path} << 'EOF_CONF'
{conf_text}EOF_CONF
{VPP_BIN} -c {conf_path}
sleep 3
{VPPCTL} exec {cli_path}
{VPPCTL} show dpdk cryptodev assignment
{VPPCTL} show interface
{VPPCTL} show ipsec all | tail -n 8
"""
    print(f"=== Deploying {host_name} ({h['mgmt_ip']}): algo={algo_name} qps={qps} workers={workers} vfs={num_vfs} async={async_mode} ===")
    res = subprocess.run(
        ["ssh", "-o", "BatchMode=yes", f"root@{h['mgmt_ip']}", remote_script],
        capture_output=True,
        text=True,
    )
    print(res.stdout)
    if res.returncode != 0:
        print(res.stderr, file=sys.stderr)
        sys.exit(res.returncode)


def main():
    p = argparse.ArgumentParser()
    p.add_argument("--algo", choices=list(ALGO_SPECS.keys()), default="aes-gcm-256")
    p.add_argument("--qps", type=int, default=4, help="RX queues per port (default 4 -> 8 workers)")
    p.add_argument("--workers", type=int, default=None, help="Total VPP worker threads (default 2*qps)")
    p.add_argument("--vfs", type=int, default=None, help="M88STAR5 VFs to pass (default ceil(workers/4))")
    p.add_argument("--flows", type=int, default=32)
    p.add_argument("--sync", action="store_true", help="Disable async mode (CPU baseline comparison)")
    p.add_argument("--hosts", nargs="+", default=["m97", "m68"], choices=["m97", "m68"])
    args = p.parse_args()

    workers = args.workers if args.workers is not None else 2 * args.qps
    num_vfs = args.vfs if args.vfs is not None else max(1, math.ceil(workers / 4))
    for host in args.hosts:
        deploy_host(host, args.algo, args.qps, workers, num_vfs, args.flows, not args.sync)


if __name__ == "__main__":
    main()
