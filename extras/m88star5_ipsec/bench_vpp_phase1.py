#!/usr/bin/env python3
"""
Phase 1 VPP + M88STAR5 automated traffic verification & NDR binary-search benchmark
using m39 TRex STL API (bothway.py) and m97/m68 VPP error counters.
"""
import argparse
import json
import subprocess
import sys

TREX_HOST = "10.8.98.39"
M97_HOST = "10.8.110.97"
M68_HOST = "10.8.109.68"
VPPCTL = "/home/vpp-build/vpp/build-root/install-vpp-native/vpp/bin/vppctl"


def run_trex_trial(l2_size, qps, rate_gbps, duration, mode="bidi", flows=None):
    """Run one TRex trial at rate_gbps PER PORT (bidi sends rate_gbps on port 0 and port 1)."""
    tunables = ["--qps", str(qps), "--l2", str(l2_size)]
    if flows is not None:
        tunables += ["--num-flows", str(flows)]
    ports = [0, 1] if mode == "bidi" else [0]
    remote_py = f"""import json, sys, time
sys.path.insert(0, '/home/montage/trex/v3.08/automation/trex_control_plane/interactive')
from trex.stl.api import STLClient, STLProfile

c = STLClient()
c.connect()
c.reset(ports=[0, 1])
p0 = STLProfile.load('/home/montage/trex/bothway.py', direction=0, tunables={tunables!r})
c.add_streams(p0.get_streams(), ports=[0])
if {mode!r} == 'bidi':
    p1 = STLProfile.load('/home/montage/trex/bothway.py', direction=1, tunables={tunables!r})
    c.add_streams(p1.get_streams(), ports=[1])
c.clear_stats()
c.start(ports={ports!r}, mult='{rate_gbps:.3f}gbps', duration={duration})
c.wait_on_traffic(ports={ports!r})
time.sleep(0.5)
stats = c.get_stats()
c.disconnect()
out = {{
    'p0_tx': stats[0]['opackets'], 'p0_rx': stats[0]['ipackets'],
    'p1_tx': stats[1]['opackets'], 'p1_rx': stats[1]['ipackets'],
    'p0_tx_b': stats[0]['obytes'], 'p0_rx_b': stats[0]['ibytes'],
    'p1_tx_b': stats[1]['obytes'], 'p1_rx_b': stats[1]['ibytes'],
}}
print(json.dumps(out))
"""
    res = subprocess.run(
        ["ssh", "-o", "BatchMode=yes", f"root@{TREX_HOST}", "python3", "-"],
        input=remote_py,
        capture_output=True,
        text=True,
    )
    if res.returncode != 0:
        raise RuntimeError(f"TRex failed: {res.stderr}\n{res.stdout}")
    # Parse last JSON line
    for line in reversed(res.stdout.strip().splitlines()):
        line = line.strip()
        if line.startswith("{") and line.endswith("}"):
            data = json.loads(line)
            break
    else:
        raise RuntimeError(f"No JSON from TRex: {res.stdout}")

    if mode == "bidi":
        tx_pkts = data["p0_tx"] + data["p1_tx"]
        rx_pkts = data["p0_rx"] + data["p1_rx"]
        rx_bytes = data["p0_rx_b"] + data["p1_rx_b"]
    else:
        tx_pkts = data["p0_tx"]
        rx_pkts = data["p1_rx"]
        rx_bytes = data["p1_rx_b"]

    lost = tx_pkts - rx_pkts
    loss_pct = (lost * 100.0 / tx_pkts) if tx_pkts > 0 else 100.0
    l2_gbps = (rx_bytes * 8.0) / (duration * 1e9)
    mpps = rx_pkts / (duration * 1e6)
    return {
        "tx_pkts": tx_pkts,
        "rx_pkts": rx_pkts,
        "lost": lost,
        "loss_pct": loss_pct,
        "l2_gbps": l2_gbps,
        "mpps": mpps,
        "raw": data,
    }


def check_vpp_errors(host):
    res = subprocess.run(
        ["ssh", "-o", "BatchMode=yes", f"root@{host}", f"{VPPCTL} show errors"],
        capture_output=True,
        text=True,
    )
    return res.stdout.strip()


def clear_vpp_errors(host):
    subprocess.run(
        ["ssh", "-o", "BatchMode=yes", f"root@{host}", f"{VPPCTL} clear errors"],
        capture_output=True,
        text=True,
    )


def find_ndr(l2_size, qps, mode, duration, max_port_gbps, steps, flows):
    # First check max rate
    low = 0.0
    high = max_port_gbps
    best = None

    # Quick probe at initial guess
    probe = min(max_port_gbps, 50.0 if l2_size >= 1024 else 10.0)
    r = run_trex_trial(l2_size, qps, probe, duration, mode=mode, flows=flows)
    if r["lost"] == 0:
        low = probe
        best = (probe, r)
    else:
        high = probe

    for _ in range(steps):
        mid = (low + high) / 2.0
        if mid < 0.05:
            break
        r = run_trex_trial(l2_size, qps, mid, duration, mode=mode, flows=flows)
        if r["lost"] == 0:
            low = mid
            best = (mid, r)
        else:
            high = mid

    # Final verification run at 98% of found NDR (or exact low) with longer duration
    if best is None:
        return {"ndr_port_gbps": 0.0, "l2_gbps": 0.0, "mpps": 0.0, "lost": -1}
    port_rate, r = best
    return {
        "ndr_port_gbps": port_rate,
        "l2_gbps": r["l2_gbps"],
        "mpps": r["mpps"],
        "tx_pkts": r["tx_pkts"],
        "rx_pkts": r["rx_pkts"],
        "lost": r["lost"],
    }


def main():
    p = argparse.ArgumentParser()
    p.add_argument("--mode", choices=["bidi", "uni"], default="bidi")
    p.add_argument("--qps", type=int, default=4)
    p.add_argument("--flows", type=int, default=None)
    p.add_argument("--sizes", nargs="+", type=int, default=[1428])
    p.add_argument("--rate", type=float, default=None, help="Fixed per-port Gbps (smoke test)")
    p.add_argument("--duration", type=int, default=5)
    p.add_argument("--ndr", action="store_true", help="Run binary-search 0-loss NDR")
    p.add_argument("--steps", type=int, default=6)
    p.add_argument("--max-port-gbps", type=float, default=98.0)
    p.add_argument("--show-errors", action="store_true")
    args = p.parse_args()

    clear_vpp_errors(M97_HOST)
    clear_vpp_errors(M68_HOST)

    for sz in args.sizes:
        if args.ndr:
            max_g = args.max_port_gbps
            if args.mode == "bidi" and max_g > 60.0:
                max_g = 60.0  # PCIe Gen3 x16 dual-port ceiling ~105Gbps total
            res = find_ndr(sz, args.qps, args.mode, args.duration, max_g, args.steps, args.flows)
            print(
                f"NDR [{args.mode} L2={sz}B qps={args.qps}]: "
                f"total_L2={res['l2_gbps']:.2f} Gbps, mpps={res['mpps']:.3f} Mpps, "
                f"port_rate={res['ndr_port_gbps']:.2f} Gbps, lost={res['lost']}"
            )
        else:
            rate = args.rate if args.rate is not None else 10.0
            res = run_trex_trial(sz, args.qps, rate, args.duration, mode=args.mode, flows=args.flows)
            print(
                f"SMOKE [{args.mode} L2={sz}B qps={args.qps} rate={rate}Gbps/port]: "
                f"tx={res['tx_pkts']} rx={res['rx_pkts']} lost={res['lost']} "
                f"({res['loss_pct']:.6f}%) total_L2={res['l2_gbps']:.2f} Gbps mpps={res['mpps']:.3f}"
            )

    if args.show_errors:
        print("\n=== m97 show errors ===")
        print(check_vpp_errors(M97_HOST))
        print("\n=== m68 show errors ===")
        print(check_vpp_errors(M68_HOST))


if __name__ == "__main__":
    main()
