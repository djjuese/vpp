#!/usr/bin/env python3
"""Phase 6 High-CPS & 10,000-Tunnel Dynamic IKEv2 Benchmark (Zero-OpenSSL).

Tests BOTH:
  - International IKEv2 (aes256gcm16-prfsha256-x25519 + ESP aes256gcm16)
  - Pure Chinese GM IKEv2 (sm4gcm16-prfsm3-sm2 + ESP sm4gcm16) with native
    M88STAR5 async TSSE hardware SM2-DH offload (zero OpenSSL plugin loaded!)
across:
  - 2,048-tunnel Create+Delete lifecycle CPS
  - 10,000 simultaneous live dynamic IKEv2 + CHILD_SAs (= 20,000 live VPP async ESP SAs)
"""

import subprocess
import sys
import time

M97 = "10.8.110.97"
M68 = "10.8.109.68"


def ssh(host, cmd, timeout=300):
    res = subprocess.run(
        ["ssh", "-o", "BatchMode=yes", f"root@{host}", cmd],
        capture_output=True,
        text=True,
        timeout=timeout,
    )
    if res.returncode != 0:
        raise RuntimeError(f"SSH {host} rc={res.returncode}:\n{res.stdout}\n{res.stderr}")
    return res.stdout


def write_remote(host, path, content):
    p = subprocess.run(
        ["ssh", "-o", "BatchMode=yes", f"root@{host}", f"cat > {path}"],
        input=content,
        text=True,
        capture_output=True,
        timeout=30,
    )
    if p.returncode != 0:
        raise RuntimeError(f"write {host}:{path} failed: {p.stderr}")


def charon_base_conf(threads):
    return f"""charon {{
  threads = {threads}
  install_routes = no
  dos_protection = no
  reuse_ikesa = no
  send_vendor_id = yes
  ikesa_table_size = 32768
  ikesa_table_segments = 128
  half_open_timeout = 60
  retransmit_tries = 5
  retransmit_timeout = 1.0
  filelog {{
    charon {{
      path = /var/log/charon.log
      append = no
      flush_line = yes
      default = 0
      lib = 1
    }}
  }}
}}
"""


def load_tester_conf(
    *,
    is_initiator,
    proposal,
    esp,
    auth="psk",
    initiators=0,
    iterations=0,
    init_limit=0,
    delete_after=False,
):
    psk_line = '  preshared_key = "Montage-LoadTest-PSK-2026"\n' if auth == "psk" else ""
    init_block = (
        f"  initiator = 192.168.1.1\n"
        f"  initiators = {initiators}\n"
        f"  iterations = {iterations}\n"
        f"  init_limit = {init_limit}\n"
        f"  delay = 0\n"
        f"  delete_after_established = {'yes' if delete_after else 'no'}\n"
        f"  shutdown_when_complete = no\n"
        if is_initiator
        else "  initiators = 0\n  iterations = 0\n"
    )
    return f"""load-tester {{
  load = yes
  enable = yes
{init_block}  responder = 192.168.1.2
  proposal = {proposal}
  esp = {esp}
  initiator_auth = {auth}
  responder_auth = {auth}
{psk_line}  initiator_tsi = 10.0.0.0/16
  initiator_tsr = 20.0.0.0/16
  request_virtual_ip = no
  ike_rekey = 0
  child_rekey = 0
  dpd_delay = 0
}}
"""


def reset_vpp_both():
    for host, wan, lan, wan_ip, lan_ip, tg_ip, tg_mac, peer_ip, local_net, remote_net in [
        (M97, "HundredGigabitEthernet5c/0/0", "HundredGigabitEthernet5c/0/1",
         "192.168.1.1/24", "192.168.10.1/24", "192.168.10.254", "10:70:fd:a4:30:96",
         "192.168.1.2", "10.0.0.0/16", "20.0.0.0/16"),
        (M68, "HundredGigabitEthernet3e/0/0", "HundredGigabitEthernet3e/0/1",
         "192.168.1.2/24", "192.168.20.1/24", "192.168.20.254", "10:70:fd:a4:30:97",
         "192.168.1.1", "20.0.0.0/16", "10.0.0.0/16"),
    ]:
        ssh(
            host,
            f"""set -e
pkill -TERM -x charon 2>/dev/null || true
sleep 0.5
pkill -9 -x charon 2>/dev/null || true
pkill -9 -x vpp_main 2>/dev/null || true
sleep 0.5
sysctl -w net.core.rmem_default=8388608 net.core.rmem_max=16777216 net.core.wmem_default=8388608 net.core.wmem_max=16777216 >/dev/null
/usr/bin/vpp -c /etc/vpp/startup.conf
for i in $(seq 1 30); do vppctl show version >/dev/null 2>&1 && break; sleep 0.5; done
vppctl set ipsec async mode on
vppctl set int state {wan} up
vppctl set int state {lan} up
vppctl set int ip address {wan} {wan_ip}
vppctl set int ip address {lan} {lan_ip}
vppctl set ip neighbor {lan} {tg_ip} {tg_mac} static
vppctl ip route add {local_net} via {tg_ip} {lan}
vppctl ip route add {remote_net} via {peer_ip} {wan}
vppctl lcp create {wan} host-if wan0
sleep 0.5
ip link set wan0 up
ip addr replace {wan_ip} dev wan0
""",
            timeout=60,
        )
    ssh(M68, "ping -c 2 -W 1 -I wan0 192.168.1.1 >/dev/null", timeout=15)


def run_cps(label, proposal, esp, initiators, iterations, init_limit):
    total = initiators * iterations
    print(f"\n=== {label} ({total} tunnels, {proposal} / {esp}, init_limit={init_limit}) ===", flush=True)
    reset_vpp_both()
    for host, threads in [(M68, 64), (M97, 64)]:
        write_remote(host, "/etc/strongswan.d/charon-logging.conf", charon_base_conf(threads))
    write_remote(M68, "/etc/strongswan.d/charon/load-tester.conf",
                 load_tester_conf(is_initiator=False, proposal=proposal, esp=esp))
    write_remote(M97, "/etc/strongswan.d/charon/load-tester.conf",
                 load_tester_conf(is_initiator=True, proposal=proposal, esp=esp,
                                  initiators=initiators, iterations=iterations,
                                  init_limit=init_limit, delete_after=True))
    ssh(M68, "rm -f /var/run/charon.pid /var/run/charon.vici /var/log/charon.log; setsid /usr/libexec/ipsec/charon </dev/null >/dev/null 2>&1 & sleep 2")
    ssh(M97, "rm -f /var/run/charon.pid /var/run/charon.vici /var/log/charon.log; setsid /usr/libexec/ipsec/charon </dev/null >/dev/null 2>&1 &")
    wait_script = f"""
python3 - << 'PYEOF'
import subprocess, time
t0 = time.monotonic()
auth_ok = del_ok = inv = 0
for _ in range(600):
    out = subprocess.run(["swanctl", "--counters"], capture_output=True, text=True).stdout
    for line in out.splitlines():
        if "ike-auth-out-resp" in line:
            auth_ok = int(line.split(":")[1].strip())
        elif "info-in-req" in line:
            del_ok = int(line.split(":")[1].strip())
        elif "invalid-spi" in line:
            inv = int(line.split(":")[1].strip())
    if auth_ok >= {total} and del_ok >= {total}:
        break
    time.sleep(0.1)
dt = time.monotonic() - t0
print(f"auth_ok={{auth_ok}} del_ok={{del_ok}} inv={{inv}} dt={{dt:.3f}}")
PYEOF
"""
    res = ssh(M68, wait_script, timeout=240).strip().splitlines()[-1]
    kv = dict(x.split("=") for x in res.split())
    auth_ok, del_ok, inv, dt = int(kv["auth_ok"]), int(kv["del_ok"]), int(kv["inv"]), float(kv["dt"])
    # Gracefully stop charon to flush tsse HW SM2 shutdown counters
    ssh(M97, "pkill -TERM -x charon || true; sleep 0.6")
    ssh(M68, "pkill -TERM -x charon || true; sleep 0.6")
    hw97 = ssh(M97, "grep -E 'tsse:.*(started|self-test|shutdown)|loaded plugins' /var/log/charon.log || true").strip()
    print(
        f"RESULT {label}: auth_ok={auth_ok}/{total}, del_ok={del_ok}/{total}, "
        f"invalid_spi={inv}, elapsed={dt:.2f}s, CPS={auth_ok/dt:.1f} tunnels/sec",
        flush=True,
    )
    for ln in hw97.splitlines():
        print(f"  [m97] {ln}", flush=True)


def run_concurrent_scale(label, proposal, esp, initiators, iterations, init_limit):
    total = initiators * iterations
    print(f"\n=== {label} ({total} live IKEv2+CHILD_SAs = {total*2} VPP SAs, {proposal}) ===", flush=True)
    reset_vpp_both()
    for host, threads in [(M68, 64), (M97, 64)]:
        write_remote(host, "/etc/strongswan.d/charon-logging.conf", charon_base_conf(threads))
    write_remote(M68, "/etc/strongswan.d/charon/load-tester.conf",
                 load_tester_conf(is_initiator=False, proposal=proposal, esp=esp))
    write_remote(M97, "/etc/strongswan.d/charon/load-tester.conf",
                 load_tester_conf(is_initiator=True, proposal=proposal, esp=esp,
                                  initiators=initiators, iterations=iterations,
                                  init_limit=init_limit, delete_after=False))
    ssh(M68, "rm -f /var/run/charon.pid /var/run/charon.vici /var/log/charon.log; setsid /usr/libexec/ipsec/charon </dev/null >/dev/null 2>&1 & sleep 2")
    ssh(M97, "rm -f /var/run/charon.pid /var/run/charon.vici /var/log/charon.log; setsid /usr/libexec/ipsec/charon </dev/null >/dev/null 2>&1 &")
    wait_script = f"""
python3 - << 'PYEOF'
import subprocess, time
t0 = time.monotonic()
est = 0
ho = 999
last_est = -1
stall = 0
for _ in range(900):
    out = subprocess.run(["swanctl", "--stats"], capture_output=True, text=True).stdout
    for line in out.splitlines():
        if line.startswith("IKE_SAs:"):
            parts = line.split()
            est = int(parts[1])
            ho = int(parts[3])
    if est >= {total} and ho == 0:
        break
    if est == last_est and est > 0:
        stall += 1
        if stall > 60:
            break
    else:
        last_est = est
        stall = 0
    time.sleep(0.1)
dt = time.monotonic() - t0
print(f"est={{est}} ho={{ho}} dt={{dt:.3f}}")
PYEOF
"""
    res = ssh(M68, wait_script, timeout=300).strip().splitlines()[-1]
    kv = dict(x.split("=") for x in res.split())
    established, half_open, dt = int(kv["est"]), int(kv["ho"]), float(kv["dt"])
    time.sleep(1.0)  # allow final async VPP API replies to drain
    m97_sas = ssh(M97, "vppctl show ipsec sa | grep -c 'protocol:esp'").strip()
    m68_sas = ssh(M68, "vppctl show ipsec sa | grep -c 'protocol:esp'").strip()
    m97_mem = ssh(M97, "swanctl --stats | grep mallinfo").strip()
    m68_mem = ssh(M68, "swanctl --stats | grep mallinfo").strip()
    ssh(M97, "pkill -TERM -x charon || true; sleep 1.0")
    ssh(M68, "pkill -TERM -x charon || true; sleep 1.0")
    hw97 = ssh(M97, "grep -E 'tsse:.*shutdown' /var/log/charon.log || true").strip()
    hw68 = ssh(M68, "grep -E 'tsse:.*shutdown' /var/log/charon.log || true").strip()
    print(
        f"RESULT {label}: established={established}/{total}, half_open={half_open}, "
        f"elapsed={dt:.2f}s, build_CPS={established/dt:.1f} tunnels/sec",
        flush=True,
    )
    print(f"  m97 VPP live ESP SAs={m97_sas}, {m97_mem}", flush=True)
    print(f"  m68 VPP live ESP SAs={m68_sas}, {m68_mem}", flush=True)
    if hw97:
        print(f"  m97 {hw97}", flush=True)
    if hw68:
        print(f"  m68 {hw68}", flush=True)


if __name__ == "__main__":
    # 1. International (Zero-OpenSSL, X25519 + AES-256-GCM + async kernel-vpp)
    run_cps("6A-1 Intl Create+Del CPS (Zero-OpenSSL)", "aes256gcm16-prfsha256-x25519", "aes256gcm16",
            initiators=32, iterations=64, init_limit=128)
    run_concurrent_scale("6A-2 Intl 10K Live Scale (Zero-OpenSSL)", "aes256gcm16-prfsha256-x25519", "aes256gcm16",
                         initiators=32, iterations=313, init_limit=128)
    # 2. Pure Chinese GM (Zero-OpenSSL, M88STAR5 HW Async SM2-DH + SM4-GCM + PRF-SM3)
    run_cps("6B-1 Pure-GM SM2-DH Create+Del CPS (M88STAR5 HW)", "sm4gcm16-prfsm3-sm2", "sm4gcm16",
            initiators=32, iterations=64, init_limit=128)
    run_concurrent_scale("6B-2 Pure-GM SM2-DH 10K Live Scale (M88STAR5 HW)", "sm4gcm16-prfsm3-sm2", "sm4gcm16",
                         initiators=32, iterations=313, init_limit=128)
