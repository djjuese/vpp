#!/usr/bin/env python3
"""Phase 4 strongSwan 6.2.0 + VPP (kernel-vpp) GM/T 0023-2023 Sec 6.4 (CPS) & 6.5 (Dynamic Scale) Benchmark."""

import subprocess
import sys
import time

M97 = "10.8.110.97"
M68 = "10.8.109.68"


def ssh(host, cmd, timeout=180):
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
  ikesa_table_size = 8192
  ikesa_table_segments = 64
  half_open_timeout = 60
  retransmit_tries = 5
  retransmit_timeout = 1.0
  filelog {{
    charon {{
      path = /var/log/charon.log
      append = no
      default = 0
    }}
  }}
}}
"""


def load_tester_conf(
    *,
    is_initiator,
    auth,
    initiators=0,
    iterations=0,
    init_limit=0,
    delete_after=False,
    shutdown=False,
):
    psk_line = '  preshared_key = "Montage-LoadTest-PSK-2026"\n' if auth == "psk" else ""
    init_block = (
        f"  initiator = 192.168.1.1\n"
        f"  initiators = {initiators}\n"
        f"  iterations = {iterations}\n"
        f"  init_limit = {init_limit}\n"
        f"  delay = 0\n"
        f"  delete_after_established = {'yes' if delete_after else 'no'}\n"
        f"  shutdown_when_complete = {'yes' if shutdown else 'no'}\n"
        if is_initiator
        else "  initiators = 0\n  iterations = 0\n"
    )
    return f"""load-tester {{
  load = yes
  enable = yes
{init_block}  responder = 192.168.1.2
  proposal = aes256gcm16-prfsha256-x25519
  esp = aes256gcm16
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
pkill -9 -x charon 2>/dev/null || true
pkill -9 -x vpp_main 2>/dev/null || true
sleep 0.5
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
    # Prime ARP between wan0 endpoints
    ssh(M68, "ping -c 2 -W 1 -I wan0 192.168.1.1 >/dev/null", timeout=15)


def run_cps(label, auth, initiators, iterations, init_limit):
    total = initiators * iterations
    print(f"\n=== {label} ({total} tunnels, auth={auth}, init_limit={init_limit}) ===", flush=True)
    reset_vpp_both()
    for host, threads in [(M68, 32), (M97, 64)]:
        write_remote(host, "/etc/strongswan.d/charon-logging.conf", charon_base_conf(threads))
    write_remote(M68, "/etc/strongswan.d/charon/load-tester.conf", load_tester_conf(is_initiator=False, auth=auth))
    write_remote(
        M97,
        "/etc/strongswan.d/charon/load-tester.conf",
        load_tester_conf(
            is_initiator=True,
            auth=auth,
            initiators=initiators,
            iterations=iterations,
            init_limit=init_limit,
            delete_after=True,
            shutdown=False,
        ),
    )
    ssh(M68, "nohup /usr/libexec/ipsec/charon </dev/null >/tmp/charon_cps.out 2>&1 & sleep 2")
    t0 = time.monotonic()
    ssh(M97, "nohup /usr/libexec/ipsec/charon </dev/null >/tmp/charon_cps.out 2>&1 &")
    # Poll inside a single SSH session on M68 (avoids sshd MaxStartups rate limit)
    wait_script = f"""
python3 - << 'PYEOF'
import subprocess, time
t0 = time.monotonic()
auth_ok = del_ok = inv = 0
for _ in range(360):
            out = subprocess.run(["ike-ctl", "counters"], capture_output=True, text=True).stdout
    for line in out.splitlines():
        if "ike-auth-out-resp" in line:
            auth_ok = int(line.split(":")[1].strip())
        elif "info-in-req" in line:
            del_ok = int(line.split(":")[1].strip())
        elif "invalid-spi" in line:
            inv = int(line.split(":")[1].strip())
    if auth_ok >= {total} and del_ok >= {total}:
        break
    time.sleep(0.2)
dt = time.monotonic() - t0
print(f"auth_ok={{auth_ok}} del_ok={{del_ok}} inv={{inv}} dt={{dt:.3f}}")
PYEOF
"""
    res = ssh(M68, wait_script, timeout=180).strip().splitlines()[-1]
    kv = dict(x.split("=") for x in res.split())
    auth_ok, del_ok, inv, dt = int(kv["auth_ok"]), int(kv["del_ok"]), int(kv["inv"]), float(kv["dt"])
    print(
        f"RESULT {label}: auth_ok={auth_ok}/{total}, del_ok={del_ok}/{total}, "
        f"invalid_spi={inv}, elapsed={dt:.2f}s, CPS={auth_ok/dt:.1f} tunnels/sec",
        flush=True,
    )


def run_concurrent_scale(label, auth, initiators, iterations, init_limit):
    total = initiators * iterations
    print(f"\n=== {label} ({total} simultaneous live IKEv2+CHILD_SAs = {total*2} VPP SAs) ===", flush=True)
    reset_vpp_both()
    for host, threads in [(M68, 32), (M97, 64)]:
        write_remote(host, "/etc/strongswan.d/charon-logging.conf", charon_base_conf(threads))
    write_remote(M68, "/etc/strongswan.d/charon/load-tester.conf", load_tester_conf(is_initiator=False, auth=auth))
    write_remote(
        M97,
        "/etc/strongswan.d/charon/load-tester.conf",
        load_tester_conf(
            is_initiator=True,
            auth=auth,
            initiators=initiators,
            iterations=iterations,
            init_limit=init_limit,
            delete_after=False,
            shutdown=False,
        ),
    )
    ssh(M68, "nohup /usr/libexec/ipsec/charon </dev/null >/tmp/charon_scale.out 2>&1 & sleep 2")
    ssh(M97, "nohup /usr/libexec/ipsec/charon </dev/null >/tmp/charon_scale.out 2>&1 &")
    wait_script = f"""
python3 - << 'PYEOF'
import subprocess, time
t0 = time.monotonic()
est = 0
ho = 999
for _ in range(600):
        out = subprocess.run(["ike-ctl", "stats"], capture_output=True, text=True).stdout
    for line in out.splitlines():
        if line.startswith("IKE_SAs:"):
            parts = line.split()
            est = int(parts[1])
            ho = int(parts[3])
    if est >= {total} and ho == 0:
        break
    time.sleep(0.25)
dt = time.monotonic() - t0
print(f"est={{est}} ho={{ho}} dt={{dt:.3f}}")
PYEOF
"""
    res = ssh(M68, wait_script, timeout=240).strip().splitlines()[-1]
    kv = dict(x.split("=") for x in res.split())
    established, half_open, dt = int(kv["est"]), int(kv["ho"]), float(kv["dt"])
    m97_sas = ssh(M97, "vppctl show ipsec sa | grep -c 'protocol:esp'").strip()
    m68_sas = ssh(M68, "vppctl show ipsec sa | grep -c 'protocol:esp'").strip()
    m97_mem = ssh(M97, "ike-ctl stats | grep mallinfo").strip()
    m68_mem = ssh(M68, "ike-ctl stats | grep mallinfo").strip()
    print(
        f"RESULT {label}: established={established}/{total}, half_open={half_open}, "
        f"elapsed={dt:.2f}s, build_CPS={established/dt:.1f} tunnels/sec",
        flush=True,
    )
    print(f"  m97 VPP live ESP SAs={m97_sas}, {m97_mem}", flush=True)
    print(f"  m68 VPP live ESP SAs={m68_sas}, {m68_mem}", flush=True)


if __name__ == "__main__":
    run_cps("4A-1 PSK CPS (real kernel-vpp)", "psk", initiators=16, iterations=63, init_limit=32)
    run_cps("4A-2 X.509 Pubkey CPS (real kernel-vpp)", "pubkey", initiators=16, iterations=32, init_limit=32)
    run_concurrent_scale("4B Dynamic Concurrent Scale", "psk", initiators=16, iterations=125, init_limit=32)
