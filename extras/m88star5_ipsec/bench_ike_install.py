#!/usr/bin/env python3
"""Measure live SM2 IKEv2 + SM4-GCM CHILD + bidirectional VPP PROTECT installation.
For idle, isolated test gateways with VPP running and a private build in /tmp/cps13/bin.
"""
import argparse
import json
import re
import secrets
import shlex
import subprocess
import time

REMOTE = r'''
import fcntl, json, os, re, subprocess, sys, time, resource
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
os.chdir('/tmp/cps13')
for path in (Path.cwd(),Path('bin')):
    info=path.stat()
    if info.st_uid or info.st_mode & 0o022: raise RuntimeError("Unsafe staging directory")
os.umask(0o077)
resource.setrlimit(resource.RLIMIT_CORE, (0,0))
lock=open('ike-install.lock','a')
fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
a = json.loads(input())
n = a["total"]
def run(*cmd):
    return subprocess.check_output(cmd, text=True, stderr=subprocess.DEVNULL, timeout=60)
def installation():
    out = run('vppctl','show','ipsec','installation')
    return list(map(int,re.search(r'async_esp_in=(\d+) async_esp_out=(\d+) protected_in=(\d+) protected_out=(\d+) sm4_gcm=(\d+) protect=(\d+) total_sa=(\d+)',out).groups()))
ike_ctl='/tmp/cps13/bin/ike-ctl'
if not Path(ike_ctl).is_file():
    raise RuntimeError("Missing govici ike-ctl at %s"%ike_ctl)
def uri(i):
    return 'unix:///tmp/cps13/test%d.vici'%i
def stats(i):
    obj=json.loads(run(ike_ctl,'--json','--uri',uri(i),'stats'))
    return [int(obj['ike_sas']), int(obj['half_open'])]
def send(**data):
    print(json.dumps(data),flush=True)
if subprocess.run(['pgrep','-x','charon|charon-systemd'],stdout=subprocess.DEVNULL).returncode != 1 or installation()!=[0]*7:
    raise RuntimeError("Expected an idle test gateway")
count=len(a['configs'])
# First SSH host is a.m68 with initiator=0; conf() treats that as responder.
base=11 if a['initiator'] else a['resp_base']
run('vppctl','ike-ring','create','queues',str(count))
for i in range(count):
    run('vppctl','ike-ring','set','queue',str(i),'local','192.168.1.%d'%(base+i))
ring=run('vppctl','show','ike-ring').splitlines()
if not ring[0].startswith('ike-ring enabled 1 queues %d '%count) or any(
        'q%d local 192.168.1.%d '%(i,base+i) not in ring[i+2] for i in range(count)):
    raise RuntimeError("Invalid IKE ring configuration")
if not a['fake_kernel'] and 'dpdk_cryptodev' not in run('vppctl','show','crypto','engines'):
    raise RuntimeError("Missing DPDK cryptodev engine")
if a['external'] and '901 ->' not in run('vppctl','show','ipsec','spd','bindings'):
    raise RuntimeError('Missing external SPD 901')
for plugin in ("tsse", "kernel-vpp", "load-tester", "socket-default", "socket-ike-ring", "sha2", "vici"):
    so=Path("bin/libstrongswan-"+plugin+".so")
    target=Path("/usr/lib64/ipsec/plugins/"+so.name)
    # Keep an existing host bind mount backed by its original inode.
    if plugin == 'tsse' and so.with_name(so.name+'.ike20').is_file():
        so=so.with_name(so.name+'.ike20')
    if not target.exists():
        raise RuntimeError("Missing plugin mount point: %s"%target)
    subprocess.run(['mount','--bind',str(so),str(target)],check=True)
procs=[]
gates=[]
logs=[]
target=n//count
try:
    allowed=os.sched_getaffinity(0)
    for i,config in enumerate(a['configs']):
        log=Path("charon%d.log"%i)
        logs.append(log)
        log.write_text("")
        cfg=Path('test%d.conf'%i)
        r,w=os.pipe()
        gates.append(w)
        cfg.write_text(config.replace('START_FD','0' if a['initiator'] else '-1'))
        env=dict(os.environ,STRONGSWAN_CONF=str(cfg.resolve()),CHARON_PIDFILE="/tmp/cps13/test%d.pid"%i,
                 LD_PRELOAD="/tmp/cps13/bin/libstrongswan.so.0:/tmp/cps13/bin/libcharon.so.0")
        if a['pin']:
            first=a["first_cpu"]+(0 if a["caller"] else count*a["instances"])
            ncpu=os.cpu_count() or 1
            cpus=list(range(first, ncpu))
            if a["caller"] and a["paired"]:
                cpus=list(range(first, ncpu//2))+list(range(first+ncpu//2,ncpu))
            os.sched_setaffinity(0, cpus[i::count] or cpus)
        started=False
        if i:
            time.sleep(.05)
        for attempt in range(6):
            if attempt:
                time.sleep(.35)
                log.write_text("")
            p=subprocess.Popen(["bin/charon"],env=env,stdin=(r if a['initiator'] else subprocess.DEVNULL),
                               stdout=open("stdout%d.log"%i,"w"),stderr=subprocess.STDOUT)
            procs.append(p)
            for j in range(500):
                if p.poll() is not None:
                    procs.pop()
                    break
                if 'HW engine unavailable' in log.read_text():
                    p.terminate()
                    try: p.wait(timeout=2)
                    except subprocess.TimeoutExpired:
                        p.kill(); p.wait()
                    procs.pop()
                    break
                try:
                    if stats(i)==[0,0] and 'self-test kg=PASS sign=PASS verify=PASS' in log.read_text():
                        started=True
                        break
                except subprocess.CalledProcessError: pass
                time.sleep(.02)
            if started:
                break
            if p.poll() is None:
                raise RuntimeError("Timed out starting shard %d"%i)
        os.close(r)
        if not started:
            raise RuntimeError("Hardware initialization failed for shard %d, check stdout%d.log"%(i,i))
    os.sched_setaffinity(0,allowed)
    send(ready=True)
    if input()!="start": sys.exit(1)
    t0=time.monotonic()
    if a["initiator"]:
        for w in gates: os.write(w,b'G')
    deadline=time.monotonic()+a["timeout"]
    last=None
    activity=time.monotonic()
    # Wait for the last CHILD event before making per-shard VICI queries.
    # Polling VICI throughout the run perturbs both CPU and scheduling.
    def complete(log):
        return bool(re.search(r'live CHILD_SAs=%d\b'%target,log.read_text()))
    pending=set(logs)
    while pending and time.monotonic()<deadline:
        if any(p.poll() is not None for p in procs): raise RuntimeError('charon exited')
        pending={l for l in pending if not complete(l)}
        if pending: time.sleep(.002)
    t_children=None if pending else time.monotonic()-t0
    with ThreadPoolExecutor(max_workers=2) as pool:
        ring_status=pool.submit(run,'vppctl','show','ike-ring')
        remain=max(.1, deadline-time.monotonic())
        wait=subprocess.run([ike_ctl,'--json','wait-sas','--socket-fmt','/tmp/cps13/test%d.vici',
                             '--shards',str(count),'--expect',str(target),'--timeout','%.3fs'%remain],
                            capture_output=True,text=True,timeout=remain+5)
        wait_obj=json.loads(wait.stdout or '{}')
        states=wait_obj.get('states') or []
        if states!=last: last=states; activity=time.monotonic()
        t_ike=time.monotonic()-t0
        ring=ring_status.result().splitlines()[0]
    # A full scan of the SA and policy pools runs on VPP's API thread.
    # Let it drain pending writes during the VICI queries before scanning.
    counts=installation()
    scans=1
    if a.get("fake_kernel"):
        expect=[0]*7
    elif a.get("no_spd"):
        expect=[n, n, 0, 0, 2*n, 0, 2*n]
    else:
        expect=[n]*4+[2*n]*3
    while states==[[target,0]]*count and counts!=expect and time.monotonic()<deadline and time.monotonic()-activity<10:
        time.sleep(min(.02, .001*scans))
        counts=installation()
        scans+=1
    send(ike=states,installed=counts,scans=scans,children_s=t_children,ike_s=t_ike,installed_s=time.monotonic()-t0,ring=ring)
    if input()!="verify": sys.exit(1)
    details=[]
    for i in range(count):
        details.append({k:int(v) for k,v in json.loads(run(ike_ctl,'--json','--uri',uri(i),'counters')).items()})
    send(counters=details,children=[complete(l) for l in logs])
    if input()!="stop": sys.exit(1)
finally:
    for w in gates: os.close(w)
    for p in procs:
        if p.poll() is None: p.terminate()
    finish=time.monotonic()+120
    for p in procs:
        try: p.wait(timeout=max(.1,finish-time.monotonic()))
        except subprocess.TimeoutExpired:
            p.kill()
            p.wait()
    for i in range(len(logs)): Path("test%d.conf"%i).unlink(missing_ok=True)
    lines=[s for l in logs for s in l.read_text().splitlines()]
    errors=[s for s in lines if re.search(r'async (SA|SPD) op|vac (failed|timeout)|queue full|HW engine unavailable',s,re.I)]
    send(errors=errors[:8],log=[s for s in lines if 'tsse:' in s or 'async SA op' in s or 'async SPD op' in s or 'vac failed' in s or 'vac timeout' in s][:256],
         rc=[p.returncode for p in procs],remaining=installation())
'''


def conf(a, init, key, i):
    return f"""charon {{
  load_modular = yes
  threads = {a.threads if init else a.responders}
  send_vendor_id = yes
  install_routes = no
  sender_direct_send = yes
  dos_protection = no
  reuse_ikesa = no
  ikesa_table_size = {max(16384,1 << (2*a.total//a.shards).bit_length())}
  ikesa_table_segments = 256
  retransmit_timeout = 1.0
  half_open_timeout = 60
  syslog {{
    daemon {{ default = -1 }}
    auth {{ default = -1 }}
  }}
  filelog {{
    test {{
      path = /tmp/cps13/charon{i}.log
      append = no
      flush_line = yes
      default = 0
      lib = 1
      ike = -1
      knl = 1
      net = 0
    }}
  }}
  plugins {{
    include /etc/strongswan.d/charon/*.conf
    vici {{
      load = yes
      socket = unix:///tmp/cps13/test{i}.vici
    }}
    socket-default {{
      load = no
    }}
    socket-ike-ring {{
      load = yes
      rx_spins = {a.rx_spins}
      bind_addr = 192.168.1.{(11 if init else a.resp_base)+i}
    }}
    kernel-vpp {{
      load = yes
      provide_ipsec = {'no' if a.fake_kernel else 'yes'}
      client_name = bench{i}
      sad_id_base = {1000000*i}
      external_spd_id = {901 if a.external else 0}
      use_async_crypto = yes
      use_async_api = yes
      read_timeout = 15
      sa_hashtable_size = {max(32768,1 << (4*a.total//a.shards).bit_length())}
      api_queue_retries = 200000
      api_queue_retry_us = 5
      reply_queue_length = 8192
      reply_poll_us = {a.reply_poll_us}
      install_spd_policies = {'no' if a.no_spd else 'yes'}
    }}
    tsse {{
      load = yes
      use_hw_sm2 = yes
      use_hw_sym = {'yes' if a.hw_sym else 'no'}
      simulate_sm2_cert_auth = no
      engine_tier = hs4
      max_instances = {a.instances}
      instance_offset = {i*a.instances%4 if not a.same_ring else 0}
      wait_spin_us = {a.initiator_spin if init and a.initiator_spin is not None else a.spin}
      parallel_dh = {'no' if a.serial else 'yes'}
      poll_mode = {'caller' if a.caller else 'hybrid'}
      poll_spin_us = {a.initiator_poll if init and a.initiator_poll is not None else a.poll}
      poller_cpuset = "{",".join(str(a.first_cpu+((i*a.instances+j)%28)) for j in range(a.instances))}"
    }}
    load-tester {{
      load = yes
      enable = yes
      version = 2
      socket = unix:///tmp/cps13/test{i}.ldt
      initiator = 192.168.1.{11+i}
      responder = 192.168.1.{a.resp_base+i}
      initiators = {a.initiators if init else 0}
      start_fd = START_FD
      report_after = {a.total // a.shards}
      iterations = {a.total // (a.initiators*a.shards)}
      init_limit = {a.limit}
      delay = 0
      initiator_tsi = {f"10.{i*32}.0.0/11" if a.shards <= 8 else f"10.{i}.0.0/16"}
      initiator_tsr = 20.0.0.0/8
      unique_tsi = {'no' if a.shared else 'yes'}
      initiator_auth = psk
      responder_auth = psk
      preshared_key = {key}
      proposal = {'sm4gcm16-prfsm3-sm2' if a.gm else 'aes128gcm16-prfsha256-sm2'}
      esp = sm4gcm16
      request_virtual_ip = no
      ike_rekey = 0
      child_rekey = 0
      delete_after_established = no
      shutdown_when_complete = no
      fake_kernel = {'yes' if a.fake_kernel else 'no'}
    }}
  }}
}}
"""


def transmit(p, data):
    print(data, file=p.stdin, flush=True)


def receive(p):
    line = p.stdout.readline()
    if not line:
        raise RuntimeError("Gateway disconnected")
    obj = json.loads(line)
    print(json.dumps(obj), flush=True)
    return obj


def verify_exchanges(report, side, shards, per_shard):
    if report['children'] != [True]*shards or len(report['counters']) != shards:
        return False
    expected = {'invalid-spi': 0}
    for stage in ('ike-init', 'ike-auth'):
        for direction in ('in', 'out'):
            for kind in ('req', 'resp'):
                sent_request = (direction == 'out') == (kind == 'req')
                expected[f'{stage}-{direction}-{kind}'] = per_shard if sent_request == bool(side) else 0
    return all(all(c.get(k) == v for k, v in expected.items()) for c in report['counters'])


def verify_ring(status, total):
    return status.endswith(f' rx_ok {2*total} rx_drop 0 tx_ok {2*total} tx_drop 0')


def verify_shutdown(report, shards, per_shard):
    if report['errors'] or report['rc'] != [0]*shards or report['remaining'] != [0]*7:
        return False
    # Each engine runs a single kG/sign/verify self-test before the gate.
    pattern = (r'shutdown stats mode=hw sm2\[kg=(\d+) kp=(\d+) sign=1 verify=1\] '
               r'tiers\[hs4=(\d+) sce=0 rot=0\]')
    values = re.findall(pattern, '\n'.join(report['log']))
    return len(values) == shards and all(
        int(kg) == per_shard + 1 and int(kp) == per_shard and int(hs4) >= 2*per_shard
        for kg, kp, hs4 in values)


def result(a, valid, elapsed):
    full = not (a.fake_kernel or a.no_spd or a.shared)
    cps = a.total / elapsed if valid else None
    return dict(valid=valid, full_install=full, cps=cps,
                target_met=bool(full and valid and cps >= 100000))


def measure(a):
    procs = []
    key = secrets.token_hex(32)
    try:
        print(json.dumps(vars(a)), flush=True)
        for init, host in enumerate((a.m68, a.m97)):
            p = subprocess.Popen(['ssh', '-oBatchMode=yes', '-oLogLevel=ERROR', '-oConnectTimeout=6',
                                  'root@'+host, 'unshare --mount --propagation private python3 -c '+shlex.quote(REMOTE)],
                                 text=True, stdin=subprocess.PIPE, stdout=subprocess.PIPE)
            procs.append(p)
            transmit(p, json.dumps(dict(total=a.total, timeout=a.timeout,
                                        initiator=init, paired=a.paired, caller=a.caller, first_cpu=a.first_cpu, instances=a.instances, pin=not a.unpinned, external=a.external,
                                        fake_kernel=a.fake_kernel, no_spd=a.no_spd, resp_base=a.resp_base,
                                        configs=[conf(a, init, key, i) for i in range(a.shards)])))
        for p in procs:
            if not receive(p).get('ready'):
                raise RuntimeError("Check /tmp/cps13/charon*.log and stdout*.log")
        start = time.monotonic()
        for p in procs:
            transmit(p, 'start')
        endpoints = [receive(p) for p in procs]
        elapsed = time.monotonic() - start
        if a.fake_kernel:
            expect_inst = [0]*7
        elif a.no_spd:
            expect_inst = [a.total, a.total, 0, 0, 2*a.total, 0, 2*a.total]
        else:
            expect_inst = [a.total]*4+[2*a.total]*3
        valid = all(e.get('ike') == [[a.total//a.shards, 0]]*a.shards and e.get('installed') == expect_inst for e in endpoints)
        valid &= all(verify_ring(e["ring"], a.total) and e["children_s"] is not None for e in endpoints)
        print(f"elapsed={elapsed:.6f} installed={valid}", flush=True)
        for phase in ('verify', 'stop'):
            for p in procs:
                transmit(p, phase)
            reports = [receive(p) for p in procs]
            if phase=='verify':
                for side,report in enumerate(reports):
                    valid &= verify_exchanges(report, side, a.shards, a.total//a.shards)
                # Hold the verified SAs outside the timed installation interval.
                if valid and a.hold_after_install:
                    print(json.dumps(dict(event="holding", total=a.total, elapsed=elapsed,
                                          shards=[e["ike"] for e in endpoints],
                                          installed=[e["installed"] for e in endpoints])), flush=True)
                    time.sleep(a.hold_after_install)
        for r in reports:
            valid &= verify_shutdown(r, a.shards, a.total//a.shards)
        print(json.dumps(result(a,valid,elapsed)))
        return 0 if valid else 1
    finally:
        for p in procs:
            p.stdin.close()
        for p in procs:
            p.wait(timeout=150)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--m97', default='10.8.110.97')
    parser.add_argument('--m68', default='10.8.109.68')
    parser.add_argument('--total', type=int, default=100000)
    parser.add_argument('--initiators', type=int, default=16)
    parser.add_argument('--threads', type=int, default=64)
    parser.add_argument('--responders', type=int, default=32)
    parser.add_argument('--limit', type=int, default=512)
    parser.add_argument('--spin', type=int, default=25)
    parser.add_argument('--initiator-spin', type=int)
    parser.add_argument('--initiator-poll', type=int)
    parser.add_argument('--timeout', type=int, default=120)
    parser.add_argument('--hold-after-install', type=int, default=0, choices=range(0, 31),
                        help='Keep verified SAs online for N seconds before shutdown, excluded from CPS')
    parser.add_argument('--serial', action='store_true')
    parser.add_argument('--shared', action='store_true')
    parser.add_argument('--gm', action='store_true')
    parser.add_argument('--hw-sym', action='store_true')
    parser.add_argument('--external', action='store_true')
    parser.add_argument('--shards', type=int,choices=range(1,17),default=1)
    parser.add_argument('--resp-base', type=int, default=41)
    parser.add_argument('--poll',type=int,default=200)
    parser.add_argument('--instances',type=int,default=4)
    parser.add_argument('--first-cpu', type=int, default=6, choices=(3,6))
    parser.add_argument('--caller', action='store_true')
    parser.add_argument('--same-ring',action='store_true')
    parser.add_argument('--unpinned',action='store_true')
    parser.add_argument('--fake-kernel', action='store_true')
    parser.add_argument('--no-spd', action='store_true')
    parser.add_argument('--reply-poll-us',type=int,default=200)
    parser.add_argument('--rx-spins',type=int,default=8)
    parser.add_argument("--paired",action="store_true")
    args = parser.parse_args()
    if not (1 <= args.rx_spins <= 4096 and 0 <= args.reply_poll_us <= 10000):
        parser.error("Invalid polling parameters")
    if args.shards > 8 and not args.shared and args.total//args.shards > 65534:
        parser.error("Unique IPv4 addresses exceed the shard /16")
    if args.instances not in range(1, 5) or (not args.caller and args.instances * args.shards > 12):
        parser.error("Reserve CPUs 6 through 17 for pollers")
    if args.total//args.shards >= 500000 or args.limit <= 0 or args.timeout <= 0:
        parser.error("Use fewer than 500000 tunnels per shard and positive limit and timeout")
    if args.shards>1 and not args.external:
        parser.error('Multiple shards require --external and shared SPD 901')
    if args.total < 1 or args.initiators < 1 or args.initiators >= args.threads or args.total % (args.initiators*args.shards):
        parser.error("Provide a positive multiple of initiators, with spare charon threads")
    if args.resp_base + args.shards > 255:
        parser.error("Responder addresses exceed the lab /24")
    if args.resp_base <= 11 + args.shards - 1:
        parser.error("Responder addresses overlap initiator addresses")
    if args.hw_sym and not args.gm:
        parser.error("--hw-sym requires --gm")
    raise SystemExit(measure(args))
