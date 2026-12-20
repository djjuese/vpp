#!/usr/bin/env python3
"""Measure live SM2 IKEv2 + SM4-GCM CHILD + bidirectional VPP PROTECT installation.
For idle, isolated test gateways with VPP running and a private build in /tmp/cps13/bin.
"""
import argparse
import json
import secrets
import shlex
import subprocess
import time

REMOTE = r'''
import json, os, re, subprocess, sys, time, resource
from pathlib import Path
os.chdir('/tmp/cps13')
for path in (Path.cwd(),Path('bin')):
    info=path.stat()
    if info.st_uid or info.st_mode & 0o022: raise RuntimeError("Unsafe staging directory")
os.umask(0o077)
resource.setrlimit(resource.RLIMIT_CORE, (0,0))
a = json.loads(input())
n = a["total"]
def run(*cmd):
    return subprocess.check_output(cmd, text=True, stderr=subprocess.DEVNULL, timeout=15)
def installation():
    out = run('vppctl','show','ipsec','installation')
    return list(map(int,re.search(r'async_esp_in=(\d+) async_esp_out=(\d+) protected_in=(\d+) protected_out=(\d+) sm4_gcm=(\d+) protect=(\d+) total_sa=(\d+)',out).groups()))
def uri(i):
    return 'unix:///tmp/cps13/test%d.vici'%i
def stats(i):
    out=run('swanctl','--stats','--uri',uri(i))
    return list(map(int,re.search(r'IKE_SAs: (\d+) total, (\d+) half-open',out).groups()))
def send(**data):
    print(json.dumps(data),flush=True)
if subprocess.run(['pgrep','-x','charon'],stdout=subprocess.DEVNULL).returncode != 1 or installation()!=[0]*7:
    raise RuntimeError("Expected an idle test gateway")
if a['external'] and '901 ->' not in run('vppctl','show','ipsec','spd','bindings'):
    raise RuntimeError('Missing external SPD 901')
for plugin in ("tsse", "kernel-vpp", "load-tester", "socket-default", "sha2"):
    so=Path("bin/libstrongswan-"+plugin+".so")
    subprocess.run(['mount','--bind',str(so),'/usr/lib64/ipsec/plugins/'+so.name],check=True)
procs=[]
gates=[]
logs=[]
count=len(a['configs'])
target=n//count
try:
    for i,config in enumerate(a['configs']):
        log=Path("charon%d.log"%i)
        logs.append(log)
        log.write_text("")
        cfg=Path('test%d.conf'%i)
        r,w=os.pipe()
        gates.append(w)
        cfg.write_text(config.replace('START_FD',str(r) if a['initiator'] else '-1'))
        env=dict(os.environ,STRONGSWAN_CONF=str(cfg.resolve()),CHARON_PIDFILE="/tmp/cps13/test%d.pid"%i,
                 LD_PRELOAD="/tmp/cps13/bin/libstrongswan.so.0:/tmp/cps13/bin/libcharon.so.0")
        if a['pin']:
            first=a["first_cpu"]+(0 if a["caller"] else count*a["instances"])
            cpus=list(range(first,64)) if a["initiator"] else [*range(first,18),*range(a["first_cpu"]+18,36)]
            os.sched_setaffinity(0,cpus[i::count])
        p=subprocess.Popen(["bin/charon"],env=env,pass_fds=(r,) if a["initiator"] else (),stdin=subprocess.DEVNULL,
                           stdout=open("stdout%d.log"%i,"w"),stderr=subprocess.STDOUT)
        os.close(r)
        procs.append(p)
        for j in range(250):
            if p.poll() is not None: raise RuntimeError("charon exited")
            if 'HW engine unavailable' in log.read_text():
                raise RuntimeError("Hardware initialization failed for shard %d, check stdout%d.log"%(i,i))
            try:
                if stats(i)==[0,0] and 'self-test kg=PASS sign=PASS verify=PASS' in log.read_text(): break
            except subprocess.CalledProcessError: pass
            time.sleep(.02)
        else: raise RuntimeError("No VICI or hardware self-test")
    send(ready=True)
    if input()!="start": sys.exit(1)
    if a["initiator"]:
        for w in gates: os.write(w,b'G')
    deadline=time.monotonic()+a["timeout"]
    last=None
    activity=time.monotonic()
    # Wait for the last CHILD event before making per-shard VICI queries.
    # Polling swanctl throughout the run perturbs both CPU and scheduling.
    def complete(log):
        return bool(re.search(r'live CHILD_SAs=%d\b'%target,log.read_text()))
    while not all(complete(l) for l in logs) and time.monotonic()<deadline:
        if any(p.poll() is not None for p in procs): raise RuntimeError('charon exited')
        time.sleep(.01)
    while True:
        states=[stats(i) for i in range(count)]
        if states!=last: last=states; activity=time.monotonic()
        if states==[[target,0]]*count or time.monotonic()>deadline or time.monotonic()-activity>12: break
        time.sleep(.02)
    counts=installation()
    while states==[[target,0]]*count and counts!=[n]*4+[2*n]*3 and time.monotonic()<deadline and time.monotonic()-activity<10:
        time.sleep(.02)
        counts=installation()
    send(ike=states,installed=counts)
    if input()!="verify": sys.exit(1)
    details=[]
    for i in range(count):
        out=run("swanctl","--counters","--uri",uri(i))
        details.append({k:int(v) for k,v in re.findall(r'(invalid-spi|ike-(?:auth|init)-[a-z-]+)\s*:\s*(\d+)',out)})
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
    send(log=[s for s in lines if 'tsse:' in s or 'async SA op' in s or 'async SPD op' in s or 'vac failed' in s or 'vac timeout' in s][:100],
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
  ikesa_table_size = 262144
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
      default = -1
      lib = 1
      knl = 1
    }}
  }}
  plugins {{
    include /etc/strongswan.d/charon/*.conf
    vici {{
      load = yes
      socket = unix:///tmp/cps13/test{i}.vici
    }}
    socket-default {{
      load = yes
      bind_addr = 192.168.1.{(11 if init else 21)+i}
      use_ipv6 = no
      rx_batch = 32
    }}
    kernel-vpp {{
      load = yes
      client_name = bench{i}
      sad_id_base = {1000000*i}
      external_spd_id = {901 if a.external else 0}
      use_async_crypto = yes
      use_async_api = yes
      read_timeout = 15
      sa_hashtable_size = 262144
      api_queue_retries = 16000
      api_queue_retry_us = 5
      install_spd_policies = yes
    }}
    tsse {{
      load = yes
      use_hw_sm2 = yes
      simulate_sm2_cert_auth = no
      engine_tier = hs4
      max_instances = {a.instances}
      instance_offset = {i*a.instances%4 if not a.same_ring else 0}
      wait_spin_us = {a.initiator_spin if init and a.initiator_spin is not None else a.spin}
      parallel_dh = {'no' if a.serial else 'yes'}
      poll_mode = {'caller' if a.caller else 'hybrid'}
      poll_spin_us = {a.initiator_poll if init and a.initiator_poll is not None else a.poll}
      poller_cpuset = "{",".join(str(a.first_cpu+i*a.instances+j) for j in range(a.instances))}"
    }}
    load-tester {{
      load = yes
      enable = yes
      version = 2
      socket = unix:///tmp/cps13/test{i}.ldt
      initiator = 192.168.1.{11+i}
      responder = 192.168.1.{21+i}
      initiators = {a.initiators if init else 0}
      start_fd = START_FD
      report_after = {a.total // a.shards}
      iterations = {a.total // (a.initiators*a.shards)}
      init_limit = {a.limit}
      delay = 0
      initiator_tsi = 10.{i*32}.0.0/11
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
      fake_kernel = no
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


def measure(a):
    import re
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
                                        initiator=init, caller=a.caller, first_cpu=a.first_cpu, instances=a.instances, pin=not a.unpinned, external=a.external,
                                        configs=[conf(a, init, key, i) for i in range(a.shards)])))
            if not receive(p).get('ready'):
                raise RuntimeError("Check /tmp/cps13/charon*.log and stdout*.log")
        start = time.monotonic()
        for p in procs:
            transmit(p, 'start')
        endpoints = [receive(p) for p in procs]
        elapsed = time.monotonic() - start
        valid = all(e.get('ike') == [[a.total//a.shards, 0]]*a.shards and e.get('installed') == [a.total]*4+[2*a.total]*3 for e in endpoints)
        print(f"elapsed={elapsed:.6f} installed={valid}", flush=True)
        for phase in ('verify', 'stop'):
            for p in procs:
                transmit(p, phase)
            reports = [receive(p) for p in procs]
            if phase=='verify':
                for side,report in enumerate(reports):
                    valid &= report['children']==[True]*a.shards
                    for counters in report['counters']:
                        valid &= counters.get('invalid-spi')==0
                        for stage in ['ike-auth','ike-init']:
                            suffix = '-in-resp' if side else '-out-resp'
                            valid &= counters.get(stage+suffix,0)>=a.total//a.shards
        for r in reports:
            log = '\n'.join(r['log'])
            hw = re.findall(r'shutdown stats mode=hw sm2\[kg=(\d+) kp=(\d+)', log)
            valid &= bool(len(hw)==a.shards and all(int(kg)>=a.total//a.shards+1 and
                          int(kp)>=a.total//a.shards for kg,kp in hw)
                          and 'vac failed' not in log and 'vac timeout' not in log and 'async SA op' not in log and 'async SPD op' not in log and r['rc']==[0]*a.shards and r['remaining']==[0]*7)
        cps = a.total / elapsed if valid else None
        print(json.dumps(dict(valid=valid, cps=cps, target_met=bool(valid and cps>=100000))))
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
    parser.add_argument('--serial', action='store_true')
    parser.add_argument('--shared', action='store_true')
    parser.add_argument('--gm', action='store_true')
    parser.add_argument('--external', action='store_true')
    parser.add_argument('--shards', type=int,choices=range(1,9),default=1)
    parser.add_argument('--poll',type=int,default=200)
    parser.add_argument('--instances',type=int,default=4)
    parser.add_argument('--first-cpu', type=int, default=6, choices=(3,6))
    parser.add_argument('--caller', action='store_true')
    parser.add_argument('--same-ring',action='store_true')
    parser.add_argument('--unpinned',action='store_true')
    args = parser.parse_args()
    if args.instances not in range(1, 5) or (not args.caller and args.instances * args.shards > 12):
        parser.error("Reserve CPUs 6 through 17 for pollers")
    if args.total//args.shards >= 500000 or args.limit <= 0 or args.timeout <= 0:
        parser.error("Use fewer than 500000 tunnels per shard and positive limit and timeout")
    if args.shards>1 and not args.external:
        parser.error('Multiple shards require --external and shared SPD 901')
    if args.total < 1 or args.initiators < 1 or args.initiators >= args.threads or args.total % (args.initiators*args.shards):
        parser.error("Provide a positive multiple of initiators, with spare charon threads")
    raise SystemExit(measure(args))
