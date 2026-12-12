"""Scalability of one HLVAR poll cycle vs pool size N (Engine logic + Kea JSON handling).
Server-side cost of lease4-get-all and network latency are NOT included (no Kea in this sandbox)."""
import json, random, statistics, sys, time, platform
sys.path.insert(0, ".")
import hlvar_daemon as H

def mac(i): return "02:%02x:%02x:%02x:%02x:%02x" % ((i>>32)&255,(i>>24)&255,(i>>16)&255,(i>>8)&255,i&255)
def make(N, live_frac=0.95, detached_frac=0.3, now=1e9):
    rnd = random.Random(N); live = int(N*live_frac)
    leases = [dict(ip=f"10.{(i>>16)&255}.{(i>>8)&255}.{i&255}", mac=mac(i), cltt=now-rnd.uniform(0,300), expiry=now+rnd.uniform(10,3600)) for i in range(live)]
    assoc = {l["mac"] for l in leases if rnd.random() > detached_frac}
    kea_json = json.dumps({"result":0,"arguments":{"leases":[{"ip-address":l["ip"],"hw-address":l["mac"],"cltt":int(l["cltt"]),"valid-lft":int(l["expiry"]-l["cltt"]),"state":0,"subnet-id":1} for l in leases]}})
    return leases, assoc, kea_json
def parse(kea_json):
    r = json.loads(kea_json); return [dict(ip=l["ip-address"], mac=l["hw-address"].lower(), cltt=l["cltt"], expiry=l["cltt"]+l["valid-lft"]) for l in r["arguments"]["leases"] if l.get("state",0)==0]
def med(f, n):
    ts=[]
    for _ in range(n):
        t=time.perf_counter(); f(); ts.append(time.perf_counter()-t)
    return statistics.median(ts)*1000, max(ts)*1000
print("python", platform.python_version(), platform.processor() or platform.machine())
print("| N | payload (MB) | JSON parse (ms) | engine step, scan cycle (ms) | engine step, timer-only (ms) | total per poll (ms) | CPU share at 1 Hz |")
print("|---|---|---|---|---|---|---|")
for N in (254, 1000, 10000, 65000):
    leases, assoc, kj = make(N)
    reps = 30 if N <= 10000 else 8
    pj,_ = med(lambda: parse(kj), reps)
    def mk():
        e = H.Engine(N, grace=10.0); e.step(1e9, leases, assoc); return e   # timers built (not timed)
    ps_list=[]
    for _ in range(reps):
        e = mk(); e.last_scan = -1e9
        t=time.perf_counter(); e.step(1e9+11, leases, assoc); ps_list.append(time.perf_counter()-t)   # one steady-state scan pass
    ps = statistics.median(ps_list)*1000
    def timer_only():
        e = H.Engine(N, trigger=0.0, grace=10.0); e.step(1e9, leases, assoc)
    pt,_ = med(timer_only, reps)
    tot = pj + ps
    print(f"| {N} | {len(kj)/1e6:.2f} | {pj:.1f} | {ps:.1f} | {pt:.1f} | {tot:.1f} | {tot/10:.1f}% |")
