#!/usr/bin/env python3
"""
Reclaim-impact experiment: what happens to a client whose lease HLVAR reclaims WRONGLY?
(Answers reviewer questions: user-side impact, duplicate addresses, disruption time.)

Run as root on the same ISOLATED lab machine as lab_experiment.py (needs Kea, dhclient, iproute2, ping).

One trial = one real Kea server, the real daemon (--apply), the pool nearly full, and one VICTIM client that is
bound and still present, but whose emulated association drops for longer than the grace period (so the daemon
reclaims its lease by design). What we then record, from the real dhclient output of the victim:

  condition A "quiet"   : pool has one spare address, nobody else arrives          -> does the victim recover silently?
  condition B "contend" : pool is full except the victim's own address; a NEWCOMER
                          arrives 2 s after the reclaim and takes it                -> duplicate-address window, outage

Per trial it writes one row to <out>/impact_results.csv:
  outcome            regrant_same | nak_same | nak_new | nak_unrecovered | no_renewal_seen
  t_reclaim_to_event seconds from the reclaim to the victim's first ACK/NAK
  recover_s          seconds from the reclaim until the victim again holds a server-confirmed address (blank if never)
  newcomer_same_ip   1 if the newcomer was given the victim's old address
  dup_window_s       seconds during which BOTH the victim (still using the old address) and the newcomer held it
  dup_censored       1 if the window had not ended when the trial stopped
  ping_outage_s      total seconds of victim->gateway ping silence (gaps > 2 s) after the reclaim

usage:  sudo python3 reclaim_impact.py --check-parse            (offline self-test, no root needed)
        sudo python3 reclaim_impact.py --trials 10 --out results_impact
        sudo python3 reclaim_impact.py --trials 10 --lease 60 --grace 5 --relax-apparmor
"""
import argparse, csv, json, os, random, re, shutil, signal, statistics, subprocess, sys, threading, time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

# ------------------------------------------------------------------ pure analysis (testable offline)
RE_KIND = re.compile(r"\b(DHCPDISCOVER|DHCPOFFER|DHCPREQUEST|DHCPACK|DHCPNAK)\b|bound to ([0-9.]+)")
RE_IP = re.compile(r"\b(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})\b")

def parse_events(lines):
    """lines: [(t, text)] from `dhclient -d -v`.  Returns [(t, kind, ip|None)] with kind in
    DISCOVER OFFER REQUEST ACK NAK BOUND."""
    out = []
    for t, text in lines:
        m = RE_KIND.search(text)
        if not m: continue
        if m.group(2): out.append((t, "BOUND", m.group(2))); continue
        kind = m.group(1)[4:]
        ip = None
        if kind in ("REQUEST", "ACK", "OFFER"):
            i = RE_IP.search(text[m.end():]); ip = i.group(1) if i else None
        out.append((t, kind, ip))
    return out

def ping_outage(times, t_from, t_to, gap=2.0):
    """times: sorted epoch times of successful echo replies. Sum of silent stretches longer than `gap`."""
    ts = [t for t in times if t_from - 5 <= t <= t_to]
    if not ts: return max(0.0, t_to - t_from)
    total = 0.0; prev = max(t_from, min(ts)) if ts[0] > t_from else t_from
    for t in [x for x in ts if x >= t_from] + [t_to]:
        if t - prev > gap: total += t - prev
        prev = t
    return total

def analyse(v_events, v_ip, t_r, n_events, t_end, v_ping=()):
    """Classify what happened to the victim after the reclaim at time t_r."""
    after = [e for e in v_events if e[0] >= t_r]
    res = dict(outcome="no_renewal_seen", t_reclaim_to_event=None, recover_s=None,
               newcomer_same_ip=0, dup_window_s=0.0, dup_censored=0)
    verdict = next((e for e in after if e[1] in ("ACK", "NAK")), None)
    victim_leaves_old_ip = None             # time the victim stops using v_ip according to the server's answer
    if verdict:
        res["t_reclaim_to_event"] = round(verdict[0] - t_r, 2)
        if verdict[1] == "ACK" and (verdict[2] in (None, v_ip)):
            res["outcome"] = "regrant_same"; res["recover_s"] = round(verdict[0] - t_r, 2)
        elif verdict[1] == "ACK":
            res["outcome"] = "nak_new"; res["recover_s"] = round(verdict[0] - t_r, 2); victim_leaves_old_ip = verdict[0]
        else:
            victim_leaves_old_ip = verdict[0]
            b = next((e for e in after if e[1] == "BOUND" and e[0] > verdict[0]), None)
            if b is None: res["outcome"] = "nak_unrecovered"
            else:
                res["outcome"] = "nak_same" if b[2] == v_ip else "nak_new"; res["recover_s"] = round(b[0] - t_r, 2)
    nb = next((e for e in n_events if e[1] == "BOUND"), None)
    if nb and nb[2] == v_ip:
        res["newcomer_same_ip"] = 1
        start = max(nb[0], t_r)
        if victim_leaves_old_ip is None: end, res["dup_censored"] = t_end, 1
        else: end = victim_leaves_old_ip
        res["dup_window_s"] = round(max(0.0, end - start), 2)
    res["ping_outage_s"] = round(ping_outage(sorted(v_ping), t_r, t_end), 2) if v_ping else None
    return res

def selftest():
    L = [(10.0, "DHCPDISCOVER on eth0 to 255.255.255.255 port 67 interval 3"),
         (10.1, "DHCPOFFER of 10.99.0.30 from 10.99.0.1"),
         (10.2, "DHCPREQUEST for 10.99.0.30 on eth0 to 255.255.255.255 port 67"),
         (10.3, "DHCPACK of 10.99.0.30 from 10.99.0.1"),
         (10.4, "bound to 10.99.0.30 -- renewal in 28 seconds."),
         (40.0, "DHCPREQUEST for 10.99.0.30 on eth0 to 10.99.0.1 port 67"),
         (40.0, "DHCPNAK from 10.99.0.1"),
         (40.1, "DHCPDISCOVER on eth0 to 255.255.255.255 port 67 interval 3"),
         (41.0, "DHCPACK of 10.99.0.7 from 10.99.0.1"), (41.0, "bound to 10.99.0.7 -- renewal in 29 seconds.")]
    ev = parse_events(L)
    assert [e[1] for e in ev] == ["DISCOVER", "OFFER", "REQUEST", "ACK", "BOUND", "REQUEST", "NAK", "DISCOVER", "ACK", "BOUND"], ev
    assert ev[3][2] == "10.99.0.30" and ev[4][2] == "10.99.0.30"
    n_ev = [(22.0, "BOUND", "10.99.0.30")]
    r = analyse(ev, "10.99.0.30", 20.0, n_ev, 60.0, v_ping=[19, 19.5, 20, 20.5, 38, 38.5, 41.5, 42])
    assert r["outcome"] == "nak_new" and r["newcomer_same_ip"] == 1 and abs(r["dup_window_s"] - 18.0) < 1e-6, r
    assert abs(r["recover_s"] - 21.0) < 1e-6 and r["dup_censored"] == 0, r
    r2 = analyse([(40.0, "REQUEST", "10.99.0.30"), (40.1, "ACK", "10.99.0.30"), (40.1, "BOUND", "10.99.0.30")], "10.99.0.30", 20.0, [], 60.0)
    assert r2["outcome"] == "regrant_same" and r2["dup_window_s"] == 0.0, r2
    r3 = analyse([], "10.99.0.30", 20.0, n_ev, 60.0)
    assert r3["outcome"] == "no_renewal_seen" and r3["dup_censored"] == 1 and r3["dup_window_s"] == 38.0, r3
    assert abs(ping_outage([20, 20.5, 21, 30, 30.5], 20, 31) - 9.0) < 1e-6
    print("selftest OK: parser, classifier and outage calculation behave as specified")

# ------------------------------------------------------------------ lab plumbing (real stack)
class Client:
    """One station: network namespace + veth on br-lab + real dhclient (stays alive and keeps renewing)."""
    def __init__(s, L, n, ctx):
        s.L, s.n, s.ctx = L, n, ctx
        s.mac = f"02:00:00:00:{n >> 8:02x}:{n & 255:02x}"; s.lines = []; s.ping = []; s.p = None; s.pp = None
        s.ns, s.ve, s.ie = f"hl{n}", f"hv{n}", f"he{n}"
    def start(s):
        sh = s.L.sh
        sh("ip", "netns", "add", s.ns)
        sh("ip", "link", "add", s.ve, "type", "veth", "peer", "name", s.ie)
        sh("ip", "link", "set", s.ve, "master", "br-lab"); sh("ip", "link", "set", s.ve, "up")
        sh("ip", "link", "set", s.ie, "netns", s.ns, "name", "eth0")
        sh("ip", "netns", "exec", s.ns, "ip", "link", "set", "eth0", "address", s.mac)
        sh("ip", "netns", "exec", s.ns, "ip", "link", "set", "eth0", "up")
        s.ctx.set_assoc(s.mac, True)
        lf, pf = f"{s.ctx.w}/c{s.n}.lease", f"{s.ctx.w}/c{s.n}.pid"
        s.p = subprocess.Popen(["ip", "netns", "exec", s.ns, "dhclient", "-d", "-v", "-sf", s.L.SCRIPT, "-lf", lf, "-pf", pf, "eth0"],
                               stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, start_new_session=True)
        threading.Thread(target=s._read, daemon=True).start()
    def _read(s):
        for ln in s.p.stdout: s.lines.append((time.time(), ln.rstrip()))
    def bound_ip(s):
        b = [e for e in parse_events(s.lines) if e[1] == "BOUND"]
        return b[-1][2] if b else None
    def start_ping(s, target="10.99.0.1"):
        s.pp = subprocess.Popen(["ip", "netns", "exec", s.ns, "ping", "-D", "-n", "-i", "0.5", "-W", "1", target],
                                stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True, start_new_session=True)
        def rd():
            for ln in s.pp.stdout:
                m = re.match(r"\[(\d+\.\d+)\].*bytes from", ln)
                if m: s.ping.append(float(m.group(1)))
        threading.Thread(target=rd, daemon=True).start()
    def stop(s):
        for p in (s.p, s.pp):
            if p is not None:
                try: os.killpg(p.pid, signal.SIGKILL)
                except Exception: pass
        s.L.sh("ip", "netns", "del", s.ns, check=False); s.L.sh("ip", "link", "del", s.ve, check=False)

def wait_for(pred, timeout, step=0.2):
    end = time.time() + timeout
    while time.time() < end:
        if pred(): return True
        time.sleep(step)
    return False

def trial(L, a, cond, idx, rng, outdir):
    w = f"/tmp/hlvar-lab/impact_{cond}_{idx}"
    L.cleanup(); shutil.rmtree(w, ignore_errors=True)
    procs, kea = L.lab_up(w, a.lease)
    ctx = L.Ctx(w, 20); audit = f"{w}/audit.jsonl"; clients = []; daemon = None
    row = dict(cond=cond, trial=idx, lease=a.lease, grace=a.grace)
    try:
        nfill = L.POOL_SIZE - 2 if cond == "A" else L.POOL_SIZE - 1
        for i in range(nfill):
            c = Client(L, i + 1, ctx); clients.append(c); c.start(); time.sleep(0.25)
        if not wait_for(lambda: all(c.bound_ip() for c in clients), 40): raise RuntimeError("fillers did not all bind")
        v = Client(L, 900, ctx); clients.append(v); v.start()
        if not wait_for(lambda: v.bound_ip(), 20): raise RuntimeError("victim did not bind")
        v_ip = v.bound_ip(); t_bound = [e for e in parse_events(v.lines) if e[1] == "BOUND"][-1][0]
        v.start_ping()
        dcmd = [sys.executable, os.path.join(L.HERE, "hlvar_daemon.py"), "--kea-url", L.KEA_URL, "--pool-size", str(L.POOL_SIZE),
                "--assoc-file", ctx.assoc_file, "--grace", str(a.grace), "--interval", "1", "--log", audit, "--apply"]
        daemon = subprocess.Popen(dcmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        # drop the victim's association at a random phase of its lease, for longer than the grace period
        phase = rng.uniform(1.0, max(2.0, 0.8 * a.lease / 2))
        time.sleep(max(0.0, t_bound + phase - time.time())); t_drop = time.time(); ctx.set_assoc(v.mac, False)
        def reclaimed():
            if not os.path.exists(audit): return None
            for ln in open(audit):
                try: r = json.loads(ln)
                except Exception: continue
                if r.get("mac") == v.mac and r.get("action") == "reclaim" and r.get("executed"): return r["t"]
            return None
        if not wait_for(lambda: reclaimed() is not None, a.grace + 15): raise RuntimeError("daemon never reclaimed the victim")
        t_r = reclaimed()
        time.sleep(max(0.0, t_drop + a.grace + 4 - time.time())); ctx.set_assoc(v.mac, True)     # victim is back, still present
        newcomer = None
        if cond == "B":
            time.sleep(max(0.0, t_r + 2 - time.time()))
            newcomer = Client(L, 901, ctx); clients.append(newcomer); newcomer.start()
        t_end = t_bound + a.lease * 0.5 + 25                                                         # past the victim's T1
        time.sleep(max(0.0, t_end - time.time()))
        n_ev = parse_events(newcomer.lines) if newcomer else []
        res = analyse(parse_events(v.lines), v_ip, t_r, n_ev, t_end, v.ping)
        row.update(res); row.update(victim_ip=v_ip, t_reclaim_after_drop=round(t_r - t_drop, 2),
                                    t_reclaim_after_bind=round(t_r - t_bound, 2),
                                    t1_s=a.lease / 2, newcomer_ip=(newcomer.bound_ip() if newcomer else None))
        os.makedirs(outdir, exist_ok=True)
        with open(f"{outdir}/impact_{cond}_{idx}_victim_dhclient.log", "w") as f:
            f.write("\n".join(f"{t - t_bound:8.2f}  {x}" for t, x in v.lines) + "\n")
        if newcomer:
            with open(f"{outdir}/impact_{cond}_{idx}_newcomer_dhclient.log", "w") as f:
                f.write("\n".join(f"{t - t_bound:8.2f}  {x}" for t, x in newcomer.lines) + "\n")
        shutil.copy(audit, f"{outdir}/impact_{cond}_{idx}_audit.jsonl")
    except Exception as e:
        row["error"] = repr(e)
    finally:
        if daemon: daemon.terminate()
        for c in clients: c.stop()
        L.sh("pkill", "-f", "dhclient -d -v -sf", check=False)
        for p in procs:
            try: os.killpg(p.pid, signal.SIGTERM)
            except Exception: pass
        L.cleanup()
    return row

FIELDS = ["cond", "trial", "lease", "grace", "victim_ip", "newcomer_ip", "outcome", "t_reclaim_to_event", "recover_s",
          "newcomer_same_ip", "dup_window_s", "dup_censored", "ping_outage_s", "t_reclaim_after_drop", "t_reclaim_after_bind", "t1_s", "error"]

def summarise(rows):
    out = ["| cond | trials | silent re-grant | NAK then recover | never recovered | newcomer took same address | median dup window (s) | median recover (s) |", "|---|---|---|---|---|---|---|---|"]
    for cond in ("A", "B"):
        r = [x for x in rows if x["cond"] == cond and not x.get("error")]
        if not r: continue
        n = len(r); f = lambda k: sum(1 for x in r if x["outcome"] == k)
        dups = [x["dup_window_s"] for x in r if x["newcomer_same_ip"]]; rec = [x["recover_s"] for x in r if x["recover_s"] is not None]
        med = lambda v: f"{statistics.median(v):.1f}" if v else "-"
        out.append(f"| {cond} | {n} | {f('regrant_same')} | {f('nak_same') + f('nak_new')} | {f('nak_unrecovered') + f('no_renewal_seen')} | "
                   f"{sum(x['newcomer_same_ip'] for x in r)} | {med(dups)} | {med(rec)} |")
    return "\n".join(out)

def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--check-parse", action="store_true"); ap.add_argument("--trials", type=int, default=10)
    ap.add_argument("--conds", default="A,B"); ap.add_argument("--lease", type=int, default=60)
    ap.add_argument("--grace", type=float, default=5); ap.add_argument("--seed", type=int, default=1)
    ap.add_argument("--out", default="results_impact"); ap.add_argument("--relax-apparmor", dest="relax", action="store_true")
    a = ap.parse_args()
    if a.check_parse: return selftest()
    if os.geteuid() != 0: sys.exit("run as root (sudo) on an ISOLATED lab machine/VM")
    import lab_experiment as L
    L.RELAX_AA = a.relax
    rng = random.Random(a.seed); rows = []
    os.makedirs(a.out, exist_ok=True)
    try:
        for i in range(1, a.trials + 1):
            for cond in a.conds.split(","):
                r = trial(L, a, cond, i, rng, a.out); rows.append(r)
                print(f"[{cond}/{i}] " + (f"ERROR {r['error']}" if r.get("error") else
                      f"{r['outcome']} recover={r['recover_s']}s dup_window={r['dup_window_s']}s ping_outage={r['ping_outage_s']}s"), flush=True)
                with open(f"{a.out}/impact_results.csv", "w", newline="") as f:
                    cw = csv.DictWriter(f, FIELDS, extrasaction="ignore"); cw.writeheader(); cw.writerows(rows)
    finally:
        if a.relax:
            try: L.apparmor_restore()
            except Exception: pass
    md = summarise(rows); open(f"{a.out}/impact_summary.md", "w").write(md + "\n"); print("\n" + md)
    su, sg = os.environ.get("SUDO_UID"), os.environ.get("SUDO_GID")
    if su:
        for root_, dirs_, files_ in os.walk(a.out):
            for n_ in [root_] + [os.path.join(root_, f) for f in files_]:
                try: os.chown(n_, int(su), int(sg))
                except Exception: pass

if __name__ == "__main__":
    main()
