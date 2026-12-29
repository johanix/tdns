#!/usr/bin/env python3
"""What each DNS transport costs tdns-auth: queries per second, and server CPU
time per query. See README.md. Linux only (taskset, /proc)."""
import argparse, json, os, random, signal, socket, statistics as st, subprocess, sys, tempfile, time

HERE = os.path.dirname(os.path.abspath(__file__))
T = ["udp", "tcp", "dot", "doq", "doh2", "doh3"]
STREAM = T[1:]
PORTS = dict(udp=5453, tcp=5453, dot=8853, doq=8853, doh2=8443, doh3=8443)
ZONES, HOSTS = 10, 1000
# The server closes a TCP or DoT connection after this many queries (the dns
# library's default), so that is what "long-lived" means for those two.
TCP_MAX = 128

MIXES = {
    # weights are shares of the queries, in percent
    "mostly udp": dict(udp=90, tcp=3, dot=3, doq=2, doh2=1, doh3=1),
    "half encrypted": dict(udp=45, tcp=5, dot=15, doq=15, doh2=10, doh3=10),
    "all encrypted": dict(dot=25, doq=25, doh2=25, doh3=25),
    "even": {t: 1 for t in T},
}


def case(label, mix, conns, inflight, per_conn, resume=False):
    if isinstance(mix, str):
        mix = {mix: 1}
    return dict(label=label, mix=mix, conns=conns, inflight=inflight, per_conn=per_conn, resume=resume)


def long_lived(t):
    return TCP_MAX if t in ("tcp", "dot") else 0


# Each suite is a list of cases. In flight per connection = inflight / conns.
SUITES = {
    # every transport at its best: few connections, long-lived, many queries at a time
    "busy": [case(f"{t}", t, 8, 400, long_lived(t)) for t in T],
    # long-lived connections, by how many queries each has outstanding
    "inflight": [case(f"{t} {400 // c} per conn", t, c, 400, long_lived(t)) for t in T for c in (400, 80, 40)],
    # what opening connections costs: queries per connection, one at a time
    "reuse": [case("udp", "udp", 100, 100, 0)]
    + [case(f"{t} {n} q/conn", t, 100, 100, n) for t in STREAM for n in (1, 10, 100)]
    + [case(f"{t} {n} q/conn resumed", t, 100, 100, n, True) for t in STREAM[1:] for n in (1, 10)],
    # a mix of all; TCP_MAX for all, as the limit is per run and not per transport
    "mix": [case(name, m, 40, 400, TCP_MAX) for name, m in MIXES.items()]
    + [case(f"only {t}", t, 40, 400, TCP_MAX if t != "udp" else 0) for t in T],
}


def cpu_seconds(pid):
    total = 0
    for th in os.listdir(f"/proc/{pid}/task"):
        try:
            with open(f"/proc/{pid}/task/{th}/schedstat") as f:
                total += int(f.read().split()[0])
        except OSError:
            pass
    return total / 1e9


def check_ports():
    """tdns-auth starts even when its ports are taken, and another server would get the load."""
    for t, port in PORTS.items():
        with socket.socket(type=socket.SOCK_DGRAM if t in ("udp", "doq", "doh3") else socket.SOCK_STREAM) as s:
            s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, s.type == socket.SOCK_STREAM)
            try:
                s.bind(("127.0.0.1", port))
            except OSError as e:
                sys.exit(f"port {port} for {t}: {e}")


def check_idle(pid):
    """Work left over from one case would be charged to the next."""
    time.sleep(0.5)
    c0 = cpu_seconds(pid)
    time.sleep(0.5)
    if (used := cpu_seconds(pid) - c0) > 0.1:
        sys.exit(f"the server used {used:.2f} s of CPU in 0.5 s without any load")


def setup(d, sockets):
    q = []
    zones = ""
    for z in range(ZONES):
        zone = f"z{z}.perf.example."
        with open(f"{d}/{zone}zone", "w") as f:
            f.write(f"$ORIGIN {zone}\n$TTL 3600\n@ IN SOA ns hostmaster 1 7200 3600 604800 300\n@ IN NS ns\nns IN A 192.0.2.1\n")
            for h in range(HOSTS):
                f.write(f"h{h} IN A 192.0.2.{h % 254 + 1}\n")
                q.append(f"h{h}.{zone} A")
        zones += f"   - name: {zone}\n     type: primary\n     store: map\n     zonefile: {d}/{zone}zone\n"
    random.Random(1).shuffle(q)
    with open(f"{d}/queries.txt", "w") as f:
        f.write("\n".join(q) + "\n")
    subprocess.run(["openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes", "-days", "30",
                    "-subj", "/CN=localhost", "-addext", "subjectAltName=DNS:localhost,IP:127.0.0.1",
                    "-keyout", f"{d}/key.pem", "-out", f"{d}/cert.pem"], check=True, stderr=subprocess.DEVNULL)
    with open(f"{d}/tdns-auth.yaml", "w") as f:
        f.write(f"""service:
   name: PERF
   identities: []
listeners:
   addresses: [ '127.0.0.1:{PORTS["udp"]}' ]
   transports: [ do53, dot, doh, doq ]
   udp-sockets: {sockets}
   certfile: {d}/cert.pem
   keyfile: {d}/key.pem
   ports:
      dot: [ {PORTS["dot"]} ]
      doq: [ {PORTS["doq"]} ]
      doh: [ {PORTS["doh2"]} ]
      doh-h3: [ {PORTS["doh3"]} ]
imrengine:
   active: false
apiserver:
   addresses: []
db:
   file: {d}/tdns-auth.db
log:
   file: {d}/tdns-auth.log
   level: error
zones:
{zones}""")


def measure(c, d, a, pid):
    cmd = ["taskset", "-c", a.load_cpus, a.load, "-ports", ",".join(f"{t}={p}" for t, p in PORTS.items()),
           "-mix", ",".join(f"{t}={w}" for t, w in c["mix"].items()), "-conns", str(c["conns"] * a.scale),
           "-inflight", str(c["inflight"] * a.scale), "-per-conn", str(c["per_conn"]), "-sources", "250",
           "-time", f"{a.secs}s", "-queries", f"{d}/queries.txt"] + (["-resume"] if c["resume"] else [])
    check_idle(pid)
    p = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    assert p.stdout.readline() == "start\n", p.stderr.read()
    c0, t0 = cpu_seconds(pid), time.time()
    assert p.stdout.readline() == "stop\n"
    c1, t1 = cpu_seconds(pid), time.time()
    out, err = p.stdout.read(), p.stderr.read()  # not communicate(): readline() may already hold the rest
    if p.wait():
        sys.exit(f"the load client failed on {c['label']}: {err[:3000]}")
    r = json.loads(out)
    n = sum(x["queries"] for x in r)
    return dict(qps=sum(x["qps"] for x in r), us=(c1 - c0) / max(n, 1) * 1e6, cpus=(c1 - c0) / (t1 - t0),
                failed=sum(x["failed"] for x in r), per=r, err=err.strip())


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("suite", nargs="*", default=list(SUITES), help=f"of {', '.join(SUITES)}")
    p.add_argument("--auth", required=True, help="tdns-auth to measure")
    p.add_argument("--load", default=f"{HERE}/load/load", help="the load client, built with 'go build' in load/")
    p.add_argument("--server-cpus", default="0")
    p.add_argument("--load-cpus", required=True, help="CPUs for the load client; not the server's, nor their other threads")
    p.add_argument("--sockets", type=int, default=1, help="udp-sockets; one per server CPU")
    p.add_argument("--scale", type=int, default=1, help="multiplies the connections and the queries in flight, for more server CPUs")
    p.add_argument("--rounds", type=int, default=5)
    p.add_argument("--secs", type=int, default=5)
    p.add_argument("--json", help="write every measurement to this file")
    a = p.parse_args()
    a.auth, a.load = os.path.abspath(a.auth), os.path.abspath(a.load)
    for s in (signal.SIGHUP, signal.SIGTERM):  # so that the server is stopped
        signal.signal(s, lambda *_: sys.exit(1))
    check_ports()
    results = {}
    with tempfile.TemporaryDirectory(prefix="transport-perf-") as d:
        setup(d, a.sockets)
        with open(f"{d}/out", "w") as out:
            srv = subprocess.Popen(["taskset", "-c", a.server_cpus, a.auth, "--config", f"{d}/tdns-auth.yaml"], stdout=out, stderr=out)
        try:
            time.sleep(6)
            for suite in a.suite:
                cases = SUITES[suite]
                got = {c["label"]: [] for c in cases}
                for _ in range(a.rounds):  # interleaved, in a new order each round
                    for c in random.sample(cases, len(cases)):
                        got[c["label"]].append(measure(c, d, a, srv.pid))
                results[suite] = got
                base = next((st.median(x["us"] for x in got[k]) for k in ("udp", "udp 50 per conn", "udp 10 per conn", "only udp") if k in got), None)
                print(f"\n== {suite}\n{'':28}{'qps':>9}{'us/query':>10}{'x udp':>7}{'cpus':>6}{'p50 us':>8}{'p99 us':>8}{'opened/s':>9}{'failed':>7}")
                for k, x in got.items():
                    m = lambda key: st.median(r[key] for r in x)
                    w = lambda key: st.median(sum(t[key] * t["queries"] for t in r["per"]) / max(1, sum(t["queries"] for t in r["per"])) for r in x) if suite != "mix" or k.startswith("only") else float("nan")
                    opened = st.median(sum(t["connections_opened"] for t in r["per"] if t["transport"] != "udp") for r in x) / a.secs
                    print(f"{k:28}{m('qps'):9.0f}{m('us'):10.1f}{m('us') / base if base else 0:7.2f}{m('cpus'):6.2f}{w('p50_us'):8.0f}{w('p99_us'):8.0f}{opened:9.0f}{sum(r['failed'] for r in x):7}", flush=True)
                for e in sorted({r["err"] for x in got.values() for r in x if r["err"]}):
                    print("  ", e)
        finally:
            srv.terminate()
            srv.wait()
    if a.json:
        with open(a.json, "w") as f:
            json.dump(results, f)


if __name__ == "__main__":
    main()
