#!/usr/bin/env python3
"""Scan WARP entry IPs in 162.159.192/193/195 inside the CI runner.
Ping-screens the ranges, then (only if WARP_* secrets are present) delay-tests
candidates 4x through real WireGuard via mihomo and reads the landing colo.
The private key comes from the environment and is never written to the repo or report."""
import concurrent.futures, json, os, re, statistics, subprocess, sys, time, urllib.parse
import requests, yaml

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
RANGES = ["162.159.192", "162.159.193", "162.159.195"]
TEST_URL = "https://cp.cloudflare.com/generate_204"
TRACE_URL = "https://cp.cloudflare.com/cdn-cgi/trace"
CONTROLLER = "http://127.0.0.1:19091"
# Cloudflare WARP peer public key (public, same for every WARP client)
DEFAULT_PEER = "bmXOC+F1FxEMF9dyiK2H5/1SUtzH0JuVo51h2wPfgyo="

def ping(ip):
    try:
        out = subprocess.run(["ping", "-c", "1", "-W", "1", ip],
                             capture_output=True, text=True, timeout=3).stdout
        m = re.search(r"time[=<]([\d.]+)\s*ms", out)
        return (ip, float(m.group(1))) if m else (ip, None)
    except Exception:
        return ip, None

def ping_scan():
    ips = [f"{r}.{i}" for r in RANGES for i in range(1, 255)]
    with concurrent.futures.ThreadPoolExecutor(128) as ex:
        results = list(ex.map(ping, ips))
    alive = sorted([(ip, ms) for ip, ms in results if ms is not None], key=lambda x: x[1])
    return alive

def warp_proxy(name, ip):
    p = {"name": name, "type": "wireguard", "server": ip, "port": 2408,
         "private-key": os.environ["WARP_PRIVATE_KEY"],
         "public-key": os.environ.get("WARP_PUBLIC_KEY", DEFAULT_PEER),
         "mtu": 1280, "remote-dns-resolve": True, "dns": ["1.1.1.1", "8.8.8.8"],
         "udp": True, "ip": os.environ.get("WARP_IP4", "172.16.0.2")}
    if os.environ.get("WARP_IP6"):
        p["ipv6"] = os.environ["WARP_IP6"]
    if os.environ.get("WARP_RESERVED"):
        p["reserved"] = [int(x) for x in os.environ["WARP_RESERVED"].split(",") if x.strip()]
    return p

def delay_once(name, timeout_ms=6000):
    s = requests.Session(); s.trust_env = False
    try:
        r = s.get(CONTROLLER + "/proxies/" + urllib.parse.quote(name, safe="") + "/delay",
                  params={"url": TEST_URL, "timeout": timeout_ms}, timeout=timeout_ms / 1000 + 5)
        return r.json().get("delay")
    except Exception:
        return None

def trace_colo(name):
    s = requests.Session(); s.trust_env = False
    try:
        s.put(CONTROLLER + "/proxies/" + urllib.parse.quote("WARP-TEST", safe=""),
              json={"name": name}, timeout=5)
        r = s.get(TRACE_URL, timeout=15,
                  proxies={"http": "http://127.0.0.1:17891", "https": "http://127.0.0.1:17891"})
        fields = dict(line.split("=", 1) for line in r.text.strip().splitlines() if "=" in line)
        return {"colo": fields.get("colo"), "warp": fields.get("warp"), "loc": fields.get("loc")}
    except Exception as e:
        return {"error": str(e)[:160]}

def main():
    alive = ping_scan()
    report = {"ranges": RANGES, "ping_alive": len(alive),
              "ping_top": [{"ip": ip, "ping_ms": ms} for ip, ms in alive[:10]],
              "warp_tested": False, "top3": []}
    if alive:
        candidates = [ip for ip, _ in alive[:30]]
    else:
        # ICMP blocked on this runner: sample a grid and let WireGuard delay decide
        candidates = [f"{r}.{i}" for r in RANGES for i in (1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 20, 50, 100, 150, 200)]
        report["ping_note"] = "no ICMP replies; sampled grid for WireGuard delay test"
    if not os.environ.get("WARP_PRIVATE_KEY"):
        report["note"] = "WARP_PRIVATE_KEY secret not set; ping screening only, delay/colo unverified"
        with open(os.path.join(ROOT, "warp-report.json"), "w") as f:
            json.dump(report, f, ensure_ascii=False, indent=1)
        print(json.dumps(report, ensure_ascii=False)[:800])
        return 0
    names = [f"WARP-CAND-{i}" for i in range(len(candidates))]
    cfg = {"mixed-port": 17891, "allow-lan": False, "mode": "rule", "log-level": "warning",
           "external-controller": "127.0.0.1:19091",
           "proxies": [warp_proxy(n, ip) for n, ip in zip(names, candidates)],
           "proxy-groups": [{"name": "WARP-TEST", "type": "select", "proxies": names}],
           "rules": ["MATCH,WARP-TEST"]}
    cfg_path = os.path.join(ROOT, "warp-test-config.yaml")
    with open(cfg_path, "w") as f:
        yaml.safe_dump(cfg, f, allow_unicode=True, sort_keys=False)
    os.chmod(cfg_path, 0o600)
    binary = os.environ.get("MIHOMO_BIN", os.path.join(ROOT, "mihomo"))
    proc = subprocess.Popen([binary, "-d", ROOT, "-f", cfg_path],
                            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        s = requests.Session(); s.trust_env = False
        for _ in range(60):
            try:
                if s.get(CONTROLLER + "/version", timeout=2).ok:
                    break
            except Exception:
                time.sleep(0.5)
        scored = []
        for name, ip in zip(names, candidates):
            delays = [delay_once(name) for _ in range(4)]
            good = [d for d in delays if d]
            if good:
                scored.append({"ip": ip, "name": name, "delays_ms": delays,
                               "median_ms": statistics.median(good), "failures": 4 - len(good)})
        scored.sort(key=lambda x: (x["failures"], x["median_ms"]))
        top3 = scored[:3]
        for entry in top3:
            entry.update(trace_colo(entry["name"]))
            del entry["name"]
        report.update({"warp_tested": True, "candidates_tested": len(candidates), "top3": top3})
    finally:
        proc.terminate()
        try: os.remove(cfg_path)
        except OSError: pass
    with open(os.path.join(ROOT, "warp-report.json"), "w") as f:
        json.dump(report, f, ensure_ascii=False, indent=1)
    print(json.dumps(report, ensure_ascii=False)[:1200])
    return 0

if __name__ == "__main__":
    sys.exit(main())
