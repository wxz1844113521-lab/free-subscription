#!/usr/bin/env python3
"""Fetch public aggregators, filter JP/KR/HK/SG, delay-test with mihomo, assemble public YAML.
Public output contains ONLY free public nodes. Never put WARP private keys here."""
import concurrent.futures, csv, datetime, gzip, hashlib, io, ipaddress, json, os, re, socket, subprocess, sys, time, urllib.parse
import requests, yaml

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SOURCES = [
    ("passionsu", "https://raw.githubusercontent.com/passionsu-su/free-nodes/main/clashmi/clashmi.yaml"),
    ("yy1588133", "https://raw.githubusercontent.com/yy1588133/proxy-pool/main/clash.yaml"),
    ("lemonnova-asia", "https://raw.githubusercontent.com/lemonnova/free-clash-nodes/main/sub/asia.yaml"),
    ("lemonnova-auto", "https://raw.githubusercontent.com/lemonnova/free-clash-nodes/main/sub/auto.yaml"),
    ("ermaozi", "https://raw.githubusercontent.com/ermaozi/get_subscribe/main/subscribe/clash.yml"),
    ("jiedianshouce", "https://jiedianshouce.com/free-nodes/latest.yaml"),
    ("looomix", "https://raw.githubusercontent.com/looomix/Node-Configs/refs/heads/main/configs/clash/proxies.yaml"),
    ("learnli", "https://raw.githubusercontent.com/learnLi/free-nodes/output/list.meta.cn.yml"),
]
REGIONS = {
    "JP": ["🇯🇵", "日本", "japan", "tokyo", "osaka", "jp-", "jp_", "[jp]"],
    "KR": ["🇰🇷", "韩国", "韓國", "korea", "seoul", "kr-", "kr_", "[kr]"],
    "HK": ["🇭🇰", "香港", "hong kong", "hongkong", "hk-", "hk_", "[hk]"],
    "SG": ["🇸🇬", "新加坡", "singapore", "sg-", "sg_", "[sg]"],
    "PH": ["🇵🇭", "菲律宾", "philippines", "manila", "ph-", "ph_", "[ph]"],
}
FLAGS = {"JP": "🇯🇵", "KR": "🇰🇷", "HK": "🇭🇰", "SG": "🇸🇬", "PH": "🇵🇭"}
TEST_URL = "https://cp.cloudflare.com/generate_204"
CONTROLLER = "http://127.0.0.1:19090"

def is_ip(s):
    try:
        ipaddress.ip_address(str(s)); return True
    except Exception:
        return False

def region_by_name(name):
    n = str(name).lower()
    for r, keys in REGIONS.items():
        if any(k in n for k in keys):
            return r
    return None

def claimed_ms(name):
    m = re.search(r"(\d+(?:\.\d+)?)\s*ms", str(name), re.I)
    return float(m.group(1)) if m else 9999.0

def fetch_sources():
    pool, seen, stats = [], set(), {}
    for label, url in SOURCES:
        try:
            r = requests.get(url, timeout=60, headers={"User-Agent": "Mozilla/5.0"})
            r.raise_for_status()
            data = yaml.safe_load(r.text) or {}
            proxies = data.get("proxies") or []
        except Exception as e:
            stats[label] = {"error": str(e)[:200]}; continue
        stats[label] = {"proxies": len(proxies)}
        for p in proxies:
            if not isinstance(p, dict) or not p.get("server") or not p.get("port"):
                continue
            if p.get("type") in (None, "wireguard", "direct", "reject"):
                continue
            q = {k: v for k, v in p.items() if k != "name"}
            key = hashlib.sha256(json.dumps(q, sort_keys=True, ensure_ascii=False, default=str).encode()).hexdigest()
            if key in seen:
                continue
            seen.add(key)
            pool.append({"source": label, "orig_name": str(p.get("name", "")), "proxy": q,
                         "claimed_ms": claimed_ms(p.get("name", ""))})
    return pool, stats

def load_geo():
    """DB-IP country lite ranges for region detection by server IP."""
    now = datetime.datetime.now(datetime.timezone.utc)
    for delta in (0, 1):
        y, m = now.year, now.month - delta
        if m == 0: y, m = y - 1, 12
        url = f"https://download.db-ip.com/free/dbip-country-lite-{y}-{m:02d}.csv.gz"
        try:
            r = requests.get(url, timeout=60); r.raise_for_status()
            starts, rows = [], []
            with gzip.open(io.BytesIO(r.content), "rt") as f:
                for a, b, cc in csv.reader(f):
                    try:
                        s, e = int(ipaddress.IPv4Address(a)), int(ipaddress.IPv4Address(b))
                    except Exception:
                        continue
                    starts.append(s); rows.append((s, e, cc))
            import bisect
            def geo(ip):
                try: x = int(ipaddress.IPv4Address(ip))
                except Exception: return None
                i = bisect.bisect_right(starts, x) - 1
                return rows[i][2] if i >= 0 and rows[i][0] <= x <= rows[i][1] else None
            return geo
        except Exception as e:
            print(f"geo db {url} failed: {e}", file=sys.stderr)
    return lambda ip: None

def resolve(host):
    if is_ip(host):
        return str(host)
    try:
        infos = socket.getaddrinfo(str(host), None, socket.AF_INET, socket.SOCK_STREAM)
        return infos[0][4][0] if infos else None
    except Exception:
        return None

def select_candidates(pool):
    geo = load_geo()
    domains = sorted({str(c["proxy"]["server"]) for c in pool if not is_ip(c["proxy"]["server"])})
    with concurrent.futures.ThreadPoolExecutor(32) as ex:
        resolved = dict(zip(domains, ex.map(resolve, domains)))
    asia = []
    for c in pool:
        srv = str(c["proxy"]["server"])
        ip = srv if is_ip(srv) else resolved.get(srv)
        region = region_by_name(c["orig_name"]) or (geo(ip) if ip else None)
        if region in REGIONS:
            asia.append({**c, "region": region, "server_ip": ip})
    caps = {"JP": 120, "SG": 120, "HK": 80, "KR": 80, "PH": 80}
    selected = []
    for r, cap in caps.items():
        lst = sorted([c for c in asia if c["region"] == r], key=lambda c: c["claimed_ms"])[:cap]
        selected += lst
    for i, c in enumerate(selected):
        c["test_name"] = f"{c['region']}-{i:04d}"
    return selected, {r: sum(1 for c in asia if c["region"] == r) for r in REGIONS}

def start_mihomo(candidates):
    proxies = []
    for c in candidates:
        p = dict(c["proxy"]); srv = str(p["server"])
        if not is_ip(srv) and c.get("server_ip"):
            if p.get("tls") and not p.get("sni") and not p.get("servername"):
                p["servername" if p["type"] in ("vless", "vmess") else "sni"] = srv
            p["server"] = c["server_ip"]
        p["name"] = c["test_name"]; proxies.append(p)
    cfg = {"mixed-port": 17890, "allow-lan": False, "mode": "rule", "log-level": "warning",
           "external-controller": "127.0.0.1:19090", "proxies": proxies,
           "proxy-groups": [{"name": "TEST", "type": "select",
                             "proxies": [c["test_name"] for c in candidates]}],
           "rules": ["MATCH,DIRECT"]}
    path = os.path.join(ROOT, "test-config.yaml")
    with open(path, "w") as f:
        yaml.safe_dump(cfg, f, allow_unicode=True, sort_keys=False)
    binary = os.environ.get("MIHOMO_BIN", os.path.join(ROOT, "mihomo"))
    proc = subprocess.Popen([binary, "-d", ROOT, "-f", path],
                            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    s = requests.Session(); s.trust_env = False
    for _ in range(60):
        try:
            if s.get(CONTROLLER + "/version", timeout=2).ok:
                return proc
        except Exception:
            time.sleep(0.5)
    proc.terminate(); raise RuntimeError("mihomo controller did not start")

def delay_once(name, timeout_ms=5000):
    s = requests.Session(); s.trust_env = False
    try:
        r = s.get(CONTROLLER + "/proxies/" + urllib.parse.quote(name, safe="") + "/delay",
                  params={"url": TEST_URL, "timeout": timeout_ms}, timeout=timeout_ms / 1000 + 5)
        return r.json().get("delay")
    except Exception:
        return None

def delay_test(candidates):
    def one(c):
        return {**c, "delay": delay_once(c["test_name"])}
    with concurrent.futures.ThreadPoolExecutor(48) as ex:
        results = list(ex.map(one, candidates))
    ok = sorted([r for r in results if r["delay"]], key=lambda x: x["delay"])[:220]
    # second round on the fastest, keep the better (less noisy) score
    def two(c):
        d2 = delay_once(c["test_name"])
        vals = [v for v in (c["delay"], d2) if v]
        return {**c, "delay_round2": d2, "score": min(vals) if vals else None}
    with concurrent.futures.ThreadPoolExecutor(32) as ex:
        ok = list(ex.map(two, ok))
    return [r for r in ok if r["score"]]

def start_mihomo_listeners(candidates):
    """Restart mihomo with one mixed listener per candidate so HTTP requests
    can be routed through a specific node for exit-IP purity checks."""
    proxies, listeners = [], []
    for i, c in enumerate(candidates):
        p = dict(c["proxy"]); srv = str(p["server"])
        if not is_ip(srv) and c.get("server_ip"):
            if p.get("tls") and not p.get("sni") and not p.get("servername"):
                p["servername" if p["type"] in ("vless", "vmess") else "sni"] = srv
            p["server"] = c["server_ip"]
        p["name"] = c["test_name"]; proxies.append(p)
        c["listen_port"] = 21000 + i
        listeners.append({"name": f"in-{i}", "type": "mixed",
                          "port": c["listen_port"], "proxy": c["test_name"]})
    cfg = {"mixed-port": 17891, "allow-lan": False, "mode": "rule", "log-level": "warning",
           "external-controller": "127.0.0.1:19090", "proxies": proxies,
           "listeners": listeners, "rules": ["MATCH,DIRECT"]}
    path = os.path.join(ROOT, "test-config.yaml")
    with open(path, "w") as f:
        yaml.safe_dump(cfg, f, allow_unicode=True, sort_keys=False)
    binary = os.environ.get("MIHOMO_BIN", os.path.join(ROOT, "mihomo"))
    proc = subprocess.Popen([binary, "-d", ROOT, "-f", path],
                            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    s = requests.Session(); s.trust_env = False
    for _ in range(60):
        try:
            if s.get(CONTROLLER + "/version", timeout=2).ok:
                return proc
        except Exception:
            time.sleep(0.5)
    proc.terminate(); raise RuntimeError("mihomo listeners did not start")

PROXY_VENDORS = ["datacamp", "ipxo", "clouvider", "m247", "packethub",
    "proxyrack", "oxylabs", "bright data", "smartproxy", "soax", "netnut",
    "iproyal", "webshare", "geonode", "asocks", "proxyscrape", "kookeey",
    "lunaproxy", "bunny communications", "nordvpn", "expressvpn", "surfshark",
    "mullvad", "proton vpn", "windscribe", "torguard", "ipvanish", "vypr",
    "tunnelbear", "hotspot shield", "purevpn", "cyberghost", "astrill",
    "private internet access", "hide.me", "zenmate", "ivacy", "fastestvpn"]

def purity_one(c):
    """Exit-IP purity via ip-api through the node itself.
    Score: 100 base; datacenter/hosting -35, known proxy -25,
    exit country != claimed region -40, mobile +10 (cap 100),
    known proxy-vendor org/ISP (Datacamp, Ipxo, ...) -40.
    Query failure -> score None (unverified, deprioritised)."""
    url = ("http://ip-api.com/json/?fields=status,countryCode,isp,org,as,"
           "proxy,hosting,mobile,query")
    proxy = f"http://127.0.0.1:{c['listen_port']}"
    try:
        r = requests.get(url, proxies={"http": proxy, "https": proxy}, timeout=15)
        d = r.json()
        if d.get("status") != "success":
            raise ValueError(str(d)[:120])
    except Exception as e:
        return {**c, "purity": None, "exit_ip": None, "purity_error": str(e)[:120]}
    score = 100
    if d.get("hosting"): score -= 35
    if d.get("proxy"): score -= 25
    if d.get("countryCode") != c["region"]: score -= 40
    if d.get("mobile"): score = min(100, score + 10)
    org_text = " ".join(str(d.get(k) or "") for k in ("isp", "org", "as")).lower()
    vendor = next((v for v in PROXY_VENDORS if v in org_text), None)
    if vendor: score -= 40
    return {**c, "purity": max(0, score), "proxy_vendor": vendor,
            "exit_ip": d.get("query"),
            "exit_country": d.get("countryCode"), "isp": d.get("isp"),
            "org": d.get("org"), "as": d.get("as"),
            "hosting": bool(d.get("hosting")), "is_proxy": bool(d.get("proxy")),
            "mobile": bool(d.get("mobile"))}

def purity_test(ok):
    proc = start_mihomo_listeners(ok)
    try:
        with concurrent.futures.ThreadPoolExecutor(16) as ex:
            results = list(ex.map(purity_one, ok))
    finally:
        proc.terminate()
        try: os.remove(os.path.join(ROOT, "test-config.yaml"))
        except OSError: pass
    # diversity caps: one node per exit IP, max 5 per exit /24, max 8 per org,
    # fastest first; a wall of same-provider nodes adds no resilience
    by_exit, per_24, per_org, deduped = {}, {}, {}, []
    for c in sorted(results, key=lambda x: x["score"]):
        ip = c.get("exit_ip")
        if ip and ip in by_exit:
            continue
        net24 = ".".join(ip.split(".")[:3]) if ip and is_ip(ip) else None
        org = (c.get("org") or c.get("isp") or "").strip().lower()
        if net24 and per_24.get(net24, 0) >= 5:
            continue
        if org and per_org.get(org, 0) >= 8:
            continue
        if ip: by_exit[ip] = c
        if net24: per_24[net24] = per_24.get(net24, 0) + 1
        if org: per_org[org] = per_org.get(org, 0) + 1
        deduped.append(c)
    kept = [c for c in deduped if c["purity"] is not None and c["purity"] >= 50]
    unverified = [c for c in deduped if c["purity"] is None]
    dropped = [c for c in deduped if c["purity"] is not None and c["purity"] < 50]
    stats = {"checked": len(results), "kept": len(kept),
             "dropped_low_purity": len(dropped), "unverified": len(unverified),
             "duplicate_exit_dropped": len(results) - len(deduped),
             "threshold": 50}
    print(f"purity {stats}")
    # unverified only as backfill if too few verified-clean nodes
    return (kept if len(kept) >= 20 else kept + unverified), stats

def fraud_one(c):
    """proxycheck.io fraud/risk check on the exit IP (direct from runner,
    not through the node). Adjusts purity: Hosting/VPN/Proxy/TOR type
    -20/-15 if ip-api missed it; risk >=75 -40, >=50 -25, >=25 -12, >=10 -5.
    Fraud stage mainly demotes inflated scores; keep threshold is 40.
    Query failure caps purity at 84 (cannot enter the high-purity group)."""
    ip = c.get("exit_ip")
    if not ip or c.get("purity") is None:
        return c
    try:
        r = requests.get(f"https://proxycheck.io/v2/{ip}",
                         params={"vpn": 1, "asn": 1, "risk": 1}, timeout=15)
        d = r.json().get(ip) or {}
        if not d:
            raise ValueError("empty")
    except Exception as e:
        return {**c, "purity": min(c["purity"], 84),
                "fraud_error": str(e)[:120]}
    score = c["purity"]
    ftype = str(d.get("type") or "")
    if ftype.lower() == "hosting" and not c.get("hosting"):
        score -= 20
    if (ftype.lower() in ("vpn", "proxy", "tor") or d.get("proxy") == "yes") \
            and not c.get("is_proxy"):
        score -= 15
    risk = d.get("risk")
    if isinstance(risk, (int, float)) and risk >= 75:
        # hard veto: extreme fraud risk is discarded outright,
        # no composite score can rescue it into an auto-select group
        return {**c, "purity": -1, "fraud_risk": risk,
                "fraud_type": ftype or None, "fraud_proxy": d.get("proxy"),
                "fraud_veto": True}
    if isinstance(risk, (int, float)):
        if risk >= 75: score -= 40
        elif risk >= 50: score -= 25
        elif risk >= 25: score -= 12
        elif risk >= 10: score -= 5
    return {**c, "purity": max(0, min(100, score)),
            "fraud_risk": risk, "fraud_type": ftype or None,
            "fraud_proxy": d.get("proxy")}

def fraud_test(ok, limit=90):
    """Fraud-check the most promising exits (free tier is rate-limited);
    the rest keep their ip-api score capped at 84."""
    ranked = sorted([c for c in ok if c.get("purity") is not None],
                    key=lambda x: (-x["purity"], x["score"]))
    check, rest = ranked[:limit], ranked[limit:]
    with concurrent.futures.ThreadPoolExecutor(8) as ex:
        checked = list(ex.map(fraud_one, check))
    rest = [{**c, "purity": min(c["purity"], 84)} for c in rest]
    unverified = [c for c in ok if c.get("purity") is None]
    kept = [c for c in checked + rest if c["purity"] >= 40]
    print(f"fraud checked={len(checked)} kept={len(kept)}")
    return kept + unverified

def pick_final(ok, target=40):
    by_region = {r: sorted([c for c in ok if c["region"] == r], key=lambda x: x["score"]) for r in REGIONS}
    picked, used = [], set()
    # guarantee Philippines nodes survive picking (wang asked for PH)
    for c in by_region.get("PH", [])[:5]:
        picked.append(c); used.add(c["test_name"])
    # guarantee a usable Japan pool for WARP-JP dialer-proxy in the full config
    for c in by_region["JP"][:10]:
        if c["test_name"] in used:
            continue
        picked.append(c); used.add(c["test_name"])
    while len(picked) < target:
        progressed = False
        for r in ("JP", "SG", "HK", "KR", "PH"):
            nxt = next((c for c in by_region[r] if c["test_name"] not in used), None)
            if nxt and len(picked) < target:
                picked.append(nxt); used.add(nxt["test_name"]); progressed = True
        if not progressed:
            break
    return sorted(picked, key=lambda x: x["score"])

def assemble_public(picked):
    counters, proxies, names, jp_names, high_names = {}, [], [], [], []
    for c in picked:
        counters[c["region"]] = counters.get(c["region"], 0) + 1
        purity = c.get("purity")
        tag = f"纯净{purity}" if purity is not None else "纯净未测"
        star = "⭐" if (purity or 0) >= 85 else ""
        name = f"{star}{FLAGS[c['region']]} {c['region']}-{counters[c['region']]:02d} {tag} {c['proxy']['type']}"
        p = dict(c["proxy"]); p["name"] = name; proxies.append(p); names.append(name)
        if c["region"] == "JP":
            jp_names.append(name)
        if (purity or 0) >= 85:
            high_names.append(name)
        c["final_name"] = name
    cfg = {
        "mixed-port": 7890, "allow-lan": False, "mode": "rule", "log-level": "info", "ipv6": False,
        "geodata-mode": False, "geo-auto-update": True, "geo-update-interval": 24,
        "geox-url": {"geoip": "https://github.com/MetaCubeX/meta-rules-dat/releases/download/latest/geoip.dat",
                     "geosite": "https://github.com/MetaCubeX/meta-rules-dat/releases/download/latest/geosite.dat",
                     "mmdb": "https://github.com/MetaCubeX/meta-rules-dat/releases/download/latest/country.mmdb"},
        "dns": {"enable": True, "ipv6": False, "enhanced-mode": "fake-ip",
                "fake-ip-range": "198.18.0.1/16",
                "nameserver": ["223.5.5.5", "119.29.29.29", "https://dns.alidns.com/dns-query"],
                "fallback": ["https://dns.google/dns-query", "https://cloudflare-dns.com/dns-query"]},
        "proxies": proxies,
        "proxy-groups": [
            {"name": "⭐高纯净优选", "type": "url-test", "proxies": high_names or names,
             "url": TEST_URL, "interval": 300, "tolerance": 50, "lazy": True},
            {"name": "自动优选", "type": "url-test", "proxies": names,
             "url": TEST_URL, "interval": 300, "tolerance": 50, "lazy": True},
            {"name": "日本节点", "type": "url-test", "proxies": jp_names or names,
             "url": TEST_URL, "interval": 300, "tolerance": 50, "lazy": True},
            {"name": "节点选择", "type": "select",
             "proxies": ["⭐高纯净优选", "自动优选", "日本节点", "DIRECT"]},
        ],
        "rules": ["GEOIP,CN,DIRECT", "MATCH,节点选择"],
    }
    return cfg

def main():
    pool, stats = fetch_sources()
    candidates, asia_counts = select_candidates(pool)
    print(f"pool={len(pool)} asia={asia_counts} candidates={len(candidates)}")
    if not candidates:
        print("no candidates", file=sys.stderr); return 1
    proc = start_mihomo(candidates)
    try:
        ok = delay_test(candidates)
    finally:
        proc.terminate()
        try: os.remove(os.path.join(ROOT, "test-config.yaml"))
        except OSError: pass
    ok, purity_stats = purity_test(ok) if ok else (ok, {})
    if ok:
        ok = fraud_test(ok)
    picked = pick_final(ok, 40)
    print(f"delay-ok={len(ok)} picked={len(picked)}")
    report = {
        "generated_at": datetime.datetime.now(datetime.timezone.utc).isoformat(),
        "test_url": TEST_URL, "sources": stats, "asia_candidates": asia_counts,
        "tested": len(candidates), "delay_ok": purity_stats.get("checked", len(ok)),
        "purity": purity_stats,
        "selected": len(picked),
        "selected_by_region": {r: sum(1 for c in picked if c["region"] == r) for r in REGIONS},
        "nodes": [{"name": None, "region": c["region"], "type": c["proxy"]["type"],
                   "delay_ms": c["score"], "source": c["source"],
                   "purity": c.get("purity"), "exit_ip": c.get("exit_ip"),
                   "exit_country": c.get("exit_country"), "isp": c.get("isp"),
                   "hosting": c.get("hosting"), "is_proxy": c.get("is_proxy"),
                   "mobile": c.get("mobile"),
                   "proxy_vendor": c.get("proxy_vendor"),
                   "fraud_risk": c.get("fraud_risk"),
                   "fraud_type": c.get("fraud_type")} for c in picked],
    }
    if len(picked) < 15:
        with open(os.path.join(ROOT, "report.json"), "w") as f:
            json.dump(report, f, ensure_ascii=False, indent=1)
        print("too few working nodes; keeping previous subscription.yaml", file=sys.stderr)
        return 1
    cfg = assemble_public(picked)
    for node, c in zip(report["nodes"], picked):
        node["name"] = c["final_name"]
    with open(os.path.join(ROOT, "subscription.yaml"), "w") as f:
        yaml.safe_dump(cfg, f, allow_unicode=True, sort_keys=False)
    with open(os.path.join(ROOT, "report.json"), "w") as f:
        json.dump(report, f, ensure_ascii=False, indent=1)
    print(json.dumps(report["selected_by_region"], ensure_ascii=False))
    return 0

if __name__ == "__main__":
    sys.exit(main())
