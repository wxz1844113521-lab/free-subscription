#!/usr/bin/env python3
"""LOCAL ONLY: merge public subscription.yaml + your wgcf profile into a full YAML
with WARP-1/2/3 + WARP-JP. Output contains your WARP private key:
keep it out of any public repo. Usage:
  assemble_full.py subscription.yaml wgcf-profile.conf [warp-report.json] [out.yaml]"""
import base64, json, os, re, sys
import yaml

def parse_profile(path):
    text = open(path).read()
    def field(name):
        m = re.search(rf"^{name}\s*=\s*(.+)$", text, re.M)
        return m.group(1).strip() if m else None
    addresses = [a.strip() for a in (field("Address") or "").split(",")]
    ip4 = next((a.split("/")[0] for a in addresses if ":" not in a), "172.16.0.2")
    ip6 = next((a.split("/")[0] for a in addresses if ":" in a), None)
    reserved = None
    toml_path = os.path.join(os.path.dirname(os.path.abspath(path)), "wgcf-account.toml")
    if os.path.exists(toml_path):
        m = re.search(r'client_id\s*=\s*"([^"]+)"', open(toml_path).read())
        if m:
            try:
                reserved = list(base64.b64decode(m.group(1))[:3])
            except Exception:
                pass
    return {"private-key": field("PrivateKey"), "public-key": field("PublicKey"),
            "ip": ip4, "ipv6": ip6, "reserved": reserved}

def warp_node(name, ip, profile, dialer=None):
    p = {"name": name, "type": "wireguard", "server": ip, "port": 2408,
         "private-key": profile["private-key"], "public-key": profile["public-key"],
         "mtu": 1280, "remote-dns-resolve": True, "dns": ["1.1.1.1", "8.8.8.8"],
         "udp": True, "ip": profile["ip"]}
    if profile["ipv6"]:
        p["ipv6"] = profile["ipv6"]
    if profile["reserved"]:
        p["reserved"] = profile["reserved"]
    if dialer:
        p["dialer-proxy"] = dialer
    return p

def main():
    if len(sys.argv) < 3:
        print(__doc__); return 2
    sub_path, profile_path = sys.argv[1], sys.argv[2]
    report_path = sys.argv[3] if len(sys.argv) > 3 else None
    out_path = sys.argv[4] if len(sys.argv) > 4 else "subscription-full.yaml"
    cfg = yaml.safe_load(open(sub_path))
    profile = parse_profile(profile_path)
    if not profile["private-key"]:
        print("no PrivateKey in profile", file=sys.stderr); return 1
    ips = []
    if report_path and os.path.exists(report_path):
        report = json.load(open(report_path))
        ips = [e["ip"] for e in report.get("top3", []) if e.get("ip")]
    ips = (ips + ["162.159.192.1", "162.159.193.1", "162.159.195.1"])[:3]
    warp = [warp_node(f"WARP-{i+1}", ip, profile) for i, ip in enumerate(ips)]
    warp_jp = warp_node("WARP-JP", ips[0], profile, dialer="日本节点")
    cfg["proxies"] = cfg.get("proxies", []) + [warp_jp] + warp
    groups = [g for g in cfg.get("proxy-groups", []) if g["name"] not in ("WARP优选", "节点选择")]
    groups.append({"name": "WARP优选", "type": "fallback",
                   "proxies": ["WARP-JP", "WARP-1", "WARP-2", "WARP-3"],
                   "url": "https://cp.cloudflare.com/generate_204", "interval": 300, "lazy": True})
    groups.append({"name": "节点选择", "type": "select",
                   "proxies": ["⭐高纯净优选", "自动优选", "WARP优选", "日本节点", "DIRECT"]})
    cfg["proxy-groups"] = groups
    cfg["rules"] = ["GEOIP,CN,DIRECT", "MATCH,节点选择"]
    with open(out_path, "w") as f:
        yaml.safe_dump(cfg, f, allow_unicode=True, sort_keys=False)
    os.chmod(out_path, 0o600)
    print(f"wrote {out_path} with WARP entries {ips} (contains private key, do not publish)")
    return 0

if __name__ == "__main__":
    sys.exit(main())
