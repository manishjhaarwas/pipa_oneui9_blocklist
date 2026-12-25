import hashlib
import re
import sys
import urllib.request
from pathlib import Path

SOURCES = [
    # Tier 1: Consolidated
    "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/hosts/pro.txt",
    "https://big.oisd.nl/hosts",
    "https://raw.githubusercontent.com/StevenBlack/hosts/master/hosts",
    "https://raw.githubusercontent.com/badmojr/1Hosts/master/Pro/hosts.txt",
    # Tier 2: Mobile, OEM Telemetry & Threat Feeds
    "https://adaway.org/hosts.txt",
    "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/hosts/native.samsung.txt",
    "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/hosts/native.xiaomi.txt",
    "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/hosts/tif.txt",
]

HOST_LINE_RE = re.compile(r"^(?:0\.0\.0\.0|127\.0\.0\.1)\s+([a-zA-Z0-9.-]+)")
IGNORE_DOMAINS = {
    "localhost",
    "localhost.localdomain",
    "local",
    "broadcasthost",
    "ip6-localhost",
    "ip6-loopback",
    "ip6-localnet",
    "ip6-mcastprefix",
    "ip6-allnodes",
    "ip6-allrouters",
    "ip6-allhosts",
    "0.0.0.0",
}
MIN_DOMAINS = 50000

def load_allowlist(path: Path) -> set[str]:
    if not path.exists():
        return set()
    return {
        line.strip().lower()
        for line in path.read_text(encoding="utf-8").splitlines()
        if line.strip() and not line.strip().startswith("#")
    }

def main() -> None:
    allowlist = load_allowlist(Path("allowlist.txt"))
    domains: set[str] = set()

    for url in SOURCES:
        print(f"Fetching {url} ...")
        req = urllib.request.Request(url, headers={"User-Agent": "pipa-adblock-builder/1.0"})
        try:
            with urllib.request.urlopen(req, timeout=60) as resp:
                data = resp.read().decode("utf-8", errors="ignore")
        except Exception as e:
            print(f"WARNING: Failed to fetch {url}: {e}", file=sys.stderr)
            continue

        for raw in data.splitlines():
            line = raw.split("#", 1)[0].strip()
            if not line:
                continue
            m = HOST_LINE_RE.match(line)
            if not m:
                continue
            domain = m.group(1).lower().rstrip(".")
            if domain in IGNORE_DOMAINS or domain in allowlist:
                continue
            domains.add(domain)

    if len(domains) < MIN_DOMAINS:
        print(f"ERROR: Only {len(domains)} domains collected (min {MIN_DOMAINS}). Aborting.", file=sys.stderr)
        sys.exit(1)

    header = (
        "127.0.0.1 localhost\n"
        "::1 localhost ip6-localhost ip6-loopback\n"
    )
    body = "".join(f"0.0.0.0 {d}\n" for d in sorted(domains))
    output = header + body

    out_path = Path("hosts")
    out_bytes = output.encode("utf-8")
    out_path.write_bytes(out_bytes)

    digest = hashlib.sha256(out_bytes).hexdigest()
    Path("hosts.sha256").write_text(f"{digest}  hosts\n", encoding="utf-8")
    print(f"Built hosts with {len(domains)} unique domains (sha256: {digest[:12]}...)")

if __name__ == "__main__":
    main()
