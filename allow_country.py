#!/usr/bin/env python3
"""Allow inbound traffic only from the countries you choose (iptables).

    sudo ./allow_country.py gr                      # blocks registered to Greece
    sudo ./allow_country.py gr --mode permissive    # + addresses located in Greece
    ./allow_country.py gr cy --mode permissive --dry-run
    ./allow_country.py gr --mode permissive --check 198.51.100.25

strict      Address blocks registered to the country at the regional internet
            registries (RIPE NCC, ARIN, APNIC, LACNIC, AFRINIC), plus ipdeny.
permissive  Everything in strict, plus every address that any geolocation
            database, WHOIS/routing dataset or provider feed places in the
            country (Starlink, iCloud Private Relay, corporate gateways, local
            ISPs using blocks registered abroad...).

The firewall is only touched after every source has been loaded and checked.
The new rules are built off to the side and switched in with one atomic step,
so if anything fails the rules in force stay exactly as they were.

Standard library only. Needs Python 3.7+, iptables, and optionally ipset.
"""

import argparse
import bisect
import concurrent.futures
import http.client
import ipaddress
import json
import os
import re
import shutil
import subprocess
import sys
import time
import urllib.error
import urllib.request
from functools import partial

USER_AGENT = "allow-country/2.0"
BITS = {4: 32, 6: 128}
CHAIN = "countryallow"
SHRINK_LIMIT = 0.90  # refuse a new list smaller than 90% of the last applied one


class SourceError(Exception):
    pass


class Abort(Exception):
    """Stop without touching the firewall."""


def log(message=""):
    print(message, file=sys.stderr, flush=True)


# --------------------------------------------------------------------------
# Range arithmetic. A range is [first_address, last_address] as integers.
# --------------------------------------------------------------------------

def merge(ranges):
    merged = []
    for start, end in sorted(ranges):
        if merged and start <= merged[-1][1] + 1:
            if end > merged[-1][1]:
                merged[-1][1] = end
        else:
            merged.append([start, end])
    return merged


def subtract(a, b):
    """Parts of merged list `a` that are not covered by merged list `b`."""
    out = []
    j = 0
    for start, end in a:
        cur = start
        while j < len(b) and b[j][1] < cur:
            j += 1
        k = j
        while k < len(b) and b[k][0] <= end:
            if b[k][0] > cur:
                out.append([cur, b[k][0] - 1])
            cur = max(cur, b[k][1] + 1)
            if cur > end:
                break
            k += 1
        if cur <= end:
            out.append([cur, end])
    return out


def size(ranges):
    return sum(end - start + 1 for start, end in ranges)


def contains(ranges, value):
    i = bisect.bisect_right(ranges, [value, float("inf")]) - 1
    return i >= 0 and ranges[i][0] <= value <= ranges[i][1]


def to_cidrs(ranges, family):
    """Smallest list of CIDR blocks that covers the merged ranges exactly."""
    bits = BITS[family]
    address = ipaddress.IPv4Address if family == 4 else ipaddress.IPv6Address
    out = []
    for start, end in ranges:
        while start <= end:
            span = (end - start + 1).bit_length() - 1
            align = (start & -start).bit_length() - 1 if start else bits
            block = min(span, align)
            out.append("%s/%d" % (address(start), bits - block))
            start += 1 << block
    return out


def network_range(text):
    net = ipaddress.ip_network(text.strip(), strict=False)
    return net.version, int(net.network_address), int(net.broadcast_address)


# --------------------------------------------------------------------------
# Parsers. Each returns (rows, lines_seen); a row is (cc, family, start, end).
# They raise ValueError on anything that does not look like the format.
# --------------------------------------------------------------------------

def parse_registry(path, ccs, families):
    """RIR "delegated-extended" statistics: registry|cc|type|start|value|date|status"""
    rows, records = [], 0
    with open(path, encoding="ascii", errors="replace") as fh:
        for line in fh:
            f = line.rstrip("\n").split("|")
            if len(f) < 7 or f[2] not in ("ipv4", "ipv6"):
                continue
            records += 1
            if f[1] not in ccs or f[6] not in ("allocated", "assigned"):
                continue
            if f[2] == "ipv4":
                if 4 in families:
                    start = int(ipaddress.IPv4Address(f[3]))
                    rows.append((f[1], 4, start, start + int(f[4]) - 1))
            elif 6 in families:
                _, start, end = network_range("%s/%s" % (f[3], f[4]))
                rows.append((f[1], 6, start, end))
    return rows, records


def parse_range_csv(path, ccs, families):
    """first_address,last_address,CC"""
    rows, lines = [], 0
    endings = tuple("," + cc for cc in ccs)
    with open(path, encoding="ascii", errors="replace") as fh:
        for line in fh:
            lines += 1
            line = line.rstrip()
            if not line.endswith(endings):
                continue
            first, last, cc = line.split(",")
            first, last = ipaddress.ip_address(first), ipaddress.ip_address(last)
            if first.version != last.version or int(last) < int(first):
                raise ValueError("bad range: " + line)
            if first.version in families:
                rows.append((cc, first.version, int(first), int(last)))
    return rows, lines


def parse_geofeed(path, ccs, families):
    """RFC 8805 geofeed: prefix,CC,region,city,postal"""
    rows, lines = [], 0
    with open(path, encoding="utf-8", errors="replace") as fh:
        for line in fh:
            line = line.strip()
            if not line or line.startswith("#"):
                continue
            f = line.split(",")
            if len(f) < 2:
                raise ValueError("not a geofeed line: " + line[:60])
            if lines == 0:
                network_range(f[0])  # the file must start with real data
            lines += 1
            cc = f[1].strip().upper()
            if cc not in ccs:
                continue
            family, start, end = network_range(f[0])
            if family in families:
                rows.append((cc, family, start, end))
    return rows, lines


def parse_zone(path, ccs, families, cc):
    """One CIDR block per line, all belonging to `cc`."""
    rows = []
    with open(path, encoding="ascii", errors="replace") as fh:
        for line in fh:
            line = line.strip()
            if not line or line.startswith("#"):
                continue
            family, start, end = network_range(line)
            rows.append((cc, family, start, end))
    return rows, len(rows)


# --------------------------------------------------------------------------
# Sources
# --------------------------------------------------------------------------

class Spec:
    """One file to fetch: cache name, candidate URLs, parser, sanity threshold."""

    def __init__(self, name, urls, parser, min_lines):
        self.name, self.urls, self.parser, self.min_lines = name, urls, parser, min_lines


RIR_URLS = {
    "ripencc": ["https://ftp.ripe.net/pub/stats/ripencc/delegated-ripencc-extended-latest",
                "https://ftp.apnic.net/stats/ripe-ncc/delegated-ripencc-extended-latest"],
    "arin": ["https://ftp.arin.net/pub/stats/arin/delegated-arin-extended-latest",
             "https://ftp.ripe.net/pub/stats/arin/delegated-arin-extended-latest"],
    "apnic": ["https://ftp.apnic.net/stats/apnic/delegated-apnic-extended-latest",
              "https://ftp.ripe.net/pub/stats/apnic/delegated-apnic-extended-latest"],
    "lacnic": ["https://ftp.lacnic.net/pub/stats/lacnic/delegated-lacnic-extended-latest",
               "https://ftp.ripe.net/pub/stats/lacnic/delegated-lacnic-extended-latest"],
    "afrinic": ["https://ftp.afrinic.net/pub/stats/afrinic/delegated-afrinic-extended-latest",
                "https://ftp.ripe.net/pub/stats/afrinic/delegated-afrinic-extended-latest"],
}


def registry_files(ccs, families):
    return [Spec("delegated-%s.txt" % rir, urls, parse_registry, 1000)
            for rir, urls in RIR_URLS.items()]


def ipdeny_files(ccs, families):
    paths = {4: "ipblocks/data/aggregated", 6: "ipv6/ipaddresses/aggregated"}
    return [Spec("ipdeny-%s-ipv%d.zone" % (cc.lower(), family),
                 ["https://www.ipdeny.com/%s/%s-aggregated.zone" % (paths[family], cc.lower())],
                 partial(parse_zone, cc=cc), 1)
            for cc in sorted(ccs) for family in sorted(families)]


def location_db(package):
    """Country databases republished daily at github.com/sapics/ip-location-db."""
    def files(ccs, families):
        return [Spec("%s-ipv%d.csv" % (package, family),
                     ["https://cdn.jsdelivr.net/npm/@ip-location-db/%s/%s-ipv%d.csv" % (package, package, family),
                      "https://unpkg.com/@ip-location-db/%s/%s-ipv%d.csv" % (package, package, family)],
                     parse_range_csv, 10000)
                for family in sorted(families)]
    return files


def geofeed(name, url, min_lines=100):
    def files(ccs, families):
        return [Spec("geofeed-%s.csv" % name, [url], parse_geofeed, min_lines)]
    return files


# name -> (tier, description, function returning the files to load)
SOURCES = {
    "registry": ("strict", "Blocks registered to the country at the five regional registries",
                 registry_files),
    "ipdeny": ("strict", "ipdeny.com country zone (registry based)", ipdeny_files),
    "geolite2": ("permissive", "MaxMind GeoLite2 geolocation (where addresses are used)",
                 location_db("geolite2-country")),
    "dbip": ("permissive", "DB-IP Lite geolocation (where addresses are used)",
             location_db("dbip-country")),
    "whois": ("permissive", "Country declared in WHOIS records and operator geofeeds",
              location_db("geo-whois-asn-country")),
    "asn": ("permissive", "Blocks announced by networks registered in the country (iptoasn.com)",
            location_db("iptoasn-country")),
    "starlink": ("permissive", "Starlink's own feed of where its addresses are used",
                 geofeed("starlink", "https://geoip.starlinkisp.net/feed.csv")),
    "apple-relay": ("permissive", "Apple iCloud Private Relay exit addresses per country",
                    geofeed("apple-relay", "https://mask-api.icloud.com/egress-ip-ranges.csv")),
    "cloudflare-warp": ("permissive", "Cloudflare WARP / Zero Trust exit addresses per country",
                        geofeed("cloudflare-warp", "https://api.cloudflare.com/local-ip-ranges.csv")),
}
PER_COUNTRY_SOURCES = {"ipdeny"}  # fetched per country code, so they cannot vouch for a code
MODES = {
    "strict": [n for n, s in SOURCES.items() if s[0] == "strict"],
    "permissive": list(SOURCES),
}


# --------------------------------------------------------------------------
# Download and cache
# --------------------------------------------------------------------------

def download(url, dest, timeout):
    request = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})
    with urllib.request.urlopen(request, timeout=timeout) as response, open(dest, "wb") as out:
        shutil.copyfileobj(response, out, 1 << 16)
        expected = response.headers.get("Content-Length")
        if expected and not response.headers.get("Content-Encoding") and out.tell() != int(expected):
            raise OSError("incomplete download (%d of %s bytes)" % (out.tell(), expected))


def load_file(spec, ccs, families, opts):
    """Return (rows, status). Uses a fresh cache copy, else downloads, else an old copy."""
    path = os.path.join(opts.cache_dir, spec.name)
    fresh = path + ".new"

    def parse(candidate):
        rows, lines = spec.parser(candidate, ccs, families)
        if lines < spec.min_lines:
            raise ValueError("only %d usable lines, expected at least %d" % (lines, spec.min_lines))
        return rows

    age = time.time() - os.path.getmtime(path) if os.path.exists(path) else None
    if age is not None and age < opts.max_age * 3600:
        try:
            return parse(path), "cached"
        except (OSError, ValueError):
            pass

    error = "no URL"
    for url in spec.urls:
        for attempt in range(2):
            try:
                download(url, fresh, opts.timeout)
                rows = parse(fresh)
                os.replace(fresh, path)
                return rows, "downloaded"
            except (OSError, ValueError, http.client.HTTPException) as exc:
                error = "%s: %s" % (url, exc)
                if isinstance(exc, urllib.error.HTTPError) and exc.code in (403, 404, 410):
                    break
    if os.path.exists(fresh):
        os.remove(fresh)

    if age is not None:
        try:
            rows = parse(path)
            return rows, "OLD COPY from %s (download failed)" % time.strftime(
                "%Y-%m-%d", time.localtime(os.path.getmtime(path)))
        except (OSError, ValueError):
            pass
    raise SourceError(error)


class Result:
    def __init__(self, name):
        self.name = name
        self.ranges = {4: [], 6: []}
        self.statuses = set()
        self.errors = []
        self.per_country = {}

    @property
    def status(self):
        if self.errors:
            return "FAILED"
        old = [s for s in self.statuses if s.startswith("OLD")]
        return old[0] if old else "/".join(sorted(self.statuses))


def build(ccs, families, sources, opts):
    """Load every source in parallel. Returns {name: Result}."""
    results = {name: Result(name) for name in sources}
    with concurrent.futures.ThreadPoolExecutor(max_workers=8) as pool:
        jobs = {}
        for name, files in sources.items():
            for spec in files(ccs, families):
                jobs[pool.submit(load_file, spec, ccs, families, opts)] = (name, spec)
        for job in concurrent.futures.as_completed(jobs):
            name, spec = jobs[job]
            result = results[name]
            try:
                rows, status = job.result()
            except SourceError as exc:
                result.errors.append("%s: %s" % (spec.name, exc))
                log("  %-34s FAILED" % spec.name)
                continue
            result.statuses.add(status)
            if status != "cached":
                log("  %-34s %s" % (spec.name, status))
            for cc, family, start, end in rows:
                result.ranges[family].append([start, end])
                result.per_country[cc] = result.per_country.get(cc, 0) + 1
    for result in results.values():
        for family in (4, 6):
            result.ranges[family] = merge(result.ranges[family])
    return results


# --------------------------------------------------------------------------
# Firewall
# --------------------------------------------------------------------------

def tool(name):
    search = os.pathsep.join([os.environ.get("PATH", ""), "/usr/sbin", "/sbin"])
    return shutil.which(name, path=search)


def run(command, stdin=None, check=True):
    proc = subprocess.run(command, input=stdin, universal_newlines=True,
                          stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    if check and proc.returncode != 0:
        raise Abort("%s failed: %s" % (" ".join(command), proc.stderr.strip() or proc.stdout.strip()))
    return proc


BATCH = 200  # rules per iptables transaction; small enough for any kernel or container


class Firewall:
    """One address family. The country rules are built in a spare chain that no
    traffic uses yet, then INPUT is pointed at it in a single transaction, so the
    live rules are never empty or half loaded.

    End state (same as the original shell script): INPUT and FORWARD drop by
    default, OUTPUT is open, loopback, replies and the chosen countries are allowed."""

    def __init__(self, family):
        self.family = family
        prefix = "iptables" if family == 4 else "ip6tables"
        self.iptables, self.restore = tool(prefix), tool(prefix + "-restore")
        if not self.iptables or not self.restore:
            raise Abort("%s / %s-restore not found" % (prefix, prefix))
        current = run([self.iptables, "-S", "INPUT"]).stdout
        live_a = re.search(r"-j %s-a\b" % CHAIN, current) is not None
        self.stage, self.other = (CHAIN + "-b", CHAIN + "-a") if live_a else (CHAIN + "-a", CHAIN + "-b")

    def transaction(self, lines, table="filter", flush_table=False):
        text = "\n".join(["*" + table] + lines + ["COMMIT", ""])
        run([self.restore] + ([] if flush_table else ["--noflush"]), stdin=text)

    def fill_stage(self, matches):
        """`matches` are the match parts of the ACCEPT rules, e.g. '-s 2.84.0.0/14'."""
        self.transaction([":%s - [0:0]" % self.stage])  # create, or empty a leftover
        for i in range(0, len(matches), BATCH):
            self.transaction(["-A %s %s -j ACCEPT" % (self.stage, m) for m in matches[i:i + BATCH]])

    def switch(self, flush_nat_mangle):
        lines = [":INPUT DROP [0:0]", ":FORWARD DROP [0:0]", ":OUTPUT ACCEPT [0:0]",
                 "-F INPUT", "-F FORWARD", "-F OUTPUT",
                 "-A INPUT -i lo -j ACCEPT",
                 "-A INPUT -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT"]
        if self.family == 6:
            # IPv6 cannot work without ICMPv6 (neighbour discovery) and link-local traffic.
            lines += ["-A INPUT -p ipv6-icmp -j ACCEPT", "-A INPUT -s fe80::/10 -j ACCEPT"]
        lines += ["-A INPUT -j %s" % self.stage, "-A OUTPUT -o lo -j ACCEPT"]
        self.transaction(lines)
        if flush_nat_mangle:
            self.transaction([":%s ACCEPT [0:0]" % c for c in ("PREROUTING", "INPUT", "OUTPUT", "POSTROUTING")],
                             table="nat", flush_table=True)
            self.transaction([":%s ACCEPT [0:0]" % c for c in
                              ("PREROUTING", "INPUT", "FORWARD", "OUTPUT", "POSTROUTING")],
                             table="mangle", flush_table=True)

    def cleanup(self):
        """Remove the chain the previous run used (and the old shell script's chain)."""
        for chain in (self.other, CHAIN):
            run([self.iptables, "-F", chain], check=False)
            run([self.iptables, "-X", chain], check=False)


def load_ipset(ipset, family, cidrs):
    """Fill a new set, then swap it in so the live set is never empty or half filled."""
    name = "%s%d" % (CHAIN, family)
    new = name + "-new"
    run([ipset, "destroy", new], check=False)
    script = ["create %s hash:net family %s maxelem %d"
              % (new, "inet" if family == 4 else "inet6", max(65536, 2 * len(cidrs)))]
    script += ["add %s %s" % (new, cidr) for cidr in cidrs]
    run([ipset, "restore"], stdin="\n".join(script) + "\n")
    if run([ipset, "list", "-n", name], check=False).returncode == 0:
        run([ipset, "swap", new, name])
        run([ipset, "destroy", new])
    else:
        run([ipset, "rename", new, name])


def apply(cidrs, opts):
    ipset = tool("ipset")
    if opts.backend == "ipset" and not ipset:
        raise Abort("--backend ipset was requested but the ipset command is not installed")
    use_ipset = opts.backend == "ipset" or (opts.backend == "auto" and bool(ipset))

    if not use_ipset and max(len(c) for c in cidrs.values()) > 5000:
        log("Note: this is a long list for plain iptables rules; installing 'ipset' makes "
            "loading and packet matching much faster.")

    firewalls = [Firewall(family) for family in sorted(cidrs)]
    for fw in firewalls:  # nothing below is used by live traffic until switch()
        if use_ipset:
            load_ipset(ipset, fw.family, cidrs[fw.family])
            fw.fill_stage(["-m set --match-set %s%d src" % (CHAIN, fw.family)])
        else:
            fw.fill_stage(["-s " + cidr for cidr in cidrs[fw.family]])
    for fw in firewalls:
        fw.switch(opts.flush_nat_mangle)
    for fw in firewalls:
        fw.cleanup()
        if ipset and not use_ipset:  # left over from an earlier run with the ipset backend
            run([ipset, "destroy", "%s%d" % (CHAIN, fw.family)], check=False)
    return "ipset" if use_ipset else "iptables rules"


def ssh_client():
    """Address this session is connected from, if it is an SSH session."""
    for variable in ("SSH_CONNECTION", "SSH_CLIENT"):
        value = os.environ.get(variable, "").split()
        if value:
            return value[0]
    who = tool("who")
    if who:
        match = re.search(r"\(([0-9A-Fa-f:.]+)\)\s*$", run([who, "-m"], check=False).stdout.strip())
        if match:
            return match.group(1)
    return None


# --------------------------------------------------------------------------
# Command line
# --------------------------------------------------------------------------

def parse_args(argv):
    parser = argparse.ArgumentParser(
        description="Allow inbound traffic only from the given countries (iptables).",
        epilog="Examples:\n"
               "  sudo %(prog)s gr\n"
               "  sudo %(prog)s gr --mode permissive --allow 203.0.113.7\n"
               "  %(prog)s gr cy --mode permissive --dry-run --output allowed.txt\n"
               "  %(prog)s gr --mode permissive --check 198.51.100.25",
        formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("countries", nargs="*", metavar="COUNTRY",
                        help="ISO 3166 two-letter country code(s), e.g. gr cy de")
    parser.add_argument("--mode", choices=sorted(MODES), default="strict",
                        help="strict: only blocks registered to the country (default). "
                             "permissive: also every address located in the country "
                             "according to geolocation databases and provider feeds")

    what = parser.add_argument_group("what to allow")
    what.add_argument("--allow", action="append", default=[], metavar="CIDR",
                      help="always allow this address or network as well (repeatable), "
                           "e.g. your office or LAN")
    what.add_argument("--geofeed", action="append", default=[], metavar="URL",
                      help="extra RFC 8805 geofeed to include (repeatable)")
    what.add_argument("--sources", metavar="A,B,...",
                      help="use exactly these sources instead of the ones --mode selects")
    what.add_argument("--list-sources", action="store_true", help="list the sources and exit")
    what.add_argument("--ipv6", action="store_true",
                      help="filter IPv6 the same way (without this IPv6 is left untouched)")

    action = parser.add_argument_group("what to do")
    action.add_argument("--dry-run", action="store_true",
                        help="build and report the list but do not touch the firewall")
    action.add_argument("--check", action="append", default=[], metavar="IP",
                        help="say whether this address would be allowed and why (repeatable; "
                             "implies --dry-run)")
    action.add_argument("--output", metavar="FILE", help="write the final CIDR list to FILE ('-' = stdout)")
    action.add_argument("--backend", choices=["auto", "ipset", "iptables"], default="auto",
                        help="auto uses ipset when installed (faster for big lists), "
                             "otherwise one iptables rule per block")
    action.add_argument("--flush-nat-mangle", action="store_true",
                        help="also empty the nat and mangle tables, as the old shell script did")

    safety = parser.add_argument_group("safety")
    safety.add_argument("--allow-partial", action="store_true",
                        help="continue when a source cannot be loaded (default: stop, change nothing)")
    safety.add_argument("--force", action="store_true",
                        help="apply even if the list shrank a lot or would lock out your SSH address")
    safety.add_argument("--cache-dir", metavar="DIR",
                        help="where downloads are kept (default /var/cache/allow-country, "
                             "or ~/.cache/allow-country when not root)")
    safety.add_argument("--max-age", type=float, default=12, metavar="HOURS",
                        help="reuse downloads younger than this (default 12)")
    safety.add_argument("--timeout", type=float, default=60, metavar="SECONDS",
                        help="network timeout per download (default 60)")
    opts = parser.parse_args(argv)
    if opts.list_sources:
        return opts
    if not opts.countries:
        parser.error("give at least one country code, e.g. gr")
    for cc in opts.countries:
        if not re.fullmatch(r"[A-Za-z]{2}", cc):
            parser.error("'%s' is not a two-letter ISO country code" % cc)
    return opts


def select_sources(opts):
    names = MODES[opts.mode]
    if opts.sources:
        names = [n.strip() for n in opts.sources.split(",") if n.strip()]
        unknown = [n for n in names if n not in SOURCES]
        if unknown:
            raise Abort("unknown source(s): %s. See --list-sources." % ", ".join(unknown))
    sources = {name: SOURCES[name][2] for name in names}
    for i, url in enumerate(opts.geofeed, 1):
        label = "geofeed-%d" % i
        cache_name = re.sub(r"[^A-Za-z0-9]+", "-", url).strip("-")[-80:]
        sources[label] = geofeed(cache_name, url, min_lines=1)
    return sources


def report(results, strict_names, families, total, extra):
    base = {f: merge([r for n in strict_names if n in results for r in results[n].ranges[f]])
            for f in families}
    log("")
    log("%-16s %-11s %14s %16s  %s" % ("source", "tier", "IPv4 addresses", "beyond strict", "status"))
    for name, result in results.items():
        tier = SOURCES[name][0] if name in SOURCES else "permissive"
        beyond = "" if tier == "strict" else "+{:,}".format(size(subtract(result.ranges[4], base[4])))
        v6 = "  (IPv6 ranges: {:,})".format(len(result.ranges[6])) if 6 in families else ""
        log("%-16s %-11s %14s %16s  %s%s" % (name, tier, "{:,}".format(size(result.ranges[4])),
                                             beyond, result.status, v6))
        for error in result.errors:
            log("    ! " + error)
    if extra[4] or extra[6]:
        log("%-16s %-11s %14s" % ("--allow", "manual", "{:,}".format(size(extra[4]))))
    log("")
    log("IPv4: {:,} addresses in {:,} blocks ({:+,} addresses beyond the strict list)".format(
        size(total[4]), len(to_cidrs(total[4], 4)), size(subtract(total[4], base[4]))))
    if 6 in families:
        log("IPv6: {:,} blocks".format(len(to_cidrs(total[6], 6))))


def main(argv=None):
    opts = parse_args(argv)
    if opts.list_sources:
        for name, (tier, description, _) in SOURCES.items():
            print("%-16s %-11s %s" % (name, tier, description))
        return 0

    ccs = frozenset(cc.upper() for cc in opts.countries)
    families = {4, 6} if opts.ipv6 else {4}
    dry_run = opts.dry_run or bool(opts.check)
    is_root = hasattr(os, "geteuid") and os.geteuid() == 0
    if not dry_run and not is_root:
        raise Abort("changing the firewall needs root: run with sudo, or add --dry-run to preview")
    if not opts.cache_dir:
        opts.cache_dir = "/var/cache/allow-country" if is_root else os.path.join(
            os.path.expanduser("~"), ".cache", "allow-country")
    os.makedirs(opts.cache_dir, exist_ok=True)

    extra = {4: [], 6: []}
    for item in opts.allow:
        try:
            family, start, end = network_range(item)
        except ValueError:
            raise Abort("--allow %s is not an IP address or network" % item)
        extra[family].append([start, end])

    sources = select_sources(opts)
    log("Countries: %s | mode: %s | sources: %s" % (" ".join(sorted(ccs)), opts.mode, ", ".join(sources)))
    log("Loading sources (cache: %s) ..." % opts.cache_dir)
    results = build(ccs, families, sources, opts)

    total = {f: merge([r for res in results.values() for r in res.ranges[f]] + extra[f])
             for f in families}
    report(results, MODES["strict"], families, total, extra)

    failed = [r.name for r in results.values() if r.errors]
    # A country code is only trusted if a source covering all countries knows it.
    # (ipdeny alone is not enough: it serves files for pseudo codes such as "zz".)
    judges = [r for r in results.values() if r.name not in PER_COUNTRY_SOURCES] or list(results.values())
    if any(not r.errors for r in judges):
        for cc in sorted(ccs):
            if not any(r.per_country.get(cc) for r in judges):
                raise Abort("no addresses found for country code '%s' in %s; is it a valid ISO "
                            "3166 code? Nothing was changed."
                            % (cc, ", ".join(r.name for r in judges if not r.errors)))
    if failed and not opts.allow_partial:
        raise Abort("could not load: %s. Nothing was changed. Fix the problem and run again, "
                    "or accept a possibly smaller list with --allow-partial." % ", ".join(failed))
    if not total[4]:
        raise Abort("the IPv4 list is empty; refusing to continue")
    if size(total[4]) > 2 ** 31 and not opts.force:
        raise Abort("the list covers more than half of all IPv4 addresses, which is not a "
                    "country filter any more. Nothing was changed. Use --force if this is intended.")

    cidrs = {f: to_cidrs(total[f], f) for f in families}

    if opts.output:
        text = "".join(cidr + "\n" for f in sorted(cidrs) for cidr in cidrs[f])
        if opts.output == "-":
            sys.stdout.write(text)
        else:
            with open(opts.output, "w") as fh:
                fh.write(text)
            log("List written to %s" % opts.output)

    if opts.check:
        blocked = 0
        log("")
        for item in opts.check:
            try:
                ip = ipaddress.ip_address(item)
            except ValueError:
                raise Abort("--check %s is not an IP address" % item)
            if ip.version not in families:
                print("%-39s  NOT FILTERED (IPv6 is left untouched without --ipv6)" % ip)
                continue
            listed = [n for n, res in results.items() if contains(res.ranges[ip.version], int(ip))]
            if contains(extra[ip.version], int(ip)):
                listed.append("--allow")
            if listed:
                print("%-39s  ALLOWED  (listed by: %s)" % (ip, ", ".join(listed)))
            else:
                blocked += 1
                print("%-39s  BLOCKED  (not listed by any selected source)" % ip)
        return 3 if blocked else 0

    if dry_run:
        log("Dry run: the firewall was not touched.")
        return 0

    # ---- last checks before changing the firewall ----
    state_path = os.path.join(opts.cache_dir, "last-applied.json")
    key = "%s|%s|%s" % (",".join(sorted(ccs)), ",".join(sorted(sources)), ",".join(sorted(opts.allow)))
    try:
        with open(state_path) as fh:
            state = json.load(fh)
    except (OSError, ValueError):
        state = {}
    previous = state.get(key, {})
    for family in sorted(families):
        before, now = previous.get("v%d" % family, 0), size(total[family])
        if now < before * SHRINK_LIMIT and not opts.force:
            raise Abort("the IPv{} list shrank from {:,} to {:,} addresses since the last run, which "
                        "looks like bad source data. Nothing was changed. Use --force if this is "
                        "expected.".format(family, before, now))

    client = ssh_client()
    if client and not opts.force:
        try:
            ip = ipaddress.ip_address(client)
        except ValueError:
            ip = None
        if ip and ip.version in families and not contains(total[ip.version], int(ip)):
            raise Abort("you are connected over SSH from %s, which is not in the allow list: new "
                        "connections from there would be dropped. Nothing was changed. Add "
                        "--allow %s (or --force to apply anyway)." % (ip, ip))

    backend = apply(cidrs, opts)
    state[key] = {"v%d" % f: size(total[f]) for f in families}
    state[key]["applied"] = time.strftime("%Y-%m-%d %H:%M:%S")
    with open(state_path, "w") as fh:
        json.dump(state, fh, indent=1)

    log("Firewall updated ({}): IPv4 {:,} blocks{}.".format(
        backend, len(cidrs[4]), ", IPv6 {:,} blocks".format(len(cidrs[6])) if 6 in families else ""))
    if 6 not in families:
        log("Note: IPv6 was not touched. Add --ipv6 to filter it as well.")
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except Abort as exc:
        log("ERROR: %s" % exc)
        sys.exit(1)
    except KeyboardInterrupt:
        log("Interrupted; the firewall was not changed.")
        sys.exit(130)
