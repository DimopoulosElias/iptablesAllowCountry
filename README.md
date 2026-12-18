# iptablesAllowCountry

Allow inbound traffic only from the countries you choose. Everything else is dropped.

`allow_country.py` replaces the original `iptables.sh` (still in the repo for reference).
It needs Python 3.7+ and iptables; nothing to install with pip. If `ipset` is installed it
is used automatically, which is faster for long lists.

## Quick start

```bash
# Preview: builds the list and reports it, does not touch the firewall
./allow_country.py gr --dry-run

# Apply: only blocks registered to Greece
sudo ./allow_country.py gr

# Apply: every address known to be used in Greece
sudo ./allow_country.py gr --mode permissive

# Several countries at once
sudo ./allow_country.py gr cy de --mode permissive

# Would this address get in, and which source lists it?
./allow_country.py gr --mode permissive --check 198.51.100.25

# Export what would be allowed to a JSON file, without touching the firewall
./allow_country.py gr --mode permissive --export-json gr-permissive.json

# Undo: put the firewall back as it was before the script changed it
sudo ./allow_country.py --restore
```

Countries are ISO 3166 two-letter codes (`gr`, `cy`, `de`, `gb`, `us`, ...).

## The two modes

| `--mode` | What is allowed | Use it when |
|---|---|---|
| `strict` (default) | Address blocks **registered** to the country at the five regional internet registries, plus the ipdeny.com zone. This is what the old script did, with the registry data added. | You want the tightest list. |
| `permissive` | Everything in `strict`, plus every address that any of the sources below **places** in the country. | You must not block real users in the country. |

Extra sources in `permissive` mode:

| Source | What it adds |
|---|---|
| `geolite2`, `dbip` | Geolocation databases: where addresses are actually used |
| `whois` | Country declared in WHOIS records and operator geofeeds |
| `asn` | Blocks announced by networks registered in the country |
| `starlink` | Starlink's own list of where its addresses are used |
| `apple-relay` | iCloud Private Relay exit addresses for the country |
| `cloudflare-warp` | Cloudflare WARP / Zero Trust exit addresses for the country |

For Greece (December 2026) `strict` gives 5,727,360 addresses and `permissive` gives
6,072,999. The extra 345,639 cover Starlink users, Greek ISPs that use blocks registered
abroad, corporate security gateways and similar cases.

`permissive` trades precision for coverage: geolocation is an estimate, and a relay or
gateway range marked for a country can be used by anyone who picks that exit.

Run `./allow_country.py --list-sources` to see all sources, `--sources a,b,c` to pick
your own set, and `--geofeed URL` to add any provider's RFC 8805 feed.

## Useful options

| Option | Effect |
|---|---|
| `--allow CIDR` | Always allow this address or network too (repeatable). Use it for your office, LAN or monitoring. |
| `--ipv6` | Filter IPv6 the same way. Without it IPv6 is left untouched, as with the old script. |
| `--dry-run` | Report only. |
| `--check IP` | Say whether an address would be allowed and by which source. |
| `--output FILE` | Write the final CIDR list to a file. |
| `--export-json FILE` | Write what would be allowed to a JSON file and stop; the firewall is not touched (see below). |
| `--backend auto\|ipset\|iptables` | `auto` uses ipset when installed, otherwise one iptables rule per block. |
| `--flush-nat-mangle` | Also empty the `nat` and `mangle` tables, as the old script did. Off by default because it breaks Docker and VPN NAT rules. |
| `--no-log` / `--log-limit RATE` | Turn off, or rate-limit, the logging of dropped packets (see below). |
| `--restore [BACKUP]` / `--list-backups` | Undo the script's changes (see below). |

## Exporting the allow-list

`--export-json FILE` builds the list for exactly the countries, mode and options you
give, writes it as JSON and stops. It never touches the firewall and does not need root.
Run it once per case you want to compare:

```bash
./allow_country.py gr --export-json gr-strict.json
./allow_country.py gr --mode permissive --export-json gr-permissive.json
./allow_country.py gr cy --mode permissive --ipv6 --export-json gr-cy.json
```

The file holds the selection and every block the firewall would accept (shortened here):

```json
{
 "generated": "2026-12-18T15:03:26+0200",
 "countries": ["GR"],
 "mode": "permissive",
 "sources": {
  "registry": {"tier": "strict", "status": "cached", "ipv4_addresses": 5727360},
  "starlink": {"tier": "permissive", "status": "cached", "ipv4_addresses": 3630}
 },
 "always_allowed": [],
 "ipv4": {"addresses": 6073000, "block_count": 1752, "blocks": ["2.16.19.0/24", "2.16.178.0/23", "..."]}
}
```

`mode` is `custom` when `--sources` is used, `always_allowed` lists your `--allow`
entries, and an `ipv6` section appears with `--ipv6`. Use `-` as the file name to print
to the screen.

## What the firewall looks like afterwards

Same result as the old script:

- `INPUT` and `FORWARD` drop by default, `OUTPUT` is open.
- Loopback, replies to outgoing connections and the chosen countries are accepted.
- Everything else is logged, then dropped.
- Existing rules in `INPUT`, `FORWARD` and `OUTPUT` are replaced. Other chains
  (Docker, fail2ban) are left in place but nothing jumps to them any more.

The country rules live in a chain called `countryallow-a` or `countryallow-b`; each run
fills the one not in use and then switches to it.

Rules are not saved across reboots. Run the script at boot and once a day to pick up
new address blocks, for example in root's crontab:

```
@reboot   /path/to/allow_country.py gr --mode permissive
17 4 * * * /path/to/allow_country.py gr --mode permissive
```

## Seeing what is blocked

Every packet that is about to be dropped is written to the kernel log with the tag
`country-block` (`country-block-fwd` for forwarded traffic). Each line carries the source
address (`SRC=`), destination port (`DPT=`), protocol and interface.

```bash
# Everything blocked in the last hour
journalctl -k -g country-block --since "1 hour ago"

# Was a particular address blocked?
journalctl -k -g "country-block.*SRC=198.51.100.25"

# Top blocked source addresses today
journalctl -k -g country-block --since today | grep -o 'SRC=[^ ]*' | sort | uniq -c | sort -rn | head -20
```

On systems without journald, search `/var/log/kern.log` or `dmesg` for the same tag.
To see why an address was blocked, pass it to `--check`.

An internet-facing server sees a steady stream of scans, so the log can grow quickly.
`--log-limit 10/second` caps it (packets over the cap are still dropped, just not
logged), and `--no-log` turns logging off.

## Undoing the changes

Before it changes anything, the script saves the firewall rules in force to
`/var/lib/allow-country` (`--backup-dir` to change). A new backup is only taken when the
rules differ from what the script itself left on its previous run, so daily runs do not
pile up copies.

```bash
# Put the firewall back as it was before the script took over
sudo ./allow_country.py --restore

# See the saved states, then restore a specific one
./allow_country.py --list-backups
sudo ./allow_country.py --restore 20261218-140956
```

`--restore` without a value picks the most recent state saved from before the script was
in charge. It restores the `filter` table, which is the only table the script changes.
If you applied with `--flush-nat-mangle`, add the same flag to `--restore` to put the
`nat` and `mangle` tables back too. Backups are plain `iptables-save` files, readable by
root only.

## Safety

The script changes nothing unless every step before the change succeeded.

- **Sources are checked first.** If a download fails, the last good copy in the cache is
  used. If a source has no usable copy at all, the script stops (override with
  `--allow-partial`).
- **No gap while reloading.** New rules are built in a chain no traffic uses, then
  switched in with one atomic step.
- **Lock-out check.** If you are connected over SSH from an address that is not in the
  list, the script stops and tells you to add `--allow <your address>`.
- **Shrink check.** If the list is more than 10% smaller than the last one applied with
  the same settings, the script stops (override with `--force`).
- **Bad country codes are refused**, as is any list covering more than half of all IPv4
  addresses.

Downloads are cached for 12 hours in `/var/cache/allow-country` (`~/.cache/allow-country`
when not root). The first permissive run downloads about 100 MB and takes around a minute.

## Data sources and licences

- Regional registries: RIPE NCC, ARIN, APNIC, LACNIC, AFRINIC delegated statistics.
- [ipdeny.com](https://www.ipdeny.com) country zones.
- [ip-location-db](https://github.com/sapics/ip-location-db), which republishes:
  GeoLite2 by MaxMind (CC BY-SA 4.0, <https://www.maxmind.com>), IP to Country Lite by
  DB-IP (CC BY 4.0, <https://db-ip.com>), WHOIS/geofeed data and iptoasn.com data.
- Provider feeds published by Starlink, Apple and Cloudflare.
