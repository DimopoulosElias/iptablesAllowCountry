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
| `--backend auto\|ipset\|iptables` | `auto` uses ipset when installed, otherwise one iptables rule per block. |
| `--flush-nat-mangle` | Also empty the `nat` and `mangle` tables, as the old script did. Off by default because it breaks Docker and VPN NAT rules. |

## What the firewall looks like afterwards

Same result as the old script:

- `INPUT` and `FORWARD` drop by default, `OUTPUT` is open.
- Loopback, replies to outgoing connections and the chosen countries are accepted.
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
