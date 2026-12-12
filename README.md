# PortMap

**Turn a raw scan into a visual host/port map, and see at a glance what changed since last time.**

A text list of open ports across dozens of hosts is hard to scan by eye. PortMap groups every open port into a
service category (web, database, remote-access, mail, file-sharing, ...) and renders a self-contained HTML map.
Point it at two scans and it shows exactly which hosts are new, gone, or changed.

- No dependencies: Python 3.10+ standard library only. Kali, Linux, macOS and Windows.
- Reads **Nmap XML** (`-oX`), plus a simple CSV/JSON format so other scanners' output works too.
- `compare` reports new hosts, hosts that went down, and per-host new/closed ports — handy for a rescan during a
  long engagement or a recurring external attack-surface check.

> **Prior art, honestly:** Nmap's own `--webxml`/`xsltproc` output and tools like legion/Zenmap already visualize scans.
> PortMap's angle is a tiny, dependency-free, single-file HTML map with an explicit "what changed" view between two runs.

## Quick start

```bash
unzip portmap.zip && cd portmap

python3 -m portmap demo                         # two made-up Nmap files, nothing is scanned

nmap -sV -oX scan.xml 10.0.0.0/24
python3 -m portmap scan scan.xml --html map.html

# later, rescan and compare
nmap -sV -oX scan2.xml 10.0.0.0/24
python3 -m portmap compare scan.xml scan2.xml --html diff.html
```

Optional: `pip install .` gives a plain `portmap` command. On Windows use `py -m portmap ...`.

## Other formats

CSV: `host,port,proto,service[,version][,hostname]` — or JSON: `[{"host": "10.0.0.5", "port": 80, "service": "http"}]`.

## Commands

| Command | What it does |
|---|---|
| `scan FILE [--md] [--html]` | Render the port map for one scan |
| `compare BEFORE AFTER [--html]` | Show new/gone hosts and new/closed ports. Exit 1 if a new host or new port appeared |

## Things you should know

- **Category labels are a convenience, not a security verdict.** A port's real service can differ from its usual one.
- `compare` matches hosts by IP address, so a host that changed address looks like one host gone and one new.
- Only scan systems you are authorized to test. Consider pairing with
  [ScopeGuard](https://github.com/Ashraful-Islam-Niloy/scopeguard), and feed `compare`'s `new-host`/new-port signal
  into your retest workflow alongside [RetestDiff](https://github.com/Ashraful-Islam-Niloy/retestdiff).

## Development

```bash
python3 -m pytest tests        # 12 tests
```

MIT licensed, by Ashraful Islam Niloy.
