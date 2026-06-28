# linux-intrusion-detector (lid)

A lightweight, **dependency-free** Linux intrusion detection script written in pure Bash.
No agents, no daemons, no Python — just one script you can drop on any server and run.

It was born from a **real-world incident**: an attacker planted an nginx
response-injection backdoor disguised as a system NSS library
(`/usr/lib64/libnss_http.so.2`), loaded into nginx via a systemd
`LD_PRELOAD` drop-in. The backdoor hooked nginx's response filters and rewrote
HTTP responses to `301`-redirect visitors to malicious sites — invisible in any
config file, with a randomized redirect subdomain each time.

This tool detects that class of attack and many other common Linux
persistence / compromise techniques.

## What it checks

| # | Check | Detects |
|---|-------|---------|
| 1 | **LD_PRELOAD injection** | `/etc/ld.so.preload`, systemd drop-ins, env files, and running processes that preload a library — the exact technique from the incident |
| 2 | **Unowned shared libraries** | `.so` files in system dirs owned by no rpm/dpkg package; flags NSS-style names containing web/URL strings (the backdoor's signature) |
| 3 | **Accounts** | Non-root UID 0 accounts, empty passwords, login-capable users |
| 4 | **SSH keys & config** | `authorized_keys` contents, `PermitRootLogin`, `PasswordAuthentication` |
| 5 | **Cron / scheduled tasks** | cron entries piping to shells, fetching remote payloads, `.onion`, etc. |
| 6 | **Processes & temp executables** | known miner names, executables in `/tmp` `/dev/shm`, deleted-but-running binaries |
| 7 | **Live web-response hijack** | actually curls local vhosts and flags responses that redirect off-site |
| 8 | **Recently modified system files** | changes to `/etc`, `/usr/sbin`, libs in the last 3 days |

## Usage

```bash
# Run as root for complete coverage
sudo ./detect.sh

# Quiet mode — only show findings, not OK lines
sudo ./detect.sh --quiet

# Machine-readable output
sudo ./detect.sh --json=/var/log/lid-report.json

# Disable color (for logs / cron)
sudo ./detect.sh --no-color
```

### Exit codes

| Code | Meaning |
|------|---------|
| `0`  | Clean — no findings |
| `1`  | Warnings — review recommended |
| `2`  | High-severity findings — investigate immediately |

This makes it easy to wire into cron + alerting:

```bash
# /etc/cron.d/lid — daily scan, alert on high-severity
0 3 * * * root /opt/lid/detect.sh --quiet --no-color || /opt/lid/notify.sh
```

## Install

```bash
git clone https://github.com/<your-name>/linux-intrusion-detector.git
cd linux-intrusion-detector
chmod +x detect.sh
sudo ./detect.sh
```

## Important caveats

- **Absence of evidence is not evidence of absence.** A clean report means none of
  these specific techniques were found — it does not prove the host is uncompromised.
  A root-level attacker can hide from any script running on the same host.
- For a host known to have been root-compromised, the only fully trustworthy
  remediation is **rebuild from known-good media** after rotating all credentials.
- Run it from **known-good static binaries** if you suspect a rootkit (coreutils,
  `ps`, `find` themselves can be trojaned).

## License

MIT — see [LICENSE](LICENSE).

## Contributing

Issues and PRs welcome. If you've seen a persistence technique in the wild that
this doesn't cover, open an issue with the IOCs and we'll add a check.
