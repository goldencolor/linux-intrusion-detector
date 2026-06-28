# linux-intrusion-detector (lid)

> **中文说明**：近期出现一类安全事件——服务器底层的系统库 / 插件（例如伪装成
> `libnss_http.so.2` 的 NSS 库）被植入恶意代码，通过 `LD_PRELOAD` 注入到 nginx 等
> 服务中，在 HTTP 响应里偷偷插入跳转、劫持流量。这类后门**不在任何配置文件里**，
> 普通排查很难发现。本工具就是用来**检测这类被注入的恶意底层库 / 插件**的，并提供
> **一键修复**功能（`--fix`）：自动备份并清除注入器、恶意库，重启受影响服务。
>
> 用法：`sudo ./detect.sh` 检测；`sudo ./detect.sh --fix` 一键修复。

A lightweight, **dependency-free** Linux intrusion detection script written in pure Bash.
No agents, no daemons, no Python — just one script you can drop on any server and run.

It was born from a **real-world incident**: an attacker planted an nginx
response-injection backdoor disguised as a system NSS library
(`/usr/lib64/libnss_http.so.2`), loaded into nginx via a systemd
`LD_PRELOAD` drop-in. The backdoor hooked nginx's response filters and rewrote
HTTP responses to `301`-redirect visitors to malicious sites — invisible in any
config file, with a randomized redirect subdomain each time.

This tool detects that class of attack and many other common Linux
persistence / compromise techniques, and can **automatically remediate** the
backdoor with `--fix`.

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

### One-click fix (`--fix`)

When run with `--fix`, after detection the script will **quarantine and remove**
the backdoor artifacts it found, then restart the affected service:

```bash
sudo ./detect.sh --fix
```

What `--fix` does:

1. Backs up every artifact it removes to `/root/lid-quarantine-<timestamp>/`
   (with SHA-256 hashes) so you keep forensic evidence.
2. Removes systemd `LD_PRELOAD` drop-ins that inject libraries.
3. Removes malicious unowned NSS-style libraries (e.g. `libnss_http.so.2`).
4. Clears a non-empty `/etc/ld.so.preload`.
5. Reloads systemd and restarts nginx to unload the in-memory backdoor.

It is **non-destructive when nothing is found** — on a clean host it simply
reports "Nothing to fix". `--fix` requires root.

> ⚠️ Removing the backdoor is *containment*, not a guarantee of cleanliness.
> If the host was root-compromised, rotate all credentials and consider a rebuild.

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
