#!/usr/bin/env bash
#
# linux-intrusion-detector (lid)
# A lightweight, dependency-free Linux intrusion detection script.
#
# Born from a real-world incident: an attacker planted an nginx response-injection
# backdoor disguised as a system NSS library (libnss_http.so.2), loaded into nginx
# via a systemd LD_PRELOAD drop-in, rewriting HTTP responses to redirect visitors
# to malicious sites. This script detects that class of attack and many other
# common Linux persistence / compromise techniques.
#
# Usage:   sudo ./detect.sh [--quiet] [--no-color] [--json /path/out.json] [--fix]
# Exit:    0 = clean, 1 = suspicious findings, 2 = high-severity findings
#
# --fix:   Quarantine & remove detected backdoor artifacts (LD_PRELOAD injectors,
#          malicious unowned NSS-style libraries, /etc/ld.so.preload) after backing
#          them up to /root/lid-quarantine-<timestamp>, then restart nginx.
#
# License: MIT
# Repo:    https://github.com/<your-name>/linux-intrusion-detector

set -uo pipefail

VERSION="1.0.0"

# ---------- options ----------
QUIET=0
NO_COLOR=0
JSON_OUT=""
FIX=0
for arg in "$@"; do
  case "$arg" in
    --quiet)    QUIET=1 ;;
    --no-color) NO_COLOR=1 ;;
    --fix)      FIX=1 ;;
    --json=*)   JSON_OUT="${arg#*=}" ;;
    --json)     shift; JSON_OUT="${1:-}" ;;
    -h|--help)
      grep -E '^# ' "$0" | sed 's/^# \{0,1\}//'
      exit 0 ;;
  esac
done

# ---------- colors ----------
if [ -t 1 ] && [ "$NO_COLOR" -eq 0 ]; then
  C_RED=$'\033[31m'; C_YEL=$'\033[33m'; C_GRN=$'\033[32m'
  C_CYA=$'\033[36m'; C_BLD=$'\033[1m'; C_RST=$'\033[0m'
else
  C_RED=""; C_YEL=""; C_GRN=""; C_CYA=""; C_BLD=""; C_RST=""
fi

# ---------- counters / state ----------
HIGH=0; WARN=0; OKC=0
declare -a FINDINGS  # "SEV|CHECK|MESSAGE"
declare -a FIX_PRELOAD_UNITS   # systemd drop-in files injecting LD_PRELOAD
declare -a FIX_BAD_LIBS        # suspicious unowned NSS-style backdoor libraries
FIX_LDSO_PRELOAD=0             # 1 if /etc/ld.so.preload should be cleared

# ---------- output helpers ----------
hdr()  { [ "$QUIET" -eq 1 ] && return; printf '\n%s== %s ==%s\n' "$C_CYA$C_BLD" "$1" "$C_RST"; }
high() { HIGH=$((HIGH+1)); FINDINGS+=("HIGH|$1|$2"); printf '%s[HIGH]%s %s\n' "$C_RED" "$C_RST" "$2"; }
warn() { WARN=$((WARN+1)); FINDINGS+=("WARN|$1|$2"); printf '%s[WARN]%s %s\n' "$C_YEL" "$C_RST" "$2"; }
ok()   { OKC=$((OKC+1)); [ "$QUIET" -eq 1 ] && return; printf '%s[ OK ]%s %s\n' "$C_GRN" "$C_RST" "$2"; }
info() { [ "$QUIET" -eq 1 ] && return; printf '       %s\n' "$1"; }

need_root() {
  if [ "$(id -u)" -ne 0 ]; then
    printf '%s[!] Not running as root — some checks will be incomplete.%s\n' "$C_YEL" "$C_RST"
  fi
}

# ============================================================
#  CHECK 1: LD_PRELOAD injection (the technique used in this incident)
# ============================================================
check_ld_preload() {
  hdr "LD_PRELOAD injection"

  # 1a. /etc/ld.so.preload — global preload, classic rootkit vector
  if [ -s /etc/ld.so.preload ]; then
    high "ld.so.preload" "/etc/ld.so.preload exists and is non-empty:"
    while IFS= read -r line; do [ -n "$line" ] && info "    -> $line"; done < /etc/ld.so.preload
    FIX_LDSO_PRELOAD=1
  else
    ok "ld.so.preload" "No /etc/ld.so.preload (good)"
  fi

  # 1b. systemd service drop-ins setting LD_PRELOAD (this incident's exact method)
  local hits
  hits=$(grep -rslE 'LD_PRELOAD' /etc/systemd/system /run/systemd/system /usr/lib/systemd/system 2>/dev/null)
  if [ -n "$hits" ]; then
    while IFS= read -r f; do
      local val; val=$(grep -hE 'LD_PRELOAD' "$f" 2>/dev/null | tr -d ' ')
      high "systemd-preload" "systemd unit sets LD_PRELOAD: $f"
      info "    -> $val"
      FIX_PRELOAD_UNITS+=("$f")
    done <<< "$hits"
  else
    ok "systemd-preload" "No systemd unit injects LD_PRELOAD"
  fi

  # 1c. LD_PRELOAD in global shell/env files
  local envfiles="/etc/environment /etc/profile /etc/bashrc /root/.bashrc /root/.bash_profile"
  for f in $envfiles /etc/profile.d/*.sh; do
    [ -f "$f" ] || continue
    if grep -qE 'LD_PRELOAD' "$f" 2>/dev/null; then
      warn "env-preload" "LD_PRELOAD set in $f"
    fi
  done

  # 1d. Running processes whose environ contains LD_PRELOAD
  if [ "$(id -u)" -eq 0 ]; then
    for pid in /proc/[0-9]*; do
      [ -r "$pid/environ" ] || continue
      if tr '\0' '\n' < "$pid/environ" 2>/dev/null | grep -qE '^LD_PRELOAD='; then
        local p=${pid#/proc/}
        local comm; comm=$(tr -d '\0' < "$pid/comm" 2>/dev/null)
        local lib;  lib=$(tr '\0' '\n' < "$pid/environ" 2>/dev/null | grep '^LD_PRELOAD=' | head -1)
        warn "proc-preload" "PID $p ($comm) running with $lib"
      fi
    done
  fi
}

# ============================================================
#  CHECK 2: Unowned / suspicious shared libraries
#  (libnss_http.so.2 in this incident was owned by no package)
# ============================================================
check_unowned_libs() {
  hdr "Unowned shared libraries"

  local pkgmgr=""
  command -v rpm >/dev/null 2>&1 && pkgmgr="rpm"
  command -v dpkg >/dev/null 2>&1 && pkgmgr="${pkgmgr:+$pkgmgr }dpkg"

  if [ -z "$pkgmgr" ]; then
    warn "pkgmgr" "No rpm/dpkg found — cannot verify library ownership"
    return
  fi

  is_owned() {
    local f="$1"
    if command -v rpm >/dev/null 2>&1 && rpm -qf "$f" >/dev/null 2>&1; then return 0; fi
    if command -v dpkg >/dev/null 2>&1 && dpkg -S "$f" >/dev/null 2>&1; then return 0; fi
    return 1
  }

  local found=0
  for d in /lib /lib64 /usr/lib /usr/lib64 /usr/local/lib /usr/local/lib64; do
    [ -d "$d" ] || continue
    while IFS= read -r f; do
      [ -f "$f" ] || continue
      if ! is_owned "$f"; then
        # NSS-named libs not owned by a package are highly suspicious
        if echo "$f" | grep -qE 'libnss_|libnss\.'; then
          high "unowned-nss" "Unowned NSS-style library: $f"
          # heuristic: does it reference nginx/web internals or URLs?
          if strings -n 6 "$f" 2>/dev/null | grep -qiE 'ngx_http|http://|https://|location'; then
            high "nss-injector" "  ^ contains web/URL strings — likely a response-injection backdoor"
            FIX_BAD_LIBS+=("$f")
          fi
          found=1
        else
          warn "unowned-lib" "Unowned library in $d: $f"
          found=1
        fi
      fi
    done < <(find "$d" -maxdepth 1 -name '*.so*' -type f 2>/dev/null)
  done
  [ "$found" -eq 0 ] && ok "unowned-libs" "All shared libraries in standard dirs are package-owned"
}

# ============================================================
#  CHECK 3: Privileged & rogue accounts
# ============================================================
check_accounts() {
  hdr "Accounts"

  if [ ! -r /etc/passwd ]; then
    warn "accounts" "/etc/passwd not readable — skipping account checks"
    return
  fi

  # UID 0 accounts other than root
  local uid0; uid0=$(awk -F: '($3==0){print $1}' /etc/passwd)
  if [ "$(echo "$uid0" | grep -vc '^root$')" -gt 0 ]; then
    high "uid0" "Non-root UID 0 account(s): $(echo "$uid0" | grep -v '^root$' | tr '\n' ' ')"
  else
    ok "uid0" "Only root has UID 0"
  fi

  # accounts with empty passwords
  if [ -r /etc/shadow ]; then
    local empty; empty=$(awk -F: '($2==""){print $1}' /etc/shadow)
    [ -n "$empty" ] && high "empty-pass" "Account(s) with empty password: $(echo "$empty" | tr '\n' ' ')" \
                     || ok "empty-pass" "No accounts with empty passwords"
  fi

  # UID 0 accounts should not be a surprise; list login-capable users
  awk -F: '($7 ~ /(bash|sh|zsh)$/ && $3>=1000){print $1":"$3}' /etc/passwd | while read -r u; do
    info "login-capable user: $u"
  done
}

# ============================================================
#  CHECK 4: SSH authorized_keys & sshd config
# ============================================================
check_ssh() {
  hdr "SSH keys & config"

  local found=0
  for ak in /root/.ssh/authorized_keys /home/*/.ssh/authorized_keys; do
    [ -f "$ak" ] || continue
    local n; n=$(grep -cE '^(ssh-|ecdsa|sk-)' "$ak" 2>/dev/null)
    if [ "$n" -gt 0 ]; then
      warn "authkeys" "$n key(s) in $ak — verify each one is yours:"
      grep -E '^(ssh-|ecdsa|sk-)' "$ak" 2>/dev/null | awk '{print "       -> "$1" ..."$NF}'
      found=1
    fi
  done
  [ "$found" -eq 0 ] && ok "authkeys" "No SSH authorized_keys found (or all empty)"

  if [ -f /etc/ssh/sshd_config ]; then
    grep -qiE '^\s*PermitRootLogin\s+yes' /etc/ssh/sshd_config \
      && warn "sshd-root" "sshd: PermitRootLogin yes (consider prohibit-password or no)"
    grep -qiE '^\s*PasswordAuthentication\s+yes' /etc/ssh/sshd_config \
      && warn "sshd-pass" "sshd: PasswordAuthentication yes (consider key-only auth)"
  fi
}

# ============================================================
#  CHECK 5: Cron & scheduled persistence
# ============================================================
check_cron() {
  hdr "Cron / scheduled tasks"

  local susp='curl|wget|base64|\|\s*sh|\|\s*bash|/dev/tcp|/tmp/|/dev/shm|python -c|perl -e|\.onion|nc '
  local cronpaths="/etc/crontab /etc/cron.d /var/spool/cron /var/spool/cron/crontabs /etc/cron.hourly /etc/cron.daily"
  local hit=0
  for p in $cronpaths; do
    [ -e "$p" ] || continue
    while IFS= read -r m; do
      warn "cron-susp" "Suspicious cron content: $m"
      hit=1
    done < <(grep -rEn "$susp" "$p" 2>/dev/null | grep -vE '^\s*#')
  done

  # systemd timers
  if command -v systemctl >/dev/null 2>&1; then
    systemctl list-timers --all --no-legend 2>/dev/null | head -20 | while read -r line; do
      info "timer: $line"
    done
  fi
  [ "$hit" -eq 0 ] && ok "cron" "No obviously malicious cron entries"
}

# ============================================================
#  CHECK 6: Suspicious processes & temp executables
# ============================================================
check_processes() {
  hdr "Processes & temp executables"

  local miners='xmrig|minerd|kdevtmpfsi|kinsing|cnrig|stratum|donate|/dev/shm/|masscan'
  local hit=0
  while IFS= read -r line; do
    warn "proc-susp" "Suspicious process: $line"
    hit=1
  done < <(ps -eo pid,user,cmd 2>/dev/null | grep -iE "$miners" | grep -v grep)

  # executables / scripts living in world-writable temp dirs
  for d in /tmp /var/tmp /dev/shm; do
    [ -d "$d" ] || continue
    while IFS= read -r f; do
      warn "tmp-exec" "Executable in $d: $f"
      hit=1
    done < <(find "$d" -xdev -type f -perm -111 2>/dev/null | grep -vE '/(dracut|systemd-private|tmp\.[A-Za-z0-9]+/)' | head -20)
  done

  # deleted-but-running binaries (classic malware hiding)
  if [ "$(id -u)" -eq 0 ]; then
    for pid in /proc/[0-9]*; do
      local exe; exe=$(readlink "$pid/exe" 2>/dev/null)
      if echo "$exe" | grep -q '(deleted)'; then
        warn "deleted-exe" "PID ${pid#/proc/} runs a deleted binary: $exe"
        hit=1
      fi
    done
  fi
  [ "$hit" -eq 0 ] && ok "processes" "No obvious miners / temp executables / deleted binaries"
}

# ============================================================
#  CHECK 7: Live web-response hijack (this incident's symptom)
#  Detects responses being rewritten to redirect elsewhere.
# ============================================================
check_web_hijack() {
  hdr "Live web-response hijack"

  command -v curl >/dev/null 2>&1 || { warn "no-curl" "curl not available — skipping live check"; return; }

  # collect server_name values from nginx configs to self-test
  local names
  names=$(grep -rhoE 'server_name\s+[^;]+' /etc/nginx /www/server/panel/vhost 2>/dev/null \
          | sed 's/server_name//; s/;//' | tr ' ' '\n' \
          | grep -vE '^\s*$|^_$|\*' | sort -u | head -10)
  [ -z "$names" ] && { info "No nginx server_name found to test"; return; }

  local hit=0
  while IFS= read -r host; do
    [ -z "$host" ] && continue
    local loc; loc=$(curl -sI --max-time 8 -H "Host: $host" http://127.0.0.1/ 2>/dev/null \
                     | grep -i '^location:' | tr -d '\r')
    if [ -n "$loc" ]; then
      # a redirect to a DIFFERENT host than itself is suspicious
      local target; target=$(echo "$loc" | grep -oiE 'https?://[^/ ]+' | head -1)
      if [ -n "$target" ] && ! echo "$target" | grep -qF "$host"; then
        high "web-hijack" "Host '$host' redirects offsite: $loc"
        hit=1
      fi
    fi
  done <<< "$names"
  [ "$hit" -eq 0 ] && ok "web-hijack" "No offsite redirect injection detected on local vhosts"
}

# ============================================================
#  CHECK 8: Recently modified critical system files
# ============================================================
check_recent_changes() {
  hdr "Recently modified system files (last 3 days)"

  local hit=0
  while IFS= read -r f; do
    warn "recent-change" "Recently modified: $f"
    hit=1
  done < <(find /etc /usr/sbin /usr/bin /lib64 /usr/lib64 -xdev -mtime -3 -type f 2>/dev/null \
           | grep -vE '\.log$|/logs/|/cache/' | head -25)
  [ "$hit" -eq 0 ] && ok "recent" "No critical system files modified in last 3 days"
}

# ============================================================
#  REMEDIATION (--fix): backup, then remove the backdoor
# ============================================================
remediate() {
  hdr "Remediation (--fix)"
  set +u  # arrays may be empty; avoid nounset errors on older bash

  if [ "$(id -u)" -ne 0 ]; then
    high "fix-root" "--fix requires root. Re-run with sudo."
    set -u; return
  fi

  local n_units=${#FIX_PRELOAD_UNITS[@]}
  local n_libs=${#FIX_BAD_LIBS[@]}
  local total=$(( n_units + n_libs + FIX_LDSO_PRELOAD ))
  if [ "$total" -eq 0 ]; then
    ok "fix" "Nothing to fix — no remediable backdoor artifacts found."
    set -u; return
  fi

  local stamp; stamp=$(date +%Y%m%d-%H%M%S)
  local bak="/root/lid-quarantine-$stamp"
  mkdir -p "$bak" 2>/dev/null
  info "Backing up removed artifacts to: $bak"

  local touched_nginx=0

  # 1) remove systemd LD_PRELOAD drop-ins
  for f in "${FIX_PRELOAD_UNITS[@]:-}"; do
    [ -z "$f" ] && continue
    cp -a "$f" "$bak/" 2>/dev/null
    rm -f "$f" 2>/dev/null && info "removed injector: $f"
    # if the drop-in dir is now empty, drop it
    rmdir "$(dirname "$f")" 2>/dev/null
    case "$f" in *nginx*) touched_nginx=1 ;; esac
  done

  # 2) quarantine suspicious backdoor libraries
  for f in "${FIX_BAD_LIBS[@]:-}"; do
    [ -z "$f" ] && continue
    sha256sum "$f" >> "$bak/HASHES.txt" 2>/dev/null
    cp -a "$f" "$bak/" 2>/dev/null
    rm -f "$f" 2>/dev/null && info "removed backdoor library: $f"
  done

  # 3) clear /etc/ld.so.preload
  if [ "$FIX_LDSO_PRELOAD" -eq 1 ] && [ -f /etc/ld.so.preload ]; then
    cp -a /etc/ld.so.preload "$bak/" 2>/dev/null
    : > /etc/ld.so.preload && info "cleared /etc/ld.so.preload"
  fi

  # 4) reload systemd & restart nginx to unload the in-memory backdoor
  command -v systemctl >/dev/null 2>&1 && systemctl daemon-reload 2>/dev/null
  if [ "$touched_nginx" -eq 1 ] || [ "${#FIX_BAD_LIBS[@]}" -gt 0 ]; then
    if command -v systemctl >/dev/null 2>&1 && systemctl is-active nginx >/dev/null 2>&1; then
      systemctl restart nginx 2>/dev/null && info "restarted nginx (unloads injected library)"
    fi
  fi

  ok "fix" "Remediation complete. Artifacts quarantined in $bak"
  info "IMPORTANT: a root-level compromise may have other backdoors. Rotate all"
  info "credentials and consider rebuilding from known-good media."
  set -u
}

# ============================================================
#  Summary + optional JSON
# ============================================================
write_json() {
  [ -z "$JSON_OUT" ] && return
  {
    printf '{\n  "version": "%s",\n  "host": "%s",\n  "timestamp": "%s",\n' \
      "$VERSION" "$(hostname 2>/dev/null)" "$(date -u +%FT%TZ)"
    printf '  "summary": { "high": %d, "warn": %d, "ok": %d },\n  "findings": [\n' "$HIGH" "$WARN" "$OKC"
    local first=1
    for f in "${FINDINGS[@]:-}"; do
      [ -z "$f" ] && continue
      local sev=${f%%|*}; local rest=${f#*|}
      local chk=${rest%%|*}; local msg=${rest#*|}
      msg=${msg//\\/\\\\}; msg=${msg//\"/\\\"}
      [ "$first" -eq 0 ] && printf ',\n'; first=0
      printf '    { "severity": "%s", "check": "%s", "message": "%s" }' "$sev" "$chk" "$msg"
    done
    printf '\n  ]\n}\n'
  } > "$JSON_OUT"
  info "JSON report written to $JSON_OUT"
}

summary() {
  hdr "Summary"
  printf '%s  HIGH: %d   WARN: %d   OK: %d%s\n' "$C_BLD" "$HIGH" "$WARN" "$OKC" "$C_RST"
  if [ "$HIGH" -gt 0 ]; then
    printf '%s  >> HIGH-severity findings present. Investigate immediately.%s\n' "$C_RED" "$C_RST"
  elif [ "$WARN" -gt 0 ]; then
    printf '%s  >> Some warnings. Review the items above.%s\n' "$C_YEL" "$C_RST"
  else
    printf '%s  >> No findings. (Absence of evidence is not evidence of absence.)%s\n' "$C_GRN" "$C_RST"
  fi
}

main() {
  [ "$QUIET" -eq 1 ] || printf '%slinux-intrusion-detector v%s%s  —  %s  —  %s\n' \
    "$C_BLD" "$VERSION" "$C_RST" "$(hostname 2>/dev/null)" "$(date)"
  need_root
  check_ld_preload
  check_unowned_libs
  check_accounts
  check_ssh
  check_cron
  check_processes
  check_web_hijack
  check_recent_changes
  [ "$FIX" -eq 1 ] && remediate
  write_json
  summary
  [ "$HIGH" -gt 0 ] && exit 2
  [ "$WARN" -gt 0 ] && exit 1
  exit 0
}

main

