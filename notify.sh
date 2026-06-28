#!/usr/bin/env bash
#
# notify.sh — example alert hook for linux-intrusion-detector.
# Wire this to run when detect.sh exits non-zero. Sends the report to a
# DingTalk / WeCom / Feishu / Slack incoming webhook (set the URL below).
#
# Example cron (daily 03:00, alert only on findings):
#   0 3 * * * root /opt/lid/detect.sh --quiet --no-color --json=/tmp/lid.json; \
#             [ $? -ne 0 ] && /opt/lid/notify.sh /tmp/lid.json
#
# License: MIT

set -uo pipefail

WEBHOOK_URL="${LID_WEBHOOK_URL:-}"   # export LID_WEBHOOK_URL=... or edit here
REPORT="${1:-/tmp/lid-report.json}"
HOST="$(hostname 2>/dev/null)"

if [ -z "$WEBHOOK_URL" ]; then
  echo "notify.sh: set LID_WEBHOOK_URL (DingTalk/WeCom/Feishu/Slack webhook)" >&2
  exit 1
fi

# Build a short text summary from the JSON report (no jq dependency).
if [ -f "$REPORT" ]; then
  high=$(grep -oE '"high": *[0-9]+' "$REPORT" | grep -oE '[0-9]+' | head -1)
  warn=$(grep -oE '"warn": *[0-9]+' "$REPORT" | grep -oE '[0-9]+' | head -1)
  lines=$(grep -oE '"severity": *"HIGH"[^}]*' "$REPORT" \
          | sed -E 's/.*"message": *"([^"]*)".*/  - \1/' | head -10)
else
  high="?"; warn="?"; lines="(no JSON report found at $REPORT)"
fi

TEXT="[lid] Intrusion scan on ${HOST}
HIGH=${high} WARN=${warn}
${lines}"

# DingTalk / WeCom / Feishu all accept a {"msgtype":"text","text":{"content":...}}
# style payload; Slack uses {"text":...}. We send a generic one that works for
# DingTalk/WeCom/Feishu. Adjust if you use Slack.
payload=$(printf '{"msgtype":"text","text":{"content":%s}}' \
          "$(printf '%s' "$TEXT" | sed 's/\\/\\\\/g; s/"/\\"/g' | sed ':a;N;$!ba;s/\n/\\n/g' | sed 's/.*/"&"/')")

curl -s --max-time 10 -H 'Content-Type: application/json' \
     -d "$payload" "$WEBHOOK_URL" >/dev/null \
  && echo "notify.sh: alert sent" \
  || echo "notify.sh: failed to send alert" >&2
