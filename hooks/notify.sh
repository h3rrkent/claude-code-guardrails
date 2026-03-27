#!/usr/bin/env bash
# hooks/notify.sh
# Notification hook: sends OS notifications (macOS/Linux) and optionally
# posts to Slack and Microsoft Teams.
#
# Notification levels: info, warn, error
# Slack threshold: NOTIFY_SLACK_MIN_LEVEL (default: warn)
# Throttling: 10 seconds per unique message per session
#
# Exit codes: 0 (notifications are best-effort, never block)

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
source "$SCRIPT_DIR/lib/common.sh"

read_stdin

# Extract notification data
NOTIFICATION_MSG="$(jq_field '.message // .notification // .text // ""')"
NOTIFICATION_TITLE="${NOTIFICATION_APP_NAME:-Claude Code}"
EVENT_TYPE="$(jq_field '.event // .type // "notification"')"
TOOL_NAME="$(jq_field '.tool_name // .tool // ""')"

[[ -z "$NOTIFICATION_MSG" ]] && exit 0

# ---------------------------------------------------------------------------
# Infer level from message content
# ---------------------------------------------------------------------------
infer_level() {
  local msg_lower
  msg_lower="$(echo "$1" | tr '[:upper:]' '[:lower:]')"

  if echo "$msg_lower" | grep -qiE "(error|fail|blocked|critical|alert|denied|danger|fatal)"; then
    echo "error"
  elif echo "$msg_lower" | grep -qiE "(warning|warn|caution|attention|security|suspect)"; then
    echo "warn"
  else
    echo "info"
  fi
}

LEVEL="$(infer_level "$NOTIFICATION_MSG")"

# ---------------------------------------------------------------------------
# Throttling (10 seconds per message+session)
# ---------------------------------------------------------------------------
THROTTLE_DIR="${LOG_DIR:-$HOME/.claude/logs}/throttle"
mkdir -p "$THROTTLE_DIR"

SESSION_ID="${CLAUDE_SESSION_ID:-default}"
MSG_HASH="$(echo "${SESSION_ID}:${NOTIFICATION_MSG}" | md5sum | cut -c1-16)"
THROTTLE_FILE="$THROTTLE_DIR/$MSG_HASH"
THROTTLE_SECS=10

if [[ -f "$THROTTLE_FILE" ]]; then
  LAST_SENT="$(cat "$THROTTLE_FILE" 2>/dev/null || echo 0)"
  NOW="$(date +%s)"
  ELAPSED=$(( NOW - LAST_SENT ))
  if [[ "$ELAPSED" -lt "$THROTTLE_SECS" ]]; then
    # Throttled - skip
    exit 0
  fi
fi
date +%s > "$THROTTLE_FILE"

# ---------------------------------------------------------------------------
# Audit log
# ---------------------------------------------------------------------------
log_audit "notification" "${TOOL_NAME:-notify}" "$LEVEL" "$NOTIFICATION_MSG"

# ---------------------------------------------------------------------------
# OS notification
# ---------------------------------------------------------------------------
TITLE_WITH_LEVEL="$NOTIFICATION_TITLE"
case "$LEVEL" in
  error) TITLE_WITH_LEVEL="$NOTIFICATION_TITLE [ERROR]" ;;
  warn)  TITLE_WITH_LEVEL="$NOTIFICATION_TITLE [WARN]"  ;;
esac

send_os_notification "$TITLE_WITH_LEVEL" "$NOTIFICATION_MSG"

# ---------------------------------------------------------------------------
# Slack notification
# ---------------------------------------------------------------------------
SLACK_WEBHOOK="${SLACK_WEBHOOK_URL:-}"
MIN_LEVEL="${NOTIFY_SLACK_MIN_LEVEL:-warn}"

should_notify_slack() {
  local level="$1"
  local min="$2"
  case "$min" in
    info)  return 0 ;;  # Always notify
    warn)  [[ "$level" == "warn" || "$level" == "error" ]] && return 0 ;;
    error) [[ "$level" == "error" ]] && return 0 ;;
  esac
  return 1
}

if [[ -n "$SLACK_WEBHOOK" ]] && should_notify_slack "$LEVEL" "$MIN_LEVEL"; then
  # Color coding
  SLACK_COLOR="#36a64f"  # green/info
  case "$LEVEL" in
    warn)  SLACK_COLOR="#ff9900" ;;  # orange
    error) SLACK_COLOR="#ff0000" ;;  # red
  esac

  SLACK_PAYLOAD="$(jq -n \
    --arg color "$SLACK_COLOR" \
    --arg title "$NOTIFICATION_TITLE - $LEVEL" \
    --arg text "$NOTIFICATION_MSG" \
    --arg env "${CLAUDE_ENV:-unknown}" \
    --arg sess "${CLAUDE_SESSION_ID:-}" \
    --arg ts "$(date -u +%Y-%m-%dT%H:%M:%SZ)" \
    '{
      attachments: [{
        color: $color,
        title: $title,
        text: $text,
        fields: [
          {title: "Environment", value: $env, short: true},
          {title: "Session", value: $sess, short: true},
          {title: "Timestamp", value: $ts, short: false}
        ],
        mrkdwn_in: ["text"]
      }]
    }')"

  curl -s -X POST \
    -H "Content-Type: application/json" \
    -d "$SLACK_PAYLOAD" \
    "$SLACK_WEBHOOK" \
    --max-time 5 \
    2>/dev/null || true
fi

# ---------------------------------------------------------------------------
# Microsoft Teams notification
# ---------------------------------------------------------------------------
TEAMS_WEBHOOK="${TEAMS_WEBHOOK_URL:-}"

if [[ -n "$TEAMS_WEBHOOK" ]] && should_notify_slack "$LEVEL" "$MIN_LEVEL"; then
  TEAMS_COLOR="00FF00"  # green
  case "$LEVEL" in
    warn)  TEAMS_COLOR="FF9900" ;;
    error) TEAMS_COLOR="FF0000" ;;
  esac

  TEAMS_PAYLOAD="$(jq -n \
    --arg color "$TEAMS_COLOR" \
    --arg title "$NOTIFICATION_TITLE - $LEVEL" \
    --arg text "$NOTIFICATION_MSG" \
    --arg env "${CLAUDE_ENV:-unknown}" \
    --arg ts "$(date -u +%Y-%m-%dT%H:%M:%SZ)" \
    '{
      "@type": "MessageCard",
      "@context": "http://schema.org/extensions",
      "themeColor": $color,
      "summary": $title,
      "sections": [{
        "activityTitle": $title,
        "activityText": $text,
        "facts": [
          {"name": "Environment", "value": $env},
          {"name": "Timestamp", "value": $ts}
        ]
      }]
    }')"

  curl -s -X POST \
    -H "Content-Type: application/json" \
    -d "$TEAMS_PAYLOAD" \
    "$TEAMS_WEBHOOK" \
    --max-time 5 \
    2>/dev/null || true
fi

exit 0
