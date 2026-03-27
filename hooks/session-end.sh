#!/usr/bin/env bash
# hooks/session-end.sh
# Stop hook: generates a session summary (files changed, git activity, tool usage),
# optionally posts to Slack/Teams, cleans up sentinels and temp files,
# and rotates logs if they exceed the size threshold.
#
# Exit codes: 0 (Stop hooks are informational only)

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
source "$SCRIPT_DIR/lib/common.sh"

SESSION_ID="${CLAUDE_SESSION_ID:-$(date +%s)}"
ENV_TIER="${CLAUDE_ENV:-unknown}"
TIMESTAMP="$(date -u +%Y-%m-%dT%H:%M:%SZ)"
SESSION_SUMMARY_MIN_CHANGES="${SESSION_SUMMARY_MIN_CHANGES:-3}"
LOG_MAX_BYTES="${LOG_MAX_BYTES:-10485760}"  # 10MB

# ---------------------------------------------------------------------------
# Count audit log events for this session
# ---------------------------------------------------------------------------
count_events() {
  local event_type="$1"
  if [[ -f "$AUDIT_LOG" ]]; then
    grep -c "\"session\":\"${SESSION_ID}\"" "$AUDIT_LOG" 2>/dev/null \
      | grep -c "\"event\":\"${event_type}\"" 2>/dev/null || echo "0"
  else
    echo "0"
  fi
}

# More reliable counting approach
count_session_events_by_status() {
  local status="$1"
  if [[ -f "$AUDIT_LOG" ]]; then
    grep "\"session\":\"${SESSION_ID}\"" "$AUDIT_LOG" 2>/dev/null \
      | grep -c "\"status\":\"${status}\"" 2>/dev/null || echo "0"
  else
    echo "0"
  fi
}

TOTAL_EVENTS=0
BLOCKED_EVENTS=0
WARNED_EVENTS=0
ALLOWED_EVENTS=0
ALERT_EVENTS=0

if [[ -f "$AUDIT_LOG" ]]; then
  SESSION_LINES="$(grep "\"session\":\"${SESSION_ID}\"" "$AUDIT_LOG" 2>/dev/null || true)"
  if [[ -n "$SESSION_LINES" ]]; then
    TOTAL_EVENTS="$(echo "$SESSION_LINES" | wc -l | tr -d ' ')"
    BLOCKED_EVENTS="$(echo "$SESSION_LINES" | grep -c '"status":"blocked"' 2>/dev/null || echo 0)"
    WARNED_EVENTS="$(echo "$SESSION_LINES" | grep -c '"status":"warned"' 2>/dev/null || echo 0)"
    ALLOWED_EVENTS="$(echo "$SESSION_LINES" | grep -c '"status":"allowed"' 2>/dev/null || echo 0)"
    ALERT_EVENTS="$(echo "$SESSION_LINES" | grep -c '"status":"credential-detected"' 2>/dev/null || echo 0)"
  fi
fi

# ---------------------------------------------------------------------------
# Git activity summary
# ---------------------------------------------------------------------------
GIT_COMMITS=""
GIT_BRANCH=""
GIT_REPO=""
TOTAL_FILES_CHANGED=0

if git rev-parse --git-dir &>/dev/null 2>&1; then
  GIT_REPO="$(basename "$(git rev-parse --show-toplevel 2>/dev/null)" 2>/dev/null || echo "")"
  GIT_BRANCH="$(git branch --show-current 2>/dev/null || echo "detached")"
  # Commits made in the last 24 hours as a proxy for this session
  GIT_COMMITS="$(git log --oneline --since='24 hours ago' 2>/dev/null | head -10 || echo "")"
fi

# Files changed tracked by cicd-integration.sh
SESSION_FILES_LOG="${LOG_DIR}/session-files-${SESSION_ID}.log"
if [[ -f "$SESSION_FILES_LOG" ]]; then
  TOTAL_FILES_CHANGED="$(wc -l < "$SESSION_FILES_LOG" | tr -d ' ')"
fi

# ---------------------------------------------------------------------------
# Build summary
# ---------------------------------------------------------------------------
SUMMARY="Session Summary
================
Session ID  : $SESSION_ID
Environment : $ENV_TIER
Ended at    : $TIMESTAMP

Hook Activity
-------------
Total events: $TOTAL_EVENTS
  Allowed   : $ALLOWED_EVENTS
  Warned    : $WARNED_EVENTS
  Blocked   : $BLOCKED_EVENTS
  Alerts    : $ALERT_EVENTS

Files Changed: $TOTAL_FILES_CHANGED"

if [[ -n "$GIT_REPO" ]]; then
  SUMMARY="$SUMMARY

Git Activity
------------
Repository : $GIT_REPO
Branch     : $GIT_BRANCH"
  if [[ -n "$GIT_COMMITS" ]]; then
    SUMMARY="$SUMMARY
Recent commits (last 24h):
$GIT_COMMITS"
  fi
fi

log_stderr "$SUMMARY"
log_audit "session-end" "Stop" "summary" "Session ended. Events: $TOTAL_EVENTS | Blocked: $BLOCKED_EVENTS | Warned: $WARNED_EVENTS | Files: $TOTAL_FILES_CHANGED"

# ---------------------------------------------------------------------------
# Slack / Teams posting (if enough activity)
# ---------------------------------------------------------------------------
if [[ "$TOTAL_FILES_CHANGED" -ge "$SESSION_SUMMARY_MIN_CHANGES" ]] || [[ "$BLOCKED_EVENTS" -gt 0 ]]; then
  # Determine notification level
  if [[ "$ALERT_EVENTS" -gt 0 ]] || [[ "$BLOCKED_EVENTS" -gt 2 ]]; then
    NOTIFY_LEVEL="error"
  elif [[ "$BLOCKED_EVENTS" -gt 0 ]] || [[ "$WARNED_EVENTS" -gt 3 ]]; then
    NOTIFY_LEVEL="warn"
  else
    NOTIFY_LEVEL="info"
  fi

  SLACK_WEBHOOK="${SLACK_WEBHOOK_URL:-}"
  MIN_LEVEL="${NOTIFY_SLACK_MIN_LEVEL:-warn}"

  should_post() {
    local level="$1" min="$2"
    case "$min" in
      info)  return 0 ;;
      warn)  [[ "$level" == "warn" || "$level" == "error" ]] && return 0 ;;
      error) [[ "$level" == "error" ]] && return 0 ;;
    esac
    return 1
  }

  if [[ -n "$SLACK_WEBHOOK" ]] && should_post "$NOTIFY_LEVEL" "$MIN_LEVEL"; then
    SLACK_COLOR="#36a64f"
    case "$NOTIFY_LEVEL" in warn) SLACK_COLOR="#ff9900" ;; error) SLACK_COLOR="#ff0000" ;; esac

    SLACK_TEXT="*Session completed* | Env: $ENV_TIER | Branch: ${GIT_BRANCH:-n/a}\n"
    SLACK_TEXT+="Events: $TOTAL_EVENTS | Blocked: $BLOCKED_EVENTS | Warned: $WARNED_EVENTS | Files: $TOTAL_FILES_CHANGED"
    [[ "$ALERT_EVENTS" -gt 0 ]] && SLACK_TEXT+="\n:rotating_light: Security alerts: $ALERT_EVENTS"

    SLACK_PAYLOAD="$(jq -n \
      --arg color "$SLACK_COLOR" \
      --arg title "Claude Code Session Summary" \
      --arg text "$SLACK_TEXT" \
      --arg repo "${GIT_REPO:-n/a}" \
      --arg ts "$TIMESTAMP" \
      '{
        attachments: [{
          color: $color,
          title: $title,
          text: $text,
          fields: [
            {title: "Repository", value: $repo, short: true},
            {title: "Ended", value: $ts, short: true}
          ],
          mrkdwn_in: ["text"]
        }]
      }')"

    curl -s -X POST \
      -H "Content-Type: application/json" \
      -d "$SLACK_PAYLOAD" \
      "$SLACK_WEBHOOK" \
      --max-time 10 \
      2>/dev/null || true
  fi

  TEAMS_WEBHOOK="${TEAMS_WEBHOOK_URL:-}"
  if [[ -n "$TEAMS_WEBHOOK" ]] && should_post "$NOTIFY_LEVEL" "$MIN_LEVEL"; then
    TEAMS_COLOR="00FF00"
    case "$NOTIFY_LEVEL" in warn) TEAMS_COLOR="FF9900" ;; error) TEAMS_COLOR="FF0000" ;; esac

    TEAMS_PAYLOAD="$(jq -n \
      --arg color "$TEAMS_COLOR" \
      --arg env "$ENV_TIER" \
      --arg total "$TOTAL_EVENTS" \
      --arg blocked "$BLOCKED_EVENTS" \
      --arg warned "$WARNED_EVENTS" \
      --arg files "$TOTAL_FILES_CHANGED" \
      --arg ts "$TIMESTAMP" \
      '{
        "@type": "MessageCard",
        "@context": "http://schema.org/extensions",
        "themeColor": $color,
        "summary": "Claude Code Session Summary",
        "sections": [{
          "activityTitle": "Claude Code Session Summary",
          "facts": [
            {"name": "Environment", "value": $env},
            {"name": "Total Events", "value": $total},
            {"name": "Blocked", "value": $blocked},
            {"name": "Warned", "value": $warned},
            {"name": "Files Changed", "value": $files},
            {"name": "Ended", "value": $ts}
          ]
        }]
      }')"

    curl -s -X POST \
      -H "Content-Type: application/json" \
      -d "$TEAMS_PAYLOAD" \
      "$TEAMS_WEBHOOK" \
      --max-time 10 \
      2>/dev/null || true
  fi
fi

# ---------------------------------------------------------------------------
# Cleanup sentinels and session temp files
# ---------------------------------------------------------------------------
# Remove terraform plan sentinel (valid only for one apply)
PLAN_SENTINEL="${LOG_DIR}/terraform-plan-approved.sentinel"
[[ -f "$PLAN_SENTINEL" ]] && rm -f "$PLAN_SENTINEL" && log_stderr "Cleaned up terraform plan sentinel"

# Remove this session's files log
[[ -f "$SESSION_FILES_LOG" ]] && rm -f "$SESSION_FILES_LOG"

# Remove throttle files older than 1 hour
find "${LOG_DIR}/throttle" -type f -mmin +60 -delete 2>/dev/null || true

# Remove expired test sentinels (older than 30 minutes)
find "$LOG_DIR" -name "tests-passed-*.sentinel" -mmin +30 -delete 2>/dev/null || true

# ---------------------------------------------------------------------------
# Log rotation (if audit log > LOG_MAX_BYTES)
# ---------------------------------------------------------------------------
if [[ -f "$AUDIT_LOG" ]]; then
  AUDIT_SIZE="$(wc -c < "$AUDIT_LOG" | tr -d ' ')"
  if [[ "$AUDIT_SIZE" -gt "$LOG_MAX_BYTES" ]]; then
    ROTATE_NAME="${AUDIT_LOG%.jsonl}-$(date +%Y%m%d-%H%M%S).jsonl"
    mv "$AUDIT_LOG" "$ROTATE_NAME"
    log_stderr "Log rotated: $ROTATE_NAME (was ${AUDIT_SIZE} bytes)"
    # Keep only last 10 rotated logs
    ls -t "${LOG_DIR}/audit-"*.jsonl 2>/dev/null | tail -n +11 | xargs rm -f 2>/dev/null || true
  fi
fi

exit 0
