#!/usr/bin/env bash
# hooks/lib/common.sh
# Shared library for all Claude Code hook scripts.
# Source this file at the top of every hook: source "$(dirname "$0")/lib/common.sh"

# Guard against double-sourcing
[[ -n "${_CLAUDE_COMMON_SH_LOADED:-}" ]] && return 0
_CLAUDE_COMMON_SH_LOADED=1

# ---------------------------------------------------------------------------
# Strict mode
# ---------------------------------------------------------------------------
set -euo pipefail

# ---------------------------------------------------------------------------
# Paths
# ---------------------------------------------------------------------------
HOOKS_DIR="${HOOKS_DIR:-$HOME/.claude/hooks}"
LOG_DIR="${LOG_DIR:-$HOME/.claude/logs}"
AUDIT_LOG="${AUDIT_LOG:-$LOG_DIR/audit.jsonl}"
DEFAULT_BLOCKLIST="$HOOKS_DIR/blocklist.conf"
BLOCKLIST="${BLOCKLIST:-$DEFAULT_BLOCKLIST}"

# Ensure log directory exists
mkdir -p "$LOG_DIR"

# ---------------------------------------------------------------------------
# Resolve blocklist path
# ---------------------------------------------------------------------------
_resolve_blocklist() {
  if [[ -f "$BLOCKLIST" ]]; then
    echo "$BLOCKLIST"
  elif [[ -f "$DEFAULT_BLOCKLIST" ]]; then
    echo "$DEFAULT_BLOCKLIST"
  else
    echo ""
  fi
}

# ---------------------------------------------------------------------------
# OS detection
# ---------------------------------------------------------------------------
case "$(uname -s)" in
  Darwin*)  OS_TYPE="macos" ;;
  Linux*)   OS_TYPE="linux" ;;
  CYGWIN*|MINGW*|MSYS*) OS_TYPE="windows" ;;
  *)        OS_TYPE="unknown" ;;
esac
export OS_TYPE

# ---------------------------------------------------------------------------
# Dependency check
# ---------------------------------------------------------------------------
require_jq() {
  if ! command -v jq &>/dev/null; then
    log_stderr "FATAL: jq is required but not installed. Install with: brew install jq / apt-get install jq"
    exit 1
  fi
}

# ---------------------------------------------------------------------------
# Logging
# ---------------------------------------------------------------------------

# log_audit: append a JSON line to the audit log with flock for atomicity
log_audit() {
  local event_type="${1:-unknown}"
  local tool="${2:-}"
  local status="${3:-unknown}"
  local detail="${4:-}"
  local timestamp
  timestamp="$(date -u +%Y-%m-%dT%H:%M:%SZ)"

  local json
  json=$(jq -n \
    --arg ts    "$timestamp" \
    --arg ev    "$event_type" \
    --arg tool  "$tool" \
    --arg st    "$status" \
    --arg det   "$detail" \
    --arg env   "${CLAUDE_ENV:-unknown}" \
    --arg sess  "${CLAUDE_SESSION_ID:-}" \
    '{timestamp:$ts, event:$ev, tool:$tool, status:$st, detail:$det, env:$env, session:$sess}')

  # Atomic append with file locking
  (
    flock -x 200
    echo "$json" >> "$AUDIT_LOG"
  ) 200>"${AUDIT_LOG}.lock"
}

# log_stderr: write a human-readable message to stderr
log_stderr() {
  echo "[claude-hook] $*" >&2
}

# ---------------------------------------------------------------------------
# stdin helpers
# ---------------------------------------------------------------------------

# read_stdin: read all of stdin into a variable (hook input is JSON on stdin)
read_stdin() {
  HOOK_INPUT="$(cat)"
  export HOOK_INPUT
}

# jq_field: extract a field from HOOK_INPUT using jq
# Usage: value=$(jq_field '.tool_name')
jq_field() {
  local query="${1:?jq_field requires a query}"
  echo "${HOOK_INPUT}" | jq -r "$query" 2>/dev/null || echo ""
}

# ---------------------------------------------------------------------------
# Block / Allow helpers
# ---------------------------------------------------------------------------

# block_with_message: exit 2 with a JSON block response containing a human message
block_with_message() {
  local message="${1:?block_with_message requires a message}"
  local reason="${2:-policy violation}"

  log_stderr "BLOCKED: $message"
  log_audit "block" "${CURRENT_TOOL:-}" "blocked" "$reason: $message"

  # Emit the Claude Code hook block payload on stdout
  jq -n --arg msg "$message" '{decision:"block", reason:$msg}'
  exit 2
}

# allow: exit 0 (permit the tool call)
allow() {
  local detail="${1:-}"
  [[ -n "$detail" ]] && log_audit "allow" "${CURRENT_TOOL:-}" "allowed" "$detail"
  exit 0
}

# ---------------------------------------------------------------------------
# OS notifications
# ---------------------------------------------------------------------------

# send_os_notification: show a desktop notification (best-effort)
# Usage: send_os_notification "Title" "Body"
send_os_notification() {
  local title="${1:-Claude Code}"
  local body="${2:-}"

  case "$OS_TYPE" in
    macos)
      osascript -e "display notification \"$body\" with title \"$title\"" 2>/dev/null || true
      ;;
    linux)
      if command -v notify-send &>/dev/null; then
        notify-send "$title" "$body" 2>/dev/null || true
      fi
      ;;
    *)
      # Windows / unknown: no-op (use PowerShell hooks for Windows notifications)
      true
      ;;
  esac
}
