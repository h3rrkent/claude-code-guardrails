#!/usr/bin/env bash
# hooks/cicd-integration.sh
# PostToolUse hook: CI/CD integration.
# - Detects passing test runs → writes tests-passed-{repo_hash}.sentinel
# - Detects terraform plan output → writes terraform-plan-approved.sentinel
# - Tracks files modified per session
# - Posts Slack notifications on test pass/fail and commits
#
# Exit codes: 0 (PostToolUse hooks are informational only)

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
source "$SCRIPT_DIR/lib/common.sh"

SESSION_ID="${CLAUDE_SESSION_ID:-$(date +%s)}"
CURRENT_TOOL="$(jq_field '.tool_name // .name // "unknown"')"
COMMAND="$(jq_field '.tool_input.command // .input.command // ""')"
OUTPUT="$(jq_field '.tool_response.output // .output // .response // ""' 2>/dev/null || echo "")"
FILE_PATH="$(jq_field '.tool_input.path // .input.path // .tool_input.file_path // .input.file_path // ""')"

# ---------------------------------------------------------------------------
# Track files modified this session
# ---------------------------------------------------------------------------
SESSION_FILES_LOG="${LOG_DIR}/session-files-${SESSION_ID}.log"

if [[ "$CURRENT_TOOL" =~ ^(Write|Edit|MultiEdit)$ ]] && [[ -n "$FILE_PATH" ]]; then
  echo "$FILE_PATH" >> "$SESSION_FILES_LOG" 2>/dev/null || true
fi

# Track files from Bash commands that modify files
if [[ "$CURRENT_TOOL" == "Bash" ]] && [[ -n "$COMMAND" ]]; then
  if echo "$COMMAND" | grep -qiE ">(>)?[[:space:]]*[[:alnum:]_./~-]+\.[[:alnum:]]+"; then
    WRITTEN_FILE="$(echo "$COMMAND" | grep -oiE ">(>)?[[:space:]]*([[:alnum:]_./~-]+\.[[:alnum:]]+)" | sed 's/^>>[[:space:]]*//' | sed 's/^>[[:space:]]*//' | head -1)"
    if [[ -n "$WRITTEN_FILE" ]]; then
      echo "$WRITTEN_FILE" >> "$SESSION_FILES_LOG" 2>/dev/null || true
    fi
  fi
fi

# ---------------------------------------------------------------------------
# Test result detection
# ---------------------------------------------------------------------------

# Get repo hash for sentinel naming
REPO_HASH=""
if git rev-parse --git-dir &>/dev/null 2>&1; then
  REPO_HASH="$(git rev-parse --show-toplevel 2>/dev/null | md5sum 2>/dev/null | cut -c1-8 || echo "")"
fi

detect_test_result() {
  local output="$1"
  local cmd="$2"

  # Is this a test command?
  local is_test=false
  if echo "$cmd" | grep -qiE "(npm|yarn|pnpm)[[:space:]]+(run[[:space:]])?test|pytest|jest|mocha|rspec|go test|cargo test|dotnet test|mvn test|gradle test|make test"; then
    is_test=true
  fi

  [[ "$is_test" == "false" ]] && return 0

  # Detect success
  local tests_passed=false
  if echo "$output" | grep -qiE "(all tests? passed|tests? passed|passing|✓|✔|PASSED|SUCCESS|OK.*test|[0-9]+ passed)"; then
    tests_passed=true
  fi
  # Detect failure keywords to avoid false positives
  if echo "$output" | grep -qiE "(FAIL|FAILED|Error:|errors?:|failing|✗|✘|[0-9]+ failed)"; then
    tests_passed=false
  fi

  if [[ "$tests_passed" == "true" ]] && [[ -n "$REPO_HASH" ]]; then
    SENTINEL_FILE="${LOG_DIR}/tests-passed-${REPO_HASH}.sentinel"
    echo "$SESSION_ID" > "$SENTINEL_FILE"
    log_audit "sentinel" "PostToolUse" "tests-passed" "cicd: test sentinel written: $SENTINEL_FILE"
    log_stderr "cicd-integration: Tests passed - sentinel written"

    # Notify Slack on test pass
    notify_slack "info" "Tests passed in ${REPO_HASH} (session: $SESSION_ID)" || true
  elif echo "$output" | grep -qiE "(FAIL|FAILED|[0-9]+ failed|Error:)"; then
    log_audit "warn" "PostToolUse" "tests-failed" "cicd: test failure detected"
    # Notify Slack on test failure
    notify_slack "error" "Tests FAILED in ${REPO_HASH:-unknown repo} (session: $SESSION_ID). Review output." || true
  fi
}

# ---------------------------------------------------------------------------
# Terraform plan detection
# ---------------------------------------------------------------------------
detect_terraform_plan() {
  local output="$1"
  local cmd="$2"

  echo "$cmd" | grep -qiE "(terraform|tofu)[[:space:]]+plan" || return 0

  # Check for plan output signatures
  if echo "$output" | grep -qiE "(Plan:|No changes\.|Terraform will perform|to add, [0-9]+ to change, [0-9]+ to destroy)"; then
    PLAN_SENTINEL="${LOG_DIR}/terraform-plan-approved.sentinel"
    echo "$SESSION_ID:$(date +%s)" > "$PLAN_SENTINEL"
    log_audit "sentinel" "PostToolUse" "terraform-plan" "cicd: terraform plan sentinel written"
    log_stderr "cicd-integration: Terraform plan completed - sentinel written"

    # Extract plan summary for notification
    PLAN_SUMMARY="$(echo "$output" | grep -iE "Plan:|No changes\." | head -1 || echo "Plan completed")"
    notify_slack "warn" "Terraform plan reviewed: $PLAN_SUMMARY (session: $SESSION_ID). Use 'terraform apply' to proceed." || true
  fi
}

# ---------------------------------------------------------------------------
# Git commit detection - notify on commits
# ---------------------------------------------------------------------------
detect_git_commit() {
  local output="$1"
  local cmd="$2"

  echo "$cmd" | grep -qiE "git[[:space:]]+commit" || return 0

  if echo "$output" | grep -qiE "\[.*[a-f0-9]{7}.*\]"; then
    COMMIT_LINE="$(echo "$output" | grep -iE "\[.*[a-f0-9]{7}.*\]" | head -1 || echo "commit made")"
    log_audit "info" "PostToolUse" "git-commit" "cicd: git commit detected: $COMMIT_LINE"
    notify_slack "info" "Git commit: $COMMIT_LINE (session: $SESSION_ID)" || true
  fi
}

# ---------------------------------------------------------------------------
# Slack notification helper (throttled)
# ---------------------------------------------------------------------------
SLACK_NOTIFY_THROTTLE_SECS=60
SLACK_THROTTLE_DIR="${LOG_DIR}/throttle/cicd"
mkdir -p "$SLACK_THROTTLE_DIR"

notify_slack() {
  local level="$1"
  local message="$2"

  SLACK_WEBHOOK="${SLACK_WEBHOOK_URL:-}"
  MIN_LEVEL="${NOTIFY_SLACK_MIN_LEVEL:-warn}"

  [[ -z "$SLACK_WEBHOOK" ]] && return 0

  case "$MIN_LEVEL" in
    info)  true ;;
    warn)  [[ "$level" == "info" ]] && return 0 ;;
    error) [[ "$level" != "error" ]] && return 0 ;;
  esac

  # Throttle by message hash
  local msg_hash
  msg_hash="$(echo "$message" | md5sum | cut -c1-8)"
  local throttle_file="$SLACK_THROTTLE_DIR/$msg_hash"
  if [[ -f "$throttle_file" ]]; then
    local last_sent now elapsed
    last_sent="$(cat "$throttle_file" 2>/dev/null || echo 0)"
    now="$(date +%s)"
    elapsed=$(( now - last_sent ))
    [[ "$elapsed" -lt "$SLACK_NOTIFY_THROTTLE_SECS" ]] && return 0
  fi
  date +%s > "$throttle_file"

  SLACK_COLOR="#36a64f"
  case "$level" in warn) SLACK_COLOR="#ff9900" ;; error) SLACK_COLOR="#ff0000" ;; esac

  SLACK_PAYLOAD="$(jq -n \
    --arg color "$SLACK_COLOR" \
    --arg text "$message" \
    --arg env "${CLAUDE_ENV:-unknown}" \
    '{
      attachments: [{
        color: $color,
        text: $text,
        fields: [{"title": "Environment", "value": $env, "short": true}],
        mrkdwn_in: ["text"]
      }]
    }')"

  curl -s -X POST \
    -H "Content-Type: application/json" \
    -d "$SLACK_PAYLOAD" \
    "$SLACK_WEBHOOK" \
    --max-time 5 \
    2>/dev/null || true
}

# ---------------------------------------------------------------------------
# Run detection for Bash commands
# ---------------------------------------------------------------------------
if [[ "$CURRENT_TOOL" == "Bash" ]] && [[ -n "$COMMAND" ]]; then
  detect_test_result "$OUTPUT" "$COMMAND"
  detect_terraform_plan "$OUTPUT" "$COMMAND"
  detect_git_commit "$OUTPUT" "$COMMAND"
fi

exit 0
