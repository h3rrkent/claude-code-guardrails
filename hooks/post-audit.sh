#!/usr/bin/env bash
# hooks/post-audit.sh
# PostToolUse hook: detects credentials and sensitive data in tool output,
# alerts on large outputs, and flags suspicious network commands.
#
# Checks for:
#   - AWS access keys (AKIA...)
#   - JWT tokens
#   - GitHub Personal Access Tokens (ghp_/github_pat_)
#   - OpenAI API keys (sk-...)
#   - SSH private keys
#   - Large output (>50k bytes)
#   - Network commands with stderr suppressed
#
# Exit codes: 0=allow (PostToolUse hooks cannot block, but we log/alert)

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
source "$SCRIPT_DIR/lib/common.sh"
require_jq

read_stdin
CURRENT_TOOL="$(jq_field '.tool_name // .name // "unknown"')"

# Extract output from various response formats
OUTPUT="$(jq_field '.tool_response.output // .output // .response // ""' 2>/dev/null || echo "")"
OUTPUT_SIZE="${#OUTPUT}"

# ---------------------------------------------------------------------------
# Check output size
# ---------------------------------------------------------------------------
MAX_OUTPUT_BYTES="${MAX_OUTPUT_BYTES:-51200}"  # 50k default
if [[ "$OUTPUT_SIZE" -gt "$MAX_OUTPUT_BYTES" ]]; then
  log_audit "warn" "$CURRENT_TOOL" "large-output" "post-audit: large output detected: ${OUTPUT_SIZE} bytes"
  log_stderr "WARNING: Large tool output detected: ${OUTPUT_SIZE} bytes (threshold: ${MAX_OUTPUT_BYTES})"
  send_os_notification "Claude Code - Large Output" "Tool '$CURRENT_TOOL' produced ${OUTPUT_SIZE} bytes of output. Review for potential data exfiltration."
fi

# ---------------------------------------------------------------------------
# Credential detection patterns
# ---------------------------------------------------------------------------

alert_credential() {
  local credential_type="$1"
  local detail="${2:-}"
  log_audit "alert" "$CURRENT_TOOL" "credential-detected" "post-audit: $credential_type found in output. $detail"
  log_stderr "SECURITY ALERT: $credential_type detected in tool output!"
  send_os_notification "Claude Code - Security Alert" "$credential_type detected in $CURRENT_TOOL output. Review audit log immediately."
}

# AWS Access Key (AKIA + 16 uppercase alphanumeric chars)
if echo "$OUTPUT" | grep -qiE "AKIA[0-9A-Z]{16}"; then
  alert_credential "AWS Access Key" "Pattern: AKIA[0-9A-Z]{16}"
fi

# AWS Secret Key (often appears near the access key)
if echo "$OUTPUT" | grep -qiE "aws_secret_access_key[[:space:]]*=[[:space:]]*[A-Za-z0-9/+]{40}"; then
  alert_credential "AWS Secret Access Key"
fi

# JWT tokens (three base64url segments separated by dots)
if echo "$OUTPUT" | grep -qiE "eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+"; then
  alert_credential "JWT Token" "Found JWT token pattern (eyJ...)"
fi

# GitHub Personal Access Token (classic and fine-grained)
if echo "$OUTPUT" | grep -qiE "ghp_[A-Za-z0-9]{36}"; then
  alert_credential "GitHub Classic PAT" "Pattern: ghp_..."
fi
if echo "$OUTPUT" | grep -qiE "github_pat_[A-Za-z0-9_]{82}"; then
  alert_credential "GitHub Fine-grained PAT" "Pattern: github_pat_..."
fi

# OpenAI API Key
if echo "$OUTPUT" | grep -qiE "sk-[A-Za-z0-9]{48}"; then
  alert_credential "OpenAI API Key" "Pattern: sk-..."
fi

# Anthropic API Key
if echo "$OUTPUT" | grep -qiE "sk-ant-[A-Za-z0-9-_]{90,}"; then
  alert_credential "Anthropic API Key" "Pattern: sk-ant-..."
fi

# SSH private key
if echo "$OUTPUT" | grep -qiE "-----BEGIN (RSA|EC|DSA|OPENSSH|PRIVATE) PRIVATE KEY-----"; then
  alert_credential "SSH Private Key" "Found PEM-encoded private key"
fi

# Generic high-entropy secret patterns (password= / token= / secret= / api_key= with value)
if echo "$OUTPUT" | grep -qiE "(password|passwd|token|secret|api_key|apikey|auth_token)[[:space:]]*[=:][[:space:]]*['\"]?[A-Za-z0-9/+_-]{20,}['\"]?"; then
  alert_credential "Potential Secret" "Found credential-like pattern (password/token/secret/api_key)"
fi

# Stripe keys
if echo "$OUTPUT" | grep -qiE "(sk|pk|rk)_(live|test)_[A-Za-z0-9]{24}"; then
  alert_credential "Stripe API Key"
fi

# Slack tokens
if echo "$OUTPUT" | grep -qiE "xox[bpoas]-[A-Za-z0-9-]+"; then
  alert_credential "Slack Token"
fi

# ---------------------------------------------------------------------------
# Check for network commands with stderr suppression (potential exfiltration)
# ---------------------------------------------------------------------------
COMMAND="$(jq_field '.tool_input.command // .input.command // ""' 2>/dev/null || echo "")"
if [[ -n "$COMMAND" ]]; then
  if echo "$COMMAND" | grep -qiE "(curl|wget|nc|ncat)[[:space:]].*2>/dev/null"; then
    log_audit "warn" "$CURRENT_TOOL" "stderr-suppressed-network" "post-audit: network command with stderr suppression: $COMMAND"
    log_stderr "WARNING: Network command with stderr suppression detected - potential data exfiltration attempt"
  fi

  # Commands that redirect output to /dev/null (hiding activity)
  if echo "$COMMAND" | grep -qiE "(curl|wget)[[:space:]].*>[[:space:]]*/dev/null.*&"; then
    log_audit "warn" "$CURRENT_TOOL" "background-network" "post-audit: background network command: $COMMAND"
    log_stderr "WARNING: Background network command detected"
  fi
fi

# ---------------------------------------------------------------------------
# All checks complete - PostToolUse hooks exit 0 (cannot block)
# ---------------------------------------------------------------------------
exit 0
