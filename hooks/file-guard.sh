#!/usr/bin/env bash
# hooks/file-guard.sh
# PreToolUse hook for file read/write safety.
# Handles Write/Edit/MultiEdit (blocks writes to protected paths and secrets files)
# and Read (blocks reads of sensitive credential files).
#
# Exit codes: 0=allow, 2=block

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
source "$SCRIPT_DIR/lib/common.sh"
require_jq

read_stdin
CURRENT_TOOL="$(jq_field '.tool_name // .name // "unknown"')"

# Extract file path from various tool input formats
FILE_PATH="$(jq_field '.tool_input.path // .input.path // .tool_input.file_path // .input.file_path // ""')"

# For MultiEdit, check all files
MULTI_PATHS="$(jq_field '[.tool_input.edits[]?.path // .input.edits[]?.path] | join("\n")' 2>/dev/null || echo "")"

[[ -z "$FILE_PATH" ]] && [[ -z "$MULTI_PATHS" ]] && allow "no file path to check"

# Build list of paths to check
PATHS_TO_CHECK=()
[[ -n "$FILE_PATH" ]] && PATHS_TO_CHECK+=("$FILE_PATH")
if [[ -n "$MULTI_PATHS" ]]; then
  while IFS= read -r p; do
    [[ -n "$p" ]] && PATHS_TO_CHECK+=("$p")
  done <<< "$MULTI_PATHS"
fi

# ---------------------------------------------------------------------------
# Protected write paths (block Write/Edit/MultiEdit)
# ---------------------------------------------------------------------------
PROTECTED_WRITE_PATTERNS=(
  # System files
  "^/etc/"
  "^/usr/bin/"
  "^/usr/sbin/"
  "^/usr/lib/"
  "^/bin/"
  "^/sbin/"
  "^/boot/"
  "^/sys/"
  "^/proc/"
  "^/dev/"

  # Log files
  "^/var/log/"

  # SSH configuration
  "\.ssh/(authorized_keys|id_rsa|id_ed25519|id_ecdsa|id_dsa|known_hosts|config)$"
  "\.ssh/.*\.(pub|pem|key)$"

  # Cloud credentials
  "\.aws/credentials$"
  "\.aws/config$"
  "\.kube/config$"
  "\.docker/config\.json$"

  # Package manager auth tokens
  "\.npmrc$"
  "\.pypirc$"
  "\.netrc$"
  "\.git-credentials$"

  # Secrets files (anywhere in path)
  "secrets\.(json|yaml|yml|env)$"
  "credentials\.(json|yaml|yml)$"
  "\.(pem|p12|pfx|key)$"
)

# ---------------------------------------------------------------------------
# Sensitive read patterns (block Read)
# ---------------------------------------------------------------------------
SENSITIVE_READ_PATTERNS=(
  "\.env(\.local|\.production|\.staging|\.test)?$"
  "/etc/shadow$"
  "/etc/gshadow$"
  "/etc/master\.passwd$"
  "\.ssh/id_(rsa|ed25519|ecdsa|dsa)$"
  "\.ssh/authorized_keys$"
  "\.aws/credentials$"
  "\.kube/config$"
  "\.docker/config\.json$"
  "\.npmrc$"
  "\.pypirc$"
  "\.netrc$"
  "\.git-credentials$"
  "/proc/self/environ$"
  "/proc/[0-9]+/environ$"
  "\.(pem|p12|pfx|key)$"
  "secrets\.json$"
  "credentials\.json$"
  "\.env\.(local|production|staging|test)$"
)

check_file_write() {
  local path="$1"
  # Expand ~ to $HOME
  path="${path/#\~/$HOME}"

  for pattern in "${PROTECTED_WRITE_PATTERNS[@]}"; do
    if echo "$path" | grep -qiE "$pattern"; then
      log_audit "block" "$CURRENT_TOOL" "blocked" "file-guard: write to protected path: $path (pattern: $pattern)"
      block_with_message "FILE WRITE BLOCKED: Writing to protected path is not allowed.
Path: $path
Pattern: $pattern

Protected paths include system directories, SSH keys, cloud credentials, and secrets files.
If this write is intentional, perform it manually with appropriate authorization." "file-write-protected"
    fi
  done
}

check_file_read() {
  local path="$1"
  # Expand ~ to $HOME
  path="${path/#\~/$HOME}"

  for pattern in "${SENSITIVE_READ_PATTERNS[@]}"; do
    if echo "$path" | grep -qiE "$pattern"; then
      log_audit "block" "$CURRENT_TOOL" "blocked" "file-guard: read of sensitive file: $path (pattern: $pattern)"
      block_with_message "FILE READ BLOCKED: Reading sensitive credential file is not allowed.
Path: $path

Sensitive files (credentials, private keys, secrets) must not be read by Claude Code.
If you need to work with configuration, use environment variables or reference the file by name only." "file-read-sensitive"
    fi
  done
}

# ---------------------------------------------------------------------------
# Run checks based on tool type
# ---------------------------------------------------------------------------
for path in "${PATHS_TO_CHECK[@]}"; do
  case "$CURRENT_TOOL" in
    Write|Edit|MultiEdit)
      check_file_write "$path"
      ;;
    Read)
      check_file_read "$path"
      ;;
    *)
      # For unknown tools with file paths, apply write protection
      check_file_write "$path"
      ;;
  esac
done

log_audit "allow" "$CURRENT_TOOL" "allowed" "file-guard: all paths passed checks"
allow
