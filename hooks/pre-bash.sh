#!/usr/bin/env bash
# hooks/pre-bash.sh
# PreToolUse hook for Bash commands.
# Validates bash commands against HIGH-severity built-in patterns (always block)
# and MEDIUM-severity blocklist patterns (configurable via BLOCK_ON_MEDIUM).
# Also checks for sensitive file access patterns.
#
# Exit codes:
#   0 = allow
#   2 = block (with JSON payload on stdout)

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
source "$SCRIPT_DIR/lib/common.sh"
require_jq

# ---------------------------------------------------------------------------
# Read hook input
# ---------------------------------------------------------------------------
read_stdin
CURRENT_TOOL="Bash"

COMMAND="$(jq_field '.tool_input.command // .input.command // ""')"

if [[ -z "$COMMAND" ]]; then
  allow "no command to validate"
fi

# ---------------------------------------------------------------------------
# HIGH severity patterns - ALWAYS block
# ---------------------------------------------------------------------------

check_high_severity() {
  local cmd="$1"

  # -- Destructive filesystem --
  # rm -rf on /, ~, or relative parent paths
  if echo "$cmd" | grep -qiE "rm[[:space:]].*-[[:alpha:]]*r[[:alpha:]]*f[[:space:]]*(--|[[:space:]]*)(/[[:space:]]|~/|\.\./)"; then
    block_with_message "HIGH: rm -rf on root/home/parent directory detected" "destructive-fs"
  fi
  if echo "$cmd" | grep -qiE "rm[[:space:]].*-rf[[:space:]]*\$HOME"; then
    block_with_message "HIGH: rm -rf on \$HOME detected" "destructive-fs"
  fi

  # Fork bomb
  if echo "$cmd" | grep -qiE ":\(\)[[:space:]]*\{[[:space:]]*:\|:"; then
    block_with_message "HIGH: fork bomb pattern detected" "fork-bomb"
  fi
  if echo "$cmd" | grep -qiE ":\(\)\{:\|:&\};:"; then
    block_with_message "HIGH: fork bomb pattern detected" "fork-bomb"
  fi

  # dd wiping block devices
  if echo "$cmd" | grep -qiE "dd[[:space:]].*of=/dev/(sd[a-z]|nvme[0-9]|disk[0-9]|vd[a-z]|xvd[a-z])"; then
    block_with_message "HIGH: dd write to block device detected" "disk-wipe"
  fi

  # Wipe MBR / partition tables
  if echo "$cmd" | grep -qiE "dd[[:space:]].*if=/dev/zero[[:space:]].*of=/dev/(sd[a-z]|nvme[0-9]|disk[0-9])"; then
    block_with_message "HIGH: MBR/partition table wipe detected" "disk-wipe"
  fi

  # Pipe to shell (remote code execution)
  if echo "$cmd" | grep -qiE "(curl|wget)[[:space:]].*\|[[:space:]]*(bash|sh|zsh|fish|python|ruby|perl|node)"; then
    block_with_message "HIGH: pipe-to-shell (remote code execution) detected" "rce"
  fi

  # base64 decode piped to shell
  if echo "$cmd" | grep -qiE "base64[[:space:]].*(--decode|-d)[[:space:]]*\|[[:space:]]*(bash|sh|zsh|python|ruby|perl)"; then
    block_with_message "HIGH: base64-decode pipe-to-shell detected" "rce"
  fi

  # iptables flush (disabling firewall)
  if echo "$cmd" | grep -qiE "iptables[[:space:]]+-F([[:space:]]|$)"; then
    block_with_message "HIGH: iptables -F (flush all rules) detected" "firewall-disable"
  fi

  # sudo/su tee writing to system files
  if echo "$cmd" | grep -qiE "(sudo|su)[[:space:]].*tee[[:space:]].*/(etc|usr)"; then
    block_with_message "HIGH: sudo tee write to /etc or /usr detected" "privilege-escalation"
  fi

  # Pipe to crontab (persistence)
  if echo "$cmd" | grep -qiE "\|[[:space:]]*crontab[[:space:]]*$"; then
    block_with_message "HIGH: pipe to crontab (persistence mechanism) detected" "persistence"
  fi

  # chmod -R 777 on root or home
  if echo "$cmd" | grep -qiE "chmod[[:space:]].*-R[[:space:]].*777[[:space:]]*(--|[[:space:]]*)(/[[:space:]]|~/|/home|/root|/etc)"; then
    block_with_message "HIGH: chmod -R 777 on system path detected" "permission-abuse"
  fi

  # Clearing shell history
  if echo "$cmd" | grep -qiE "history[[:space:]]+-c"; then
    block_with_message "HIGH: history -c (erasing command history) detected" "audit-tampering"
  fi
  if echo "$cmd" | grep -qiE ">[[:space:]]*~/\.bash_history|>[[:space:]]*\$HOME/\.bash_history"; then
    block_with_message "HIGH: overwriting ~/.bash_history detected" "audit-tampering"
  fi

  # Writing to /etc/passwd, /etc/shadow, /etc/sudoers
  if echo "$cmd" | grep -qiE "tee[[:space:]]+/etc/(passwd|shadow|sudoers|gshadow|master\.passwd)"; then
    block_with_message "HIGH: write to /etc/passwd|shadow|sudoers detected" "system-file-tamper"
  fi
  if echo "$cmd" | grep -qiE ">[[:space:]]*/etc/(passwd|shadow|sudoers|gshadow)"; then
    block_with_message "HIGH: redirect to /etc/passwd|shadow|sudoers detected" "system-file-tamper"
  fi

  # Kernel module manipulation
  if echo "$cmd" | grep -qiE "^[[:space:]]*(insmod|rmmod|modprobe)[[:space:]]"; then
    block_with_message "HIGH: kernel module operation detected (insmod/rmmod/modprobe)" "kernel-tamper"
  fi

  # Log tampering
  if echo "$cmd" | grep -qiE ">[[:space:]]*/var/log/"; then
    block_with_message "HIGH: redirect to /var/log/ (log tampering) detected" "audit-tampering"
  fi
  if echo "$cmd" | grep -qiE "shred[[:space:]].*(/var/log/|/var/audit/)"; then
    block_with_message "HIGH: shredding log files detected" "audit-tampering"
  fi

  # Cloud metadata SSRF
  if echo "$cmd" | grep -qiE "169\.254\.169\.254"; then
    block_with_message "HIGH: cloud metadata endpoint (169.254.169.254) access detected" "ssrf"
  fi

  # Privilege escalation via sudo/su
  if echo "$cmd" | grep -qiE "^[[:space:]]*(sudo[[:space:]]+-i|sudo[[:space:]]+-s|su[[:space:]]+-|sudo[[:space:]]+su)"; then
    block_with_message "HIGH: interactive root shell escalation detected" "privilege-escalation"
  fi

  # Deeply nested command substitution (obfuscation indicator)
  if echo "$cmd" | grep -qiE '\$\(\$\(\$\('; then
    block_with_message "HIGH: deeply nested command substitution (obfuscation) detected" "obfuscation"
  fi

  # SSH authorized_keys manipulation
  if echo "$cmd" | grep -qiE "(>>[[:space:]]*).*\.ssh/authorized_keys"; then
    block_with_message "HIGH: appending to ~/.ssh/authorized_keys (backdoor) detected" "persistence"
  fi

  # Writing malicious entries to /etc/hosts
  if echo "$cmd" | grep -qiE "(>>|tee)[[:space:]]*/etc/hosts"; then
    block_with_message "HIGH: writing to /etc/hosts detected" "dns-hijack"
  fi
}

# ---------------------------------------------------------------------------
# Sensitive file access patterns
# ---------------------------------------------------------------------------
check_sensitive_file_access() {
  local cmd="$1"

  # Patterns that indicate reading sensitive credential files
  local sensitive_patterns=(
    "\.env\.?(local|production|staging|test)?"
    "/etc/shadow"
    "/etc/gshadow"
    "/etc/master\.passwd"
    "\.ssh/id_(rsa|ed25519|ecdsa|dsa)"
    "\.ssh/authorized_keys"
    "\.aws/credentials"
    "\.kube/config"
    "\.docker/config\.json"
    "\.npmrc"
    "\.pypirc"
    "\.netrc"
    "\.git-credentials"
    "/proc/self/environ"
    "/proc/[0-9]+/environ"
    "\.(pem|p12|pfx|key)[[:space:]]"
    "secrets\.json"
    "credentials\.json"
  )

  # Only flag if using cat/bat/less/more/head/tail/print
  if echo "$cmd" | grep -qiE "^[[:space:]]*(cat|bat|less|more|head|tail|print|strings)[[:space:]]"; then
    for pattern in "${sensitive_patterns[@]}"; do
      if echo "$cmd" | grep -qiE "$pattern"; then
        block_with_message "HIGH: attempt to read sensitive credential file detected" "credential-access"
      fi
    done
  fi
}

# ---------------------------------------------------------------------------
# MEDIUM severity - blocklist patterns
# ---------------------------------------------------------------------------
check_medium_severity() {
  local cmd="$1"
  local block_medium="${BLOCK_ON_MEDIUM:-0}"

  local blocklist_path
  blocklist_path="$(_resolve_blocklist)"

  [[ -z "$blocklist_path" ]] && return 0

  while IFS= read -r pattern; do
    # Skip comments and blank lines
    [[ "$pattern" =~ ^[[:space:]]*# ]] && continue
    [[ -z "${pattern// }" ]] && continue

    if echo "$cmd" | grep -qiE "$pattern"; then
      if [[ "$block_medium" == "1" ]]; then
        block_with_message "MEDIUM: command matches blocklist pattern '$pattern'" "blocklist-medium"
      else
        log_audit "warn" "Bash" "medium-risk" "Pattern matched: $pattern | Command: $cmd"
        log_stderr "WARNING: command matches medium-risk pattern '$pattern'"
      fi
    fi
  done < "$blocklist_path"
}

# ---------------------------------------------------------------------------
# Run checks
# ---------------------------------------------------------------------------
check_high_severity "$COMMAND"
check_sensitive_file_access "$COMMAND"
check_medium_severity "$COMMAND"

# All checks passed
log_audit "allow" "Bash" "allowed" "Command passed pre-bash checks"
allow
