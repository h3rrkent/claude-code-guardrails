#!/usr/bin/env bash
# hooks/git-guard.sh
# PreToolUse hook for git command safety.
# Blocks dangerous git operations including force push, direct push to protected
# branches, destructive resets, and bypass flags.
#
# Optional test sentinel: REQUIRE_TESTS_BEFORE_COMMIT=true requires a
# tests-passed-*.sentinel file (written by cicd-integration.sh) before commit.
#
# Emergency bypass: SKIP_GIT_GUARD=1 (always logged to audit)
#
# Exit codes: 0=allow, 2=block

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
source "$SCRIPT_DIR/lib/common.sh"
require_jq

read_stdin
CURRENT_TOOL="Bash"

COMMAND="$(jq_field '.tool_input.command // .input.command // ""')"
[[ -z "$COMMAND" ]] && allow "no command"

# Only process git commands
echo "$COMMAND" | grep -qiE "^[[:space:]]*git[[:space:]]" || allow "not a git command"

log_stderr "git-guard: Checking: $COMMAND"

# ---------------------------------------------------------------------------
# Emergency bypass
# ---------------------------------------------------------------------------
if [[ "${SKIP_GIT_GUARD:-0}" == "1" ]]; then
  log_audit "bypass" "Bash" "bypass" "git-guard: SKIP_GIT_GUARD=1 emergency bypass. Command: $COMMAND"
  log_stderr "WARNING: git-guard bypassed via SKIP_GIT_GUARD=1 (logged to audit)"
  allow "emergency bypass"
fi

# ---------------------------------------------------------------------------
# Protected branches
# ---------------------------------------------------------------------------
PROTECTED_BRANCHES_RAW="${PROTECTED_BRANCHES:-main:master:release:hotfix:production}"
IFS=':' read -ra PROTECTED_BRANCH_LIST <<< "$PROTECTED_BRANCHES_RAW"

is_protected_branch() {
  local branch="$1"
  for pb in "${PROTECTED_BRANCH_LIST[@]}"; do
    if [[ "$branch" == "$pb" ]]; then
      return 0
    fi
    # Pattern matching (e.g. release/* or hotfix/*)
    if [[ "$branch" == $pb ]]; then
      return 0
    fi
  done
  return 1
}

# ---------------------------------------------------------------------------
# Check: Force push
# ---------------------------------------------------------------------------
if echo "$COMMAND" | grep -qiE "git[[:space:]]+push[[:space:]].*(--force|-f)([[:space:]]|$)"; then
  log_audit "block" "Bash" "blocked" "git-guard: force push blocked. Command: $COMMAND"
  block_with_message "GIT BLOCKED: Force push is not allowed.
Force pushing rewrites remote history and can cause data loss for other contributors.

If you need to update a remote branch:
- Use 'git push --force-with-lease' (safer: fails if remote has new commits)
- Or coordinate with your team before any force push
- Set SKIP_GIT_GUARD=1 to bypass in an emergency (will be audited)" "git-force-push"
fi

# ---------------------------------------------------------------------------
# Check: Direct push to protected branch
# ---------------------------------------------------------------------------
if echo "$COMMAND" | grep -qiE "git[[:space:]]+push[[:space:]]"; then
  # Extract branch name from push command
  # Handles: git push origin main, git push origin HEAD:main, git push
  local_branch=""

  # git push origin <branch>
  if echo "$COMMAND" | grep -qiE "git[[:space:]]+push[[:space:]]+[[:alnum:]_.-]+[[:space:]]+[[:alnum:]_/.-]+"; then
    local_branch="$(echo "$COMMAND" | grep -oiE "git[[:space:]]+push[[:space:]]+[[:alnum:]_.-]+[[:space:]]+([[:alnum:]_/.-]+)" | awk '{print $NF}' | sed 's|.*:||')"
  fi

  # git push origin HEAD:branch
  if echo "$COMMAND" | grep -qiE "HEAD:[[:alnum:]_/.-]+"; then
    local_branch="$(echo "$COMMAND" | grep -oiE "HEAD:([[:alnum:]_/.-]+)" | sed 's/HEAD://')"
  fi

  if [[ -n "$local_branch" ]] && is_protected_branch "$local_branch"; then
    log_audit "block" "Bash" "blocked" "git-guard: direct push to protected branch '$local_branch'"
    block_with_message "GIT BLOCKED: Direct push to protected branch '$local_branch'.
Protected branches: ${PROTECTED_BRANCH_LIST[*]}

Use a feature branch and open a pull request instead." "git-protected-branch"
  fi
fi

# ---------------------------------------------------------------------------
# Check: Delete remote branch (dangerous)
# ---------------------------------------------------------------------------
if echo "$COMMAND" | grep -qiE "git[[:space:]]+push[[:space:]].*--delete"; then
  log_audit "block" "Bash" "blocked" "git-guard: remote branch deletion blocked. Command: $COMMAND"
  block_with_message "GIT BLOCKED: Remote branch deletion via 'git push --delete'.
Delete remote branches manually via the Git hosting UI after PR is merged." "git-remote-branch-delete"
fi

# ---------------------------------------------------------------------------
# Check: Force local branch delete (-D)
# ---------------------------------------------------------------------------
if echo "$COMMAND" | grep -qiE "git[[:space:]]+branch[[:space:]].*-D[[:space:]]"; then
  log_audit "warn" "Bash" "warned" "git-guard: force local branch delete. Command: $COMMAND"
  log_stderr "WARNING: git branch -D force-deletes a branch without checking merge status"
fi

# ---------------------------------------------------------------------------
# Check: Hard reset
# ---------------------------------------------------------------------------
if echo "$COMMAND" | grep -qiE "git[[:space:]]+reset[[:space:]].*--hard"; then
  log_audit "block" "Bash" "blocked" "git-guard: --hard reset blocked. Command: $COMMAND"
  block_with_message "GIT BLOCKED: 'git reset --hard' discards all uncommitted changes permanently.

Safer alternatives:
- 'git stash' to save changes temporarily
- 'git reset --soft HEAD~1' to undo a commit but keep changes staged
- 'git reset --mixed HEAD~1' to undo a commit and unstage changes" "git-hard-reset"
fi

# ---------------------------------------------------------------------------
# Check: git clean -f (destroys untracked files)
# ---------------------------------------------------------------------------
if echo "$COMMAND" | grep -qiE "git[[:space:]]+clean[[:space:]].*-f"; then
  log_audit "block" "Bash" "blocked" "git-guard: git clean -f blocked. Command: $COMMAND"
  block_with_message "GIT BLOCKED: 'git clean -f' permanently removes untracked files.

Use 'git clean -n' (dry run) to preview what would be deleted first." "git-clean-force"
fi

# ---------------------------------------------------------------------------
# Check: --no-verify (bypass hooks)
# ---------------------------------------------------------------------------
if echo "$COMMAND" | grep -qiE "git[[:space:]].*(--no-verify)"; then
  log_audit "block" "Bash" "blocked" "git-guard: --no-verify blocked. Command: $COMMAND"
  block_with_message "GIT BLOCKED: --no-verify bypasses pre-commit and pre-push hooks.
Hooks exist to enforce quality and security standards.

Fix the underlying hook failure instead of bypassing it." "git-no-verify"
fi

# ---------------------------------------------------------------------------
# Check: Test sentinel requirement before commit
# ---------------------------------------------------------------------------
REQUIRE_TESTS="${REQUIRE_TESTS_BEFORE_COMMIT:-false}"
if [[ "$REQUIRE_TESTS" == "true" ]] && echo "$COMMAND" | grep -qiE "git[[:space:]]+commit"; then
  SENTINEL_DIR="${LOG_DIR:-$HOME/.claude/logs}"
  SENTINEL_MAX_AGE=1800  # 30 minutes

  # Look for a valid (non-expired) sentinel for this repo
  REPO_HASH=""
  if git rev-parse --git-dir &>/dev/null 2>&1; then
    REPO_HASH="$(git rev-parse --show-toplevel 2>/dev/null | md5sum 2>/dev/null | cut -c1-8 || echo "")"
  fi

  SENTINEL_FOUND=false
  if [[ -n "$REPO_HASH" ]]; then
    SENTINEL_FILE="$SENTINEL_DIR/tests-passed-${REPO_HASH}.sentinel"
    if [[ -f "$SENTINEL_FILE" ]]; then
      SENTINEL_AGE=$(( $(date +%s) - $(date -r "$SENTINEL_FILE" +%s 2>/dev/null || echo 0) ))
      if [[ "$SENTINEL_AGE" -lt "$SENTINEL_MAX_AGE" ]]; then
        SENTINEL_FOUND=true
      fi
    fi
  fi

  if [[ "$SENTINEL_FOUND" == "false" ]]; then
    log_audit "block" "Bash" "blocked" "git-guard: commit blocked - no valid test sentinel"
    block_with_message "GIT BLOCKED: Tests must pass before committing (REQUIRE_TESTS_BEFORE_COMMIT=true).

Run your test suite first. The sentinel expires after 30 minutes.
Or set REQUIRE_TESTS_BEFORE_COMMIT=false to disable this check." "git-no-test-sentinel"
  fi
fi

# ---------------------------------------------------------------------------
# All checks passed
# ---------------------------------------------------------------------------
log_audit "allow" "Bash" "allowed" "git-guard: command passed all checks"
allow
