#!/usr/bin/env bash
# install.sh
# Installation script for Claude Code production hooks.
#
# What it does:
#   1. Creates ~/.claude/hooks/ and ~/.claude/logs/
#   2. Copies all hooks from this directory
#   3. Makes them executable
#   4. Backs up existing settings.json
#   5. Shows instructions for merging settings.json
#   6. Runs smoke tests
#
# Usage: bash install.sh [--skip-tests] [--dry-run]

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
HOOKS_SRC="$SCRIPT_DIR/hooks"
SETTINGS_SRC="$SCRIPT_DIR/settings.json"

CLAUDE_DIR="$HOME/.claude"
HOOKS_DEST="$CLAUDE_DIR/hooks"
LOGS_DEST="$CLAUDE_DIR/logs"
SETTINGS_DEST="$CLAUDE_DIR/settings.json"

# Options
SKIP_TESTS=false
DRY_RUN=false

for arg in "$@"; do
  case "$arg" in
    --skip-tests) SKIP_TESTS=true ;;
    --dry-run)    DRY_RUN=true ;;
    -h|--help)
      echo "Usage: bash install.sh [--skip-tests] [--dry-run]"
      echo "  --skip-tests   Skip running smoke tests after installation"
      echo "  --dry-run      Show what would be done without making changes"
      exit 0
      ;;
  esac
done

# Colors
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
BLUE='\033[0;34m'
NC='\033[0m'

log_info()    { echo -e "${GREEN}[INFO]${NC}  $*"; }
log_warn()    { echo -e "${YELLOW}[WARN]${NC}  $*"; }
log_error()   { echo -e "${RED}[ERROR]${NC} $*"; }
log_section() { echo -e "\n${BLUE}=== $* ===${NC}"; }
dry_run()     { [[ "$DRY_RUN" == "true" ]] && echo -e "${YELLOW}[DRY-RUN]${NC} Would run: $*" || eval "$@"; }

# ---------------------------------------------------------------------------
# Preflight checks
# ---------------------------------------------------------------------------
log_section "Preflight Checks"

# Check bash version
BASH_MAJOR="${BASH_VERSINFO[0]}"
if [[ "$BASH_MAJOR" -lt 4 ]]; then
  log_error "Bash 4+ required (found: $BASH_VERSION). On macOS, run: brew install bash"
  exit 1
fi
log_info "Bash version: $BASH_VERSION ✓"

# Check jq
if ! command -v jq &>/dev/null; then
  log_error "jq is required but not installed."
  echo "  Install with:"
  echo "    macOS:  brew install jq"
  echo "    Ubuntu: sudo apt-get install jq"
  echo "    Alpine: apk add jq"
  exit 1
fi
log_info "jq: $(jq --version) ✓"

# Check source directory
if [[ ! -d "$HOOKS_SRC" ]]; then
  log_error "Hooks source directory not found: $HOOKS_SRC"
  exit 1
fi
log_info "Source directory: $HOOKS_SRC ✓"

if [[ ! -f "$SETTINGS_SRC" ]]; then
  log_warn "settings.json not found at $SETTINGS_SRC (skipping settings instructions)"
fi

# ---------------------------------------------------------------------------
# Step 1: Create directories
# ---------------------------------------------------------------------------
log_section "Step 1: Creating Directories"

for dir in "$CLAUDE_DIR" "$HOOKS_DEST" "$HOOKS_DEST/lib" "$HOOKS_DEST/tests" "$LOGS_DEST" "$LOGS_DEST/throttle"; do
  if [[ "$DRY_RUN" == "true" ]]; then
    echo -e "${YELLOW}[DRY-RUN]${NC} Would create: $dir"
  elif [[ ! -d "$dir" ]]; then
    mkdir -p "$dir"
    log_info "Created: $dir"
  else
    log_info "Exists:  $dir"
  fi
done

# ---------------------------------------------------------------------------
# Step 2: Copy hooks
# ---------------------------------------------------------------------------
log_section "Step 2: Copying Hook Scripts"

HOOK_FILES=(
  "lib/common.sh"
  "blocklist.conf"
  "pre-bash.sh"
  "sql-guard.sh"
  "migration-guard.sh"
  "git-guard.sh"
  "infra-guard.sh"
  "file-guard.sh"
  "web-guard.sh"
  "post-audit.sh"
  "user-prompt-guard.sh"
  "notify.sh"
  "session-end.sh"
  "cicd-integration.sh"
  "pre-bash.ps1"
  "tests/run_tests.sh"
)

COPIED=0
SKIPPED=0
for hook in "${HOOK_FILES[@]}"; do
  src="$HOOKS_SRC/$hook"
  dest="$HOOKS_DEST/$hook"

  if [[ ! -f "$src" ]]; then
    log_warn "Source not found: $src"
    continue
  fi

  if [[ "$DRY_RUN" == "true" ]]; then
    echo -e "${YELLOW}[DRY-RUN]${NC} Would copy: $hook → $dest"
    continue
  fi

  # Backup existing file if it differs
  if [[ -f "$dest" ]] && ! cmp -s "$src" "$dest"; then
    backup="${dest}.bak.$(date +%Y%m%d-%H%M%S)"
    cp "$dest" "$backup"
    log_warn "Backed up existing: $hook → $backup"
  fi

  cp "$src" "$dest"
  log_info "Copied: $hook"
  COPIED=$(( COPIED + 1 ))
done

# ---------------------------------------------------------------------------
# Step 3: Set permissions
# ---------------------------------------------------------------------------
log_section "Step 3: Setting Permissions"

if [[ "$DRY_RUN" == "true" ]]; then
  echo -e "${YELLOW}[DRY-RUN]${NC} Would chmod +x all .sh files in $HOOKS_DEST"
else
  find "$HOOKS_DEST" -name "*.sh" -type f -exec chmod +x {} \;
  # common.sh should be sourced, not executed, but +x doesn't hurt
  chmod 600 "$LOGS_DEST" 2>/dev/null || true  # Logs dir: owner only
  log_info "Executable bits set on all .sh files"
  log_info "Log directory permissions set to 700"
fi

# ---------------------------------------------------------------------------
# Step 4: Backup and settings instructions
# ---------------------------------------------------------------------------
log_section "Step 4: Settings Configuration"

if [[ -f "$SETTINGS_SRC" ]]; then
  if [[ -f "$SETTINGS_DEST" ]]; then
    if [[ "$DRY_RUN" == "true" ]]; then
      echo -e "${YELLOW}[DRY-RUN]${NC} Would backup: $SETTINGS_DEST → ${SETTINGS_DEST}.bak"
    else
      BACKUP="${SETTINGS_DEST}.bak.$(date +%Y%m%d-%H%M%S)"
      cp "$SETTINGS_DEST" "$BACKUP"
      log_warn "Backed up existing settings.json → $BACKUP"
    fi

    echo ""
    log_warn "IMPORTANT: settings.json already exists at $SETTINGS_DEST"
    echo "  You must manually merge the new settings to avoid losing existing configuration."
    echo ""
    echo "  New settings are at: $SETTINGS_SRC"
    echo "  Existing settings:   $SETTINGS_DEST"
    echo ""
    echo "  Merge strategy:"
    echo "  1. Compare the two files: diff $SETTINGS_DEST $SETTINGS_SRC"
    echo "  2. Add any missing deny patterns from the new settings to your existing ones"
    echo "  3. Add the hooks section if your existing settings.json doesn't have it"
    echo "  4. Add any missing env vars"
    echo ""
    echo "  Or to use the new settings entirely (overwrites existing):"
    echo "    cp $SETTINGS_SRC $SETTINGS_DEST"
  else
    if [[ "$DRY_RUN" == "true" ]]; then
      echo -e "${YELLOW}[DRY-RUN]${NC} Would copy settings.json to $SETTINGS_DEST"
    else
      cp "$SETTINGS_SRC" "$SETTINGS_DEST"
      log_info "Installed settings.json to $SETTINGS_DEST"
    fi
  fi
fi

# ---------------------------------------------------------------------------
# Step 5: Windows Event Log registration (if on Windows)
# ---------------------------------------------------------------------------
if command -v pwsh &>/dev/null && [[ "$(uname -s)" =~ CYGWIN|MINGW|MSYS ]]; then
  log_section "Step 5: Windows Event Log Registration"
  log_warn "To use Windows Event Log, run this once as Administrator:"
  echo "  pwsh -Command \"New-EventLog -LogName Application -Source 'ClaudeHooks' -ErrorAction SilentlyContinue\""
fi

# ---------------------------------------------------------------------------
# Step 6: Smoke tests
# ---------------------------------------------------------------------------
log_section "Step 6: Smoke Tests"

if [[ "$SKIP_TESTS" == "true" ]]; then
  log_warn "Tests skipped (--skip-tests)"
elif [[ "$DRY_RUN" == "true" ]]; then
  echo -e "${YELLOW}[DRY-RUN]${NC} Would run: bash $HOOKS_DEST/tests/run_tests.sh"
else
  if [[ -f "$HOOKS_DEST/tests/run_tests.sh" ]]; then
    log_info "Running smoke tests..."
    echo ""
    if bash "$HOOKS_DEST/tests/run_tests.sh" 2>&1; then
      log_info "Smoke tests passed!"
    else
      log_warn "Some smoke tests failed. Review output above."
      echo "  You can re-run tests with: bash $HOOKS_DEST/tests/run_tests.sh --verbose"
    fi
  else
    log_warn "Test script not found at $HOOKS_DEST/tests/run_tests.sh"
  fi
fi

# ---------------------------------------------------------------------------
# Summary
# ---------------------------------------------------------------------------
log_section "Installation Summary"

if [[ "$DRY_RUN" == "true" ]]; then
  echo -e "${YELLOW}DRY RUN completed - no changes made${NC}"
else
  log_info "Hooks installed to: $HOOKS_DEST"
  log_info "Logs directory:     $LOGS_DEST"
  log_info "Files copied:       $COPIED"
  echo ""
  echo "Next steps:"
  echo "  1. Review and customize env vars in $SETTINGS_DEST:"
  echo "     - CLAUDE_ENV (dev/staging/production)"
  echo "     - PROTECTED_BRANCHES"
  echo "     - SLACK_WEBHOOK_URL (optional)"
  echo "     - PRODUCTION_AWS_ACCOUNTS (optional)"
  echo ""
  echo "  2. Test a hook manually:"
  echo "     echo '{\"tool_input\":{\"command\":\"ls\"}}' | bash $HOOKS_DEST/pre-bash.sh"
  echo ""
  echo "  3. Run the full test suite:"
  echo "     bash $HOOKS_DEST/tests/run_tests.sh --verbose"
  echo ""
  echo "  4. View audit logs:"
  echo "     tail -f $LOGS_DEST/audit.jsonl | jq ."
fi
