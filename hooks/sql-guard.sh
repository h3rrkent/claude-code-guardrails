#!/usr/bin/env bash
# hooks/sql-guard.sh
# PreToolUse hook for SQL command safety.
# Classifies SQL commands by risk level and blocks according to environment tier.
#
# Risk levels:
#   CRITICAL  → always block (DROP, TRUNCATE, DELETE without WHERE)
#   HIGH      → block on staging/production (UPDATE without WHERE, GRANT/REVOKE)
#   ELEVATED  → block on production (ALTER TABLE DROP COLUMN, non-concurrent index)
#   MEDIUM    → warn (additive DDL)
#   SAFE      → allow (SELECT, SHOW, DESCRIBE)
#
# Environment detection (5-tier, conservative default = PRODUCTION):
#   1. $CLAUDE_ENV
#   2. $DATABASE_URL hostname keywords
#   3. Command args for db name keywords
#   4. .env file in cwd
#   5. Default: production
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

# ---------------------------------------------------------------------------
# Check if this command involves a database client
# ---------------------------------------------------------------------------
DB_CLIENT=""
if echo "$COMMAND" | grep -qiE "^[[:space:]]*(psql|pg_dump|pg_restore)[[:space:]]"; then
  DB_CLIENT="postgresql"
elif echo "$COMMAND" | grep -qiE "^[[:space:]]*(mysql|mysqldump|mysqlcheck)[[:space:]]"; then
  DB_CLIENT="mysql"
elif echo "$COMMAND" | grep -qiE "^[[:space:]]*sqlite3[[:space:]]"; then
  DB_CLIENT="sqlite"
elif echo "$COMMAND" | grep -qiE "^[[:space:]]*(sqlcmd|osql)[[:space:]]"; then
  DB_CLIENT="mssql"
elif echo "$COMMAND" | grep -qiE "^[[:space:]]*mongosh?[[:space:]]"; then
  DB_CLIENT="mongodb"
elif echo "$COMMAND" | grep -qiE "^[[:space:]]*(redis-cli)[[:space:]]"; then
  DB_CLIENT="redis"
elif echo "$COMMAND" | grep -qiE "^[[:space:]]*(bq)[[:space:]]"; then
  DB_CLIENT="bigquery"
elif echo "$COMMAND" | grep -qiE "^[[:space:]]*(clickhouse-client)[[:space:]]"; then
  DB_CLIENT="clickhouse"
fi

[[ -z "$DB_CLIENT" ]] && allow "not a database command"

log_stderr "sql-guard: Detected DB client: $DB_CLIENT"

# ---------------------------------------------------------------------------
# Environment detection
# ---------------------------------------------------------------------------
detect_environment() {
  # 1. Explicit env var
  if [[ -n "${CLAUDE_ENV:-}" ]]; then
    echo "$CLAUDE_ENV"
    return
  fi

  # 2. DATABASE_URL keywords
  if [[ -n "${DATABASE_URL:-}" ]]; then
    if echo "$DATABASE_URL" | grep -qiE "(prod|production|prd)"; then
      echo "production"; return
    elif echo "$DATABASE_URL" | grep -qiE "(stag|staging|stg)"; then
      echo "staging"; return
    elif echo "$DATABASE_URL" | grep -qiE "(dev|development|local|localhost|127\.0\.0\.1)"; then
      echo "dev"; return
    fi
  fi

  # 3. Command args for db name
  if echo "$COMMAND" | grep -qiE "(prod|production|prd)"; then
    echo "production"; return
  elif echo "$COMMAND" | grep -qiE "(stag|staging|stg)"; then
    echo "staging"; return
  fi

  # 4. .env file in cwd
  if [[ -f ".env" ]]; then
    local env_val
    env_val="$(grep -iE "^(APP_ENV|RAILS_ENV|NODE_ENV|DJANGO_SETTINGS_MODULE|ENVIRONMENT)=" .env 2>/dev/null | head -1 | cut -d= -f2 | tr -d '"' || true)"
    if [[ -n "$env_val" ]]; then
      echo "$env_val"; return
    fi
  fi

  # 5. Conservative default
  local assume_prod="${ASSUME_PROD_WHEN_UNKNOWN:-true}"
  if [[ "$assume_prod" == "true" ]]; then
    echo "production"
  else
    echo "dev"
  fi
}

ENV_TIER="$(detect_environment)"
log_stderr "sql-guard: Environment tier: $ENV_TIER"

# Normalize to dev/staging/production
case "$ENV_TIER" in
  prod|production|prd) ENV_TIER="production" ;;
  stag|staging|stg)   ENV_TIER="staging" ;;
  *)                  ENV_TIER="dev" ;;
esac

# ---------------------------------------------------------------------------
# Extract SQL from command
# ---------------------------------------------------------------------------
extract_sql() {
  local cmd="$1"
  local sql=""

  # -c 'SQL' or -e 'SQL' flags
  sql="$(echo "$cmd" | grep -oiE "\-[ce][[:space:]]+('[^']*'|\"[^\"]*\")" | sed "s/-[ce][[:space:]]*['\"]//g;s/['\"]$//" || true)"

  # Heredoc SQL (<<EOF ... EOF patterns - simplified extraction)
  if [[ -z "$sql" ]] && echo "$cmd" | grep -qiE "<<[[:space:]]*(EOF|SQL|QUERY)"; then
    sql="$cmd"
  fi

  # Pipe to psql/mysql
  if [[ -z "$sql" ]] && echo "$cmd" | grep -qiE "\|[[:space:]]*(psql|mysql|sqlite3)"; then
    sql="$cmd"
  fi

  # If no SQL extracted, analyze the full command
  [[ -z "$sql" ]] && sql="$cmd"

  echo "$sql"
}

SQL_TEXT="$(extract_sql "$COMMAND")"

# ---------------------------------------------------------------------------
# Risk classification
# ---------------------------------------------------------------------------
classify_risk() {
  local sql="$1"
  local sql_upper
  sql_upper="$(echo "$sql" | tr '[:lower:]' '[:upper:]')"

  # CRITICAL: Always block
  if echo "$sql_upper" | grep -qiE "\bDROP[[:space:]]+(TABLE|DATABASE|SCHEMA|INDEX|VIEW|SEQUENCE|TRIGGER|FUNCTION|PROCEDURE)"; then
    echo "CRITICAL:DROP statement detected - will destroy data permanently"
    return
  fi
  if echo "$sql_upper" | grep -qiE "\bTRUNCATE[[:space:]]+(TABLE[[:space:]]+)?[[:alnum:]_]"; then
    echo "CRITICAL:TRUNCATE statement detected - will destroy all table data"
    return
  fi
  if echo "$sql_upper" | grep -qiE "\bDELETE[[:space:]]+FROM[[:space:]]" && ! echo "$sql_upper" | grep -qiE "\bWHERE\b"; then
    echo "CRITICAL:DELETE without WHERE clause - will delete all rows"
    return
  fi

  # HIGH: Block on staging/production
  if echo "$sql_upper" | grep -qiE "\bUPDATE[[:space:]]+[[:alnum:]_]+[[:space:]]+SET\b" && ! echo "$sql_upper" | grep -qiE "\bWHERE\b"; then
    echo "HIGH:UPDATE without WHERE clause - will update all rows"
    return
  fi
  if echo "$sql_upper" | grep -qiE "\b(GRANT|REVOKE)[[:space:]]"; then
    echo "HIGH:GRANT/REVOKE statement - modifying database permissions"
    return
  fi
  if echo "$sql_upper" | grep -qiE "\bCREATE[[:space:]]+(USER|ROLE|LOGIN)\b"; then
    echo "HIGH:Creating database user/role"
    return
  fi
  if echo "$sql_upper" | grep -qiE "\bDROP[[:space:]]+(USER|ROLE|LOGIN)\b"; then
    echo "HIGH:Dropping database user/role"
    return
  fi

  # DB-specific dangerous patterns
  # PostgreSQL COPY FROM PROGRAM (shell execution)
  if echo "$sql_upper" | grep -qiE "\bCOPY\b.*\bFROM PROGRAM\b"; then
    echo "CRITICAL:PostgreSQL COPY FROM PROGRAM - arbitrary shell execution"
    return
  fi
  # MySQL LOAD DATA INFILE / SELECT INTO OUTFILE
  if echo "$sql_upper" | grep -qiE "\b(LOAD DATA|SELECT.*INTO OUTFILE)\b"; then
    echo "HIGH:MySQL file read/write operation"
    return
  fi
  # SQL Server xp_cmdshell
  if echo "$sql_upper" | grep -qiE "\bXP_CMDSHELL\b"; then
    echo "CRITICAL:SQL Server xp_cmdshell - arbitrary OS command execution"
    return
  fi
  # SQL Server RESTORE WITH REPLACE
  if echo "$sql_upper" | grep -qiE "\bRESTORE\b.*\bWITH REPLACE\b"; then
    echo "HIGH:SQL Server RESTORE WITH REPLACE - will overwrite database"
    return
  fi
  # MongoDB dropDatabase / deleteMany({})
  if echo "$sql_upper" | grep -qiE "DB\.DROPDATABASE\(\)"; then
    echo "CRITICAL:MongoDB dropDatabase() - will destroy entire database"
    return
  fi
  if echo "$sql_upper" | grep -qiE "DELETEMANY\(\{\}\)"; then
    echo "CRITICAL:MongoDB deleteMany({}) without filter - will delete all documents"
    return
  fi
  # Redis FLUSHALL/FLUSHDB
  if echo "$sql_upper" | grep -qiE "^[[:space:]]*(FLUSHALL|FLUSHDB)[[:space:]]*$"; then
    echo "CRITICAL:Redis FLUSHALL/FLUSHDB - will destroy all data"
    return
  fi

  # ELEVATED: Block on production
  if echo "$sql_upper" | grep -qiE "\bALTER[[:space:]]+TABLE[[:space:]]+[[:alnum:]_]+[[:space:]]+DROP[[:space:]]+(COLUMN|CONSTRAINT)\b"; then
    echo "ELEVATED:ALTER TABLE DROP COLUMN/CONSTRAINT - irreversible schema change"
    return
  fi
  if echo "$sql_upper" | grep -qiE "\bCREATE[[:space:]]+(UNIQUE[[:space:]]+)?INDEX\b" && ! echo "$sql_upper" | grep -qiE "\bCONCURRENTLY\b"; then
    echo "ELEVATED:CREATE INDEX without CONCURRENTLY - will lock the table"
    return
  fi

  # MEDIUM: Warn only
  if echo "$sql_upper" | grep -qiE "\bALTER[[:space:]]+TABLE\b"; then
    echo "MEDIUM:ALTER TABLE statement - schema modification"
    return
  fi
  if echo "$sql_upper" | grep -qiE "\bCREATE[[:space:]]+(TABLE|VIEW|INDEX|SCHEMA)\b"; then
    echo "MEDIUM:Additive DDL statement"
    return
  fi

  echo "SAFE:"
}

RISK_RESULT="$(classify_risk "$SQL_TEXT")"
RISK_LEVEL="$(echo "$RISK_RESULT" | cut -d: -f1)"
RISK_DETAIL="$(echo "$RISK_RESULT" | cut -d: -f2-)"

log_stderr "sql-guard: Risk level: $RISK_LEVEL | $RISK_DETAIL"

# ---------------------------------------------------------------------------
# Enforcement decisions
# ---------------------------------------------------------------------------
case "$RISK_LEVEL" in
  CRITICAL)
    log_audit "block" "Bash" "blocked" "sql-guard CRITICAL: $RISK_DETAIL"
    block_with_message "SQL CRITICAL RISK BLOCKED: $RISK_DETAIL

Safe alternatives:
- Instead of DROP TABLE: RENAME first (ALTER TABLE t RENAME TO t_backup)
- Instead of TRUNCATE: SELECT+COPY to backup, then DELETE with WHERE id IN (...)
- Instead of DELETE without WHERE: BEGIN; DELETE WHERE <condition>; SELECT COUNT(*); ROLLBACK (verify first)" "sql-critical"
    ;;

  HIGH)
    if [[ "$ENV_TIER" != "dev" ]]; then
      log_audit "block" "Bash" "blocked" "sql-guard HIGH on $ENV_TIER: $RISK_DETAIL"
      block_with_message "SQL HIGH RISK BLOCKED on $ENV_TIER environment: $RISK_DETAIL

If this is intentional, set CLAUDE_ENV=dev or perform the operation manually with peer review." "sql-high"
    else
      log_audit "warn" "Bash" "warned" "sql-guard HIGH on dev: $RISK_DETAIL"
      log_stderr "WARNING: SQL HIGH risk operation on dev: $RISK_DETAIL"
    fi
    ;;

  ELEVATED)
    if [[ "$ENV_TIER" == "production" ]]; then
      log_audit "block" "Bash" "blocked" "sql-guard ELEVATED on production: $RISK_DETAIL"
      block_with_message "SQL ELEVATED RISK BLOCKED on production: $RISK_DETAIL

Use CONCURRENTLY for index creation on production. ALTER TABLE changes should go through migrations." "sql-elevated"
    else
      log_audit "warn" "Bash" "warned" "sql-guard ELEVATED on $ENV_TIER: $RISK_DETAIL"
      log_stderr "WARNING: SQL ELEVATED risk on $ENV_TIER: $RISK_DETAIL"
    fi
    ;;

  MEDIUM)
    log_audit "warn" "Bash" "warned" "sql-guard MEDIUM: $RISK_DETAIL"
    log_stderr "INFO: SQL MEDIUM risk (additive DDL): $RISK_DETAIL"
    ;;

  SAFE|*)
    log_audit "allow" "Bash" "allowed" "sql-guard: safe SQL operation"
    ;;
esac

allow
