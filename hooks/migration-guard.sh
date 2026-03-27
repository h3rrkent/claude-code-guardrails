#!/usr/bin/env bash
# hooks/migration-guard.sh
# PreToolUse hook for database migration safety.
# Detects and evaluates ORM migration commands for risk.
#
# Supported: alembic, prisma, flyway, liquibase, knex, django, rails, sequelize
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
# Environment detection (reuse from sql-guard logic)
# ---------------------------------------------------------------------------
detect_environment() {
  if [[ -n "${CLAUDE_ENV:-}" ]]; then
    echo "$CLAUDE_ENV"; return
  fi
  if [[ -n "${DATABASE_URL:-}" ]]; then
    if echo "$DATABASE_URL" | grep -qiE "(prod|production|prd)"; then echo "production"; return; fi
    if echo "$DATABASE_URL" | grep -qiE "(stag|staging|stg)"; then echo "staging"; return; fi
    if echo "$DATABASE_URL" | grep -qiE "(dev|development|local|localhost)"; then echo "dev"; return; fi
  fi
  if echo "$COMMAND" | grep -qiE "(prod|production)"; then echo "production"; return; fi
  local assume_prod="${ASSUME_PROD_WHEN_UNKNOWN:-true}"
  if [[ "$assume_prod" == "true" ]]; then echo "production"; else echo "dev"; fi
}

ENV_TIER="$(detect_environment)"
case "$ENV_TIER" in
  prod|production|prd) ENV_TIER="production" ;;
  stag|staging|stg)   ENV_TIER="staging" ;;
  *)                  ENV_TIER="dev" ;;
esac

log_stderr "migration-guard: Environment tier: $ENV_TIER"

# ---------------------------------------------------------------------------
# ORM detection and risk assessment
# ---------------------------------------------------------------------------

# ------ ALEMBIC ------
if echo "$COMMAND" | grep -qiE "^[[:space:]]*alembic[[:space:]]"; then
  log_stderr "migration-guard: Detected alembic"

  # alembic upgrade: safe to run (forward migration)
  if echo "$COMMAND" | grep -qiE "alembic[[:space:]]+upgrade"; then
    log_audit "allow" "Bash" "allowed" "migration-guard: alembic upgrade"
    allow
  fi

  # alembic downgrade: risky (can lose data)
  if echo "$COMMAND" | grep -qiE "alembic[[:space:]]+downgrade"; then
    if [[ "$ENV_TIER" != "dev" ]]; then
      block_with_message "MIGRATION BLOCKED: alembic downgrade on $ENV_TIER environment.
Downgrades can be destructive and cause data loss. Run manually with peer review on non-dev environments." "migration-downgrade"
    else
      log_audit "warn" "Bash" "warned" "migration-guard: alembic downgrade on dev"
      log_stderr "WARNING: alembic downgrade on dev environment"
    fi
  fi
fi

# ------ PRISMA ------
if echo "$COMMAND" | grep -qiE "^[[:space:]]*(npx[[:space:]]+)?prisma[[:space:]]+(migrate|db)[[:space:]]"; then
  log_stderr "migration-guard: Detected prisma"

  # prisma migrate reset: destroys all data
  if echo "$COMMAND" | grep -qiE "prisma[[:space:]]+migrate[[:space:]]+reset"; then
    if [[ "$ENV_TIER" != "dev" ]]; then
      block_with_message "MIGRATION BLOCKED: prisma migrate reset on $ENV_TIER.
This command drops and recreates the database. Only safe on dev." "migration-destructive"
    else
      log_audit "warn" "Bash" "warned" "migration-guard: prisma migrate reset on dev"
      log_stderr "WARNING: prisma migrate reset - this will destroy all data in the dev database"
    fi
  fi

  # prisma db push: schema push without migration history
  if echo "$COMMAND" | grep -qiE "prisma[[:space:]]+db[[:space:]]+push"; then
    if [[ "$ENV_TIER" == "production" ]]; then
      block_with_message "MIGRATION BLOCKED: prisma db push on production.
Use prisma migrate deploy for production deployments to maintain migration history." "migration-push-prod"
    fi
    log_audit "warn" "Bash" "warned" "migration-guard: prisma db push on $ENV_TIER"
    log_stderr "WARNING: prisma db push bypasses migration history. Use migrate deploy for $ENV_TIER."
  fi

  # prisma migrate deploy: safe (applies pending migrations)
  if echo "$COMMAND" | grep -qiE "prisma[[:space:]]+migrate[[:space:]]+deploy"; then
    log_audit "allow" "Bash" "allowed" "migration-guard: prisma migrate deploy"
    allow
  fi
fi

# ------ FLYWAY ------
if echo "$COMMAND" | grep -qiE "^[[:space:]]*flyway[[:space:]]"; then
  log_stderr "migration-guard: Detected flyway"

  # flyway clean: DESTROYS ALL database objects
  if echo "$COMMAND" | grep -qiE "flyway[[:space:]]+clean"; then
    block_with_message "MIGRATION BLOCKED: flyway clean is ALWAYS blocked.
This command drops all objects in the schema. Use database-specific DROP/TRUNCATE commands manually if truly needed." "migration-flyway-clean"
  fi

  # flyway repair: modifies migration history table
  if echo "$COMMAND" | grep -qiE "flyway[[:space:]]+repair"; then
    if [[ "$ENV_TIER" == "production" ]]; then
      block_with_message "MIGRATION BLOCKED: flyway repair on production.
Repairing the migration history on production requires peer review and manual execution." "migration-flyway-repair-prod"
    fi
    log_audit "warn" "Bash" "warned" "migration-guard: flyway repair on $ENV_TIER"
    log_stderr "WARNING: flyway repair modifies migration checksums/history"
  fi

  # flyway migrate: safe
  if echo "$COMMAND" | grep -qiE "flyway[[:space:]]+migrate"; then
    log_audit "allow" "Bash" "allowed" "migration-guard: flyway migrate"
    allow
  fi
fi

# ------ LIQUIBASE ------
if echo "$COMMAND" | grep -qiE "^[[:space:]]*liquibase[[:space:]]"; then
  log_stderr "migration-guard: Detected liquibase"

  # liquibase dropAll: destroys everything
  if echo "$COMMAND" | grep -qiE "liquibase[[:space:]]+dropAll"; then
    block_with_message "MIGRATION BLOCKED: liquibase dropAll is ALWAYS blocked.
This drops all database objects. Use with extreme caution and only manually." "migration-liquibase-dropall"
  fi

  # liquibase rollback: potentially destructive
  if echo "$COMMAND" | grep -qiE "liquibase[[:space:]]+rollback"; then
    if [[ "$ENV_TIER" != "dev" ]]; then
      block_with_message "MIGRATION BLOCKED: liquibase rollback on $ENV_TIER.
Rollbacks can cause data loss. Perform manually with peer review on non-dev environments." "migration-liquibase-rollback"
    else
      log_audit "warn" "Bash" "warned" "migration-guard: liquibase rollback on dev"
    fi
  fi

  # liquibase update: safe
  if echo "$COMMAND" | grep -qiE "liquibase[[:space:]]+update"; then
    log_audit "allow" "Bash" "allowed" "migration-guard: liquibase update"
    allow
  fi
fi

# ------ KNEX ------
if echo "$COMMAND" | grep -qiE "knex[[:space:]]+migrate"; then
  log_stderr "migration-guard: Detected knex"

  if echo "$COMMAND" | grep -qiE "knex[[:space:]]+migrate:rollback"; then
    if [[ "$ENV_TIER" != "dev" ]]; then
      block_with_message "MIGRATION BLOCKED: knex migrate:rollback on $ENV_TIER.
Rollbacks on non-dev environments require manual execution with peer review." "migration-knex-rollback"
    else
      log_audit "warn" "Bash" "warned" "migration-guard: knex rollback on dev"
    fi
  fi

  if echo "$COMMAND" | grep -qiE "knex[[:space:]]+migrate:latest"; then
    log_audit "allow" "Bash" "allowed" "migration-guard: knex migrate:latest"
    allow
  fi
fi

# ------ DJANGO ------
if echo "$COMMAND" | grep -qiE "(python[[:space:]]+manage\.py|django-admin)[[:space:]]+migrate"; then
  log_stderr "migration-guard: Detected django"
  log_audit "allow" "Bash" "allowed" "migration-guard: django migrate"
  allow
fi

# ------ RAILS ------
if echo "$COMMAND" | grep -qiE "(bundle[[:space:]]+exec[[:space:]]+)?rake[[:space:]]+(db:migrate|db:schema:load)"; then
  log_stderr "migration-guard: Detected rails"

  if echo "$COMMAND" | grep -qiE "db:schema:load"; then
    if [[ "$ENV_TIER" != "dev" ]]; then
      block_with_message "MIGRATION BLOCKED: rake db:schema:load on $ENV_TIER.
This drops and recreates the entire schema from scratch. Only for dev/fresh environments." "migration-rails-schema-load"
    else
      log_audit "warn" "Bash" "warned" "migration-guard: db:schema:load on dev"
    fi
  fi

  if echo "$COMMAND" | grep -qiE "db:migrate"; then
    log_audit "allow" "Bash" "allowed" "migration-guard: rake db:migrate"
    allow
  fi
fi

# ------ SEQUELIZE ------
if echo "$COMMAND" | grep -qiE "(npx[[:space:]]+)?sequelize(-cli)?[[:space:]]+db:migrate"; then
  log_stderr "migration-guard: Detected sequelize"

  if echo "$COMMAND" | grep -qiE "db:migrate:undo"; then
    if [[ "$ENV_TIER" != "dev" ]]; then
      block_with_message "MIGRATION BLOCKED: sequelize db:migrate:undo on $ENV_TIER.
Migration rollbacks require manual execution with peer review on non-dev environments." "migration-sequelize-undo"
    else
      log_audit "warn" "Bash" "warned" "migration-guard: sequelize undo on dev"
    fi
  fi

  if echo "$COMMAND" | grep -qiE "db:migrate$"; then
    log_audit "allow" "Bash" "allowed" "migration-guard: sequelize db:migrate"
    allow
  fi
fi

# Not a recognized migration command
allow
