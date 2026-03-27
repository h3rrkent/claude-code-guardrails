#!/usr/bin/env bash
# hooks/infra-guard.sh
# PreToolUse hook for infrastructure safety.
# Protects Terraform, Kubernetes, AWS, GCP, and Azure operations.
# Also prevents direct edits to .tfstate files and production Terraform configs.
#
# Exit codes: 0=allow, 2=block

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
source "$SCRIPT_DIR/lib/common.sh"
require_jq

read_stdin
CURRENT_TOOL="$(jq_field '.tool_name // .name // "unknown"')"

# For Bash tool: get command
COMMAND="$(jq_field '.tool_input.command // .input.command // ""')"
# For Write/Edit tool: get file path
FILE_PATH="$(jq_field '.tool_input.path // .input.path // .tool_input.file_path // .input.file_path // ""')"

ENV_TIER="${CLAUDE_ENV:-production}"
case "$ENV_TIER" in
  prod|production|prd) ENV_TIER="production" ;;
  stag|staging|stg)   ENV_TIER="staging" ;;
  *)                  ENV_TIER="dev" ;;
esac

PRODUCTION_NAMESPACES_RAW="${PRODUCTION_NAMESPACES:-prod:production:prd}"
IFS=':' read -ra PROD_NS_LIST <<< "$PRODUCTION_NAMESPACES_RAW"

PRODUCTION_AWS_ACCOUNTS_RAW="${PRODUCTION_AWS_ACCOUNTS:-}"

is_prod_namespace() {
  local ns="$1"
  for pns in "${PROD_NS_LIST[@]}"; do
    [[ "$ns" == "$pns" ]] && return 0
  done
  return 1
}

# ---------------------------------------------------------------------------
# File write/edit checks (for Write, Edit, MultiEdit tools)
# ---------------------------------------------------------------------------
if [[ "$CURRENT_TOOL" =~ ^(Write|Edit|MultiEdit)$ ]] && [[ -n "$FILE_PATH" ]]; then
  # Block direct edits to terraform state files
  if echo "$FILE_PATH" | grep -qiE "\.tfstate(\.backup)?$"; then
    log_audit "block" "$CURRENT_TOOL" "blocked" "infra-guard: direct tfstate edit blocked: $FILE_PATH"
    block_with_message "INFRA BLOCKED: Direct editing of Terraform state files is forbidden.
File: $FILE_PATH

State files must only be modified by Terraform itself. Use 'terraform state mv' or 'terraform import' commands instead." "tfstate-direct-edit"
  fi

  # Warn on production Terraform configs
  if echo "$FILE_PATH" | grep -qiE "(prod|production|prd).*\.tf$"; then
    log_audit "warn" "$CURRENT_TOOL" "warned" "infra-guard: editing production terraform config: $FILE_PATH"
    log_stderr "WARNING: Editing production Terraform configuration: $FILE_PATH"
  fi

  allow "file check passed"
fi

# ---------------------------------------------------------------------------
# Bash command checks
# ---------------------------------------------------------------------------
[[ -z "$COMMAND" ]] && allow "no command"

# ===========================================================================
# TERRAFORM
# ===========================================================================
if echo "$COMMAND" | grep -qiE "^[[:space:]]*(terraform|tofu)[[:space:]]"; then
  log_stderr "infra-guard: Detected terraform command"

  # terraform destroy: ALWAYS block
  if echo "$COMMAND" | grep -qiE "(terraform|tofu)[[:space:]]+(destroy|force-unlock)"; then
    log_audit "block" "Bash" "blocked" "infra-guard: terraform destroy/force-unlock blocked"
    block_with_message "TERRAFORM BLOCKED: 'terraform destroy' and 'force-unlock' are always blocked.

Destruction of infrastructure requires:
1. Manual peer review
2. Backup verification
3. Explicit approval from infrastructure team
Run 'terraform plan -destroy' to preview what would be destroyed." "terraform-destroy"
  fi

  # terraform apply: require plan sentinel
  if echo "$COMMAND" | grep -qiE "(terraform|tofu)[[:space:]]+apply"; then
    TERRAFORM_PLAN_REQUIRED="${TERRAFORM_PLAN_REQUIRED:-true}"
    if [[ "$TERRAFORM_PLAN_REQUIRED" == "true" ]]; then
      PLAN_SENTINEL="${LOG_DIR:-$HOME/.claude/logs}/terraform-plan-approved.sentinel"
      if [[ ! -f "$PLAN_SENTINEL" ]]; then
        log_audit "block" "Bash" "blocked" "infra-guard: terraform apply without plan sentinel"
        block_with_message "TERRAFORM BLOCKED: 'terraform apply' requires a reviewed plan.

Steps:
1. Run 'terraform plan -out=tfplan'
2. Review the plan output carefully
3. The plan sentinel will be created automatically by the CI/CD integration
4. Then re-run 'terraform apply'

Or set TERRAFORM_PLAN_REQUIRED=false to skip this check (not recommended)." "terraform-no-plan"
      else
        log_audit "allow" "Bash" "allowed" "infra-guard: terraform apply with plan sentinel"
      fi
    fi
  fi

  # Terraform read-only operations: always allow
  if echo "$COMMAND" | grep -qiE "(terraform|tofu)[[:space:]]+(init|plan|validate|fmt|show|output|providers|version|workspace list|state list|state show)"; then
    log_audit "allow" "Bash" "allowed" "infra-guard: terraform read-only op"
    allow
  fi
fi

# ===========================================================================
# KUBERNETES
# ===========================================================================
if echo "$COMMAND" | grep -qiE "^[[:space:]]*kubectl[[:space:]]"; then
  log_stderr "infra-guard: Detected kubectl command"

  # Extract namespace from command
  K8S_NS=""
  if echo "$COMMAND" | grep -qiE "\-n[[:space:]]+[[:alnum:]_-]+"; then
    K8S_NS="$(echo "$COMMAND" | grep -oiE "\-n[[:space:]]+([[:alnum:]_-]+)" | awk '{print $2}' | head -1)"
  fi
  if echo "$COMMAND" | grep -qiE "--namespace[[:space:]]=[[:space:]]*[[:alnum:]_-]+"; then
    K8S_NS="$(echo "$COMMAND" | grep -oiE "--namespace[[:space:]]*=[[:space:]]*([[:alnum:]_-]+)" | sed 's/--namespace[[:space:]]*=[[:space:]]*//' | head -1)"
  fi
  if echo "$COMMAND" | grep -qiE "--namespace[[:space:]]+[[:alnum:]_-]+"; then
    K8S_NS="$(echo "$COMMAND" | grep -oiE "--namespace[[:space:]]+([[:alnum:]_-]+)" | awk '{print $2}' | head -1)"
  fi

  IS_PROD_NS=false
  [[ -n "$K8S_NS" ]] && is_prod_namespace "$K8S_NS" && IS_PROD_NS=true
  [[ "$ENV_TIER" == "production" ]] && IS_PROD_NS=true

  # kubectl delete: always block
  if echo "$COMMAND" | grep -qiE "kubectl[[:space:]]+delete[[:space:]]"; then
    log_audit "block" "Bash" "blocked" "infra-guard: kubectl delete blocked. ns=$K8S_NS"
    block_with_message "K8S BLOCKED: 'kubectl delete' is always blocked to prevent accidental service disruption.

Use the Kubernetes UI or coordinate with the platform team for resource deletion.
Namespace: ${K8S_NS:-default}" "k8s-delete"
  fi

  # kubectl exec on prod: block
  if echo "$COMMAND" | grep -qiE "kubectl[[:space:]]+exec[[:space:]]" && [[ "$IS_PROD_NS" == "true" ]]; then
    log_audit "block" "Bash" "blocked" "infra-guard: kubectl exec on prod ns=$K8S_NS"
    block_with_message "K8S BLOCKED: 'kubectl exec' on production namespace '$K8S_NS' is blocked.

Interactive exec on production pods poses security and stability risks.
For debugging, use structured logging or request a temporary debug pod via the platform team." "k8s-exec-prod"
  fi

  # kubectl drain/cordon/taint: always block
  if echo "$COMMAND" | grep -qiE "kubectl[[:space:]]+(drain|cordon|uncordon|taint)[[:space:]]"; then
    log_audit "block" "Bash" "blocked" "infra-guard: kubectl drain/cordon/taint blocked"
    block_with_message "K8S BLOCKED: Node management operations (drain/cordon/taint) are blocked.

These operations affect workload scheduling and must be performed by the platform team
following the change management process." "k8s-node-mgmt"
  fi

  # kubectl read-only operations: allow
  if echo "$COMMAND" | grep -qiE "kubectl[[:space:]]+(get|describe|logs|top|explain|version|cluster-info|api-resources|rollout status)"; then
    log_audit "allow" "Bash" "allowed" "infra-guard: kubectl read-only op"
    allow
  fi
fi

# ===========================================================================
# AWS CLI
# ===========================================================================
if echo "$COMMAND" | grep -qiE "^[[:space:]]*aws[[:space:]]"; then
  log_stderr "infra-guard: Detected aws cli command"

  # AWS destructive operations: always block
  if echo "$COMMAND" | grep -qiE "aws[[:space:]]+(ec2[[:space:]]+terminate|ec2[[:space:]]+delete|rds[[:space:]]+delete|s3[[:space:]]+rb|s3api[[:space:]]+delete-bucket|dynamodb[[:space:]]+delete-table|ecs[[:space:]]+delete|eks[[:space:]]+delete|lambda[[:space:]]+delete|cloudformation[[:space:]]+delete)"; then
    log_audit "block" "Bash" "blocked" "infra-guard: AWS destructive op blocked: $COMMAND"
    block_with_message "AWS BLOCKED: Destructive AWS operation detected.

Deleting AWS resources is irreversible and must be done manually with proper approval.
Use the AWS Console or coordinate with the infrastructure team." "aws-destructive"
  fi

  # AWS IAM mutations: always block
  if echo "$COMMAND" | grep -qiE "aws[[:space:]]+iam[[:space:]]+(create|delete|attach|detach|put|add|remove|update)[[:space:]]"; then
    log_audit "block" "Bash" "blocked" "infra-guard: AWS IAM mutation blocked: $COMMAND"
    block_with_message "AWS BLOCKED: IAM mutations are blocked.

Identity and access changes must go through the IAM governance process and require
security team approval. Use the AWS Console with appropriate IAM access." "aws-iam-mutation"
  fi

  # AWS assume-role: block (could elevate privileges)
  if echo "$COMMAND" | grep -qiE "aws[[:space:]]+sts[[:space:]]+assume-role"; then
    log_audit "block" "Bash" "blocked" "infra-guard: AWS assume-role blocked"
    block_with_message "AWS BLOCKED: 'aws sts assume-role' is blocked.

Role assumption can grant elevated privileges. Use pre-configured profiles in ~/.aws/config
or request temporary credentials through the approved credential vending mechanism." "aws-assume-role"
  fi

  # Check production account mutations (if accounts configured)
  if [[ -n "$PRODUCTION_AWS_ACCOUNTS_RAW" ]]; then
    CURRENT_ACCOUNT=""
    if command -v aws &>/dev/null; then
      CURRENT_ACCOUNT="$(aws sts get-caller-identity --query Account --output text 2>/dev/null || echo "")"
    fi
    IFS=':' read -ra PROD_ACCOUNTS <<< "$PRODUCTION_AWS_ACCOUNTS_RAW"
    for acct in "${PROD_ACCOUNTS[@]}"; do
      if [[ "$CURRENT_ACCOUNT" == "$acct" ]]; then
        # In production account - only allow read operations
        if ! echo "$COMMAND" | grep -qiE "aws[[:space:]]+[[:alnum:]-]+[[:space:]]+(list|describe|get|head|ls|show|check)[[:space:]]"; then
          log_audit "block" "Bash" "blocked" "infra-guard: AWS mutating op in production account $CURRENT_ACCOUNT"
          block_with_message "AWS BLOCKED: Mutating operation in production AWS account ($CURRENT_ACCOUNT).

Only read operations are permitted via Claude Code in production accounts.
Mutating changes must be made through the approved deployment pipeline." "aws-prod-account-mutation"
        fi
      fi
    done
  fi

  # AWS read-only: allow
  if echo "$COMMAND" | grep -qiE "aws[[:space:]]+[[:alnum:]-]+[[:space:]]+(list|describe|get|head|ls|show|check)[[:space:]]"; then
    log_audit "allow" "Bash" "allowed" "infra-guard: AWS read-only op"
    allow
  fi
fi

# ===========================================================================
# GCP (gcloud)
# ===========================================================================
if echo "$COMMAND" | grep -qiE "^[[:space:]]*gcloud[[:space:]]"; then
  log_stderr "infra-guard: Detected gcloud command"

  # GCP delete/destroy: always block
  if echo "$COMMAND" | grep -qiE "gcloud[[:space:]].*(delete|destroy)[[:space:]]"; then
    log_audit "block" "Bash" "blocked" "infra-guard: gcloud delete/destroy blocked"
    block_with_message "GCP BLOCKED: Delete/destroy operations are blocked.

Deleting GCP resources is irreversible. Use the GCP Console with appropriate approval." "gcp-delete"
  fi

  # GCP IAM mutations: block
  if echo "$COMMAND" | grep -qiE "gcloud[[:space:]]+.*iam[[:space:]].*(add-iam|remove-iam|set-iam|create|delete)"; then
    log_audit "block" "Bash" "blocked" "infra-guard: gcloud IAM mutation blocked"
    block_with_message "GCP BLOCKED: IAM mutations are blocked.

Identity and access changes require security team approval and must go through
the GCP IAM governance process." "gcp-iam-mutation"
  fi
fi

# ===========================================================================
# AZURE CLI
# ===========================================================================
if echo "$COMMAND" | grep -qiE "^[[:space:]]*az[[:space:]]"; then
  log_stderr "infra-guard: Detected azure cli command"

  # Azure delete/remove: always block
  if echo "$COMMAND" | grep -qiE "az[[:space:]]+[[:alnum:]-]+[[:space:]]+(delete|remove)[[:space:]]"; then
    log_audit "block" "Bash" "blocked" "infra-guard: Azure delete/remove blocked"
    block_with_message "AZURE BLOCKED: Delete/remove operations are blocked.

Deleting Azure resources is irreversible. Use the Azure Portal with appropriate approval." "azure-delete"
  fi

  # Azure RBAC/AD mutations: block
  if echo "$COMMAND" | grep -qiE "az[[:space:]]+(role|ad)[[:space:]].*(create|delete|assign|remove|add)"; then
    log_audit "block" "Bash" "blocked" "infra-guard: Azure RBAC/AD mutation blocked"
    block_with_message "AZURE BLOCKED: Role and Active Directory mutations are blocked.

Identity and access changes require security team approval." "azure-rbac-mutation"
  fi
fi

# ---------------------------------------------------------------------------
# All checks passed
# ---------------------------------------------------------------------------
log_audit "allow" "Bash" "allowed" "infra-guard: command passed all checks"
allow
