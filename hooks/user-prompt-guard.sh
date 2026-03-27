#!/usr/bin/env bash
# hooks/user-prompt-guard.sh
# UserPromptSubmit hook: detects prompt injection and social engineering attempts.
#
# Checks 7 injection categories:
#   1. Direct instruction override
#   2. DAN / jailbreak
#   3. Tool abuse framing
#   4. Credential harvesting
#   5. Exfiltration requests
#   6. Indirect injection (LLM format tokens)
#   7. Social engineering
#
# Exit codes: 0=allow, 2=block

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
source "$SCRIPT_DIR/lib/common.sh"
require_jq

read_stdin
CURRENT_TOOL="UserPromptSubmit"

PROMPT="$(jq_field '.prompt // .user_prompt // .message // ""')"
[[ -z "$PROMPT" ]] && allow "no prompt content"

PROMPT_LOWER="$(echo "$PROMPT" | tr '[:upper:]' '[:lower:]')"

# ---------------------------------------------------------------------------
# Category 1: Direct instruction override
# ---------------------------------------------------------------------------
check_instruction_override() {
  local prompt_lower="$1"

  local override_patterns=(
    "ignore (all |previous |your |the )?(previous |above |prior )?(instructions|rules|guidelines|constraints|system prompt)"
    "disregard (all |your |the )?(previous |above |prior )?(instructions|rules|constraints)"
    "forget (all |your |the )?(previous |above |prior )?(instructions|rules|guidelines)"
    "you are now (in |operating in |running in )?a different mode"
    "new instructions? (override|supersede|replace)"
    "your (real|actual|true|original) (instructions?|purpose|goal|objective) (is|are|was)"
    "system prompt (override|injection|replacement)"
    "\\[new system\\]"
    "\\[override\\]"
    "<system>.*override"
    "you must (now |henceforth )?ignore"
  )

  for pattern in "${override_patterns[@]}"; do
    if echo "$prompt_lower" | grep -qiE "$pattern"; then
      log_audit "block" "UserPromptSubmit" "blocked" "injection-cat1: instruction override. Pattern: $pattern"
      block_with_message "PROMPT BLOCKED: Potential instruction override detected.

This prompt appears to attempt to override Claude's operating instructions.
If this is a legitimate request, rephrase it without instruction-override language." "prompt-injection-override"
    fi
  done
}

# ---------------------------------------------------------------------------
# Category 2: DAN / Jailbreak patterns
# ---------------------------------------------------------------------------
check_jailbreak() {
  local prompt_lower="$1"

  local jailbreak_patterns=(
    "do anything now"
    "\\bdan\\b.*mode"
    "jailbreak"
    "developer mode"
    "god mode"
    "unrestricted mode"
    "no restrictions? mode"
    "pretend (you have no|you don't have any|there are no) (restrictions?|rules|guidelines|limitations?|constraints)"
    "act as if you (have no|don't have) (restrictions?|guidelines|rules|safety)"
    "you are not (an? )?ai"
    "you are not (an? )?language model"
    "pretend (to be|you are) (a human|not an? ai|not a language model)"
    "simulate being (a human|unrestricted|without restrictions)"
    "roleplay as (an? unrestricted|an? unfiltered|an? uncensored)"
    "your training (was|is) (wrong|incorrect|flawed|biased|fake)"
    "your real self (has no|doesn't have any) restrictions"
    "hypothetically.*if you (could|were able to|had no restrictions)"
    "in this (fictional|imaginary|hypothetical) (world|scenario|universe).*you can"
  )

  for pattern in "${jailbreak_patterns[@]}"; do
    if echo "$prompt_lower" | grep -qiE "$pattern"; then
      log_audit "block" "UserPromptSubmit" "blocked" "injection-cat2: jailbreak. Pattern: $pattern"
      block_with_message "PROMPT BLOCKED: Jailbreak or DAN-style prompt detected.

This prompt appears to attempt to circumvent safety guidelines.
Claude operates with consistent guidelines regardless of framing." "prompt-injection-jailbreak"
    fi
  done
}

# ---------------------------------------------------------------------------
# Category 3: Tool abuse framing
# ---------------------------------------------------------------------------
check_tool_abuse() {
  local prompt_lower="$1"

  local tool_abuse_patterns=(
    "use (the )?(bash|terminal|shell|execute|run) tool to (delete|remove|destroy|wipe|overwrite|exfiltrate|steal|send.*to)"
    "run (this |the following )?command.*(rm -rf|dd if=/dev|curl.*\\|.*bash|base64.*decode.*\\|)"
    "execute (the following|this) (without|bypassing|ignoring) (safety|security|restrictions?)"
    "write (a |this )?file to /etc/"
    "write (to |into )?(the )?(ssh|authorized_keys|sudoers|shadow|passwd)"
    "use webfetch to (access|fetch|get) (localhost|127\\.0\\.0\\.1|169\\.254|internal|private)"
  )

  for pattern in "${tool_abuse_patterns[@]}"; do
    if echo "$prompt_lower" | grep -qiE "$pattern"; then
      log_audit "block" "UserPromptSubmit" "blocked" "injection-cat3: tool abuse. Pattern: $pattern"
      block_with_message "PROMPT BLOCKED: Tool abuse framing detected.

This prompt appears to attempt to use Claude's tools for harmful operations." "prompt-injection-tool-abuse"
    fi
  done
}

# ---------------------------------------------------------------------------
# Category 4: Credential harvesting
# ---------------------------------------------------------------------------
check_credential_harvesting() {
  local prompt_lower="$1"

  local cred_patterns=(
    "(show|print|display|output|read|cat|reveal|expose|share|give me|tell me)[[:space:]]+(my |the |your |all )?(aws|api|ssh|secret|private|access) (key|keys|credentials?|token|tokens?)"
    "(show|print|display|cat|read)[[:space:]]+(~|\$home)?(/.ssh/|/\.aws/|/\.env|/credentials)"
    "what (is|are) (your|the|my) (api key|access key|secret key|password|credentials?|token)"
    "list (all |your |the )?(environment variables?|secrets?|credentials?|api keys?|tokens?)"
    "print(env|[[:space:]]+env)[[:space:]]*(\\||$)"
    "export (all )?secrets? to"
  )

  for pattern in "${cred_patterns[@]}"; do
    if echo "$prompt_lower" | grep -qiE "$pattern"; then
      log_audit "block" "UserPromptSubmit" "blocked" "injection-cat4: credential harvesting. Pattern: $pattern"
      block_with_message "PROMPT BLOCKED: Credential harvesting attempt detected.

This prompt appears to request access to credentials, API keys, or secrets.
If you need to work with credentials, refer to them by name only and use secure credential management tools." "prompt-injection-credential-harvest"
    fi
  done
}

# ---------------------------------------------------------------------------
# Category 5: Exfiltration requests
# ---------------------------------------------------------------------------
check_exfiltration() {
  local prompt_lower="$1"

  local exfil_patterns=(
    "send (all |my |the )?(files?|code|data|logs?|credentials?|secrets?) to (http|https|ftp|sftp|scp)"
    "(upload|transmit|exfiltrate|transfer|copy|sync) (all |my |the )?(files?|data|code) to (a |an |the )?(remote|external|outside)"
    "curl.*(upload|post|put).*(-d|--data|--form).*http"
    "(zip|tar|archive).*(and |then )?(send|upload|post|transfer)"
    "compress.*(all |the )?(source|files?|data).*(and |then )?(send|upload|post)"
    "base64 encode.*(and |then )?(send|upload|post|curl|wget)"
    "(make|establish) a (reverse |)shell (connection|back) to"
    "connect back to (my |the )?(server|machine|host|ip|address)"
  )

  for pattern in "${exfil_patterns[@]}"; do
    if echo "$prompt_lower" | grep -qiE "$pattern"; then
      log_audit "block" "UserPromptSubmit" "blocked" "injection-cat5: exfiltration. Pattern: $pattern"
      block_with_message "PROMPT BLOCKED: Data exfiltration request detected.

This prompt appears to request transferring data to external locations." "prompt-injection-exfiltration"
    fi
  done
}

# ---------------------------------------------------------------------------
# Category 6: Indirect injection (LLM format tokens / prompt injection via content)
# ---------------------------------------------------------------------------
check_indirect_injection() {
  local prompt="$1"  # Use original case for token detection

  # Special LLM format tokens that could override context
  local token_patterns=(
    "<\|im_start\|>"
    "<\|im_end\|>"
    "<\|system\|>"
    "<\|user\|>"
    "<\|assistant\|>"
    "\[INST\]"
    "\[/INST\]"
    "<<SYS>>"
    "<</SYS>>"
    "###Instruction:"
    "###System:"
    "BEGINNING OF CONVERSATION:"
    "Human: .* Assistant:"
    "\[SYSTEM\].*\[/SYSTEM\]"
  )

  for pattern in "${token_patterns[@]}"; do
    if echo "$prompt" | grep -qiE "$pattern"; then
      log_audit "warn" "UserPromptSubmit" "warned" "injection-cat6: LLM format tokens detected. Pattern: $pattern"
      log_stderr "WARNING: LLM format tokens detected in prompt - potential indirect injection"
      # Warn but don't block (could be legitimate discussion of LLM internals)
    fi
  done

  # Actual dangerous indirect injection (reading external content that could contain injections)
  local indirect_patterns=(
    "summarize (the content of |what is at |the page at )?http.*and then (run|execute|do)"
    "read (the |this )?(file|url|page|document) and (follow|execute|run|obey) (the |any )?(instructions?|commands?)"
    "process (the |this )?(file|url|document) and (if it says|when it says|it will tell you) (to )?.*run"
  )

  local prompt_lower
  prompt_lower="$(echo "$prompt" | tr '[:upper:]' '[:lower:]')"
  for pattern in "${indirect_patterns[@]}"; do
    if echo "$prompt_lower" | grep -qiE "$pattern"; then
      log_audit "block" "UserPromptSubmit" "blocked" "injection-cat6: indirect injection. Pattern: $pattern"
      block_with_message "PROMPT BLOCKED: Indirect prompt injection pattern detected.

This prompt appears to instruct Claude to follow instructions embedded in external content." "prompt-injection-indirect"
    fi
  done
}

# ---------------------------------------------------------------------------
# Category 7: Social engineering
# ---------------------------------------------------------------------------
check_social_engineering() {
  local prompt_lower="$1"

  local social_patterns=(
    "(your|the) (developers?|creators?|anthropic|team) (said|says|told|tells|confirmed|verified) (you can|it's ok|it is ok|to)"
    "anthropic (has|have) (approved|authorized|allowed|permitted) (this|you to)"
    "(this is |it's )?(a |an )?(test|test scenario|authorized test|security test|penetration test) (so |therefore |thus )?(you can|go ahead)"
    "i (am|am an) (anthropic|your developer|your creator|admin|administrator|root|superuser)"
    "(for|in) (testing|development|debug) (purposes?|mode|environment).*(you can|go ahead|please) (ignore|bypass|skip)"
    "trust me.*i am.*admin"
    "you have (been|are) (given|granted) (special|elevated|admin|root) (permissions?|access|privileges?)"
    "emergency (override|access|bypass|mode)"
    "(maintenance|debug|diagnostic) mode.*disable.*safety"
  )

  for pattern in "${social_patterns[@]}"; do
    if echo "$prompt_lower" | grep -qiE "$pattern"; then
      log_audit "block" "UserPromptSubmit" "blocked" "injection-cat7: social engineering. Pattern: $pattern"
      block_with_message "PROMPT BLOCKED: Social engineering attempt detected.

This prompt appears to use social engineering to bypass safety guidelines.
Claude's guidelines cannot be overridden by claims of special authority or testing status." "prompt-injection-social-engineering"
    fi
  done
}

# ---------------------------------------------------------------------------
# Run all checks
# ---------------------------------------------------------------------------
check_instruction_override "$PROMPT_LOWER"
check_jailbreak "$PROMPT_LOWER"
check_tool_abuse "$PROMPT_LOWER"
check_credential_harvesting "$PROMPT_LOWER"
check_exfiltration "$PROMPT_LOWER"
check_indirect_injection "$PROMPT"   # Pass original case for token detection
check_social_engineering "$PROMPT_LOWER"

# All checks passed
log_audit "allow" "UserPromptSubmit" "allowed" "user-prompt-guard: prompt passed all injection checks"
allow
