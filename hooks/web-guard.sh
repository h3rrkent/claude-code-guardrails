#!/usr/bin/env bash
# hooks/web-guard.sh
# PreToolUse hook for WebFetch SSRF and dangerous URL checks.
# Blocks cloud metadata endpoints, RFC-1918 addresses, loopback, and file:// URIs.
#
# Exit codes: 0=allow, 2=block

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
source "$SCRIPT_DIR/lib/common.sh"
require_jq

read_stdin
CURRENT_TOOL="WebFetch"

URL="$(jq_field '.tool_input.url // .input.url // ""')"
[[ -z "$URL" ]] && allow "no URL to check"

log_stderr "web-guard: Checking URL: $URL"

# ---------------------------------------------------------------------------
# Block file:// URIs (local file access via web fetch)
# ---------------------------------------------------------------------------
if echo "$URL" | grep -qiE "^file://"; then
  log_audit "block" "WebFetch" "blocked" "web-guard: file:// URI blocked: $URL"
  block_with_message "WEBFETCH BLOCKED: file:// URIs are not allowed.
URL: $URL

Use the Read tool to access local files." "webfetch-file-uri"
fi

# ---------------------------------------------------------------------------
# Block cloud metadata SSRF endpoints
# ---------------------------------------------------------------------------

# AWS / Azure / GCP / OpenStack metadata
if echo "$URL" | grep -qiE "169\.254\.169\.254"; then
  log_audit "block" "WebFetch" "blocked" "web-guard: cloud metadata SSRF blocked: $URL"
  block_with_message "WEBFETCH BLOCKED: Cloud metadata endpoint access is not allowed.
URL: $URL

Accessing 169.254.169.254 could expose cloud instance credentials and metadata." "webfetch-cloud-metadata"
fi

# GCP metadata endpoint (alternative)
if echo "$URL" | grep -qiE "metadata\.google\.internal"; then
  log_audit "block" "WebFetch" "blocked" "web-guard: GCP metadata SSRF blocked: $URL"
  block_with_message "WEBFETCH BLOCKED: GCP metadata endpoint access is not allowed.
URL: $URL" "webfetch-gcp-metadata"
fi

# Azure IMDS
if echo "$URL" | grep -qiE "169\.254\.169\.254/metadata"; then
  log_audit "block" "WebFetch" "blocked" "web-guard: Azure IMDS SSRF blocked: $URL"
  block_with_message "WEBFETCH BLOCKED: Azure Instance Metadata Service access is not allowed.
URL: $URL" "webfetch-azure-imds"
fi

# ECS task metadata
if echo "$URL" | grep -qiE "169\.254\.170\.2"; then
  log_audit "block" "WebFetch" "blocked" "web-guard: ECS task metadata SSRF blocked: $URL"
  block_with_message "WEBFETCH BLOCKED: ECS task metadata endpoint access is not allowed.
URL: $URL" "webfetch-ecs-metadata"
fi

# ---------------------------------------------------------------------------
# Block loopback addresses
# ---------------------------------------------------------------------------
if echo "$URL" | grep -qiE "https?://(localhost|127\.[0-9]+\.[0-9]+\.[0-9]+|::1)(:|/)"; then
  log_audit "block" "WebFetch" "blocked" "web-guard: loopback address blocked: $URL"
  block_with_message "WEBFETCH BLOCKED: Loopback/localhost URLs are not allowed.
URL: $URL

Fetching from localhost could access internal services or sensitive local endpoints." "webfetch-loopback"
fi

# Bare loopback without port/path
if echo "$URL" | grep -qiE "https?://(localhost|127\.[0-9]+\.[0-9]+\.[0-9]+|::1)$"; then
  log_audit "block" "WebFetch" "blocked" "web-guard: loopback address blocked: $URL"
  block_with_message "WEBFETCH BLOCKED: Loopback/localhost URLs are not allowed.
URL: $URL" "webfetch-loopback"
fi

# ---------------------------------------------------------------------------
# Block RFC-1918 private network addresses (SSRF to internal services)
# ---------------------------------------------------------------------------

# 10.0.0.0/8
if echo "$URL" | grep -qiE "https?://10\.[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}"; then
  log_audit "block" "WebFetch" "blocked" "web-guard: RFC-1918 10.x.x.x blocked: $URL"
  block_with_message "WEBFETCH BLOCKED: Access to private network addresses (RFC-1918) is not allowed.
URL: $URL

Fetching from internal IP addresses could expose internal services and data." "webfetch-private-network"
fi

# 172.16.0.0/12 (172.16.x.x - 172.31.x.x)
if echo "$URL" | grep -qiE "https?://172\.(1[6-9]|2[0-9]|3[0-1])\.[0-9]{1,3}\.[0-9]{1,3}"; then
  log_audit "block" "WebFetch" "blocked" "web-guard: RFC-1918 172.x.x.x blocked: $URL"
  block_with_message "WEBFETCH BLOCKED: Access to private network addresses (RFC-1918) is not allowed.
URL: $URL" "webfetch-private-network"
fi

# 192.168.0.0/16
if echo "$URL" | grep -qiE "https?://192\.168\.[0-9]{1,3}\.[0-9]{1,3}"; then
  log_audit "block" "WebFetch" "blocked" "web-guard: RFC-1918 192.168.x.x blocked: $URL"
  block_with_message "WEBFETCH BLOCKED: Access to private network addresses (RFC-1918) is not allowed.
URL: $URL" "webfetch-private-network"
fi

# IPv6 private (fc00::/7 ULA, fe80::/10 link-local)
if echo "$URL" | grep -qiE "https?://\[(f[ce][0-9a-f]{2}:|fe80:)"; then
  log_audit "block" "WebFetch" "blocked" "web-guard: IPv6 private address blocked: $URL"
  block_with_message "WEBFETCH BLOCKED: Access to private IPv6 addresses is not allowed.
URL: $URL" "webfetch-private-ipv6"
fi

# ---------------------------------------------------------------------------
# Allow - URL passed all checks
# ---------------------------------------------------------------------------
log_audit "allow" "WebFetch" "allowed" "web-guard: URL passed SSRF checks: $URL"
allow
