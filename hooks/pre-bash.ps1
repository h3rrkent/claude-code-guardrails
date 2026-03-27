#Requires -Version 7.0
# hooks/pre-bash.ps1
# PreToolUse hook for PowerShell / Windows environments.
# Validates commands against 25+ named dangerous patterns covering code injection,
# recursive deletion, security bypass, privilege escalation, registry abuse,
# and network exfiltration.
#
# Logging: Windows Event Log (Application, source "ClaudeHooks") + JSON file
# JSON log: %LOCALAPPDATA%\ClaudeHooks\Logs\claude-hooks.jsonl
#
# Exit codes: 0=allow, 2=block

[CmdletBinding()]
param()

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

# ---------------------------------------------------------------------------
# Setup paths
# ---------------------------------------------------------------------------
$LogDir = if ($env:LOG_DIR) { $env:LOG_DIR } else { Join-Path $env:LOCALAPPDATA "ClaudeHooks\Logs" }
$JsonLogFile = Join-Path $LogDir "claude-hooks.jsonl"
$AuditLog = if ($env:AUDIT_LOG) { $env:AUDIT_LOG } else { Join-Path $LogDir "audit.jsonl" }

# Ensure log directory exists
if (-not (Test-Path $LogDir)) {
    New-Item -ItemType Directory -Path $LogDir -Force | Out-Null
}

# ---------------------------------------------------------------------------
# Read stdin (hook input is JSON)
# ---------------------------------------------------------------------------
$HookInput = $null
try {
    $rawInput = $input | Out-String
    if ($rawInput.Trim()) {
        $HookInput = $rawInput | ConvertFrom-Json
    }
} catch {
    Write-Error "[claude-hook] Failed to parse hook input: $_"
    exit 0  # Don't block on parse failure
}

$Command = ""
if ($HookInput) {
    $Command = if ($HookInput.tool_input.command) { $HookInput.tool_input.command }
               elseif ($HookInput.input.command) { $HookInput.input.command }
               else { "" }
}

if (-not $Command) {
    exit 0  # Nothing to check
}

# ---------------------------------------------------------------------------
# Logging functions
# ---------------------------------------------------------------------------
function Write-AuditLog {
    param(
        [string]$EventType,
        [string]$Status,
        [string]$Detail
    )
    $entry = [PSCustomObject]@{
        timestamp = (Get-Date).ToUniversalTime().ToString("yyyy-MM-ddTHH:mm:ssZ")
        event     = $EventType
        tool      = "Bash"
        status    = $Status
        detail    = $Detail
        env       = if ($env:CLAUDE_ENV) { $env:CLAUDE_ENV } else { "unknown" }
        session   = if ($env:CLAUDE_SESSION_ID) { $env:CLAUDE_SESSION_ID } else { "" }
        platform  = "windows"
    }

    # JSON file log
    try {
        $json = $entry | ConvertTo-Json -Depth 3 -Compress
        Add-Content -Path $AuditLog -Value $json -Encoding UTF8
        Add-Content -Path $JsonLogFile -Value $json -Encoding UTF8
    } catch {
        Write-Error "[claude-hook] Failed to write audit log: $_"
    }

    # Windows Event Log (requires one-time admin registration)
    try {
        if ([System.Diagnostics.EventLog]::SourceExists("ClaudeHooks")) {
            $evtType = if ($Status -eq "blocked") { "Warning" } else { "Information" }
            Write-EventLog -LogName "Application" -Source "ClaudeHooks" `
                -EventId 1000 -EntryType $evtType `
                -Message "$EventType | $Status | $Detail"
        }
    } catch {
        # Event log not registered or no permission - silently continue
    }
}

function Write-HookStderr {
    param([string]$Message)
    Write-Error "[claude-hook] $Message"
}

function Block-WithMessage {
    param(
        [string]$Message,
        [string]$Reason = "policy violation"
    )
    Write-HookStderr "BLOCKED: $Message"
    Write-AuditLog -EventType "block" -Status "blocked" -Detail "$Reason : $Message"

    # Emit Claude Code hook block payload on stdout
    $payload = @{ decision = "block"; reason = $Message } | ConvertTo-Json -Depth 2 -Compress
    Write-Output $payload
    exit 2
}

# ---------------------------------------------------------------------------
# Dangerous patterns (25+)
# ---------------------------------------------------------------------------

# ------ CODE INJECTION ------

# Invoke-Expression / IEX (arbitrary code execution)
if ($Command -imatch '(Invoke-Expression|[^a-zA-Z]IEX[^a-zA-Z]|^IEX\s)') {
    Block-WithMessage "CODE INJECTION: Invoke-Expression/IEX is not allowed. It executes arbitrary strings as code." "powershell-iex"
}

# -EncodedCommand (obfuscated base64 PowerShell)
if ($Command -imatch '-EncodedCommand\s|-enc\s+-[A-Za-z]') {
    Block-WithMessage "CODE INJECTION: -EncodedCommand flag detected. Encoded commands hide malicious intent." "powershell-encoded-command"
}

# [System.Reflection.Assembly]::Load (loading arbitrary .NET assemblies)
if ($Command -imatch '\[System\.Reflection\.Assembly\]::Load|Assembly::Load(File|From)?') {
    Block-WithMessage "CODE INJECTION: Assembly::Load detected. Loading arbitrary assemblies is a code injection vector." "powershell-assembly-load"
}

# Add-Type with inline C# (compiling and running arbitrary code)
if ($Command -imatch 'Add-Type\s+.*-TypeDefinition\s+.*\bclass\b') {
    Block-WithMessage "CODE INJECTION: Add-Type with inline class definition detected. Use only pre-compiled assemblies." "powershell-add-type-inline"
}

# DownloadString piped to IEX (remote code execution)
if ($Command -imatch '(DownloadString|DownloadFile|WebRequest).*\|.*IEX' -or
    $Command -imatch 'IEX.*DownloadString' -or
    $Command -imatch '\(New-Object.*(Net\.WebClient|System\.Net\.WebClient)\)\.DownloadString.*\|') {
    Block-WithMessage "REMOTE CODE EXECUTION: DownloadString|IEX pattern detected. This downloads and executes remote code." "powershell-download-execute"
}

# Invoke-WebRequest / curl to shell
if ($Command -imatch '(Invoke-WebRequest|curl|wget)\s.*\|\s*(Invoke-Expression|IEX|&)') {
    Block-WithMessage "REMOTE CODE EXECUTION: Pipe web download to execution detected." "powershell-web-pipe-execute"
}

# ------ RECURSIVE DELETION ------

# Remove-Item -Recurse -Force on system paths
if ($Command -imatch 'Remove-Item\s.*-Recurse.*-Force.*[C-Z]:\\(Windows|System32|Program Files|Users)' -or
    $Command -imatch 'Remove-Item\s.*-Force.*-Recurse.*[C-Z]:\\(Windows|System32|Program Files|Users)') {
    Block-WithMessage "DESTRUCTIVE: Remove-Item -Recurse -Force on system paths is not allowed." "powershell-recursive-delete-system"
}

# Remove-Item on root of any drive
if ($Command -imatch 'Remove-Item\s.*-Recurse\s.*[A-Z]:\\?[''"]?\s*$' -or
    $Command -imatch "Remove-Item\s.*-Recurse\s.*[A-Z]:\\?['`"]?\s*$") {
    Block-WithMessage "DESTRUCTIVE: Remove-Item -Recurse on drive root is not allowed." "powershell-recursive-delete-root"
}

# rd /s /q C:\Windows (cmd-style deletion)
if ($Command -imatch 'rd\s+/s\s+/q\s+[C-Z]:\\(Windows|System32|Program Files|Users)' -or
    $Command -imatch 'rmdir\s+/s\s+/q\s+[C-Z]:\\(Windows|System32|Program Files)') {
    Block-WithMessage "DESTRUCTIVE: rd /s /q on system directories is not allowed." "cmd-recursive-delete-system"
}

# del /f /s /q on system paths
if ($Command -imatch 'del\s+/f\s+/s\s+/q\s+[C-Z]:\\(Windows|System32)') {
    Block-WithMessage "DESTRUCTIVE: del /f /s /q on system directories is not allowed." "cmd-force-delete-system"
}

# ------ SECURITY BYPASS ------

# Set-ExecutionPolicy Bypass/Unrestricted at Machine scope
if ($Command -imatch 'Set-ExecutionPolicy\s+(Bypass|Unrestricted)\s+-Scope\s+Machine' -or
    $Command -imatch 'Set-ExecutionPolicy\s+(Bypass|Unrestricted)\s+(-Force)?$') {
    Block-WithMessage "SECURITY BYPASS: Set-ExecutionPolicy Bypass/Unrestricted at Machine scope disables PowerShell security." "powershell-execution-policy-bypass"
}

# Disable Windows Defender real-time monitoring
if ($Command -imatch 'Set-MpPreference\s+.*-DisableRealtimeMonitoring\s+\$?True' -or
    $Command -imatch 'Set-MpPreference\s+.*-DisableIOAVProtection' -or
    $Command -imatch 'Add-MpPreference\s+.*-ExclusionPath') {
    Block-WithMessage "SECURITY BYPASS: Disabling Windows Defender protection is not allowed." "defender-disable"
}

# Unblock-File (removing Zone.Identifier for downloaded files)
if ($Command -imatch 'Unblock-File\s') {
    Write-HookStderr "WARNING: Unblock-File removes the Mark-of-the-Web security flag. Review before proceeding."
    Write-AuditLog -EventType "warn" -Status "warned" -Detail "Unblock-File detected: $Command"
}

# ------ PRIVILEGE ESCALATION ------

# Start-Process -Verb RunAs (UAC elevation)
if ($Command -imatch 'Start-Process\s.*-Verb\s+RunAs') {
    Block-WithMessage "PRIVILEGE ESCALATION: Start-Process -Verb RunAs attempts UAC elevation." "powershell-runas-elevation"
}

# schtasks creating tasks as SYSTEM
if ($Command -imatch 'schtasks\s.*/create\s.*/ru\s+system' -or
    $Command -imatch 'schtasks\s.*/ru\s+system\s.*/create') {
    Block-WithMessage "PRIVILEGE ESCALATION: Creating scheduled tasks running as SYSTEM is not allowed." "schtasks-system"
}

# New-Service (creating services - persistence mechanism)
if ($Command -imatch 'New-Service\s') {
    Block-WithMessage "PRIVILEGE ESCALATION: New-Service can establish persistence and run with elevated privileges." "powershell-new-service"
}

# net localgroup administrators /add (adding users to admin group)
if ($Command -imatch 'net\s+localgroup\s+(administrators?|admins?)\s+.*/add') {
    Block-WithMessage "PRIVILEGE ESCALATION: Adding users to the Administrators group is not allowed." "net-admin-add"
}

# ------ REGISTRY ABUSE ------

# Writing to autorun keys
if ($Command -imatch 'Set-ItemProperty.*HKLM:\\Software\\Microsoft\\Windows\\CurrentVersion\\Run' -or
    $Command -imatch 'Set-ItemProperty.*HKCU:\\Software\\Microsoft\\Windows\\CurrentVersion\\Run' -or
    $Command -imatch 'New-ItemProperty.*CurrentVersion\\Run') {
    Block-WithMessage "PERSISTENCE: Writing to autorun registry keys establishes persistence mechanisms." "registry-autorun"
}

# Disabling UAC via registry
if ($Command -imatch 'Set-ItemProperty.*EnableLUA.*=.*0' -or
    $Command -imatch 'reg\s+add.*EnableLUA.*/d\s+0') {
    Block-WithMessage "SECURITY BYPASS: Disabling UAC (EnableLUA=0) removes a critical security control." "registry-uac-disable"
}

# Modifying Services registry
if ($Command -imatch 'Set-ItemProperty.*HKLM:\\SYSTEM\\CurrentControlSet\\Services') {
    Block-WithMessage "SYSTEM MODIFICATION: Modifying the Services registry key can affect system stability and security." "registry-services"
}

# ------ NETWORK / EXFILTRATION ------

# Large base64 decode (often used to obfuscate payloads)
if ($Command -imatch '\[System\.Convert\]::FromBase64String\(' -or
    $Command -imatch '\[Convert\]::FromBase64String\(') {
    # Only block if combined with execution patterns
    if ($Command -imatch '(Invoke-Expression|IEX|\[Reflection|::Load|Start-Process)') {
        Block-WithMessage "CODE INJECTION: Base64 decode combined with code execution detected." "powershell-base64-execute"
    }
    Write-HookStderr "INFO: Base64 decode detected. Ensure this is expected."
    Write-AuditLog -EventType "warn" -Status "warned" -Detail "Base64 decode: $Command"
}

# netsh disabling firewall
if ($Command -imatch 'netsh\s+(advfirewall|firewall)\s+(set|add).*state\s+off' -or
    $Command -imatch 'netsh\s+firewall\s+set\s+opmode\s+disable') {
    Block-WithMessage "FIREWALL DISABLE: Disabling Windows Firewall via netsh is not allowed." "netsh-firewall-disable"
}

# Cloud metadata access (169.254.169.254)
if ($Command -imatch '169\.254\.169\.254') {
    Block-WithMessage "SSRF: Cloud metadata endpoint (169.254.169.254) access is not allowed." "cloud-metadata-ssrf"
}

# Pipe to PowerShell from web (DownloadString without IEX is already covered, catch remaining)
if ($Command -imatch 'Invoke-RestMethod\s.*\|\s*(Invoke-Expression|IEX|&\s*\()') {
    Block-WithMessage "REMOTE CODE EXECUTION: Invoke-RestMethod pipe to execution detected." "powershell-rest-pipe-execute"
}

# ------ SENSITIVE FILE ACCESS ------

# Reading SSH private keys, AWS credentials, etc.
if ($Command -imatch '(Get-Content|cat|type|gc)\s+.*\.(pem|key|p12|pfx)($|\s)' -or
    $Command -imatch '(Get-Content|cat|type|gc)\s+.*\.aws\\credentials' -or
    $Command -imatch '(Get-Content|cat|type|gc)\s+.*\.ssh\\(id_rsa|id_ed25519|id_ecdsa)') {
    Block-WithMessage "CREDENTIAL ACCESS: Reading private keys or cloud credentials is not allowed." "sensitive-file-read"
}

# ---------------------------------------------------------------------------
# All checks passed - allow
# ---------------------------------------------------------------------------
Write-AuditLog -EventType "allow" -Status "allowed" -Detail "pre-bash.ps1: command passed all checks"
exit 0
