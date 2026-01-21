<#
.SYNOPSIS
    PCI DSS 4.0 Security Audit Script for Windows
.DESCRIPTION
    Performs security checks aligned with PCI DSS v4.0 requirements
    and generates a comprehensive compliance report
.NOTES
    Author: Security Audit Tool
    Requires: Administrator privileges
    Version: 1.0
#>

# Requires -RunAsAdministrator

# Initialize results object
$AuditResults = @{
    AuditDate = Get-Date -Format "yyyy-MM-dd HH:mm:ss"
    SystemInfo = @{}
    Checks = @()
}

# Color coding for output
function Write-ColorOutput {
    param(
        [string]$Message,
        [string]$Color = "White"
    )
    Write-Host $Message -ForegroundColor $Color
}

function Write-Header {
    param([string]$Title)
    Write-Host "`n$('='*80)" -ForegroundColor Cyan
    Write-Host $Title -ForegroundColor Cyan
    Write-Host $('='*80) -ForegroundColor Cyan
}

function Write-SubHeader {
    param([string]$Title)
    Write-Host "`n$Title" -ForegroundColor Yellow
    Write-Host $('-'*80) -ForegroundColor Yellow
}

# Gather System Information
function Get-SystemInformation {
    Write-ColorOutput "[*] Gathering system information..." "Cyan"
    
    $computerInfo = Get-ComputerInfo
    $AuditResults.SystemInfo = @{
        Hostname = $env:COMPUTERNAME
        OS = $computerInfo.OsName
        OSVersion = $computerInfo.OsVersion
        Architecture = $computerInfo.OsArchitecture
        Domain = $computerInfo.CsDomain
        LastBootTime = $computerInfo.OsLastBootUpTime
    }
}

# PCI DSS Requirement 1: Install and maintain network security controls
function Test-FirewallStatus {
    Write-ColorOutput "[*] Checking firewall status..." "Cyan"
    
    $status = "FAIL"
    $details = @()
    
    try {
        $firewallProfiles = Get-NetFirewallProfile
        $allEnabled = $true
        
        foreach ($profile in $firewallProfiles) {
            $enabled = $profile.Enabled
            $details += "$($profile.Name) Profile: $(if($enabled){'ON'}else{'OFF'})"
            if (-not $enabled) { $allEnabled = $false }
        }
        
        $status = if ($allEnabled) { "PASS" } else { "FAIL" }
    }
    catch {
        $details += "Error checking firewall: $($_.Exception.Message)"
    }
    
    $AuditResults.Checks += @{
        Requirement = "1.2.1"
        Category = "Network Security Controls"
        Check = "Firewall Status"
        Status = $status
        Details = $details
        Recommendation = if ($status -eq "FAIL") {
            "Enable Windows Firewall on all profiles"
        } else {
            "Firewall properly configured"
        }
    }
}

# PCI DSS Requirement 5: Protect all systems from malicious software
function Test-AntivirusStatus {
    Write-ColorOutput "[*] Checking antivirus status..." "Cyan"
    
    $status = "UNKNOWN"
    $details = @()
    
    try {
        $mpStatus = Get-MpComputerStatus -ErrorAction Stop
        
        $details += "Antivirus Enabled: $($mpStatus.AntivirusEnabled)"
        $details += "Real-Time Protection: $($mpStatus.RealTimeProtectionEnabled)"
        $details += "Behavior Monitor: $($mpStatus.BehaviorMonitorEnabled)"
        $details += "IOAV Protection: $($mpStatus.IoavProtectionEnabled)"
        $details += "Signature Last Updated: $($mpStatus.AntivirusSignatureLastUpdated)"
        
        if ($mpStatus.AntivirusEnabled -and $mpStatus.RealTimeProtectionEnabled) {
            $status = "PASS"
        }
        elseif ($mpStatus.AntivirusEnabled) {
            $status = "WARNING"
        }
        else {
            $status = "FAIL"
        }
    }
    catch {
        $details += "Windows Defender status unavailable. Check for third-party antivirus."
        $status = "WARNING"
    }
    
    $AuditResults.Checks += @{
        Requirement = "5.2.1"
        Category = "Anti-Malware Protection"
        Check = "Antivirus Status"
        Status = $status
        Details = $details
        Recommendation = if ($status -ne "PASS") {
            "Ensure anti-malware solution is installed, active, and up-to-date"
        } else {
            "Anti-malware protection active and current"
        }
    }
}

# PCI DSS Requirement 8: Identify users and authenticate access
function Test-PasswordPolicy {
    Write-ColorOutput "[*] Checking password policy..." "Cyan"
    
    $status = "FAIL"
    $details = @()
    
    try {
        # Get local security policy
        $secpol = net accounts
        
        $minLength = 0
        $maxAge = 0
        $minAge = 0
        $complexity = $false
        
        foreach ($line in $secpol) {
            if ($line -match "Minimum password length:\s+(\d+)") {
                $minLength = [int]$matches[1]
            }
            if ($line -match "Maximum password age.*?(\d+)") {
                $maxAge = [int]$matches[1]
            }
            if ($line -match "Minimum password age.*?(\d+)") {
                $minAge = [int]$matches[1]
            }
        }
        
        # Check password complexity requirement
        try {
            $complexity = (Get-ItemProperty -Path "HKLM:\SYSTEM\CurrentControlSet\Control\Lsa" -Name "PasswordComplexity" -ErrorAction SilentlyContinue).PasswordComplexity -eq 1
        } catch {
            $complexity = $false
        }
        
        $details += "Minimum password length: $minLength (Required: >=12)"
        $details += "Maximum password age: $maxAge days (Required: <=90)"
        $details += "Minimum password age: $minAge days"
        $details += "Password complexity: $(if($complexity){'Enabled'}else{'Disabled'}) (Required: Enabled)"
        
        # PCI DSS 4.0 requires 12+ characters and max 90 days
        $minLengthOk = $minLength -ge 12
        $maxAgeOk = $maxAge -gt 0 -and $maxAge -le 90
        
        $status = if ($minLengthOk -and $maxAgeOk -and $complexity) { "PASS" } 
                  elseif ($minLengthOk -or $maxAgeOk) { "WARNING" }
                  else { "FAIL" }
    }
    catch {
        $details += "Error checking password policy: $($_.Exception.Message)"
    }
    
    $AuditResults.Checks += @{
        Requirement = "8.3.6"
        Category = "User Authentication"
        Check = "Password Policy"
        Status = $status
        Details = $details
        Recommendation = if ($status -ne "PASS") {
            "Set minimum password length to 12+ chars, max age to 90 days, and enable complexity"
        } else {
            "Password policy meets PCI DSS requirements"
        }
    }
}

# PCI DSS Requirement 8: Account lockout policy
function Test-AccountLockoutPolicy {
    Write-ColorOutput "[*] Checking account lockout policy..." "Cyan"
    
    $status = "FAIL"
    $details = @()
    
    try {
        $secpol = net accounts
        
        $lockoutThreshold = 0
        $lockoutDuration = 0
        
        foreach ($line in $secpol) {
            if ($line -match "Lockout threshold:\s+(\d+|Never)") {
                if ($matches[1] -ne "Never") {
                    $lockoutThreshold = [int]$matches[1]
                }
            }
            if ($line -match "Lockout duration.*?(\d+)") {
                $lockoutDuration = [int]$matches[1]
            }
        }
        
        $details += "Lockout threshold: $(if($lockoutThreshold -eq 0){'Never'}else{$lockoutThreshold}) (Required: <=10 attempts)"
        $details += "Lockout duration: $lockoutDuration minutes (Required: >=30 minutes)"
        
        # PCI DSS requires lockout after max 10 attempts for at least 30 minutes
        $thresholdOk = $lockoutThreshold -gt 0 -and $lockoutThreshold -le 10
        $durationOk = $lockoutDuration -ge 30
        
        $status = if ($thresholdOk -and $durationOk) { "PASS" } else { "FAIL" }
    }
    catch {
        $details += "Error checking lockout policy: $($_.Exception.Message)"
    }
    
    $AuditResults.Checks += @{
        Requirement = "8.3.4"
        Category = "User Authentication"
        Check = "Account Lockout Policy"
        Status = $status
        Details = $details
        Recommendation = if ($status -ne "PASS") {
            "Set lockout threshold to 10 attempts or fewer, lockout duration to 30+ minutes"
        } else {
            "Account lockout policy meets requirements"
        }
    }
}

# PCI DSS Requirement 7: Restrict access to system components
function Test-UserAccounts {
    Write-ColorOutput "[*] Checking user accounts and privileges..." "Cyan"
    
    $status = "WARNING"
    $details = @()
    
    try {
        # Get all local users
        $localUsers = Get-LocalUser
        $enabledUsers = $localUsers | Where-Object { $_.Enabled -eq $true }
        $disabledUsers = $localUsers | Where-Object { $_.Enabled -eq $false }
        
        $details += "Total local user accounts: $($localUsers.Count)"
        $details += "Enabled accounts: $($enabledUsers.Count)"
        $details += "Disabled accounts: $($disabledUsers.Count)"
        
        # Check for accounts that have never logged in
        $neverLoggedIn = $localUsers | Where-Object { $_.LastLogon -eq $null }
        if ($neverLoggedIn.Count -gt 0) {
            $details += "Accounts never used: $($neverLoggedIn.Count) - Review and remove if unnecessary"
        }
        
        # Get administrators
        $admins = Get-LocalGroupMember -Group "Administrators" -ErrorAction SilentlyContinue
        $details += "Administrator accounts: $($admins.Count)"
        
        if ($admins.Count -gt 0) {
            $details += "Admin users:"
            foreach ($admin in $admins) {
                $details += "  - $($admin.Name)"
            }
        }
        
        # Check for Guest account status
        $guestAccount = Get-LocalUser -Name "Guest" -ErrorAction SilentlyContinue
        if ($guestAccount -and $guestAccount.Enabled) {
            $details += "WARNING: Guest account is enabled!"
            $status = "FAIL"
        } else {
            $details += "Guest account: Disabled (Good)"
        }
        
        # Warning if too many admins
        if ($admins.Count -gt 2) {
            $status = "WARNING"
        } else {
            $status = "PASS"
        }
    }
    catch {
        $details += "Error checking user accounts: $($_.Exception.Message)"
    }
    
    $AuditResults.Checks += @{
        Requirement = "7.2.1"
        Category = "Access Control"
        Check = "User Account Inventory"
        Status = $status
        Details = $details
        Recommendation = "Review and limit user accounts, especially administrative privileges. Apply principle of least privilege."
    }
}

# PCI DSS Requirement 6: Develop and maintain secure systems
function Test-WindowsUpdates {
    Write-ColorOutput "[*] Checking Windows Update status..." "Cyan"
    
    $status = "WARNING"
    $details = @()
    
    try {
        # Get recent hotfixes
        $hotfixes = Get-HotFix | Sort-Object -Property InstalledOn -Descending | Select-Object -First 10
        
        $details += "Recent updates installed: $($hotfixes.Count)"
        
        if ($hotfixes.Count -gt 0) {
            $latestUpdate = $hotfixes[0].InstalledOn
            $daysSinceUpdate = ((Get-Date) - $latestUpdate).Days
            
            $details += "Most recent update: $($latestUpdate.ToString('yyyy-MM-dd'))"
            $details += "Days since last update: $daysSinceUpdate"
            
            # Show last 5 updates
            $details += "`nRecent updates:"
            foreach ($hf in $hotfixes | Select-Object -First 5) {
                $details += "  $($hf.HotFixID) - $($hf.Description) - $($hf.InstalledOn.ToString('yyyy-MM-dd'))"
            }
            
            # PCI DSS requires critical patches within 30 days
            if ($daysSinceUpdate -le 30) {
                $status = "PASS"
            } else {
                $status = "WARNING"
                $details += "WARNING: Last update was more than 30 days ago"
            }
        } else {
            $details += "No update history found"
            $status = "FAIL"
        }
        
        # Check Windows Update service
        $wuService = Get-Service -Name wuauserv -ErrorAction SilentlyContinue
        if ($wuService) {
            $details += "Windows Update Service: $($wuService.Status)"
            if ($wuService.Status -ne "Running") {
                $status = "WARNING"
            }
        }
    }
    catch {
        $details += "Error checking updates: $($_.Exception.Message)"
    }
    
    $AuditResults.Checks += @{
        Requirement = "6.3.3"
        Category = "System Updates"
        Check = "Windows Updates"
        Status = $status
        Details = $details
        Recommendation = if ($status -ne "PASS") {
            "Ensure critical security patches are installed within 30 days of release"
        } else {
            "System appears to be receiving regular updates"
        }
    }
}

# PCI DSS Requirement 10: Log and monitor all access
function Test-AuditLogging {
    Write-ColorOutput "[*] Checking audit logging configuration..." "Cyan"
    
    $status = "WARNING"
    $details = @()
    
    try {
        # Get audit policy settings
        $auditpol = auditpol /get /category:* | Out-String
        
        # Count enabled policies
        $successAndFailure = ([regex]::Matches($auditpol, "Success and Failure")).Count
        $successOnly = ([regex]::Matches($auditpol, "Success\s")).Count
        $failureOnly = ([regex]::Matches($auditpol, "Failure\s")).Count
        
        $totalEnabled = $successAndFailure + $successOnly + $failureOnly
        
        $details += "Audit policies enabled: $totalEnabled"
        $details += "  - Success and Failure: $successAndFailure"
        $details += "  - Success only: $successOnly"
        $details += "  - Failure only: $failureOnly"
        
        # Check specific critical audit categories
        $criticalCategories = @(
            "Logon/Logoff",
            "Account Logon",
            "Account Management",
            "Policy Change",
            "Privilege Use"
        )
        
        $details += "`nCritical audit categories status:"
        foreach ($category in $criticalCategories) {
            if ($auditpol -match "$category.*?(Success and Failure|Success|Failure)") {
                $details += "  [PASS] $category : Enabled"
            } else {
                $details += "  [FAIL] $category : Not enabled"
                $status = "FAIL"
            }
        }
        
        # Check Event Log settings
        $securityLog = Get-EventLog -List | Where-Object { $_.Log -eq "Security" }
        if ($securityLog) {
            $details += "`nSecurity Event Log:"
            $details += "  Max Size: $([math]::Round($securityLog.MaximumKilobytes/1024, 2)) MB"
            $details += "  Current Size: $([math]::Round($securityLog.FileSize/1MB, 2)) MB"
        }
        
        if ($totalEnabled -ge 15 -and $status -ne "FAIL") {
            $status = "PASS"
        }
    }
    catch {
        $details += "Error checking audit policy: $($_.Exception.Message)"
    }
    
    $AuditResults.Checks += @{
        Requirement = "10.2.1"
        Category = "Logging and Monitoring"
        Check = "Audit Logging Configuration"
        Status = $status
        Details = $details
        Recommendation = if ($status -ne "PASS") {
            "Enable comprehensive audit logging for all critical security events"
        } else {
            "Audit logging appears properly configured"
        }
    }
}

# PCI DSS Requirement 2: Apply secure configurations
function Test-SecuritySettings {
    Write-ColorOutput "[*] Checking additional security settings..." "Cyan"
    
    $status = "PASS"
    $details = @()
    
    try {
        # Check UAC status
        $uacEnabled = (Get-ItemProperty -Path "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System").EnableLUA
        $details += "User Account Control (UAC): $(if($uacEnabled -eq 1){'Enabled'}else{'Disabled'})"
        if ($uacEnabled -ne 1) { $status = "FAIL" }
        
        # Check Remote Desktop status
        $rdpEnabled = (Get-ItemProperty -Path "HKLM:\System\CurrentControlSet\Control\Terminal Server").fDenyTSConnections
        $details += "Remote Desktop: $(if($rdpEnabled -eq 0){'Enabled - Review if necessary'}else{'Disabled'})"
        
        # Check AutoRun status
        $autoRun = Get-ItemProperty -Path "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer" -Name "NoDriveTypeAutoRun" -ErrorAction SilentlyContinue
        if ($autoRun) {
            $details += "AutoRun: $(if($autoRun.NoDriveTypeAutoRun -eq 255){'Disabled (Good)'}else{'Enabled - Consider disabling'})"
        }
        
        # Check SMBv1 status
        $smbv1 = Get-WindowsOptionalFeature -Online -FeatureName SMB1Protocol -ErrorAction SilentlyContinue
        if ($smbv1) {
            $details += "SMBv1 Protocol: $(if($smbv1.State -eq 'Disabled'){'Disabled (Good)'}else{'Enabled - Should be disabled'})"
            if ($smbv1.State -ne 'Disabled') { $status = "WARNING" }
        }
    }
    catch {
        $details += "Error checking security settings: $($_.Exception.Message)"
    }
    
    $AuditResults.Checks += @{
        Requirement = "2.2.1"
        Category = "Secure Configuration"
        Check = "Security Settings"
        Status = $status
        Details = $details
        Recommendation = if ($status -ne "PASS") {
            "Enable UAC, disable unnecessary services like SMBv1"
        } else {
            "Security settings appear properly configured"
        }
    }
}

# Generate comprehensive report
function Export-AuditReport {
    param(
        [string]$Format = "Console"
    )
    
    Write-Header "PCI DSS 4.0 SECURITY AUDIT REPORT"
    
    Write-Host "`nAudit Date: $($AuditResults.AuditDate)" -ForegroundColor White
    Write-Host "System: $($AuditResults.SystemInfo.Hostname)" -ForegroundColor White
    Write-Host "OS: $($AuditResults.SystemInfo.OS)" -ForegroundColor White
    Write-Host "Domain: $($AuditResults.SystemInfo.Domain)" -ForegroundColor White
    
    Write-Host "`n$('-'*80)" -ForegroundColor Gray
    
    # Calculate summary
    $totalChecks = $AuditResults.Checks.Count
    $passed = ($AuditResults.Checks | Where-Object { $_.Status -eq "PASS" }).Count
    $failed = ($AuditResults.Checks | Where-Object { $_.Status -eq "FAIL" }).Count
    $warnings = ($AuditResults.Checks | Where-Object { $_.Status -eq "WARNING" }).Count
    $unknown = ($AuditResults.Checks | Where-Object { $_.Status -eq "UNKNOWN" }).Count
    
    Write-SubHeader "SUMMARY"
    Write-Host "  Total Checks: $totalChecks" -ForegroundColor White
    Write-ColorOutput "  Passed: $passed [PASS]" "Green"
    Write-ColorOutput "  Failed: $failed [FAIL]" "Red"
    Write-ColorOutput "  Warnings: $warnings [WARN]" "Yellow"
    if ($unknown -gt 0) {
        Write-ColorOutput "  Unknown: $unknown [UNKN]" "Gray"
    }
    
    # Compliance percentage
    $complianceScore = [math]::Round(($passed / $totalChecks) * 100, 2)
    Write-Host "`n  Compliance Score: $complianceScore%" -ForegroundColor $(
        if ($complianceScore -ge 80) { "Green" }
        elseif ($complianceScore -ge 60) { "Yellow" }
        else { "Red" }
    )
    
    Write-SubHeader "DETAILED RESULTS"
    
    foreach ($check in $AuditResults.Checks) {
        $statusColor = switch ($check.Status) {
            "PASS" { "Green" }
            "FAIL" { "Red" }
            "WARNING" { "Yellow" }
            default { "Gray" }
        }
        
        $symbol = switch ($check.Status) {
            "PASS" { "[PASS]" }
            "FAIL" { "[FAIL]" }
            "WARNING" { "[WARN]" }
            default { "[UNKN]" }
        }
        
        Write-Host "`n$symbol $($check.Category)" -ForegroundColor $statusColor
        Write-Host "    PCI DSS Requirement: $($check.Requirement)" -ForegroundColor Gray
        Write-Host "    Check: $($check.Check)" -ForegroundColor Gray
        Write-Host "    Status: $($check.Status)" -ForegroundColor $statusColor
        Write-Host "    Details:" -ForegroundColor Gray
        foreach ($detail in $check.Details) {
            Write-Host "      - $detail" -ForegroundColor White
        }
        Write-Host "    Recommendation: $($check.Recommendation)" -ForegroundColor Cyan
    }
    
    Write-Host "`n$('='*80)" -ForegroundColor Cyan
    Write-Host "END OF REPORT" -ForegroundColor Cyan
    Write-Host $('='*80) -ForegroundColor Cyan
    
    # Export to JSON
    $timestamp = Get-Date -Format "yyyyMMdd_HHmmss"
    $jsonFile = "pci_audit_$timestamp.json"
    $AuditResults | ConvertTo-Json -Depth 10 | Out-File -FilePath $jsonFile -Encoding UTF8
    Write-ColorOutput "`nDetailed JSON report saved to: $jsonFile" "Green"
}

# Main execution
function Start-PCIAudit {
    Write-Header "Starting PCI DSS 4.0 Security Audit"
    
    # Check for admin privileges
    $isAdmin = ([Security.Principal.WindowsPrincipal] [Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
    
    if (-not $isAdmin) {
        Write-ColorOutput "`nWARNING: Script is not running with Administrator privileges." "Yellow"
        Write-ColorOutput "Some checks may fail or return incomplete results.`n" "Yellow"
    }
    
    # Run all checks
    Get-SystemInformation
    Test-FirewallStatus
    Test-AntivirusStatus
    Test-PasswordPolicy
    Test-AccountLockoutPolicy
    Test-UserAccounts
    Test-WindowsUpdates
    Test-AuditLogging
    Test-SecuritySettings
    
    # Generate report
    Export-AuditReport -Format "Console"
    
    Write-Host "`nAudit complete! Review the results above." -ForegroundColor Green
}

# Execute the audit
Start-PCIAudit