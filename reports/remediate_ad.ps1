# ===========================================================================
# AD SECURITY AUDIT ENGINE - AUTO-REMEDIATION SCRIPT
# Generated: 2026-02-26 16:15:02
# Target Domain: corp.local
#
# WARNING: This script makes DIRECT aggressive changes to Active Directory.
# Review all commands carefully before execution. Requires RSAT-AD-PowerShell.
# ===========================================================================

Import-Module ActiveDirectory

### Category: Privileged Access
# Finding: Stale Privileged Accounts Still Active on adm_legacy
Disable-ADAccount -Identity 'adm_legacy'
# Finding: Stale Privileged Accounts Still Active on t.jones
Disable-ADAccount -Identity 't.jones'

### Category: Group Policy
# Finding: Dangerous GPO Permission: Legacy App Compatibility on Legacy App Compatibility
# Manual remediation required for GPO ACL. Check GPO: 'Legacy App Compatibility' and remove excessive write permissions.
# Finding: Dangerous GPO Permission: Old Software Deploy on Old Software Deploy
# Manual remediation required for GPO ACL. Check GPO: 'Old Software Deploy' and remove excessive write permissions.
# Finding: Dangerous GPO Permission: Temp Debug GPO on Temp Debug GPO
# Manual remediation required for GPO ACL. Check GPO: 'Temp Debug GPO' and remove excessive write permissions.

### Category: Account Hygiene
# Finding: Stale Privileged Accounts – Immediate Risk on adm_legacy
Disable-ADAccount -Identity 'adm_legacy'
# Finding: Stale Privileged Accounts – Immediate Risk on t.jones
Disable-ADAccount -Identity 't.jones'

### Category: Kerberos Delegation
# Finding: Unconstrained Delegation Enabled on svc_print
Set-ADUser -Identity 'svc_print' -TrustedForDelegation $false

### Category: Active Directory ACLs
# Finding: DCSync ACL Vulnerability on S-1-5-21-123456789-123456789-123456789-5001
# Manual remediation required for Domain ACL on 'S-1-5-21-123456789-123456789-123456789-5001'. Remove DS-Replication-Get-Changes rights.

### Category: AD CS Certificates
# Finding: ADCS Misconfiguration (ESC1) on MachineAutoEnrollment_Vulnerable
# Manual remediation required on CA: 'MachineAutoEnrollment_Vulnerable'. Disable ESC1/8 templates.

Write-Host 'Remediation completed.' -ForegroundColor Green