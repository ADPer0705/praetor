"""IAM-specific audit routines for comprehensive identity security."""

from datetime import datetime, timezone
import json


def _calculate_age_days(create_date, reference=None):
    """Return the age in days between reference and create_date, if possible."""
    if not create_date:
        return None
    if reference is None:
        reference = datetime.now(timezone.utc)
    if isinstance(create_date, datetime):
        delta = reference - create_date.astimezone(timezone.utc)
        return delta.days
    try:
        parsed = datetime.fromisoformat(str(create_date))
        delta = reference - parsed.astimezone(timezone.utc)
        return delta.days
    except Exception:
        return None


# ============================================================================
# USER AUDITS
# ============================================================================

def collect_user_posture(inventory, users, max_access_key_age_days=90):
    """Analyze IAM users for MFA coverage and stale keys."""
    findings = []
    posture = []
    now = datetime.now(timezone.utc)

    for user in users:
        username = user.get('UserName')
        if not username:
            continue

        mfa_devices = inventory.get_user_mfa(username)
        access_keys = inventory.get_user_access_keys(username)

        has_mfa = bool(mfa_devices)
        if not has_mfa:
            findings.append({
                "resource_id": username,
                "resource_type": "iam_user",
                "issue": "User has no MFA devices configured.",
                "severity": "HIGH"
            })

        key_summaries = []
        for key in access_keys:
            create_date = key.get('CreateDate')
            age_days = _calculate_age_days(create_date, now)
            key_id = key.get('AccessKeyId')
            status = key.get('Status')
            key_summaries.append({
                "key_id": key_id,
                "status": status,
                "created": create_date,
                "age_days": age_days
            })

            if age_days is not None and status == 'Active' and age_days > max_access_key_age_days:
                findings.append({
                    "resource_id": username,
                    "resource_type": "iam_user",
                    "issue": f"Access key {key_id} is {age_days} days old (>{max_access_key_age_days}).",
                    "severity": "MEDIUM"
                })

        posture.append({
            "username": username,
            "arn": user.get('Arn'),
            "created": user.get('CreateDate'),
            "mfa_enabled": has_mfa,
            "mfa_devices": [device.get('SerialNumber') for device in mfa_devices],
            "access_keys": key_summaries
        })

    return findings, posture


def audit_user_inline_policies(inventory, users):
    """
    Audit IAM users for inline policies (should use managed policies).
    
    Args:
        inventory: AWSInventory instance
        users: List of IAM users
        
    Returns:
        list: Finding dictionaries
    """
    findings = []
    
    for user in users:
        username = user.get('UserName')
        if not username:
            continue
        
        inline_policies = inventory.get_user_policies(username)
        
        if inline_policies:
            findings.append({
                "resource_id": username,
                "resource_type": "iam_user",
                "issue": f"User has {len(inline_policies)} inline policies. Use managed policies instead.",
                "severity": "LOW",
                "metadata": {
                    "inline_policies": inline_policies
                }
            })
    
    return findings


def audit_user_direct_policies(inventory, users):
    """
    Audit IAM users for directly attached policies (should use groups).
    
    Args:
        inventory: AWSInventory instance
        users: List of IAM users
        
    Returns:
        list: Finding dictionaries
    """
    findings = []
    
    for user in users:
        username = user.get('UserName')
        if not username:
            continue
        
        attached_policies = inventory.get_attached_user_policies(username)
        groups = inventory.get_user_groups(username)
        
        if attached_policies and not groups:
            findings.append({
                "resource_id": username,
                "resource_type": "iam_user",
                "issue": f"User has {len(attached_policies)} directly attached policies but no group membership. Use groups.",
                "severity": "LOW",
                "metadata": {
                    "attached_policies": [p.get('PolicyName') for p in attached_policies]
                }
            })
    
    return findings


def audit_multiple_access_keys(inventory, users):
    """
    Audit users with multiple active access keys.
    
    Args:
        inventory: AWSInventory instance
        users: List of IAM users
        
    Returns:
        list: Finding dictionaries
    """
    findings = []
    
    for user in users:
        username = user.get('UserName')
        if not username:
            continue
        
        access_keys = inventory.get_user_access_keys(username)
        active_keys = [k for k in access_keys if k.get('Status') == 'Active']
        
        if len(active_keys) > 1:
            findings.append({
                "resource_id": username,
                "resource_type": "iam_user",
                "issue": f"User has {len(active_keys)} active access keys. Review if all are needed.",
                "severity": "LOW",
                "metadata": {
                    "active_key_count": len(active_keys)
                }
            })
    
    return findings


# ============================================================================
# PASSWORD POLICY AUDIT
# ============================================================================

def audit_password_policy(inventory, min_password_length=14):
    """
    Audit IAM password policy for compliance with security best practices.
    
    Args:
        inventory: AWSInventory instance
        min_password_length: Minimum required password length
        
    Returns:
        list: Finding dictionaries
    """
    findings = []
    
    policy = inventory.get_account_password_policy()
    
    if not policy:
        findings.append({
            "resource_id": "account-password-policy",
            "resource_type": "iam_password_policy",
            "issue": "No custom password policy is configured. Default policy may be too weak.",
            "severity": "HIGH"
        })
        return findings
    
    # Check minimum length
    min_length = policy.get('MinimumPasswordLength', 0)
    if min_length < min_password_length:
        findings.append({
            "resource_id": "account-password-policy",
            "resource_type": "iam_password_policy",
            "issue": f"Password minimum length is {min_length} (recommended: {min_password_length}).",
            "severity": "MEDIUM",
            "metadata": {"current_length": min_length}
        })
    
    # Check for uppercase requirement
    if not policy.get('RequireUppercaseCharacters', False):
        findings.append({
            "resource_id": "account-password-policy",
            "resource_type": "iam_password_policy",
            "issue": "Password policy does not require uppercase characters.",
            "severity": "MEDIUM"
        })
    
    # Check for lowercase requirement
    if not policy.get('RequireLowercaseCharacters', False):
        findings.append({
            "resource_id": "account-password-policy",
            "resource_type": "iam_password_policy",
            "issue": "Password policy does not require lowercase characters.",
            "severity": "MEDIUM"
        })
    
    # Check for numbers requirement
    if not policy.get('RequireNumbers', False):
        findings.append({
            "resource_id": "account-password-policy",
            "resource_type": "iam_password_policy",
            "issue": "Password policy does not require numbers.",
            "severity": "MEDIUM"
        })
    
    # Check for symbols requirement
    if not policy.get('RequireSymbols', False):
        findings.append({
            "resource_id": "account-password-policy",
            "resource_type": "iam_password_policy",
            "issue": "Password policy does not require symbols.",
            "severity": "LOW"
        })
    
    # Check password expiration
    max_age = policy.get('MaxPasswordAge')
    if not max_age:
        findings.append({
            "resource_id": "account-password-policy",
            "resource_type": "iam_password_policy",
            "issue": "Password policy does not enforce password expiration.",
            "severity": "LOW"
        })
    elif max_age > 90:
        findings.append({
            "resource_id": "account-password-policy",
            "resource_type": "iam_password_policy",
            "issue": f"Password expiration is {max_age} days (recommended: 90 or less).",
            "severity": "LOW",
            "metadata": {"max_password_age_days": max_age}
        })
    
    # Check password reuse prevention
    password_reuse = policy.get('PasswordReusePrevention')
    if not password_reuse:
        findings.append({
            "resource_id": "account-password-policy",
            "resource_type": "iam_password_policy",
            "issue": "Password policy does not prevent password reuse.",
            "severity": "MEDIUM"
        })
    elif password_reuse < 12:
        findings.append({
            "resource_id": "account-password-policy",
            "resource_type": "iam_password_policy",
            "issue": f"Password reuse prevention is {password_reuse} (recommended: 12 or more).",
            "severity": "LOW",
            "metadata": {"password_reuse_prevention": password_reuse}
        })
    
    return findings


# ============================================================================
# ROLE AUDITS
# ============================================================================

def audit_role_trust_policies(inventory):
    """
    Audit IAM roles for overly permissive trust policies.
    
    Args:
        inventory: AWSInventory instance
        
    Returns:
        list: Finding dictionaries
    """
    findings = []
    roles = inventory.get_iam_roles()
    account_id = inventory.get_account_id()
    
    for role in roles:
        role_name = role.get('RoleName')
        role_arn = role.get('Arn')
        
        # Skip AWS service-linked roles
        if '/aws-service-role/' in role_arn:
            continue
        
        trust_policy = role.get('AssumeRolePolicyDocument', {})
        if isinstance(trust_policy, str):
            try:
                trust_policy = json.loads(trust_policy)
            except json.JSONDecodeError:
                continue
        
        statements = trust_policy.get('Statement', [])
        
        for stmt in statements:
            effect = stmt.get('Effect', 'Deny')
            if effect != 'Allow':
                continue
            
            principal = stmt.get('Principal', {})
            condition = stmt.get('Condition', {})
            
            # Check for wildcard principal
            if principal == '*':
                if not condition:
                    findings.append({
                        "resource_id": role_name,
                        "resource_type": "iam_role",
                        "issue": "Role trust policy allows any AWS principal (*) without conditions.",
                        "severity": "CRITICAL",
                        "metadata": {"role_arn": role_arn}
                    })
            
            # Check for wildcard AWS principal
            aws_principal = principal.get('AWS', '')
            if aws_principal == '*':
                if not condition:
                    findings.append({
                        "resource_id": role_name,
                        "resource_type": "iam_role",
                        "issue": "Role trust policy allows any AWS account to assume it.",
                        "severity": "CRITICAL",
                        "metadata": {"role_arn": role_arn}
                    })
            
            # Check for cross-account access
            if isinstance(aws_principal, str) and aws_principal and aws_principal != '*':
                if account_id and account_id not in aws_principal:
                    findings.append({
                        "resource_id": role_name,
                        "resource_type": "iam_role",
                        "issue": f"Role has cross-account trust: {aws_principal}",
                        "severity": "INFO",
                        "metadata": {
                            "role_arn": role_arn,
                            "trusted_principal": aws_principal
                        }
                    })
            
            # Check list of principals
            if isinstance(aws_principal, list):
                for princ in aws_principal:
                    if account_id and account_id not in princ:
                        findings.append({
                            "resource_id": role_name,
                            "resource_type": "iam_role",
                            "issue": f"Role has cross-account trust: {princ}",
                            "severity": "INFO",
                            "metadata": {
                                "role_arn": role_arn,
                                "trusted_principal": princ
                            }
                        })
    
    return findings


def audit_role_inline_policies(inventory):
    """
    Audit IAM roles for inline policies.
    
    Args:
        inventory: AWSInventory instance
        
    Returns:
        list: Finding dictionaries
    """
    findings = []
    roles = inventory.get_iam_roles()
    
    for role in roles:
        role_name = role.get('RoleName')
        role_arn = role.get('Arn')
        
        # Skip AWS service-linked roles
        if '/aws-service-role/' in role_arn:
            continue
        
        inline_policies = inventory.get_role_policies(role_name)
        
        if inline_policies:
            findings.append({
                "resource_id": role_name,
                "resource_type": "iam_role",
                "issue": f"Role has {len(inline_policies)} inline policies. Use managed policies for easier management.",
                "severity": "LOW",
                "metadata": {
                    "role_arn": role_arn,
                    "inline_policies": inline_policies
                }
            })
    
    return findings


# ============================================================================
# POLICY AUDITS
# ============================================================================

def audit_admin_policies(inventory):
    """
    Audit for policies that grant administrative access.
    
    Args:
        inventory: AWSInventory instance
        
    Returns:
        list: Finding dictionaries
    """
    findings = []
    policies = inventory.get_iam_policies(scope='Local')
    
    for policy in policies:
        policy_name = policy.get('PolicyName')
        policy_arn = policy.get('Arn')
        default_version = policy.get('DefaultVersionId')
        attachment_count = policy.get('AttachmentCount', 0)
        
        if attachment_count == 0:
            continue  # Skip unattached policies
        
        version = inventory.get_policy_version(policy_arn, default_version)
        document = version.get('Document', {})
        
        if isinstance(document, str):
            try:
                document = json.loads(document)
            except json.JSONDecodeError:
                continue
        
        statements = document.get('Statement', [])
        
        for stmt in statements:
            effect = stmt.get('Effect', 'Deny')
            if effect != 'Allow':
                continue
            
            actions = stmt.get('Action', [])
            resources = stmt.get('Resource', [])
            
            if isinstance(actions, str):
                actions = [actions]
            if isinstance(resources, str):
                resources = [resources]
            
            # Check for full admin access
            if '*' in actions and '*' in resources:
                findings.append({
                    "resource_id": policy_name,
                    "resource_type": "iam_policy",
                    "issue": "Policy grants full administrative access (*:*).",
                    "severity": "HIGH",
                    "metadata": {
                        "policy_arn": policy_arn,
                        "attachment_count": attachment_count
                    }
                })
            
            # Check for dangerous actions
            dangerous_actions = [
                'iam:*', 'iam:CreateUser', 'iam:CreateAccessKey',
                'iam:AttachUserPolicy', 'iam:AttachRolePolicy',
                'iam:PutUserPolicy', 'iam:PutRolePolicy',
                'sts:AssumeRole', 'organizations:*'
            ]
            
            for action in actions:
                if action in dangerous_actions and '*' in resources:
                    findings.append({
                        "resource_id": policy_name,
                        "resource_type": "iam_policy",
                        "issue": f"Policy grants sensitive action '{action}' on all resources.",
                        "severity": "MEDIUM",
                        "metadata": {
                            "policy_arn": policy_arn,
                            "dangerous_action": action
                        }
                    })
                    break
    
    return findings


def audit_unused_policies(inventory):
    """
    Audit for unused IAM policies.
    
    Args:
        inventory: AWSInventory instance
        
    Returns:
        list: Finding dictionaries
    """
    findings = []
    policies = inventory.get_iam_policies(scope='Local')
    
    for policy in policies:
        policy_name = policy.get('PolicyName')
        policy_arn = policy.get('Arn')
        attachment_count = policy.get('AttachmentCount', 0)
        
        if attachment_count == 0:
            findings.append({
                "resource_id": policy_name,
                "resource_type": "iam_policy",
                "issue": "Policy is not attached to any users, groups, or roles.",
                "severity": "LOW",
                "metadata": {"policy_arn": policy_arn}
            })
    
    return findings


# ============================================================================
# ROOT ACCOUNT AUDIT
# ============================================================================

def audit_root_account(inventory):
    """
    Audit root account security.
    
    Args:
        inventory: AWSInventory instance
        
    Returns:
        list: Finding dictionaries
    """
    findings = []
    
    summary = inventory.get_account_summary()
    
    if not summary:
        return findings
    
    # Check root MFA
    if summary.get('AccountMFAEnabled', 0) != 1:
        findings.append({
            "resource_id": "root-account",
            "resource_type": "iam_root",
            "issue": "Root account does not have MFA enabled.",
            "severity": "CRITICAL"
        })
    
    # Check root access keys
    # This requires credential report
    credential_report = inventory.get_credential_report()
    
    for user in credential_report:
        if user.get('user') == '<root_account>':
            # Check for access keys
            if user.get('access_key_1_active', 'false') == 'true':
                findings.append({
                    "resource_id": "root-account",
                    "resource_type": "iam_root",
                    "issue": "Root account has an active access key. Remove it.",
                    "severity": "CRITICAL"
                })
            if user.get('access_key_2_active', 'false') == 'true':
                findings.append({
                    "resource_id": "root-account",
                    "resource_type": "iam_root",
                    "issue": "Root account has a second active access key. Remove it.",
                    "severity": "CRITICAL"
                })
            
            # Check for recent usage
            last_used = user.get('password_last_used', 'no_information')
            if last_used not in ['no_information', 'N/A', 'not_supported']:
                findings.append({
                    "resource_id": "root-account",
                    "resource_type": "iam_root",
                    "issue": f"Root account was recently used: {last_used}. Avoid using root.",
                    "severity": "MEDIUM"
                })
            break
    
    return findings


# ============================================================================
# COMPLETE IAM AUDIT
# ============================================================================

def iam_complete_audit(inventory, users, max_access_key_age_days=90, min_password_length=14):
    """
    Complete IAM audit combining all checks.
    
    Args:
        inventory: AWSInventory instance
        users: List of IAM users
        max_access_key_age_days: Maximum access key age
        min_password_length: Minimum password length requirement
        
    Returns:
        tuple: (findings list, posture list)
    """
    findings = []
    
    # User audits
    user_findings, posture = collect_user_posture(inventory, users, max_access_key_age_days)
    findings.extend(user_findings)
    findings.extend(audit_user_inline_policies(inventory, users))
    findings.extend(audit_user_direct_policies(inventory, users))
    findings.extend(audit_multiple_access_keys(inventory, users))
    
    # Password policy audit
    findings.extend(audit_password_policy(inventory, min_password_length))
    
    # Role audits
    findings.extend(audit_role_trust_policies(inventory))
    findings.extend(audit_role_inline_policies(inventory))
    
    # Policy audits
    findings.extend(audit_admin_policies(inventory))
    findings.extend(audit_unused_policies(inventory))
    
    # Root account audit
    findings.extend(audit_root_account(inventory))
    
    return findings, posture