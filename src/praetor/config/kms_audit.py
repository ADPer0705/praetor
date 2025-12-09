"""KMS key security audit routines."""

import json
from datetime import datetime, timezone
from typing import List

from praetor.config.constants import (
    Finding,
    CRITICAL,
    HIGH,
    MEDIUM,
    LOW,
    INFO,
)
from praetor.utils import calculate_age_days, create_finding


def audit_key_rotation(inventory, require_rotation: bool = True) -> List[Finding]:
    """
    Audit KMS customer-managed keys for automatic rotation.
    
    AWS managed keys are automatically rotated annually.
    Customer-managed symmetric keys should have rotation enabled.
    
    Args:
        inventory: AWSInventory instance
        require_rotation: Whether to require rotation for CMKs
        
    Returns:
        List of finding dictionaries
    """
    findings: List[Finding] = []
    keys = inventory.get_kms_keys()
    aliases = inventory.get_kms_aliases()
    
    # Create alias lookup
    alias_map = {}
    for alias in aliases:
        key_id = alias.get('TargetKeyId')
        alias_name = alias.get('AliasName', '')
        if key_id:
            alias_map.setdefault(key_id, []).append(alias_name)
    
    for key in keys:
        key_id = key.get('KeyId')
        key_arn = key.get('KeyArn')
        
        # Get key details
        key_details = inventory.get_kms_key_details(key_id)
        if not key_details:
            continue
        
        key_manager = key_details.get('KeyManager', 'CUSTOMER')
        key_state = key_details.get('KeyState', 'Enabled')
        key_spec = key_details.get('KeySpec', 'SYMMETRIC_DEFAULT')
        key_usage = key_details.get('KeyUsage', 'ENCRYPT_DECRYPT')
        description = key_details.get('Description', '')
        
        # Skip AWS managed keys and disabled/deleted keys
        if key_manager == 'AWS':
            continue
        if key_state not in ['Enabled', 'PendingImport']:
            continue
        
        # Only symmetric keys can have automatic rotation
        if key_spec == 'SYMMETRIC_DEFAULT' and key_usage == 'ENCRYPT_DECRYPT':
            rotation_enabled = inventory.get_kms_key_rotation_status(key_id)
            
            if require_rotation and not rotation_enabled:
                key_aliases = alias_map.get(key_id, [])
                alias_str = ', '.join(key_aliases) if key_aliases else 'No alias'
                
                findings.append(create_finding(
                    resource_id=key_id,
                    resource_type="kms_key",
                    issue="Customer-managed KMS key does not have automatic rotation enabled.",
                    severity=MEDIUM,
                    metadata={
                        "key_arn": key_arn,
                        "aliases": alias_str,
                        "description": description
                    }
                ))
    
    return findings


def audit_key_state(inventory) -> List[Finding]:
    """
    Audit KMS keys for problematic states.
    
    Checks:
    - Keys pending deletion
    - Disabled keys that may be orphaned
    - Keys pending import
    
    Args:
        inventory: AWSInventory instance
        
    Returns:
        List of finding dictionaries
    """
    findings: List[Finding] = []
    keys = inventory.get_kms_keys()
    
    for key in keys:
        key_id = key.get('KeyId')
        key_arn = key.get('KeyArn')
        
        key_details = inventory.get_kms_key_details(key_id)
        if not key_details:
            continue
        
        key_manager = key_details.get('KeyManager', 'CUSTOMER')
        key_state = key_details.get('KeyState', 'Enabled')
        
        # Skip AWS managed keys
        if key_manager == 'AWS':
            continue
        
        if key_state == 'PendingDeletion':
            deletion_date = key_details.get('DeletionDate')
            findings.append(create_finding(
                resource_id=key_id,
                resource_type="kms_key",
                issue="KMS key is scheduled for deletion. Verify this is intentional.",
                severity=INFO,
                metadata={
                    "key_arn": key_arn,
                    "deletion_date": str(deletion_date) if deletion_date else "Unknown"
                }
            ))
        elif key_state == 'Disabled':
            findings.append(create_finding(
                resource_id=key_id,
                resource_type="kms_key",
                issue="KMS key is disabled. Consider deleting if no longer needed.",
                severity=LOW,
                metadata={"key_arn": key_arn}
            ))
        elif key_state == 'PendingImport':
            findings.append(create_finding(
                resource_id=key_id,
                resource_type="kms_key",
                issue="KMS key is pending import. Complete import or delete the key.",
                severity=LOW,
                metadata={"key_arn": key_arn}
            ))
    
    return findings


def audit_key_policy(inventory) -> List[Finding]:
    """
    Audit KMS key policies for overly permissive configurations.
    
    Checks:
    - Policies that allow * principal
    - Policies that allow kms:* action
    - Cross-account access
    
    Args:
        inventory: AWSInventory instance
        
    Returns:
        list: Finding dictionaries
    """
    findings = []
    keys = inventory.get_kms_keys()
    account_id = inventory.get_account_id()
    
    for key in keys:
        key_id = key.get('KeyId')
        key_arn = key.get('KeyArn')
        
        key_details = inventory.get_kms_key_details(key_id)
        if not key_details:
            continue
        
        key_manager = key_details.get('KeyManager', 'CUSTOMER')
        
        # Skip AWS managed keys
        if key_manager == 'AWS':
            continue
        
        # Get key policy
        policy_str = inventory.get_kms_key_policy(key_id)
        if not policy_str:
            continue
        
        try:
            policy = json.loads(policy_str)
        except json.JSONDecodeError:
            continue
        
        statements = policy.get('Statement', [])
        
        for stmt in statements:
            effect = stmt.get('Effect', 'Deny')
            if effect != 'Allow':
                continue
            
            principal = stmt.get('Principal', {})
            actions = stmt.get('Action', [])
            
            if isinstance(actions, str):
                actions = [actions]
            
            # Check for wildcard principal
            if principal == '*' or principal.get('AWS') == '*':
                # Check if there's a condition limiting access
                condition = stmt.get('Condition', {})
                if not condition:
                    findings.append({
                        "resource_id": key_id,
                        "resource_type": "kms_key",
                        "issue": "KMS key policy allows access from any AWS principal (*) without conditions.",
                        "severity": "HIGH",
                        "metadata": {
                            "key_arn": key_arn,
                            "statement_id": stmt.get('Sid', 'Unknown')
                        }
                    })
            
            # Check for kms:* action
            if 'kms:*' in actions or '*' in actions:
                findings.append({
                    "resource_id": key_id,
                    "resource_type": "kms_key",
                    "issue": "KMS key policy grants all KMS actions (kms:*). Apply least privilege.",
                    "severity": "MEDIUM",
                    "metadata": {
                        "key_arn": key_arn,
                        "statement_id": stmt.get('Sid', 'Unknown')
                    }
                })
            
            # Check for cross-account access
            aws_principals = principal.get('AWS', []) if isinstance(principal, dict) else []
            if isinstance(aws_principals, str):
                aws_principals = [aws_principals]
            
            for aws_principal in aws_principals:
                if aws_principal == '*':
                    continue  # Already handled above
                # Check if it's a different account
                if account_id and account_id not in aws_principal:
                    findings.append({
                        "resource_id": key_id,
                        "resource_type": "kms_key",
                        "issue": f"KMS key has cross-account access configured: {aws_principal}",
                        "severity": "INFO",
                        "metadata": {
                            "key_arn": key_arn,
                            "cross_account_principal": aws_principal
                        }
                    })
    
    return findings


def audit_key_age(inventory, max_key_age_days=365):
    """
    Audit KMS keys for age (for review purposes).
    
    Args:
        inventory: AWSInventory instance
        max_key_age_days: Maximum key age before flagging for review
        
    Returns:
        list: Finding dictionaries
    """
    findings = []
    keys = inventory.get_kms_keys()
    now = datetime.now(timezone.utc)
    
    for key in keys:
        key_id = key.get('KeyId')
        key_arn = key.get('KeyArn')
        
        key_details = inventory.get_kms_key_details(key_id)
        if not key_details:
            continue
        
        key_manager = key_details.get('KeyManager', 'CUSTOMER')
        key_state = key_details.get('KeyState', 'Enabled')
        
        # Skip AWS managed keys and non-enabled keys
        if key_manager == 'AWS' or key_state != 'Enabled':
            continue
        
        creation_date = key_details.get('CreationDate')
        age_days = calculate_age_days(creation_date, now)
        
        if age_days and age_days > max_key_age_days:
            rotation_enabled = inventory.get_kms_key_rotation_status(key_id)
            
            if not rotation_enabled:
                findings.append(create_finding(
                    resource_id=key_id,
                    resource_type="kms_key",
                    issue=f"KMS key is {age_days} days old without automatic rotation.",
                    severity=LOW,
                    metadata={
                        "key_arn": key_arn,
                        "age_days": age_days
                    }
                ))
    
    return findings


def kms_complete_audit(
    inventory,
    require_rotation: bool = True,
    max_key_age_days: int = 365
) -> List[Finding]:
    """
    Complete KMS audit combining all checks.
    
    Args:
        inventory: AWSInventory instance
        require_rotation: Whether to require rotation for CMKs
        max_key_age_days: Maximum key age before flagging
        
    Returns:
        list: All findings
    """
    findings = []
    
    findings.extend(audit_key_rotation(inventory, require_rotation))
    findings.extend(audit_key_state(inventory))
    findings.extend(audit_key_policy(inventory))
    findings.extend(audit_key_age(inventory, max_key_age_days))
    
    return findings
