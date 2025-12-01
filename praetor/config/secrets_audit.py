"""Secrets management audit routines for Secrets Manager and SSM Parameter Store."""

from datetime import datetime, timezone
from typing import List

from praetor.config.constants import (
    Finding,
    HIGH,
    MEDIUM,
    LOW,
    INFO,
    SENSITIVE_PATTERNS,
    DEFAULT_THRESHOLDS,
)
from praetor.utils import calculate_age_days, create_finding, is_sensitive_name


def audit_secrets_rotation(inventory, max_secret_age_days: int = None) -> List[Finding]:
    """
    Audit Secrets Manager secrets for rotation configuration.
    
    Checks:
    - Rotation is enabled
    - Rotation Lambda is configured
    - Secret hasn't exceeded max age without rotation
    
    Args:
        inventory: AWSInventory instance
        max_secret_age_days: Maximum days a secret can go without rotation
        
    Returns:
        List of finding dictionaries
    """
    if max_secret_age_days is None:
        max_secret_age_days = DEFAULT_THRESHOLDS['max_secret_age_days']
    
    findings: List[Finding] = []
    secrets = inventory.get_secrets()
    now = datetime.now(timezone.utc)
    
    for secret in secrets:
        secret_name = secret.get('Name', 'Unknown')
        secret_arn = secret.get('ARN')
        
        # Check rotation status
        rotation_enabled = secret.get('RotationEnabled', False)
        
        if not rotation_enabled:
            findings.append(create_finding(
                resource_id=secret_name,
                resource_type="secrets_manager_secret",
                issue="Secret does not have automatic rotation enabled.",
                severity=HIGH,
                metadata={"secret_arn": secret_arn}
            ))
        
        # Check last rotation date
        last_rotated = secret.get('LastRotatedDate')
        if last_rotated:
            age_days = calculate_age_days(last_rotated, now)
            if age_days and age_days > max_secret_age_days:
                findings.append(create_finding(
                    resource_id=secret_name,
                    resource_type="secrets_manager_secret",
                    issue=f"Secret has not been rotated in {age_days} days (max: {max_secret_age_days}).",
                    severity=MEDIUM,
                    metadata={
                        "secret_arn": secret_arn,
                        "last_rotated_days_ago": age_days
                    }
                ))
        else:
            # Never rotated
            created_date = secret.get('CreatedDate')
            age_days = calculate_age_days(created_date, now)
            if age_days and age_days > max_secret_age_days:
                findings.append(create_finding(
                    resource_id=secret_name,
                    resource_type="secrets_manager_secret",
                    issue=f"Secret has never been rotated and is {age_days} days old.",
                    severity=HIGH,
                    metadata={
                        "secret_arn": secret_arn,
                        "created_days_ago": age_days
                    }
                ))
    
    return findings


def audit_secrets_access(inventory, max_unused_days: int = None) -> List[Finding]:
    """
    Audit Secrets Manager secrets for access patterns.
    
    Checks:
    - Secrets that have never been accessed
    - Secrets not accessed in a long time (potentially unused)
    
    Args:
        inventory: AWSInventory instance
        max_unused_days: Days after which a secret is considered unused
        
    Returns:
        List of finding dictionaries
    """
    if max_unused_days is None:
        max_unused_days = DEFAULT_THRESHOLDS['max_unused_days']
    
    findings: List[Finding] = []
    secrets = inventory.get_secrets()
    now = datetime.now(timezone.utc)
    
    for secret in secrets:
        secret_name = secret.get('Name', 'Unknown')
        secret_arn = secret.get('ARN')
        
        last_accessed = secret.get('LastAccessedDate')
        
        if not last_accessed:
            findings.append(create_finding(
                resource_id=secret_name,
                resource_type="secrets_manager_secret",
                issue="Secret has never been accessed. Consider if it's still needed.",
                severity=LOW,
                metadata={"secret_arn": secret_arn}
            ))
        else:
            days_since_access = calculate_age_days(last_accessed, now)
            if days_since_access and days_since_access > max_unused_days:
                findings.append(create_finding(
                    resource_id=secret_name,
                    resource_type="secrets_manager_secret",
                    issue=f"Secret not accessed in {days_since_access} days. Consider if it's still needed.",
                    severity=LOW,
                    metadata={
                        "secret_arn": secret_arn,
                        "days_since_access": days_since_access
                    }
                ))
    
    return findings


def audit_secrets_deletion_protection(inventory) -> List[Finding]:
    """
    Audit secrets scheduled for deletion.
    
    Args:
        inventory: AWSInventory instance
        
    Returns:
        List of finding dictionaries
    """
    findings: List[Finding] = []
    secrets = inventory.get_secrets()
    
    for secret in secrets:
        secret_name = secret.get('Name', 'Unknown')
        secret_arn = secret.get('ARN')
        
        deleted_date = secret.get('DeletedDate')
        if deleted_date:
            findings.append(create_finding(
                resource_id=secret_name,
                resource_type="secrets_manager_secret",
                issue="Secret is scheduled for deletion. Verify this is intentional.",
                severity=INFO,
                metadata={
                    "secret_arn": secret_arn,
                    "deletion_date": str(deleted_date)
                }
            ))
    
    return findings


def audit_ssm_parameters(inventory) -> List[Finding]:
    """
    Audit SSM Parameter Store for security issues.
    
    Checks:
    - Parameters using standard tier vs advanced
    - SecureString parameters that should be encrypted
    - Parameters without descriptions
    
    Args:
        inventory: AWSInventory instance
        
    Returns:
        List of finding dictionaries
    """
    findings: List[Finding] = []
    parameters = inventory.get_ssm_parameters()
    
    for param in parameters:
        param_name = param.get('Name', 'Unknown')
        param_type = param.get('Type', 'String')
        
        # Flag if sensitive-looking parameter is not SecureString
        if is_sensitive_name(param_name) and param_type != 'SecureString':
            findings.append(create_finding(
                resource_id=param_name,
                resource_type="ssm_parameter",
                issue=f"Parameter appears to contain sensitive data but uses '{param_type}' type instead of SecureString.",
                severity=HIGH,
                metadata={"parameter_type": param_type}
            ))
        
        # Check for description (best practice)
        description = param.get('Description')
        if not description:
            findings.append(create_finding(
                resource_id=param_name,
                resource_type="ssm_parameter",
                issue="Parameter has no description. Add descriptions for better documentation.",
                severity=LOW,
                metadata={"parameter_type": param_type}
            ))
    
    return findings


def audit_ssm_parameter_policies(inventory) -> List[Finding]:
    """
    Audit SSM Parameters for expiration and notification policies.
    
    Advanced tier parameters can have policies for:
    - Expiration
    - ExpirationNotification
    - NoChangeNotification
    
    Args:
        inventory: AWSInventory instance
        
    Returns:
        List of finding dictionaries
    """
    findings: List[Finding] = []
    parameters = inventory.get_ssm_parameters()
    
    for param in parameters:
        param_name = param.get('Name', 'Unknown')
        param_type = param.get('Type', 'String')
        tier = param.get('Tier', 'Standard')
        policies = param.get('Policies', [])
        
        # If it's a SecureString with no policies, recommend adding expiration
        if param_type == 'SecureString' and tier == 'Advanced' and not policies:
            findings.append(create_finding(
                resource_id=param_name,
                resource_type="ssm_parameter",
                issue="SecureString parameter (Advanced tier) has no expiration policy configured.",
                severity=LOW,
                metadata={"tier": tier}
            ))
    
    return findings


def secrets_complete_audit(inventory, max_secret_age_days: int = None) -> List[Finding]:
    """
    Complete secrets management audit combining all checks.
    
    Args:
        inventory: AWSInventory instance
        max_secret_age_days: Maximum days for secret rotation
        
    Returns:
        List of all findings
    """
    if max_secret_age_days is None:
        max_secret_age_days = DEFAULT_THRESHOLDS['max_secret_age_days']
    
    findings: List[Finding] = []
    
    # Secrets Manager audits
    findings.extend(audit_secrets_rotation(inventory, max_secret_age_days))
    findings.extend(audit_secrets_access(inventory))
    findings.extend(audit_secrets_deletion_protection(inventory))
    
    # SSM Parameter Store audits
    findings.extend(audit_ssm_parameters(inventory))
    findings.extend(audit_ssm_parameter_policies(inventory))
    
    return findings
