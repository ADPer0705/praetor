"""
Praetor Config Auditor - Security Compliance Scanning Modules

This package contains all security audit modules for comprehensive AWS resource compliance checking.
The Config Auditor provides scheduled security scanning with 170+ checks across 11 AWS services.

Modules:
    constants: Shared constants, severity levels, finding schemas
    inventory: AWS resource data access layer (boto3 wrapper)
    reporter: HTML dashboard and Slack notification generation
    
    iam_audit: IAM user, role, and access key security audits
    s3_audit: S3 bucket security and compliance checks
    ec2_audit: EC2 instance and security group audits
    network_audit: VPC, Flow Logs, and network security audits
    logging_audit: CloudTrail and CloudWatch audit trail checks
    rds_audit: RDS database security and configuration audits
    lambda_audit: Lambda function security and runtime audits
    kms_audit: KMS key management and rotation audits
    secrets_audit: Secrets Manager and SSM Parameter Store audits

Usage:
    from praetor.config.inventory import AWSInventory
    from praetor.config import iam_audit, s3_audit
    from praetor.config.constants import CRITICAL, HIGH, Finding
    
    # Initialize data access layer
    inventory = AWSInventory(region_name='us-east-1')
    
    # Fetch resources
    users = inventory.get_iam_users()
    buckets = inventory.get_s3_buckets()
    
    # Run audits
    iam_findings, _ = iam_audit.collect_user_posture(inventory, users)
    s3_findings = s3_audit.audit_encryption_compliance(inventory, buckets)
    
    # Combine and report
    all_findings = iam_findings + s3_findings

Status:
    Production Ready - All 11 audit modules are fully functional and documented
    Guardian Module (real-time threat detection) - In Development for Q1 2026

Documentation:
    See docs/config/README.md for complete module documentation
    See docs/config/constants.md for severity levels and finding schemas

Version: 1.0.0
Author: Praetor Security Team
"""

from . import constants
from . import s3_audit
from . import ec2_audit
from . import iam_audit
from . import network_audit
from . import logging_audit
from . import secrets_audit
from . import kms_audit
from . import rds_audit
from . import lambda_audit
from . import inventory
from . import reporter

# Re-export common constants for convenience
from .constants import (
    CRITICAL,
    HIGH,
    MEDIUM,
    LOW,
    INFO,
    Finding,
    SENSITIVE_PATTERNS,
    DANGEROUS_PORTS,
    DEFAULT_THRESHOLDS,
)

__all__ = [
    # Modules
    'constants',
    's3_audit',
    'ec2_audit',
    'iam_audit',
    'network_audit',
    'logging_audit',
    'secrets_audit',
    'kms_audit',
    'rds_audit',
    'lambda_audit',
    'inventory',
    'reporter',
    # Constants
    'CRITICAL',
    'HIGH',
    'MEDIUM',
    'LOW',
    'INFO',
    'Finding',
    'SENSITIVE_PATTERNS',
    'DANGEROUS_PORTS',
    'DEFAULT_THRESHOLDS',
]
