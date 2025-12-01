"""
Praetor Config Auditor - Shared Constants Module

This module centralizes all constants, severity levels, and common patterns
used across the various audit modules to ensure consistency and reduce duplication.

Constants Provided:
    - SEVERITY_LEVELS: Standard severity classifications for security findings
    - Finding: TypedDict for standardized finding structure
    - SENSITIVE_PATTERNS: Keywords indicating sensitive data in variable names
    - DANGEROUS_PORTS: Network ports that should not be exposed publicly
    - DEPRECATED_RUNTIMES: Lambda runtimes that are no longer supported
    - EOL_SOON_RUNTIMES: Lambda runtimes approaching end-of-life
    - RESOURCE_TYPES: Standardized resource type identifiers
    - DEFAULT_THRESHOLDS: Default thresholds for various audit checks

Usage:
    from praetor.config.constants import CRITICAL, HIGH, Finding, DANGEROUS_PORTS
    
    finding: Finding = {
        'resource_id': 'i-1234567890',
        'resource_type': 'ec2_instance',
        'issue': 'Security group exposes SSH to internet',
        'severity': CRITICAL
    }

Author: Praetor Security Team
Version: 1.0.0
"""

from typing import TypedDict, Optional, Any, Dict, List


# ============================================================================
# SEVERITY LEVELS
# ============================================================================

CRITICAL = "CRITICAL"
HIGH = "HIGH"
MEDIUM = "MEDIUM"
LOW = "LOW"
INFO = "INFO"

SEVERITY_ORDER = {
    CRITICAL: 0,
    HIGH: 1,
    MEDIUM: 2,
    LOW: 3,
    INFO: 4,
}


# ============================================================================
# FINDING TYPE DEFINITION
# ============================================================================

class Finding(TypedDict, total=False):
    """
    Standard finding dictionary structure used across all audit modules.
    
    This TypedDict defines the schema for security findings returned by audit functions.
    All findings should conform to this structure for consistency in reporting.
    
    Attributes:
        resource_id (str): Unique identifier of the AWS resource (e.g., 'i-1234567890', 'my-bucket-name')
        resource_type (str): Type of AWS resource (e.g., 'ec2_instance', 's3_bucket')
        issue (str): Human-readable description of the security issue found
        severity (str): Severity level - one of CRITICAL, HIGH, MEDIUM, LOW, INFO
        metadata (Optional[Dict[str, Any]]): Additional context about the finding (ARNs, config details, etc.)
    
    Example:
        finding: Finding = {
            'resource_id': 'my-public-bucket',
            'resource_type': 's3_bucket',
            'issue': 'Bucket is publicly accessible',
            'severity': 'CRITICAL',
            'metadata': {'bucket_arn': 'arn:aws:s3:::my-public-bucket'}
        }
    """
    resource_id: str
    resource_type: str
    issue: str
    severity: str  # One of CRITICAL, HIGH, MEDIUM, LOW, INFO
    metadata: Optional[Dict[str, Any]]


# ============================================================================
# SENSITIVE PATTERNS
# ============================================================================

# Patterns that indicate sensitive data in variable/parameter names
# Used by Lambda and Secrets audits to detect hardcoded credentials in environment variables
SENSITIVE_PATTERNS: List[str] = [
    'password',      # Database passwords, user passwords
    'secret',        # API secrets, shared secrets
    'api_key',       # Third-party API keys
    'apikey',        # Alternative API key format
    'token',         # Authentication tokens, JWT tokens
    'credential',    # AWS credentials, service credentials
    'private_key',   # SSH keys, encryption keys
    'privatekey',    # Alternative private key format
    'access_key',    # AWS access keys
    'accesskey',     # Alternative access key format
    'auth',          # Authentication tokens
    'bearer',        # Bearer tokens for OAuth
    'encryption_key',# Encryption keys
    'encryptionkey', # Alternative encryption key format
    'signing_key',   # Code signing keys
    'signingkey',    # Alternative signing key format
]


# ============================================================================
# DANGEROUS PORTS
# ============================================================================

# Ports that should not be exposed to the internet (0.0.0.0/0)
# Used by EC2 and Network audit modules to detect insecure security group rules
# Each port maps to its service name and appropriate severity level
DANGEROUS_PORTS: Dict[int, Dict[str, str]] = {
    # Remote Access - CRITICAL (highest risk of unauthorized access/brute force)
    22: {'name': 'SSH', 'severity': CRITICAL},          # Secure Shell - common brute force target
    23: {'name': 'Telnet', 'severity': CRITICAL},       # Unencrypted remote access - legacy protocol
    3389: {'name': 'RDP', 'severity': CRITICAL},        # Windows Remote Desktop - ransomware vector
    
    # File Sharing - CRITICAL/HIGH (data exfiltration risk)
    445: {'name': 'SMB', 'severity': CRITICAL},         # Windows file sharing - WannaCry, NotPetya vector
    139: {'name': 'NetBIOS', 'severity': HIGH},         # NetBIOS - often used with SMB
    21: {'name': 'FTP', 'severity': HIGH},              # File Transfer Protocol - unencrypted
    
    # Databases - HIGH (data breach risk if compromised)
    3306: {'name': 'MySQL', 'severity': HIGH},          # MySQL database
    5432: {'name': 'PostgreSQL', 'severity': HIGH},     # PostgreSQL database
    1433: {'name': 'MSSQL', 'severity': HIGH},          # Microsoft SQL Server
    1521: {'name': 'Oracle', 'severity': HIGH},         # Oracle database
    27017: {'name': 'MongoDB', 'severity': HIGH},       # MongoDB - commonly targeted
    6379: {'name': 'Redis', 'severity': HIGH},          # Redis - often misconfigured
    5984: {'name': 'CouchDB', 'severity': HIGH},        # CouchDB database
    9042: {'name': 'Cassandra', 'severity': HIGH},      # Apache Cassandra
    
    # Search/Cache - HIGH (data exposure and DoS risk)
    9200: {'name': 'Elasticsearch', 'severity': HIGH},  # Elasticsearch REST API
    9300: {'name': 'Elasticsearch Cluster', 'severity': HIGH},  # ES node communication
    11211: {'name': 'Memcached', 'severity': HIGH},     # Memcached - DDoS amplification risk
    
    # Cluster/Orchestration - HIGH (infrastructure control risk)
    2379: {'name': 'etcd', 'severity': HIGH},           # etcd client API - Kubernetes secret store
    2380: {'name': 'etcd Peer', 'severity': HIGH},      # etcd peer communication
    8086: {'name': 'InfluxDB', 'severity': HIGH},       # InfluxDB time-series database
    
    # Web/Dev - MEDIUM (development tools should not be public)
    5000: {'name': 'Docker Registry', 'severity': MEDIUM},  # Private Docker registries
    8080: {'name': 'HTTP Alt/Proxy', 'severity': MEDIUM},   # Alternative HTTP port
    8443: {'name': 'HTTPS Alt', 'severity': MEDIUM},        # Alternative HTTPS port
    8888: {'name': 'Jupyter Notebook', 'severity': MEDIUM}, # Jupyter - code execution risk
    9090: {'name': 'Prometheus', 'severity': MEDIUM},       # Prometheus metrics
}


# ============================================================================
# DEPRECATED RUNTIMES
# ============================================================================

# Lambda runtimes that are deprecated and no longer receive security updates
# AWS will eventually disable function updates for these runtimes
# Reference: https://docs.aws.amazon.com/lambda/latest/dg/lambda-runtimes.html
DEPRECATED_RUNTIMES: List[str] = [
    # Python
    'python2.7',    # Deprecated: July 2021
    'python3.6',    # Deprecated: July 2022
    'python3.7',    # Deprecated: November 2023
    # Node.js
    'nodejs10.x',   # Deprecated: July 2021
    'nodejs12.x',   # Deprecated: March 2023
    'nodejs14.x',   # Deprecated: November 2023
    # Ruby
    'ruby2.5',      # Deprecated: July 2021
    'ruby2.7',      # Deprecated: December 2023
    # .NET
    'dotnetcore2.1', # Deprecated: January 2022
    'dotnetcore3.1', # Deprecated: April 2023
    # Java
    'java8',        # Deprecated: AL1 variant only
    # Go
    'go1.x',        # Deprecated: December 2023
]

# Lambda runtimes approaching end-of-life (plan upgrades within 6-12 months)
EOL_SOON_RUNTIMES: List[str] = [
    'python3.8',    # EOL: October 2024
    'nodejs16.x',   # EOL: March 2024
]


# ============================================================================
# RESOURCE TYPE CONSTANTS
# ============================================================================

# Standardized resource type strings used across all audit modules
# These ensure consistent resource identification in findings and reports
RESOURCE_TYPES = {
    # Compute
    'EC2_INSTANCE': 'ec2_instance',
    'EC2_SECURITY_GROUP': 'ec2_security_group',
    'EC2_EBS_VOLUME': 'ec2_ebs_volume',
    'EC2_AMI': 'ec2_ami',
    'EC2_SNAPSHOT': 'ec2_snapshot',
    
    # Storage
    'S3_BUCKET': 's3_bucket',
    
    # Identity & Access
    'IAM_USER': 'iam_user',
    'IAM_ROLE': 'iam_role',
    'IAM_POLICY': 'iam_policy',
    'IAM_ACCESS_KEY': 'iam_access_key',
    
    # Database
    'RDS_INSTANCE': 'rds_instance',
    'RDS_CLUSTER': 'rds_cluster',
    'RDS_SNAPSHOT': 'rds_snapshot',
    
    # Serverless
    'LAMBDA_FUNCTION': 'lambda_function',
    
    # Security & Secrets
    'KMS_KEY': 'kms_key',
    'SECRETS_MANAGER_SECRET': 'secrets_manager_secret',
    'SSM_PARAMETER': 'ssm_parameter',
    
    # Networking
    'VPC': 'vpc',
    'VPC_SUBNET': 'vpc_subnet',
    'VPC_NACL': 'vpc_nacl',
    'VPC_FLOW_LOG': 'vpc_flow_log',
    
    # Logging & Monitoring
    'CLOUDTRAIL': 'cloudtrail',
}


# ============================================================================
# AUDIT THRESHOLDS (Configurable defaults)
# ============================================================================

# Default thresholds for various security checks
# These can be overridden via environment variables or .env configuration
# All age thresholds are in days unless otherwise specified
DEFAULT_THRESHOLDS = {
    'max_secret_age_days': 90,          # Secrets Manager secret rotation interval
    'max_access_key_age_days': 90,      # IAM access key rotation requirement
    'max_unused_days': 90,              # Threshold for flagging unused resources
    'max_password_age_days': 90,        # IAM user password expiration
    'max_lambda_timeout_seconds': 900,  # Maximum Lambda timeout (15 minutes)
}


# ============================================================================
# GUARDIAN CONSTANTS (Real-time threat detection and remediation)
# ============================================================================

# Instance types commonly used for cryptomining or high-cost abuse
# Guardian will flag launches in unusual regions or expensive instance types
SUSPICIOUS_INSTANCE_TYPES: List[str] = [
    'p3', 'p4', 'p5',           # GPU instances (P3: V100, P4: A100, P5: H100)
    'g4', 'g5', 'g6',           # Graphics instances
    'inf1', 'inf2',             # Inferentia ML inference
    'trn1', 'trn1n',            # Trainium ML training
    'dl1', 'dl2q',              # Deep Learning instances
    'f1',                        # FPGA instances
]

# AWS regions that are less commonly used and may indicate unauthorized activity
# Customize based on your organization's typical operating regions
UNUSUAL_REGIONS: List[str] = [
    'ap-east-1',        # Hong Kong
    'me-south-1',       # Bahrain
    'af-south-1',       # Cape Town
    'eu-south-1',       # Milan
    'eu-south-2',       # Spain
    'me-central-1',     # UAE
    'ap-south-2',       # Hyderabad
    'ap-southeast-3',   # Jakarta
    'ap-southeast-4',   # Melbourne
    'il-central-1',     # Tel Aviv
]

# Business hours configuration (UTC) for anomaly detection
# Access key creation outside these hours may indicate compromise
BUSINESS_HOURS_START: int = 9   # 9 AM UTC
BUSINESS_HOURS_END: int = 18    # 6 PM UTC

# Brute force detection thresholds
BRUTE_FORCE_THRESHOLD: int = 5              # Failed attempts to trigger alert
BRUTE_FORCE_WINDOW_MINUTES: int = 5         # Time window for tracking attempts

# Guardian thresholds for automated remediation
GUARDIAN_THRESHOLDS = {
    'mass_stop_threshold': 3,               # Alert if >3 instances stopped at once
    'mass_termination_threshold': 2,        # Alert if >2 instances terminated at once
    'aggressive_lifecycle_days': 7,         # S3 lifecycle policies <7 days = aggressive
    'new_role_grace_period_minutes': 5,     # Delete overly permissive roles created in last 5 min
}

# Slack alert colors for Guardian notifications
GUARDIAN_ALERT_COLORS = {
    CRITICAL: '#8B0000',        # Dark red
    HIGH: '#FF0000',            # Red
    MEDIUM: '#FF4500',          # Orange-red
    LOW: '#FFA500',             # Orange
    INFO: '#0000FF',            # Blue
}

# IAM password policy requirements (Guardian will revert to these on weakening)
SECURE_PASSWORD_POLICY = {
    'MinimumPasswordLength': 14,
    'RequireSymbols': True,
    'RequireNumbers': True,
    'RequireUppercaseCharacters': True,
    'RequireLowercaseCharacters': True,
    'AllowUsersToChangePassword': True,
    'MaxPasswordAge': 90,
    'PasswordReusePrevention': 24,
    'HardExpiry': False,
}
