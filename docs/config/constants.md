# Constants Module Documentation

**File:** `praetor/config/constants.py`  
**Purpose:** Centralized constants, severity levels, and schemas for the Praetor Config Auditor

---

## Overview

The `constants.py` module provides shared constants used across all audit modules to ensure consistency in severity classification, finding structures, and security patterns.

---

## Severity Levels

### Constants

```python
CRITICAL = "CRITICAL"  # Immediate action required - active security threat
HIGH = "HIGH"          # High priority - significant security risk
MEDIUM = "MEDIUM"      # Medium priority - should be addressed soon
LOW = "LOW"            # Low priority - minor issue or best practice
INFO = "INFO"          # Informational - no action required
```

### Severity Order

```python
SEVERITY_ORDER = {
    CRITICAL: 0,  # Highest priority
    HIGH: 1,
    MEDIUM: 2,
    LOW: 3,
    INFO: 4      # Lowest priority
}
```

### When to Use Each Level

| Severity | Use When | Examples |
|----------|----------|----------|
| **CRITICAL** | Active exploitation possible, data breach imminent | SSH/RDP open to internet, publicly accessible databases, no CloudTrail |
| **HIGH** | Significant security risk, but requires additional conditions | Unencrypted RDS, no MFA on IAM users, secrets in Lambda env vars |
| **MEDIUM** | Security best practice violation, moderate risk | Access keys >90 days old, no versioning on S3, KMS rotation disabled |
| **LOW** | Minor issue, defensive measure | Detailed monitoring disabled, CloudWatch log retention not set |
| **INFO** | Informational, no action required | Resource counts, configuration summaries |

---

## Finding Structure

### TypedDict Definition

```python
class Finding(TypedDict, total=False):
    resource_id: str                      # Required: AWS resource identifier
    resource_type: str                    # Required: Type of resource
    issue: str                            # Required: Human-readable description
    severity: str                         # Required: One of the severity levels above
    metadata: Optional[Dict[str, Any]]    # Optional: Additional context
```

### Example Usage

```python
from praetor.config.constants import Finding, CRITICAL

# Create a finding
finding: Finding = {
    'resource_id': 'sg-0123456789abcdef',
    'resource_type': 'security_group',
    'issue': 'Security group allows SSH (port 22) from 0.0.0.0/0',
    'severity': CRITICAL,
    'metadata': {
        'vpc_id': 'vpc-12345',
        'group_name': 'default',
        'port': 22
    }
}
```

---

## Dangerous Ports

Network ports that should **never** be exposed to `0.0.0.0/0` (the entire internet).

### Dictionary Structure

```python
DANGEROUS_PORTS: Dict[int, Dict[str, str]] = {
    port_number: {
        'name': 'Service Name',
        'severity': SEVERITY_LEVEL
    }
}
```

### Port Categories

#### Remote Access (CRITICAL)

| Port | Service | Risk |
|------|---------|------|
| 22 | SSH | Brute force attacks, unauthorized access |
| 23 | Telnet | Unencrypted credentials, legacy protocol |
| 3389 | RDP | Ransomware vector, Windows exploitation |

#### File Sharing (CRITICAL/HIGH)

| Port | Service | Risk |
|------|---------|------|
| 445 | SMB | WannaCry, NotPetya, EternalBlue |
| 139 | NetBIOS | Information disclosure, SMB attacks |
| 21 | FTP | Unencrypted file transfer |

#### Databases (HIGH)

| Port | Service | Risk |
|------|---------|------|
| 3306 | MySQL | Data breach, SQL injection escalation |
| 5432 | PostgreSQL | Unauthorized data access |
| 1433 | MS SQL Server | Data exfiltration |
| 1521 | Oracle | Enterprise data exposure |
| 27017 | MongoDB | NoSQL injection, data leaks |
| 6379 | Redis | In-memory data exposure, code execution |
| 5984 | CouchDB | Document database exposure |
| 9042 | Cassandra | Distributed database access |

#### Search & Cache (HIGH)

| Port | Service | Risk |
|------|---------|------|
| 9200 | Elasticsearch | Data exposure, cluster control |
| 9300 | Elasticsearch Cluster | Node hijacking |
| 11211 | Memcached | DDoS amplification, cache poisoning |

#### Orchestration (HIGH)

| Port | Service | Risk |
|------|---------|------|
| 2379 | etcd Client | Kubernetes secrets exposure |
| 2380 | etcd Peer | Cluster manipulation |
| 8086 | InfluxDB | Time-series data breach |

#### Development (MEDIUM)

| Port | Service | Risk |
|------|---------|------|
| 5000 | Docker Registry | Container image theft |
| 8080 | HTTP Alt | Proxy misconfiguration |
| 8443 | HTTPS Alt | TLS misconfiguration |
| 8888 | Jupyter Notebook | Remote code execution |
| 9090 | Prometheus | Metrics exposure |

### Usage in Audits

```python
from praetor.config.constants import DANGEROUS_PORTS, CRITICAL

def check_security_group(sg):
    for rule in sg['IpPermissions']:
        from_port = rule.get('FromPort')
        
        if from_port in DANGEROUS_PORTS:
            port_info = DANGEROUS_PORTS[from_port]
            
            return {
                'issue': f"{port_info['name']} (port {from_port}) exposed to internet",
                'severity': port_info['severity']
            }
```

---

## Sensitive Patterns

Keywords indicating sensitive data in variable/parameter names.

```python
SENSITIVE_PATTERNS: List[str] = [
    'password',      # Database/user passwords
    'secret',        # API secrets
    'api_key',       # Third-party API keys
    'token',         # Auth tokens
    'credential',    # AWS/service credentials
    'private_key',   # SSH/encryption keys
    'access_key',    # AWS access keys
    # ... (see constants.py for full list)
]
```

### Usage

Used by `lambda_audit.py` and `secrets_audit.py` to detect hardcoded secrets:

```python
from praetor.config.constants import SENSITIVE_PATTERNS

def is_sensitive(env_var_name):
    name_lower = env_var_name.lower()
    return any(pattern in name_lower for pattern in SENSITIVE_PATTERNS)

# Example
is_sensitive("DATABASE_PASSWORD")  # True
is_sensitive("API_ENDPOINT")       # False
```

---

## Deprecated Runtimes

Lambda runtimes that are no longer supported by AWS.

```python
DEPRECATED_RUNTIMES: List[str] = [
    # Python
    'python2.7',    # Deprecated: July 2021
    'python3.6',    # Deprecated: July 2022
    'python3.7',    # Deprecated: November 2023
    
    # Node.js
    'nodejs10.x',   # Deprecated: July 2021
    'nodejs12.x',   # Deprecated: March 2023
    'nodejs14.x',   # Deprecated: November 2023
    
    # Ruby, .NET, Java, Go
    # ... (see constants.py for complete list)
]

EOL_SOON_RUNTIMES: List[str] = [
    'python3.8',    # EOL: October 2024
    'nodejs16.x',   # EOL: March 2024
]
```

### Usage

```python
from praetor.config.constants import DEPRECATED_RUNTIMES, HIGH, MEDIUM

runtime = function['Runtime']

if runtime in DEPRECATED_RUNTIMES:
    severity = HIGH
    message = f"Deprecated runtime: {runtime}"
elif runtime in EOL_SOON_RUNTIMES:
    severity = MEDIUM
    message = f"Runtime approaching EOL: {runtime}"
```

---

## Resource Types

Standardized resource type identifiers for consistent reporting.

```python
RESOURCE_TYPES = {
    # Compute
    'EC2_INSTANCE': 'ec2_instance',
    'EC2_SECURITY_GROUP': 'ec2_security_group',
    'EC2_EBS_VOLUME': 'ec2_ebs_volume',
    
    # Storage
    'S3_BUCKET': 's3_bucket',
    
    # Identity
    'IAM_USER': 'iam_user',
    'IAM_ROLE': 'iam_role',
    
    # Database
    'RDS_INSTANCE': 'rds_instance',
    
    # Serverless
    'LAMBDA_FUNCTION': 'lambda_function',
    
    # ... (see constants.py for complete list)
}
```

---

## Default Thresholds

Configurable thresholds for audit checks.

```python
DEFAULT_THRESHOLDS = {
    'max_secret_age_days': 90,          # Secrets rotation interval
    'max_access_key_age_days': 90,      # IAM key rotation
    'max_unused_days': 90,              # Unused resource detection
    'max_password_age_days': 90,        # Password expiration
    'max_lambda_timeout_seconds': 900,  # Lambda timeout (15 min)
}
```

### Override via Environment Variables

```bash
# .env file
IAM_MAX_ACCESS_KEY_AGE_DAYS=60
LAMBDA_MAX_TIMEOUT_SECONDS=600
```

```python
import os
from praetor.config.constants import DEFAULT_THRESHOLDS

max_age = int(os.getenv('IAM_MAX_ACCESS_KEY_AGE_DAYS', 
                        DEFAULT_THRESHOLDS['max_access_key_age_days']))
```

---

## Best Practices

### ✅ DO

- Always use severity constants (`CRITICAL`, `HIGH`, etc.) - never hardcode strings
- Follow the `Finding` TypedDict structure for type safety
- Reference `DANGEROUS_PORTS` for network security checks
- Use `SENSITIVE_PATTERNS` for secret detection
- Check `DEPRECATED_RUNTIMES` for Lambda audits

### ❌ DON'T

- Don't create custom severity levels
- Don't hardcode port numbers or service names
- Don't duplicate pattern lists in multiple files
- Don't modify constants at runtime

---

## Related Documentation

- [Inventory Module](./inventory.md) - AWS resource fetching
- [IAM Audit](./iam-config.md) - IAM security checks
- [EC2 Audit](./ec2-config.md) - EC2 and security group audits
- [Reporter](./reporter.md) - Reporting and visualization

---

*Last Updated: November 26, 2025*
