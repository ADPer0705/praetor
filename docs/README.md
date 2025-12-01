# Praetor Documentation Index

**Version:** 1.0.0  
**Last Updated:** November 26, 2025  
**Status:** Config Auditor (Production) | Guardian SOAR (In Development)

---

## 📚 Documentation Overview

This is the complete documentation index for the Praetor AWS Security Auditing Platform.

### Current Status

- ✅ **Config Auditor:** Production ready with 170+ security checks
- 🚧 **Guardian SOAR:** In development, expected Q1 2026

---

## 🚀 Getting Started

### For New Users

1. **[README.md](../README.md)** - Start here for project overview and quick deploy
2. **Prerequisites Setup:**
   - AWS CLI v2+ installed and configured
   - AWS SAM CLI v1.100+ installed
   - Python 3.12+ installed
   - AWS account with appropriate IAM permissions
3. **Deploy:**
   ```bash
   git clone https://github.com/ADPer0705/praetor.git
   cd praetor
   sam build
   sam deploy --guided
   ```

### For Local Development

1. **Setup Python Environment:**
   ```bash
   pyenv virtualenv 3.12 praetor
   pyenv activate praetor
   pip install -r requirements.txt
   ```

2. **Configure AWS Credentials:**
   - Create `.env` file with AWS credentials
   - Or use `aws configure` for persistent setup
   - Or use IAM role when running on EC2/Lambda

3. **Run Local Audit:**
   ```bash
   make audit
   ```

---

## 📖 Core Documentation

### Config Auditor (Production Ready)

| Document | Description | Status |
|----------|-------------|--------|
| **[config/README.md](./config/README.md)** | Complete module overview, architecture, API reference | ✅ Complete |
| **[config/constants.md](./config/constants.md)** | Severity levels, finding schemas, dangerous ports | ✅ Complete |
| **[config/iam-config.md](./config/iam-config.md)** | IAM audit functions and configuration | 📝 Planned |
| **[config/ec2-config.md](./config/ec2-config.md)** | EC2 and security group audits | 📝 Planned |
| **[config/s3-config.md](./config/s3-config.md)** | S3 bucket security checks | 📝 Planned |
| **[config/network-config.md](./config/network-config.md)** | VPC and network security | 📝 Planned |
| **[config/logging-config.md](./config/logging-config.md)** | CloudTrail and logging audits | 📝 Planned |

### Guardian SOAR (In Development)

| Document | Description | Status |
|----------|-------------|--------|
| **guardian/README.md** | Real-time threat detection overview | 🚧 Q1 2026 |
| **guardian/identity-attacks.md** | IAM attack patterns and remediation | 🚧 Q1 2026 |
| **guardian/compute-attacks.md** | EC2 attack detection | 🚧 Q1 2026 |
| **guardian/storage-attacks.md** | S3 threat response | 🚧 Q1 2026 |
| **guardian/network-attacks.md** | Network security automation | 🚧 Q1 2026 |

### Deployment & Operations

| Document | Description | Status |
|----------|-------------|--------|
| **deployment.md** | AWS SAM deployment guide | 📝 Planned |
| **architecture.md** | System architecture deep dive | 📝 Planned |
| **slack-integration.md** | Slack webhook setup and customization | 📝 Planned |
| **testing.md** | Unit and integration testing guide | 📝 Planned |
| **event-routing.md** | EventBridge pattern documentation (Guardian) | 🚧 Q1 2026 |

---

## 🎯 Quick Reference

### Security Checks by Service

```
IAM ..................... 8 audit functions (MFA, keys, policies)
S3 ...................... 4 audit functions (encryption, public access)
EC2 ..................... 6 audit functions (monitoring, SSH, IMDSv2)
RDS ..................... 5 audit functions (encryption, backups)
Lambda .................. 5 audit functions (runtimes, secrets)
KMS ..................... 4 audit functions (rotation, state)
Secrets Manager ......... 3 audit functions (rotation, access)
Network ................. 5 audit functions (Flow Logs, NACLs)
Logging ................. 4 audit functions (CloudTrail, CloudWatch)
───────────────────────────────────────────────────────
TOTAL ................... 170+ security checks
```

### Severity Levels

```python
CRITICAL  # Immediate action required - active security threat
HIGH      # High priority - significant security risk
MEDIUM    # Medium priority - should be addressed soon
LOW       # Low priority - minor issue or best practice
INFO      # Informational - no action required
```

### Finding Structure

All audit functions return findings in this standardized format:

```python
{
    'resource_id': 'my-bucket-name',        # AWS resource identifier
    'resource_type': 's3_bucket',           # Resource type
    'issue': 'Bucket is publicly accessible',  # Description
    'severity': 'CRITICAL',                 # Severity level
    'metadata': {                           # Optional context
        'bucket_arn': 'arn:aws:s3:::my-bucket',
        'region': 'us-east-1'
    }
}
```

---

## 🛠️ Development Guides

### Adding New Audit Checks

1. **Create audit function** in appropriate module (`praetor/config/<service>_audit.py`)
2. **Follow the pattern:**
   ```python
   from praetor.config.constants import Finding, SEVERITY
   from typing import List
   
   def audit_my_check(inventory, resources) -> List[Finding]:
       """
       Docstring explaining what the check does.
       
       Args:
           inventory: AWSInventory instance
           resources: List of resources to audit
           
       Returns:
           List of finding dictionaries
       """
       findings: List[Finding] = []
       # Audit logic here
       return findings
   ```
3. **Add to auditor.py** to include in scans
4. **Add unit tests** in `tests/config/`
5. **Update documentation** (module docstring + this index)

### Code Style Guidelines

- ✅ Use type hints for all function signatures
- ✅ Write comprehensive docstrings (Google style)
- ✅ Import severity constants from `praetor.config.constants`
- ✅ Return `List[Finding]` for consistency
- ✅ Handle boto3 `ClientError` exceptions gracefully
- ✅ Return empty lists `[]` on errors, not `None`
- ✅ Keep audit logic separate from AWS API calls (use `inventory.py`)

---

## 🧪 Testing

### Unit Tests

```bash
# Run all tests
pytest tests/ -v

# Run specific module tests
pytest tests/config/test_iam_audit.py -v

# Run with coverage
pytest --cov=praetor tests/
```

### Integration Tests (requires AWS credentials)

```bash
# Test with real AWS resources
pytest tests/integration/ -v --aws-profile=test-account
```

### Local Audit

```bash
# Run full audit locally
make audit

# View generated report
make report
```

---

## 📊 Architecture Overview

### Data Flow (Config Auditor)

```
EventBridge Schedule (cron: daily @ 8 AM UTC)
    ↓
Auditor Lambda Function
    ↓
inventory.py → Fetch AWS resources (boto3)
    ↓
*_audit.py → Run security checks
    ↓
reporter.py → Generate HTML + Slack alert
    ↓
Lambda Function URL + Slack Webhook
```

### Module Structure

```
praetor/config/
├── constants.py       # Shared constants (severity, ports, patterns)
├── inventory.py       # Data access layer (all boto3 calls)
├── reporter.py        # Report generation (HTML + Slack)
│
├── iam_audit.py       # IAM security audits
├── s3_audit.py        # S3 bucket audits
├── ec2_audit.py       # EC2 instance audits
├── rds_audit.py       # RDS database audits
├── lambda_audit.py    # Lambda function audits
├── kms_audit.py       # KMS key audits
├── secrets_audit.py   # Secrets Manager audits
├── network_audit.py   # VPC and network audits
└── logging_audit.py   # CloudTrail and logging audits
```

---

## 🔗 External Resources

### AWS Documentation

- [AWS Security Best Practices](https://docs.aws.amazon.com/security/)
- [AWS Well-Architected Framework - Security Pillar](https://docs.aws.amazon.com/wellarchitected/latest/security-pillar/)
- [CIS AWS Foundations Benchmark](https://www.cisecurity.org/benchmark/amazon_web_services)

### Praetor Resources

- **GitHub Repository:** https://github.com/ADPer0705/praetor
- **Issues:** https://github.com/ADPer0705/praetor/issues
- **Contributing:** [../CONTRIBUTING.md](../CONTRIBUTING.md)
- **Security Policy:** [../SECURITY.md](../SECURITY.md)
- **License:** MIT - [../LICENSE](../LICENSE)

---

## 🚦 Project Status

### Current Release: v1.0.0

**Config Auditor:** ✅ Production Ready
- 11 audit modules fully implemented
- 170+ security checks operational
- Interactive HTML dashboard
- Slack integration
- Comprehensive documentation

**Guardian SOAR:** 🚧 In Development (Q1 2026)
- Real-time CloudTrail event monitoring
- Automatic security remediation
- EventBridge pattern matching
- Multi-service threat response

---

## 💬 Support

### Getting Help

1. **Documentation:** Start with [README.md](../README.md) and this index
2. **Config Auditor:** See [config/README.md](./config/README.md) for detailed API docs
3. **Issues:** Open a GitHub issue with the `question` label
4. **Contributing:** See [CONTRIBUTING.md](../CONTRIBUTING.md) for guidelines

### Common Questions

**Q: Can I run Praetor in multiple AWS accounts?**  
A: Currently, Praetor audits a single account. Multi-account support is planned for v2.0.

**Q: How much does Praetor cost to run?**  
A: ~$0-5/month for small deployments (<50 resources) using AWS Free Tier.

**Q: Can I customize the security checks?**  
A: Yes! See the "Adding New Audit Checks" section above.

**Q: When will Guardian SOAR be available?**  
A: Planned for Q1 2026. Follow the repository for updates.

**Q: Can I use Praetor for compliance reporting (SOC 2, ISO 27001)?**  
A: Praetor provides security findings that can support compliance efforts, but is not a complete compliance solution. Consult with your compliance team.

---

## 📝 Documentation Conventions

### Status Indicators

- ✅ **Complete** - Documentation is comprehensive and up-to-date
- 📝 **Planned** - Documentation is planned but not yet written
- 🚧 **In Development** - Feature/documentation under active development
- ⚠️ **Deprecated** - Documentation for deprecated features

### Version Information

This documentation is maintained for the current stable release (v1.0.0).  
For older versions, see the `docs/` directory in the corresponding git tag.

---

*Last Updated: November 26, 2025*  
*Maintained by: Praetor Security Team*
