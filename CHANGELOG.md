# Changelog

All notable changes to Praetor will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [1.0.0] - 2025-11-24

### Added

#### Config Auditor
- Daily scheduled security audits at 8 AM UTC
- Interactive HTML dashboard with dark theme and filtering
- Slack integration with top 20 findings
- Five comprehensive audit modules:
  - **IAM Audit**: MFA coverage, access key age tracking, user inventory
  - **EC2 Audit**: Instance monitoring, SSH exposure detection, default security group usage
  - **S3 Audit**: Encryption status, access logging verification
  - **Network Audit**: VPC Flow Logs, NACL permissiveness, default VPC detection
  - **Logging Audit**: CloudTrail status, CloudWatch retention, AWS Config status
- Severity-based finding prioritization (CRITICAL → INFO)
- Resource inventory with counts and summaries
- Lambda Function URL for public report access

#### Guardian SOAR
- Real-time threat detection via CloudTrail + EventBridge
- Automatic remediation for 20+ attack vectors
- **Network Protection**:
  - SSH (port 22) exposure detection and auto-revocation
  - RDP (port 3389) exposure detection and auto-revocation
  - Database exposure protection (MySQL, PostgreSQL, MSSQL, MongoDB, Redis, CouchDB, Elasticsearch, Memcached, etcd, InfluxDB, Cassandra)
  - Additional service protection (Docker Registry, HTTP alternatives)
  - Security group rule tampering alerts
  - 17 total dangerous ports monitored
- **IAM Protection**:
  - Root account login detection
  - Console brute force detection with account locking
  - Privilege escalation detection and policy removal
  - Unauthorized access key creation and deletion
  - MFA device removal alerts
  - Password policy weakening detection and reversion
  - Service authentication brute force tracking
- **Compute Protection**:
  - Cryptomining instance detection (expensive instance types)
  - Unusual region detection
  - IMDSv1 enabling detection and IMDSv2 enforcement
  - Mass instance stop/termination alerts
  - Security group rule removal alerts
- **Storage Protection**:
  - Public bucket policy detection and removal
  - Public access block restoration
  - Encryption removal detection and restoration
  - S3 logging disablement alerts
  - Bucket deletion alerts
  - Versioning suspension detection and restoration
  - Aggressive lifecycle policy alerts
- Severity-based Slack alerts with color coding
- CloudWatch Logs integration for auditability
- Idempotent operations for safe retries

#### Infrastructure
- AWS SAM template for one-command deployment
- Multi-region CloudTrail with EventBridge integration
- S3 bucket for CloudTrail logs with 90-day lifecycle policy
- 20+ EventBridge rules for comprehensive event coverage
- IAM roles with least-privilege permissions
- Lambda functions with 128MB memory and 60s timeout
- CloudFormation outputs for key resources

#### Documentation
- Comprehensive README with feature matrix
- Complete deployment guide with troubleshooting
- Architecture documentation with data flow diagrams
- Event routing guide with pattern reference
- Slack integration guide with customization examples
- Per-service audit documentation (IAM, EC2, S3, Network, Logging)
- Per-service Guardian documentation (Identity, Compute, Storage, Network)
- Contributing guide with development workflow
- Code of conduct and community guidelines

### Technical Details

- **Runtime**: Python 3.12
- **Services**: Lambda, CloudTrail, EventBridge, S3
- **Cost**: ~$0/month for small environments (Free Tier optimized)
- **Deployment Time**: 3 minutes
- **Response Time**: <30 seconds (Guardian)
- **Detection Coverage**: 20+ attack vectors
- **Audit Checks**: 35+ security configurations
- **Protected Ports**: 17 dangerous services

### Dependencies
- boto3 (AWS SDK)
- python-dotenv (local development)

### License
- MIT License

---

## [Unreleased]

### Planned for v1.1.0
- DynamoDB persistence for brute force tracking
- S3 report archival with historical trending
- Additional audit checks (EBS encryption, public IP assignments)
- Enhanced Slack notifications with threading
- Custom port configuration via SAM parameters

### Planned for v2.0.0
- Multi-region Guardian deployment via StackSets
- RDS security audits
- EKS/ECS configuration checks
- Lambda function security scanning
- Web dashboard with React + API Gateway
- PagerDuty integration
- Custom remediation workflows
- Integration testing framework

### Planned for v3.0.0
- Machine learning anomaly detection
- Threat intelligence integration
- Automated incident response playbooks
- Multi-cloud support (Azure, GCP)
- Enterprise features (SSO, RBAC)
- Compliance reporting (CIS, NIST)

---

## Version History

- **1.0.0** (2025-11-24): Initial production release

---

## Migration Guides

### Upgrading from Beta to 1.0.0

No breaking changes. Deploy the new version:

```bash
git pull origin main
sam build
sam deploy
```

---

## Deprecation Notices

None at this time.

---

## Security Updates

For security-related changes, see [SECURITY.md](SECURITY.md).

---

## Acknowledgments

- National Forensic Sciences University
- AWS Security Best Practices documentation
- NIST Cybersecurity Framework
- Open source community contributors

---

[1.0.0]: https://github.com/ADPer0705/praetor/releases/tag/v1.0.0
[Unreleased]: https://github.com/ADPer0705/praetor/compare/v1.0.0...HEAD
