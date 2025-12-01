# Security Policy

## Supported Versions

We release patches for security vulnerabilities. Which versions are eligible for receiving such patches depends on the CVSS v3.0 Rating:

| Version | Supported          |
| ------- | ------------------ |
| 1.0.x   | :white_check_mark: |
| < 1.0   | :x:                |

## Reporting a Vulnerability

**Please do not open public issues for security vulnerabilities.**

We take security seriously. If you discover a security vulnerability in Praetor, please follow these steps:

### 1. DO NOT Open a Public Issue

Creating a public issue gives attackers information about the vulnerability before it can be fixed.

### 2. Email Security Concerns Privately

Send details to: **[Create a private GitHub Security Advisory instead]**

Or open a [GitHub Security Advisory](https://github.com/ADPer0705/praetor/security/advisories/new)

### 3. Include These Details

- **Description**: What is the vulnerability?
- **Impact**: What can an attacker do?
- **Steps to Reproduce**: How to trigger the vulnerability
- **Affected Versions**: Which versions are vulnerable
- **Suggested Fix**: If you have one (optional)
- **Your Contact Info**: For follow-up questions

### 4. What to Expect

- **Acknowledgment**: Within 48 hours
- **Initial Assessment**: Within 1 week
- **Status Updates**: Every week until resolved
- **Fix Timeline**: Critical issues within 30 days, others within 90 days
- **Public Disclosure**: After fix is released and users have time to update

## Security Considerations for Deploying Praetor

### Lambda Function URL Security

**Issue**: The Auditor's Function URL is public by default.

**Risk**: Anyone with the URL can view your security report.

**Mitigations**:
1. Use AWS IAM authentication instead of NONE:
   ```yaml
   FunctionUrlConfig:
     AuthType: AWS_IAM
   ```
2. Implement API Gateway with authentication
3. Store reports in private S3 bucket instead
4. Rotate URL by redeploying with new function name

### Slack Webhook Security

**Issue**: Webhook URL allows posting to your Slack channel.

**Risk**: If exposed, attackers can spam your channel.

**Mitigations**:
1. Never commit webhook URL to git
2. Use AWS Secrets Manager for production:
   ```python
   import boto3
   secrets = boto3.client('secretsmanager')
   webhook = secrets.get_secret_value(SecretId='praetor/slack')['SecretString']
   ```
3. Rotate webhook if compromised:
   - Slack App → Incoming Webhooks → Delete → Create new
   - Update Lambda environment variable
4. Monitor Slack for unauthorized messages

### IAM Permissions

**Issue**: Guardian has write permissions to modify AWS resources.

**Risk**: If compromised, Lambda could be used to attack your infrastructure.

**Mitigations**:
1. Review IAM policies in `template.yaml`
2. Enable CloudTrail logging of Lambda invocations
3. Set up CloudWatch alarms for unusual Lambda activity:
   ```yaml
   - Lambda invocations > 1000/hour
   - Lambda errors > 10/hour
   - Lambda duration > 30 seconds
   ```
4. Use AWS Organizations SCPs to limit Lambda in production
5. Test in non-production environment first

### CloudTrail Log Integrity

**Issue**: CloudTrail logs contain sensitive security event data.

**Risk**: Unauthorized access or tampering.

**Mitigations**:
1. Enable log file validation (already enabled in template)
2. Encrypt logs with KMS (optional, costs extra):
   ```yaml
   KMSKeyId: !Ref CloudTrailKMSKey
   ```
3. Set S3 bucket policy to deny unencrypted puts
4. Enable S3 Object Lock for compliance (optional)
5. Use S3 Access Logging to track who reads logs

### Lambda Code Injection

**Issue**: If CloudTrail events are not sanitized, code injection is possible.

**Risk**: Malicious event payloads could exploit Lambda.

**Mitigations**:
1. Never use `eval()` on event data (we don't)
2. Validate event structure before processing
3. Use parameterized boto3 calls (we do)
4. Keep dependencies updated (boto3, python)
5. Enable Lambda code signing (optional, for compliance)

### Credential Exposure

**Issue**: Lambda logs may contain sensitive data.

**Risk**: Credentials leaked to CloudWatch Logs.

**Mitigations**:
1. Never log secrets or access keys
2. Mask IAM ARNs in logs (optional):
   ```python
   arn.replace(account_id, "***")
   ```
3. Set CloudWatch Logs retention to 7-14 days
4. Encrypt CloudWatch Logs with KMS (optional)
5. Restrict IAM access to CloudWatch Logs

## Known Security Limitations

### 1. In-Memory State (Brute Force Tracking)

**Limitation**: Brute force detection resets on Lambda cold start.

**Impact**: Attacker can evade detection by waiting for cold start.

**Mitigation**: Planned DynamoDB persistence in v1.1.0.

**Workaround**: Monitor CloudWatch Logs for patterns manually.

### 2. Single Region Monitoring

**Limitation**: Guardian only monitors events in deployed region.

**Impact**: Attacks in other regions not detected.

**Mitigation**: Deploy Praetor to multiple regions or use multi-region trail.

**Workaround**: Review CloudTrail logs from all regions weekly.

### 3. CloudTrail Delivery Latency

**Limitation**: Events reach EventBridge in 5-15 minutes.

**Impact**: Attacks have 5-15 minute window before remediation.

**Mitigation**: None - this is CloudTrail's delivery SLA.

**Workaround**: Use AWS Config Rules for instant detection (costs $$).

### 4. No Dead Letter Queue

**Limitation**: Failed remediations are not retried.

**Impact**: Some threats may not be remediated.

**Mitigation**: Planned DLQ support in v1.1.0.

**Workaround**: Monitor Lambda error metrics and Slack for failures.

### 5. Slack as Single Alert Channel

**Limitation**: No failover if Slack is down.

**Impact**: Alerts may be lost during Slack outages.

**Mitigation**: Planned multi-channel alerting in v1.1.0.

**Workaround**: Monitor Lambda logs as backup alert source.

## Compliance Considerations

### GDPR Compliance

If deploying in EU regions:
- CloudTrail logs may contain IP addresses (personal data)
- Implement data retention policies (90-day default is compliant)
- Add data processing agreement (DPA) with AWS
- Document data flows in privacy policy

### HIPAA Compliance

If handling healthcare data:
- Enable CloudTrail log encryption with KMS
- Use S3 Object Lock for log immutability
- Sign Business Associate Agreement (BAA) with AWS
- Enable access logging for all S3 buckets
- Document security controls in HIPAA documentation

### PCI-DSS Compliance

If handling payment data:
- Encrypt all logs at rest and in transit
- Implement least-privilege IAM policies
- Enable MFA for all AWS users (checked by Auditor)
- Quarterly security reviews
- Annual penetration testing

### SOC 2 Compliance

If required for enterprise customers:
- Document security architecture
- Implement change management process
- Enable audit logging for all changes
- Quarterly access reviews
- Annual third-party audit

## Secure Deployment Checklist

- [ ] Review all IAM policies before deploying
- [ ] Use AWS Secrets Manager for webhook URLs in production
- [ ] Enable CloudTrail in all regions
- [ ] Set up CloudWatch alarms for Lambda errors
- [ ] Test in non-production environment first
- [ ] Document incident response procedures
- [ ] Train team on Slack alerts and remediation
- [ ] Schedule quarterly security reviews
- [ ] Keep dependencies updated (boto3, python)
- [ ] Monitor AWS Security Bulletins for Lambda/CloudTrail

## Incident Response

If you suspect Praetor has been compromised:

1. **Isolate**: Disable Guardian Lambda immediately
   ```bash
   aws lambda update-function-configuration \
     --function-name praetor-PraetorGuardianFunction-xxx \
     --environment Variables={}
   ```

2. **Investigate**: Check CloudWatch Logs for unusual activity
   ```bash
   aws logs tail /aws/lambda/praetor-PraetorGuardianFunction-xxx --since 24h
   ```

3. **Rotate Credentials**:
   - Regenerate Slack webhook
   - Review IAM role permissions
   - Check for unauthorized API calls in CloudTrail

4. **Restore**: Deploy clean version from source control
   ```bash
   git pull origin main
   sam build
   sam deploy --force-upload
   ```

5. **Post-Mortem**: Document what happened and how to prevent recurrence

## Security Best Practices

### For Users

1. **Keep Updated**: Update to latest version within 30 days of release
2. **Review Permissions**: Audit IAM policies quarterly
3. **Monitor Logs**: Check CloudWatch Logs weekly for anomalies
4. **Test Alerts**: Send test Slack alerts monthly to verify integration
5. **Backup Config**: Store `template.yaml` and parameters in version control
6. **Document Changes**: Track all customizations for security reviews

### For Contributors

1. **Code Review**: All PRs require review before merge
2. **Dependency Scanning**: Run `pip audit` before committing
3. **Secret Scanning**: Use git-secrets or similar tool
4. **Static Analysis**: Run flake8 and mypy before submitting PR
5. **Test Security**: Include security test cases for new features
6. **Document Risks**: Note security implications in PR description

## Security Resources

- [AWS Security Best Practices](https://aws.amazon.com/security/best-practices/)
- [NIST Cybersecurity Framework](https://www.nist.gov/cyberframework)
- [OWASP Top 10](https://owasp.org/www-project-top-ten/)
- [CIS AWS Foundations Benchmark](https://www.cisecurity.org/benchmark/amazon_web_services)
- [AWS Well-Architected Security Pillar](https://docs.aws.amazon.com/wellarchitected/latest/security-pillar/welcome.html)

## Security Updates

Security updates will be released as patch versions (e.g., 1.0.1) and announced via:
- GitHub Security Advisories
- GitHub Releases page
- README security notice

Subscribe to releases to receive notifications:
```
Watch → Custom → Releases
```

---

**Last Updated**: November 24, 2025  
**Security Policy Version**: 1.0
