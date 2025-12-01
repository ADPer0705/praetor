# Contributing to Praetor

Thank you for your interest in contributing to Praetor! This document provides guidelines and instructions for contributing.

## Table of Contents

1. [Code of Conduct](#code-of-conduct)
2. [Getting Started](#getting-started)
3. [Development Setup](#development-setup)
4. [Project Structure](#project-structure)
5. [Making Changes](#making-changes)
6. [Testing](#testing)
7. [Submitting Changes](#submitting-changes)
8. [Coding Standards](#coding-standards)
9. [Documentation](#documentation)
10. [Community](#community)

## Code of Conduct

### Our Pledge

We are committed to providing a welcoming and inspiring community for all. Please be respectful and constructive in all interactions.

### Expected Behavior

- Use welcoming and inclusive language
- Respect differing viewpoints and experiences
- Accept constructive criticism gracefully
- Focus on what is best for the community
- Show empathy towards other community members

### Unacceptable Behavior

- Trolling, insulting comments, or personal attacks
- Public or private harassment
- Publishing others' private information
- Other conduct inappropriate in a professional setting

## Getting Started

### Ways to Contribute

- **Bug Reports:** Found a bug? Open an issue with detailed reproduction steps
- **Feature Requests:** Have an idea? Open an issue to discuss it
- **Code Contributions:** Fix bugs or implement new features
- **Documentation:** Improve docs, add examples, fix typos
- **Testing:** Write tests, report test coverage gaps
- **Security:** Report vulnerabilities privately

### Priority Contribution Areas

1. **AWS Service Coverage**
   - RDS security audits
   - EKS/ECS configuration checks
   - Lambda function security
   - ECR image scanning
   - API Gateway security

2. **Detection Improvements**
   - New attack patterns
   - Improved heuristics
   - False positive reduction
   - Performance optimization

3. **Integration & Alerting**
   - PagerDuty integration
   - Microsoft Teams webhooks
   - Email notifications via SES
   - Custom webhook formats

4. **Testing & Quality**
   - Unit tests for audit modules
   - Integration tests for Guardian
   - Mock CloudTrail events
   - Performance benchmarks

## Development Setup

### Prerequisites

- Python 3.12+
- AWS CLI configured
- AWS SAM CLI (v1.100+)
- Git

### Local Setup

```bash
# 1. Fork the repository on GitHub
# 2. Clone your fork
git clone https://github.com/yourusername/praetor.git
cd praetor

# 3. Add upstream remote
git remote add upstream https://github.com/ADPer0705/praetor.git

# 4. Create virtual environment
python3 -m venv venv
source venv/bin/activate  # On Windows: venv\Scripts\activate

# 5. Install dependencies
pip install -r requirements.txt

# 6. Install development dependencies
pip install pytest pytest-cov black flake8 mypy boto3-stubs

# 7. Verify setup
sam build
sam validate --region us-east-1 --lint
```

### Development Environment

Use the recommended VS Code extensions:
- Python
- AWS Toolkit
- YAML
- GitLens

Or configure your preferred editor with:
- Python language server (Pylance recommended)
- Linter (flake8)
- Formatter (black)
- Type checker (mypy)

## Project Structure

```
praetor/
├── app.py                    # Auditor Lambda entry point
├── guardian_app.py           # Guardian Lambda entry point
├── template.yaml             # SAM template
├── requirements.txt          # Production dependencies
├── pyproject.toml           # Development tools configuration
│
├── praetor/
│   ├── utils.py             # Shared utilities
│   ├── config/              # Auditor modules
│   │   ├── inventory.py     # AWS API wrapper (data access)
│   │   ├── *_audit.py       # Audit logic modules
│   │   └── reporter.py      # Report generation
│   └── guardian/            # Guardian SOAR modules
│       ├── iam.py          # IAM attack handlers
│       ├── compute.py      # EC2 attack handlers
│       ├── storage.py      # S3 attack handlers
│       └── network.py      # Network attack handlers
│
├── tests/                   # Test suite (to be expanded)
│   ├── unit/               # Unit tests
│   ├── integration/        # Integration tests
│   └── fixtures/           # Test data
│
└── docs/                   # Documentation
    ├── config/             # Auditor documentation
    ├── guardian/           # Guardian documentation
    └── *.md               # Guides
```

### Module Responsibilities

**`praetor/config/inventory.py`**
- ONLY file that makes boto3 API calls for auditing
- Handles pagination, error handling, retries
- Returns normalized data structures

**`praetor/config/*_audit.py`**
- Pure business logic (no boto3 calls)
- Takes inventory data as input
- Returns list of findings

**`praetor/guardian/*.py`**
- Event handlers for specific services
- Detection + remediation logic
- Slack alerting

**`app.py` & `guardian_app.py`**
- Lambda entry points
- Event routing
- Error handling

## Making Changes

### Branch Naming

Use descriptive branch names:
- `feature/add-rds-audits` - New features
- `fix/iam-policy-detection` - Bug fixes
- `docs/update-deployment-guide` - Documentation
- `test/guardian-integration` - Tests
- `refactor/inventory-layer` - Code refactoring

### Commit Messages

Follow conventional commits:

```
type(scope): subject

body (optional)

footer (optional)
```

**Types:**
- `feat`: New feature
- `fix`: Bug fix
- `docs`: Documentation changes
- `test`: Adding or updating tests
- `refactor`: Code refactoring
- `perf`: Performance improvements
- `chore`: Maintenance tasks

**Examples:**
```
feat(guardian): add RDP exposure detection

Extends network protection to detect and block RDP (port 3389)
exposure to 0.0.0.0/0, following same pattern as SSH protection.

Closes #42

---

fix(auditor): handle missing bucket encryption config

Some buckets may not have encryption configuration at all.
Handle boto3 NoSuchBucketEncryption exception gracefully.

Fixes #38

---

docs(deployment): add troubleshooting for CloudTrail delays

Added section explaining 5-15 minute CloudTrail delivery latency
and how it affects Guardian response times.
```

### Adding New Audit Checks

1. **Identify the service** (IAM, EC2, S3, etc.)

2. **Add inventory method** if needed (`praetor/config/inventory.py`):
   ```python
   def get_rds_instances(self):
       """Fetch all RDS instances with encryption status."""
       try:
           response = self.rds.describe_db_instances()
           return [{
               'identifier': db['DBInstanceIdentifier'],
               'encrypted': db.get('StorageEncrypted', False),
               'engine': db['Engine']
           } for db in response['DBInstances']]
       except Exception as e:
           print(f"Error fetching RDS instances: {e}")
           return []
   ```

3. **Create/update audit module** (`praetor/config/rds_audit.py`):
   ```python
   def audit_rds_encryption(inventory):
       """Check if RDS instances are encrypted."""
       findings = []
       instances = inventory.get_rds_instances()
       
       for instance in instances:
           if not instance['encrypted']:
               findings.append({
                   'resource_type': 'RDS Instance',
                   'resource_id': instance['identifier'],
                   'severity': 'HIGH',
                   'finding': 'Encryption at rest not enabled',
                   'recommendation': 'Enable encryption for data protection'
               })
       
       return findings
   ```

4. **Integrate in app.py**:
   ```python
   from praetor.config import rds_audit
   
   # In lambda_handler:
   all_findings.extend(rds_audit.audit_rds_encryption(inventory))
   ```

5. **Add IAM permissions** in `template.yaml`:
   ```yaml
   - rds:DescribeDBInstances
   ```

6. **Document** in `docs/config/rds-config.md`

7. **Test** with real AWS environment

### Adding New Attack Patterns

1. **Define EventBridge pattern** in `template.yaml`:
   ```yaml
   RDSEncryptionDisabled:
     Type: EventBridgeRule
     Properties:
       Pattern:
         source:
           - aws.rds
         detail-type:
           - AWS API Call via CloudTrail
         detail:
           eventName:
             - ModifyDBInstance
   ```

2. **Add IAM permissions** for remediation:
   ```yaml
   - rds:ModifyDBInstance
   - rds:DescribeDBInstances
   ```

3. **Create handler** in appropriate module:
   ```python
   # praetor/guardian/database.py
   
   def handle_rds_encryption_change(detail, slack_webhook_url):
       """Detect and alert on RDS encryption changes."""
       request_params = detail.get('requestParameters', {})
       db_instance = request_params.get('dBInstanceIdentifier')
       
       # Check if encryption was disabled
       if 'storageEncrypted' in request_params:
           if not request_params['storageEncrypted']:
               actor = detail.get('userIdentity', {}).get('arn', 'Unknown')
               
               msg = (
                   f"🚨 *RDS ENCRYPTION DISABLED*\n"
                   f"*Instance:* `{db_instance}`\n"
                   f"*Actor:* `{actor}`\n"
                   f"*Risk:* Unencrypted data at rest\n"
                   f"*Action Required:* Re-enable encryption immediately"
               )
               
               if slack_webhook_url:
                   send_slack_message(slack_webhook_url, msg, color="#ff0000")
   ```

4. **Update router** in `guardian_app.py`:
   ```python
   elif event_source == 'rds.amazonaws.com':
       from praetor.guardian import database
       database.handle_rds_encryption_change(event, slack_webhook_url)
   ```

5. **Document** in `docs/guardian/database-attacks.md`:
   - Attack vector description
   - Detection logic
   - Remediation actions
   - Event pattern
   - Required permissions
   - Test commands

6. **Test with real event**:
   ```bash
   # Trigger the event
   aws rds modify-db-instance \
     --db-instance-identifier test-db \
     --no-storage-encrypted
   
   # Wait 15 minutes for CloudTrail delivery
   # Check CloudWatch Logs
   aws logs tail /aws/lambda/praetor-PraetorGuardianFunction-xxx --follow
   ```

## Testing

### Unit Tests

```bash
# Run all tests
pytest

# Run with coverage
pytest --cov=praetor --cov-report=html

# Run specific test file
pytest tests/unit/test_iam_audit.py

# Run specific test
pytest tests/unit/test_iam_audit.py::test_mfa_detection
```

### Example Unit Test

```python
# tests/unit/test_iam_audit.py

import pytest
from praetor.config import iam_audit

def test_mfa_detection():
    """Test MFA coverage detection."""
    # Mock inventory data
    class MockInventory:
        def get_iam_users(self):
            return [
                {'username': 'alice', 'mfa_enabled': True},
                {'username': 'bob', 'mfa_enabled': False}
            ]
    
    inventory = MockInventory()
    findings = iam_audit.audit_iam_users(inventory)
    
    # Assert findings
    assert len(findings) == 1
    assert findings[0]['resource_id'] == 'bob'
    assert findings[0]['severity'] == 'HIGH'
    assert 'MFA' in findings[0]['finding']
```

### Integration Tests

```python
# tests/integration/test_guardian_network.py

import boto3
import pytest
from moto import mock_ec2

@mock_ec2
def test_ssh_exposure_remediation():
    """Test Guardian remediates SSH exposure."""
    # Setup mock EC2
    ec2 = boto3.client('ec2', region_name='us-east-1')
    
    # Create security group
    response = ec2.create_security_group(
        GroupName='test-sg',
        Description='Test security group'
    )
    sg_id = response['GroupId']
    
    # Open SSH to world
    ec2.authorize_security_group_ingress(
        GroupId=sg_id,
        IpPermissions=[{
            'FromPort': 22,
            'ToPort': 22,
            'IpProtocol': 'tcp',
            'IpRanges': [{'CidrIp': '0.0.0.0/0'}]
        }]
    )
    
    # Simulate Guardian event
    event = {
        'detail': {
            'eventName': 'AuthorizeSecurityGroupIngress',
            'requestParameters': {
                'groupId': sg_id,
                'ipPermissions': {
                    'items': [{
                        'fromPort': 22,
                        'toPort': 22,
                        'ipRanges': {'items': [{'cidrIp': '0.0.0.0/0'}]}
                    }]
                }
            }
        }
    }
    
    # Run Guardian
    from praetor.guardian import network
    network.process_security_group_change(event, None)
    
    # Verify rule was revoked
    rules = ec2.describe_security_groups(GroupIds=[sg_id])
    ip_permissions = rules['SecurityGroups'][0]['IpPermissions']
    
    assert len(ip_permissions) == 0  # Rule should be removed
```

### Manual Testing

```bash
# 1. Deploy to test environment
sam build
sam deploy --config-env test

# 2. Trigger test events
aws ec2 authorize-security-group-ingress \
  --group-id sg-test \
  --protocol tcp --port 22 --cidr 0.0.0.0/0

# 3. Check CloudWatch Logs
aws logs tail /aws/lambda/praetor-PraetorGuardianFunction-test --follow

# 4. Verify Slack alert received

# 5. Confirm remediation worked
aws ec2 describe-security-groups --group-ids sg-test
```

## Submitting Changes

### Pull Request Process

1. **Sync with upstream**:
   ```bash
   git fetch upstream
   git checkout main
   git merge upstream/main
   ```

2. **Create feature branch**:
   ```bash
   git checkout -b feature/your-feature-name
   ```

3. **Make your changes** following coding standards

4. **Test thoroughly**:
   ```bash
   # Format code
   black praetor/ app.py guardian_app.py
   
   # Lint
   flake8 praetor/ app.py guardian_app.py
   
   # Type check
   mypy praetor/ app.py guardian_app.py
   
   # Run tests
   pytest --cov=praetor
   
   # SAM validation
   sam build
   sam validate --region us-east-1 --lint
   ```

5. **Commit changes**:
   ```bash
   git add .
   git commit -m "feat(scope): description"
   ```

6. **Push to your fork**:
   ```bash
   git push origin feature/your-feature-name
   ```

7. **Open Pull Request** on GitHub:
   - Use clear title and description
   - Reference related issues
   - Add screenshots/examples if applicable
   - Fill out PR template completely

### PR Template

```markdown
## Description
Brief description of the changes.

## Type of Change
- [ ] Bug fix
- [ ] New feature
- [ ] Documentation update
- [ ] Performance improvement
- [ ] Code refactoring

## Related Issues
Closes #123

## Testing
- [ ] Unit tests added/updated
- [ ] Integration tests added/updated
- [ ] Manual testing completed
- [ ] SAM template validates

## Checklist
- [ ] Code follows project style guidelines
- [ ] Self-review completed
- [ ] Comments added for complex logic
- [ ] Documentation updated
- [ ] No new warnings introduced
- [ ] All tests passing

## Screenshots (if applicable)
Add screenshots for UI changes or reports.

## Additional Notes
Any additional information for reviewers.
```

## Coding Standards

### Python Style

Follow PEP 8 with these specifics:

**Formatting:**
```python
# Use black formatter with default settings
black praetor/ app.py guardian_app.py

# Line length: 100 characters (black default: 88)
# Indentation: 4 spaces
# Quotes: Double quotes for strings
```

**Type Hints:**
```python
from typing import Dict, List, Optional

def audit_function(inventory: AWSInventory) -> List[Dict[str, str]]:
    """Audit description."""
    findings: List[Dict[str, str]] = []
    # ... logic
    return findings
```

**Docstrings:**
```python
def process_event(event: Dict, context: Dict) -> None:
    """
    Process CloudTrail event and take remediation action.
    
    Args:
        event: CloudTrail event from EventBridge
        context: Lambda context object
    
    Returns:
        None. Sends Slack alert on completion.
    
    Raises:
        boto3.exceptions.BotoCoreError: If AWS API call fails
    """
    pass
```

**Error Handling:**
```python
try:
    result = aws_api_call()
except ClientError as e:
    error_code = e.response['Error']['Code']
    if error_code == 'ResourceNotFoundException':
        print(f"Resource not found: {resource_id}")
        return
    else:
        print(f"Unexpected error: {e}")
        raise
except Exception as e:
    print(f"Failed to process: {e}")
    # Send alert about failure
    if slack_webhook_url:
        send_slack_message(slack_webhook_url, f"Error: {e}", color="#ff0000")
```

**Logging:**
```python
# Use print() for CloudWatch Logs
print(f"🚨 Detected: {event_name} by {actor}")
print(f"✅ Remediated: {resource_id}")
print(f"❌ Failed: {error_message}")

# Include context
print(f"Processing event: {event_name} from {event_source}")
```

### SAM Template Style

```yaml
# Use descriptive resource names
Resources:
  PraetorAuditorFunction:  # Not: AuditorFunc or F1
    Type: AWS::Serverless::Function
    Properties:
      # Order: CodeUri, Handler, Runtime, Environment, Policies, Events
      CodeUri: .
      Handler: app.lambda_handler
      Runtime: python3.12
      
      # Use Ref for parameters
      Environment:
        Variables:
          PARAM_NAME: !Ref ParameterName
      
      # Inline policies preferred over managed policies
      Policies:
        - Statement:
            - Effect: Allow
              Action:
                - service:Action
              Resource: "*"
      
      # Event patterns: readable formatting
      Events:
        EventName:
          Type: EventBridgeRule
          Properties:
            Pattern:
              source:
                - aws.service
              detail:
                eventName:
                  - ActionName
```

## Documentation

### Documentation Requirements

All contributions must include documentation:

**Code Documentation:**
- Docstrings for all functions and classes
- Inline comments for complex logic
- Type hints for function signatures

**User Documentation:**
- Update relevant docs in `docs/`
- Add examples and test scenarios
- Include troubleshooting tips

**API Documentation:**
- Document new inventory methods
- Explain returned data structures
- Provide usage examples

### Documentation Style

**Markdown:**
- Use ATX-style headers (`#` not underlines)
- Code blocks with language tags
- Tables for structured data
- Relative links for internal docs

**Examples:**
````markdown
# Section Header

## Subsection

Brief description.

### Code Example

```python
def example():
    """Example function."""
    return "result"
```

### Configuration

| Parameter | Type | Description |
|-----------|------|-------------|
| param1 | string | Description |

See [related doc](../other-doc.md) for more.
````

## Community

### Communication Channels

- **GitHub Issues**: Bug reports, feature requests
- **GitHub Discussions**: Questions, ideas, showcase
- **Pull Requests**: Code review, feedback

### Getting Help

- Check [documentation](docs/)
- Search [existing issues](https://github.com/ADPer0705/praetor/issues)
- Ask in [GitHub Discussions](https://github.com/ADPer0705/praetor/discussions)

### Recognition

Contributors are recognized in:
- GitHub contributors page
- Release notes
- Project documentation

Significant contributors may be invited as project maintainers.

---

## Thank You!

Your contributions help make AWS security accessible to everyone. Thank you for being part of the Praetor community! 🛡️
