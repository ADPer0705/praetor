"""
Praetor Security Auditor
========================
Enterprise-grade AWS security configuration auditing.

This Lambda function performs comprehensive security audits across AWS services
and generates detailed HTML reports with findings.
"""

import os
from datetime import datetime, timezone

# Only load dotenv in local development (not in Lambda)
if os.environ.get('AWS_EXECUTION_ENV') is None:
    try:
        import dotenv
        dotenv.load_dotenv()
    except ImportError:
        pass  # dotenv not installed, likely in production

from praetor.config.inventory import AWSInventory
from praetor.config import (
    s3_audit, 
    ec2_audit, 
    iam_audit, 
    network_audit, 
    logging_audit,
    secrets_audit,
    kms_audit,
    rds_audit,
    lambda_audit,
    reporter
)


# ============================================================================
# HELPER FUNCTIONS
# ============================================================================

def _parse_int(value, default):
    """Convert an env var to int without crashing on bad input."""
    try:
        return int(value)
    except (TypeError, ValueError):
        return default


def _parse_bool(value, default=False):
    """Convert an env var to boolean."""
    if value is None:
        return default
    return value.lower() in ('true', '1', 'yes', 'on')


def _safe_date(value, fmt="%Y-%m-%d"):
    """Format datetime values for reports while tolerating None."""
    if not value:
        return "N/A"
    if hasattr(value, 'strftime'):
        return value.strftime(fmt)
    return str(value)


def _serialize_issue_list(issue_list):
    """Strip findings down to severity + text for HTML embedding."""
    if not issue_list:
        return []
    return [
        {
            "severity": item.get('severity', 'INFO'),
            "issue": item.get('issue', '')
        }
        for item in issue_list
    ]


# ============================================================================
# CONFIGURATION
# ============================================================================

# Load environment variables
# (dotenv already loaded conditionally at top of file for local dev)

# Slack integration
SLACK_URL = os.environ.get('SLACK_WEBHOOK_URL')

# IAM settings
IAM_MAX_KEY_AGE_DAYS = _parse_int(os.environ.get('IAM_MAX_ACCESS_KEY_AGE_DAYS'), 90)
IAM_MIN_PASSWORD_LENGTH = _parse_int(os.environ.get('IAM_MIN_PASSWORD_LENGTH'), 14)

# EC2 settings
EC2_REQUIRE_IMDSV2 = _parse_bool(os.environ.get('EC2_REQUIRE_IMDSV2'), True)
EC2_REQUIRE_EBS_ENCRYPTION = _parse_bool(os.environ.get('EC2_REQUIRE_EBS_ENCRYPTION'), True)

# RDS settings
RDS_REQUIRE_ENCRYPTION = _parse_bool(os.environ.get('RDS_REQUIRE_ENCRYPTION'), True)
RDS_REQUIRE_MULTI_AZ = _parse_bool(os.environ.get('RDS_REQUIRE_MULTI_AZ'), False)
RDS_REQUIRE_DELETION_PROTECTION = _parse_bool(os.environ.get('RDS_REQUIRE_DELETION_PROTECTION'), True)
RDS_MIN_BACKUP_RETENTION_DAYS = _parse_int(os.environ.get('RDS_MIN_BACKUP_RETENTION_DAYS'), 7)

# KMS settings
KMS_REQUIRE_KEY_ROTATION = _parse_bool(os.environ.get('KMS_REQUIRE_KEY_ROTATION'), True)
KMS_MAX_KEY_AGE_DAYS = _parse_int(os.environ.get('KMS_MAX_KEY_AGE_DAYS'), 365)

# Secrets settings
SECRETS_MAX_AGE_DAYS = _parse_int(os.environ.get('SECRETS_MAX_AGE_DAYS'), 90)

# Lambda settings
LAMBDA_MAX_TIMEOUT_SECONDS = _parse_int(os.environ.get('LAMBDA_MAX_TIMEOUT_SECONDS'), 900)
LAMBDA_CHECK_VPC_CONFIG = _parse_bool(os.environ.get('LAMBDA_CHECK_VPC_CONFIG'), True)

# Report settings
REPORT_INCLUDE_LOW_SEVERITY = _parse_bool(os.environ.get('REPORT_INCLUDE_LOW_SEVERITY'), True)


# ============================================================================
# MAIN HANDLER
# ============================================================================

def lambda_handler(event, context):
    """
    Main Lambda handler for the Praetor Security Auditor.
    
    Performs comprehensive security audits across AWS services and generates
    an HTML report with findings. Reports are saved to S3 with pre-signed URLs.
    """
    print("=" * 60)
    print("  PRAETOR SECURITY SWEEP")
    print("=" * 60)
    start_time = datetime.now(timezone.utc)

    # Initialize inventory
    inv = AWSInventory()
    account_id = inv.get_account_id()
    print(f"Account: {account_id}")

    # Prepare findings aggregation
    all_findings = []
    resource_finding_map = {}
    audit_errors = []  # Track which audits failed

    # Helper to remember findings
    def remember(findings):
        if not findings:
            return
        all_findings.extend(findings)
        for finding in findings:
            rid = finding.get('resource_id')
            if rid:
                resource_finding_map.setdefault(rid, []).append(finding)

    def log_audit_error(audit_name, error):
        """Log and track audit failures without crashing."""
        error_msg = f"{audit_name} audit failed: {str(error)}"
        print(f"ERROR: {error_msg}")
        audit_errors.append(audit_name)
        all_findings.append({
            "severity": "INFO",
            "resource_type": "AUDIT",
            "resource_id": audit_name,
            "issue": f"Audit skipped due to error: {str(error)}"
        })

    # ========================================================================
    # S3 AUDIT
    # ========================================================================
    s3_buckets = []
    encryption_cache = {}
    public_access_cache = {}
    versioning_cache = {}
    logging_cache = {}
    
    try:
        print("... Fetching S3 inventory")
        s3_buckets = inv.get_s3_buckets()
        for bucket in s3_buckets:
            bucket_name = bucket['Name']
            try:
                encryption_cache[bucket_name] = inv.get_bucket_encryption(bucket_name)
            except Exception:
                encryption_cache[bucket_name] = None
            try:
                public_access_cache[bucket_name] = inv.get_bucket_public_access_block(bucket_name)
            except Exception:
                public_access_cache[bucket_name] = None
            try:
                versioning_cache[bucket_name] = inv.get_bucket_versioning(bucket_name)
            except Exception:
                versioning_cache[bucket_name] = None
            try:
                logging_cache[bucket_name] = inv.get_bucket_logging(bucket_name)
            except Exception:
                logging_cache[bucket_name] = None

        print("... Auditing S3")
        s3_findings = s3_audit.s3_complete_audit(
            inv, 
            s3_buckets, 
            encryption_cache=encryption_cache,
            public_access_cache=public_access_cache,
            versioning_cache=versioning_cache,
            logging_cache=logging_cache
        )
        remember(s3_findings)
    except Exception as e:
        log_audit_error("S3", e)

    # ========================================================================
    # EC2 AUDIT (with fault tolerance)
    # ========================================================================
    ec2_instances = []
    sg_map = {}
    exposed_sg_ids = set()
    
    try:
        print("... Fetching EC2 inventory")
        ec2_instances = inv.get_ec2_instances()
        all_sg_ids = [sg['GroupId'] for inst in ec2_instances for sg in inst.get('SecurityGroups', [])]
        sg_raw = inv.get_security_groups(all_sg_ids)
        sg_map = {sg['GroupId']: sg for sg in sg_raw}

        print("... Auditing EC2")
        ec2_audit_result = ec2_audit.ec2_complete_audit(
            inv,
            ec2_instances,
            security_groups=sg_map,
            return_metadata=True
        )
        ec2_findings, exposed_sg_ids = ec2_audit_result
        remember(ec2_findings)
    except Exception as e:
        log_audit_error("EC2", e)

    # ========================================================================
    # IAM AUDIT (with fault tolerance)
    # ========================================================================
    iam_users = []
    iam_posture = []
    
    try:
        print("... Fetching IAM inventory")
        iam_users = inv.get_iam_users()

        print("... Auditing IAM")
        iam_findings, iam_posture = iam_audit.collect_user_posture(
            inv,
            iam_users,
            max_access_key_age_days=IAM_MAX_KEY_AGE_DAYS
        )
        remember(iam_findings)
    except Exception as e:
        log_audit_error("IAM", e)

    # ========================================================================
    # NETWORK AUDIT (with fault tolerance)
    # ========================================================================
    try:
        print("... Auditing Network")
        network_findings = network_audit.network_complete_audit(
            inv,
            instances=ec2_instances,
            security_groups=sg_map
        )
        remember(network_findings)
    except Exception as e:
        log_audit_error("Network", e)

    # ========================================================================
    # LOGGING AUDIT (with fault tolerance)
    # ========================================================================
    try:
        print("... Auditing Logging")
        logging_findings = logging_audit.logging_complete_audit(
            inv,
            buckets=s3_buckets
        )
        remember(logging_findings)
    except Exception as e:
        log_audit_error("Logging", e)

    # ========================================================================
    # RDS AUDIT (with fault tolerance)
    # ========================================================================
    try:
        print("... Auditing RDS")
        rds_findings = rds_audit.rds_complete_audit(
            inv,
            require_encryption=RDS_REQUIRE_ENCRYPTION,
            require_multi_az=RDS_REQUIRE_MULTI_AZ,
            require_deletion_protection=RDS_REQUIRE_DELETION_PROTECTION,
            min_retention_days=RDS_MIN_BACKUP_RETENTION_DAYS
        )
        remember(rds_findings)
    except Exception as e:
        log_audit_error("RDS", e)

    # ========================================================================
    # KMS AUDIT (with fault tolerance)
    # ========================================================================
    try:
        print("... Auditing KMS")
        kms_findings = kms_audit.kms_complete_audit(
            inv,
            require_rotation=KMS_REQUIRE_KEY_ROTATION,
            max_key_age_days=KMS_MAX_KEY_AGE_DAYS
        )
        remember(kms_findings)
    except Exception as e:
        log_audit_error("KMS", e)

    # ========================================================================
    # SECRETS AUDIT (with fault tolerance)
    # ========================================================================
    try:
        print("... Auditing Secrets")
        secrets_findings = secrets_audit.secrets_complete_audit(
            inv,
            max_secret_age_days=SECRETS_MAX_AGE_DAYS
        )
        remember(secrets_findings)
    except Exception as e:
        log_audit_error("Secrets", e)

    # ========================================================================
    # LAMBDA AUDIT (with fault tolerance)
    # ========================================================================
    try:
        print("... Auditing Lambda")
        lambda_findings = lambda_audit.lambda_complete_audit(
            inv,
            max_timeout_seconds=LAMBDA_MAX_TIMEOUT_SECONDS,
            check_vpc_config=LAMBDA_CHECK_VPC_CONFIG
        )
        remember(lambda_findings)
    except Exception as e:
        log_audit_error("Lambda", e)

    # ========================================================================
    # EXTENDED IAM AUDIT (with fault tolerance)
    # ========================================================================
    try:
        print("... Auditing IAM (extended)")
        extended_iam_findings = iam_audit.audit_password_policy(inv, IAM_MIN_PASSWORD_LENGTH)
        remember(extended_iam_findings)
        role_findings = iam_audit.audit_role_trust_policies(inv)
        remember(role_findings)
        root_findings = iam_audit.audit_root_account(inv)
        remember(root_findings)
    except Exception as e:
        log_audit_error("IAM-Extended", e)

    # ========================================================================
    # AUDIT SUMMARY
    # ========================================================================
    end_time = datetime.now(timezone.utc)
    duration = (end_time - start_time).total_seconds()
    print(f"... Audit completed in {duration:.1f} seconds")

    if audit_errors:
        print(f"... WARNING: {len(audit_errors)} audit(s) failed: {', '.join(audit_errors)}")

    # Count findings by severity
    severity_counts = {'CRITICAL': 0, 'HIGH': 0, 'MEDIUM': 0, 'LOW': 0, 'INFO': 0}
    for finding in all_findings:
        sev = finding.get('severity', 'INFO')
        severity_counts[sev] = severity_counts.get(sev, 0) + 1
    
    print(f"... Findings: {len(all_findings)} total")
    print(f"    CRITICAL: {severity_counts['CRITICAL']}, HIGH: {severity_counts['HIGH']}, "
          f"MEDIUM: {severity_counts['MEDIUM']}, LOW: {severity_counts['LOW']}")

    # ========================================================================
    # PREPARE REPORT SNAPSHOT
    # ========================================================================
    print("... Preparing report snapshot")
    s3_rows = [
        {
            "name": bucket['Name'],
            "region": inv.get_bucket_region(bucket['Name']),
            "created": _safe_date(bucket.get('CreationDate')),
            "encrypted": bool(encryption_cache.get(bucket['Name'])),
            "public_access_blocked": bool(public_access_cache.get(bucket['Name'])),
            "versioning": versioning_cache.get(bucket['Name']) or 'Disabled',
            "logging_enabled": bool(logging_cache.get(bucket['Name'])),
            "issues": _serialize_issue_list(resource_finding_map.get(bucket['Name']))
        }
        for bucket in s3_buckets
    ]

    ec2_rows = []
    for instance in ec2_instances:
        instance_id = instance['InstanceId']
        ec2_rows.append({
            "instance_id": instance_id,
            "instance_type": instance.get('InstanceType'),
            "state": instance.get('State', {}).get('Name'),
            "public_ip": instance.get('PublicIpAddress'),
            "monitoring": instance.get('Monitoring', {}).get('State'),
            "imdsv2_required": instance.get('MetadataOptions', {}).get('HttpTokens') == 'required',
            "security_groups": [
                {
                    "group_id": sg_ref.get('GroupId'),
                    "name": sg_ref.get('GroupName'),
                    "exposes_ssh": sg_ref.get('GroupId') in exposed_sg_ids
                }
                for sg_ref in instance.get('SecurityGroups', [])
            ],
            "issues": _serialize_issue_list(resource_finding_map.get(instance_id))
        })

    security_group_rows = []
    for sg in sg_map.values():
        security_group_rows.append({
            "group_id": sg.get('GroupId'),
            "name": sg.get('GroupName'),
            "description": sg.get('Description'),
            "ingress": [
                {
                    "protocol": perm.get('IpProtocol', '-1'),
                    "from_port": perm.get('FromPort', '*'),
                    "to_port": perm.get('ToPort', '*'),
                    "cidr": [rng.get('CidrIp') for rng in perm.get('IpRanges', []) if rng.get('CidrIp')]
                }
                for perm in sg.get('IpPermissions', [])
            ],
            "exposes_ssh": sg.get('GroupId') in exposed_sg_ids
        })

    iam_rows = []
    for user in iam_posture:
        username = user.get('username')
        iam_rows.append({
            "username": username,
            "arn": user.get('arn'),
            "created": _safe_date(user.get('created')),
            "mfa_enabled": user.get('mfa_enabled'),
            "mfa_devices": user.get('mfa_devices', []),
            "access_keys": [
                {
                    "key_id": key.get('key_id'),
                    "status": key.get('status'),
                    "created": _safe_date(key.get('created')),
                    "age_days": key.get('age_days')
                }
                for key in user.get('access_keys', [])
            ],
            "issues": _serialize_issue_list(resource_finding_map.get(username))
        })

    snapshot = {
        "generated_at": datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC"),
        "account_id": account_id,
        "audit_duration_seconds": duration,
        "severity_counts": severity_counts,
        "failed_audits": audit_errors,
        "s3": {
            "total": len(s3_rows),
            "buckets": s3_rows
        },
        "ec2": {
            "total": len(ec2_rows),
            "instances": ec2_rows,
            "security_groups": security_group_rows
        },
        "iam": {
            "total": len(iam_rows),
            "users": iam_rows
        }
    }

    # ========================================================================
    # GENERATE AND DELIVER REPORT
    # ========================================================================
    print("... Generating HTML report")
    html_body = reporter.build_html_report(all_findings, snapshot)

    # Send Slack notification
    if SLACK_URL:
        print("... Sending Slack alert")
        slack_payload = reporter.format_slack_message(all_findings)
        reporter.send_slack_alert(SLACK_URL, slack_payload)

    print("=" * 60)
    print("  AUDIT COMPLETE")
    print("=" * 60)

    # Return response (useful for API Gateway / Function URL invocations)
    response = {
        "statusCode": 200,
        "headers": {
            "Content-Type": "application/json"
        },
        "body": {
            "message": "Praetor audit completed successfully",
            "account_id": account_id,
            "duration_seconds": duration,
            "findings_count": len(all_findings),
            "severity_counts": severity_counts,
            "failed_audits": audit_errors
        }
    }

    # For direct browser access (Function URL), return HTML
    request_headers = event.get('headers', {}) if event else {}
    accept_header = request_headers.get('accept', '') or request_headers.get('Accept', '')
    
    if 'text/html' in accept_header:
        return {
            "statusCode": 200,
            "headers": {
                "Content-Type": "text/html",
                "Content-Disposition": 'inline; filename="praetor-report.html"'
            },
            "body": html_body
        }

    return response


if __name__ == "__main__":
    lambda_handler(None, None)