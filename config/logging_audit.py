"""Audit checks for logging and monitoring services."""

# Audit CloudTrail configuration
def audit_cloudtrail(inventory):
    """
    Audits CloudTrail for proper configuration and enablement.
    """
    findings = []
    
    # Get CloudTrail trails
    trails = inventory.get_cloudtrail_trails()
    
    if not trails:
        findings.append({
            "resource_id": "cloudtrail",
            "resource_type": "cloudtrail",
            "issue": "No CloudTrail trails configured. CloudTrail is essential for security auditing and compliance.",
            "severity": "CRITICAL"
        })
        return findings
    
    for trail in trails:
        trail_name = trail.get('Name', 'Unknown')
        trail_arn = trail.get('TrailARN', 'Unknown')
        
        # Check if trail is multi-region
        is_multi_region = trail.get('IsMultiRegionTrail', False)
        if not is_multi_region:
            findings.append({
                "resource_id": trail_name,
                "resource_type": "cloudtrail",
                "issue": "CloudTrail is not configured for multi-region. Events from other regions will not be logged.",
                "severity": "HIGH",
                "metadata": {
                    "trail_arn": trail_arn
                }
            })
        
        # Check if trail is logging
        is_logging = trail.get('IsLogging', False)
        if not is_logging:
            findings.append({
                "resource_id": trail_name,
                "resource_type": "cloudtrail",
                "issue": "CloudTrail is configured but not actively logging events.",
                "severity": "CRITICAL",
                "metadata": {
                    "trail_arn": trail_arn
                }
            })
        
        # Check for log file validation
        log_file_validation = trail.get('LogFileValidationEnabled', False)
        if not log_file_validation:
            findings.append({
                "resource_id": trail_name,
                "resource_type": "cloudtrail",
                "issue": "CloudTrail log file validation is not enabled. Validation prevents tampering.",
                "severity": "MEDIUM",
                "metadata": {
                    "trail_arn": trail_arn
                }
            })
        
        # Check for encryption
        kms_key_id = trail.get('KmsKeyId')
        if not kms_key_id:
            findings.append({
                "resource_id": trail_name,
                "resource_type": "cloudtrail",
                "issue": "CloudTrail logs are not encrypted with KMS. Encryption protects sensitive audit data.",
                "severity": "MEDIUM",
                "metadata": {
                    "trail_arn": trail_arn
                }
            })
    
    return findings


# Audit S3 bucket logging
def audit_s3_logging(inventory, buckets):
    """
    Audits S3 buckets for access logging enablement.
    """
    findings = []
    
    for bucket in buckets:
        bucket_name = bucket['Name']
        
        # Check if logging is enabled
        logging_config = inventory.get_bucket_logging(bucket_name)
        
        if not logging_config:
            findings.append({
                "resource_id": bucket_name,
                "resource_type": "s3_bucket",
                "issue": "S3 access logging is not enabled. Logging is required for forensic analysis.",
                "severity": "MEDIUM"
            })
    
    return findings


# Audit CloudWatch Log Groups for retention
def audit_cloudwatch_logs(inventory):
    """
    Audits CloudWatch Log Groups for retention policies.
    """
    findings = []
    
    # Get CloudWatch log groups
    log_groups = inventory.get_cloudwatch_log_groups()
    
    for log_group in log_groups:
        log_group_name = log_group.get('logGroupName', 'Unknown')
        retention_days = log_group.get('retentionInDays')
        
        # Flag if no retention policy (logs kept indefinitely = cost risk)
        if retention_days is None:
            findings.append({
                "resource_id": log_group_name,
                "resource_type": "cloudwatch_log_group",
                "issue": "CloudWatch Log Group has no retention policy. Logs will be kept indefinitely, increasing costs.",
                "severity": "LOW"
            })
        elif retention_days < 30:
            findings.append({
                "resource_id": log_group_name,
                "resource_type": "cloudwatch_log_group",
                "issue": f"CloudWatch Log Group retention is only {retention_days} days. Consider at least 30 days for compliance.",
                "severity": "LOW"
            })
    
    return findings


# Audit VPC Flow Logs configuration
def audit_flow_log_configuration(inventory):
    """
    Audits VPC Flow Logs for proper configuration.
    """
    findings = []
    
    # Get all flow logs
    flow_logs = inventory.get_flow_logs()
    
    for flow_log in flow_logs:
        flow_log_id = flow_log.get('FlowLogId', 'Unknown')
        resource_id = flow_log.get('ResourceId', 'Unknown')
        traffic_type = flow_log.get('TrafficType', 'ALL')
        log_destination_type = flow_log.get('LogDestinationType', 'cloud-watch-logs')
        
        # Flag if not capturing all traffic
        if traffic_type != 'ALL':
            findings.append({
                "resource_id": flow_log_id,
                "resource_type": "vpc_flow_log",
                "issue": f"VPC Flow Log only captures '{traffic_type}' traffic. Recommend 'ALL' for complete visibility.",
                "severity": "LOW",
                "metadata": {
                    "vpc_id": resource_id,
                    "traffic_type": traffic_type
                }
            })
    
    return findings


# Audit AWS Config status
def audit_aws_config(inventory):
    """
    Audits AWS Config for enablement (optional, may incur costs).
    """
    findings = []
    
    # Get AWS Config status
    config_status = inventory.get_config_status()
    
    if not config_status or not config_status.get('recording'):
        findings.append({
            "resource_id": "aws-config",
            "resource_type": "aws_config",
            "issue": "AWS Config is not enabled. Config provides continuous compliance monitoring.",
            "severity": "LOW"  # Low because it's a paid service
        })
    
    return findings


# Complete logging audit
def logging_complete_audit(inventory, buckets=None):
    """
    Complete logging and monitoring audit combining all checks.
    """
    findings = []
    
    # CloudTrail audit
    findings.extend(audit_cloudtrail(inventory))
    
    # CloudWatch Logs audit
    findings.extend(audit_cloudwatch_logs(inventory))
    
    # VPC Flow Logs audit
    findings.extend(audit_flow_log_configuration(inventory))
    
    # S3 Logging audit
    if buckets:
        findings.extend(audit_s3_logging(inventory, buckets))
    
    # AWS Config audit (optional)
    findings.extend(audit_aws_config(inventory))
    
    return findings
