import boto3
import json
from praetor.utils import send_slack_message

s3 = boto3.client('s3')

def process_storage_event(event, slack_webhook_url):
    """
    Route storage-related CloudTrail events to specific handlers.
    """
    detail = event.get('detail', {})
    event_name = detail.get('eventName')
    
    # Route to specific handlers
    if event_name in ['PutBucketPolicy', 'DeleteBucketPolicy']:
        handle_bucket_policy_change(detail, slack_webhook_url)
    elif event_name == 'PutBucketPublicAccessBlock':
        handle_public_access_change(detail, slack_webhook_url)
    elif event_name in ['DeleteBucketEncryption', 'PutBucketEncryption']:
        handle_encryption_change(detail, slack_webhook_url)
    elif event_name == 'PutBucketLogging':
        handle_logging_change(detail, slack_webhook_url)
    elif event_name == 'DeleteBucket':
        handle_bucket_deletion(detail, slack_webhook_url)
    elif event_name in ['PutBucketVersioning', 'DeleteBucketVersioning']:
        handle_versioning_change(detail, slack_webhook_url)
    elif event_name == 'PutBucketLifecycle':
        handle_lifecycle_change(detail, slack_webhook_url)


def handle_bucket_policy_change(detail, slack_webhook_url):
    """
    Detect dangerous S3 bucket policy changes (public access, overly permissive).
    """
    event_name = detail.get('eventName')
    request_params = detail.get('requestParameters', {})
    user_identity = detail.get('userIdentity', {})
    
    bucket_name = request_params.get('bucketName', 'Unknown')
    policy = request_params.get('bucketPolicy')
    actor = user_identity.get('arn', 'Unknown')
    source_ip = detail.get('sourceIPAddress', 'Unknown')
    
    # Check for public access in policy
    is_dangerous = False
    if policy and isinstance(policy, str):
        try:
            policy_doc = json.loads(policy)
            statements = policy_doc.get('Statement', [])
            
            for statement in statements:
                principal = statement.get('Principal', {})
                effect = statement.get('Effect', '')
                
                # Check for wildcard principal with Allow
                if effect == 'Allow':
                    if principal == '*' or principal.get('AWS') == '*':
                        is_dangerous = True
                        break
                    # Check for public principal
                    if isinstance(principal, dict) and principal.get('AWS') == 'arn:aws:iam::*:root':
                        is_dangerous = True
                        break
        except:
            pass
    
    if is_dangerous:
        print(f"🚨 DANGEROUS BUCKET POLICY: {bucket_name} made public")
        
        try:
            # Remove the dangerous policy
            s3.delete_bucket_policy(Bucket=bucket_name)
            
            # Also block public access
            s3.put_public_access_block(
                Bucket=bucket_name,
                PublicAccessBlockConfiguration={
                    'BlockPublicAcls': True,
                    'IgnorePublicAcls': True,
                    'BlockPublicPolicy': True,
                    'RestrictPublicBuckets': True
                }
            )
            
            msg = (
                f"🚨 *PUBLIC S3 BUCKET BLOCKED*\n"
                f"*Bucket:* `{bucket_name}`\n"
                f"*Actor:* `{actor}`\n"
                f"*Source IP:* `{source_ip}`\n"
                f"*Attack:* Attempted to make bucket publicly accessible\n"
                f"*Action Taken:* Policy removed and public access blocked"
            )
            if slack_webhook_url:
                send_slack_message(slack_webhook_url, msg, color="#ff0000")
                
        except Exception as e:
            print(f"Failed to block public access on {bucket_name}: {e}")


def handle_public_access_change(detail, slack_webhook_url):
    """
    Detect removal of public access blocks (opening bucket to public).
    """
    request_params = detail.get('requestParameters', {})
    user_identity = detail.get('userIdentity', {})
    
    bucket_name = request_params.get('bucketName', 'Unknown')
    public_access_config = request_params.get('PublicAccessBlockConfiguration', {})
    actor = user_identity.get('arn', 'Unknown')
    source_ip = detail.get('sourceIPAddress', 'Unknown')
    
    # Check if public access is being enabled
    block_public_acls = public_access_config.get('BlockPublicAcls', True)
    block_public_policy = public_access_config.get('BlockPublicPolicy', True)
    ignore_public_acls = public_access_config.get('IgnorePublicAcls', True)
    restrict_public_buckets = public_access_config.get('RestrictPublicBuckets', True)
    
    is_weakened = not (block_public_acls and block_public_policy and ignore_public_acls and restrict_public_buckets)
    
    if is_weakened:
        print(f"🚨 PUBLIC ACCESS BLOCK DISABLED: {bucket_name}")
        
        try:
            # Re-enable all public access blocks
            s3.put_public_access_block(
                Bucket=bucket_name,
                PublicAccessBlockConfiguration={
                    'BlockPublicAcls': True,
                    'IgnorePublicAcls': True,
                    'BlockPublicPolicy': True,
                    'RestrictPublicBuckets': True
                }
            )
            
            msg = (
                f"🚨 *PUBLIC ACCESS BLOCK RESTORED*\n"
                f"*Bucket:* `{bucket_name}`\n"
                f"*Actor:* `{actor}`\n"
                f"*Source IP:* `{source_ip}`\n"
                f"*Attack:* Attempted to disable public access protection\n"
                f"*Action Taken:* All public access blocks re-enabled"
            )
            if slack_webhook_url:
                send_slack_message(slack_webhook_url, msg, color="#ff4500")
                
        except Exception as e:
            print(f"Failed to restore public access block on {bucket_name}: {e}")


def handle_encryption_change(detail, slack_webhook_url):
    """
    Detect removal of bucket encryption (data exposure risk).
    """
    event_name = detail.get('eventName')
    request_params = detail.get('requestParameters', {})
    user_identity = detail.get('userIdentity', {})
    
    bucket_name = request_params.get('bucketName', 'Unknown')
    actor = user_identity.get('arn', 'Unknown')
    source_ip = detail.get('sourceIPAddress', 'Unknown')
    
    if event_name == 'DeleteBucketEncryption':
        print(f"🚨 BUCKET ENCRYPTION REMOVED: {bucket_name}")
        
        try:
            # Re-enable AES256 encryption
            s3.put_bucket_encryption(
                Bucket=bucket_name,
                ServerSideEncryptionConfiguration={
                    'Rules': [{
                        'ApplyServerSideEncryptionByDefault': {
                            'SSEAlgorithm': 'AES256'
                        },
                        'BucketKeyEnabled': True
                    }]
                }
            )
            
            msg = (
                f"🚨 *BUCKET ENCRYPTION RESTORED*\n"
                f"*Bucket:* `{bucket_name}`\n"
                f"*Actor:* `{actor}`\n"
                f"*Source IP:* `{source_ip}`\n"
                f"*Attack:* Attempted to disable bucket encryption\n"
                f"*Action Taken:* AES256 encryption re-enabled"
            )
            if slack_webhook_url:
                send_slack_message(slack_webhook_url, msg, color="#ff4500")
                
        except Exception as e:
            print(f"Failed to restore encryption on {bucket_name}: {e}")


def handle_logging_change(detail, slack_webhook_url):
    """
    Detect disabling of S3 access logging (anti-forensics).
    """
    request_params = detail.get('requestParameters', {})
    user_identity = detail.get('userIdentity', {})
    
    bucket_name = request_params.get('bucketName', 'Unknown')
    logging_config = request_params.get('BucketLoggingStatus', {})
    actor = user_identity.get('arn', 'Unknown')
    source_ip = detail.get('sourceIPAddress', 'Unknown')
    
    # Check if logging is being disabled (empty config)
    logging_enabled = logging_config.get('LoggingEnabled')
    
    if not logging_enabled:
        print(f"🚨 S3 ACCESS LOGGING DISABLED: {bucket_name}")
        
        msg = (
            f"🚨 *S3 ACCESS LOGGING DISABLED*\n"
            f"*Bucket:* `{bucket_name}`\n"
            f"*Actor:* `{actor}`\n"
            f"*Source IP:* `{source_ip}`\n"
            f"*Attack:* Disabling logging is a common anti-forensics technique\n"
            f"*Action Required:* Investigate immediately and re-enable logging"
        )
        if slack_webhook_url:
            send_slack_message(slack_webhook_url, msg, color="#ff6600", title="🚨 Anti-Forensics Alert")


def handle_bucket_deletion(detail, slack_webhook_url):
    """
    Alert on bucket deletion (potential data destruction).
    """
    request_params = detail.get('requestParameters', {})
    user_identity = detail.get('userIdentity', {})
    
    bucket_name = request_params.get('bucketName', 'Unknown')
    actor = user_identity.get('arn', 'Unknown')
    source_ip = detail.get('sourceIPAddress', 'Unknown')
    
    print(f"🚨 S3 BUCKET DELETED: {bucket_name}")
    
    # Can't auto-remediate deletion, but alert immediately
    msg = (
        f"🚨 *CRITICAL: S3 BUCKET DELETED*\n"
        f"*Bucket:* `{bucket_name}`\n"
        f"*Deleted By:* `{actor}`\n"
        f"*Source IP:* `{source_ip}`\n"
        f"*Action Required:* Verify if authorized. Check for backups if data loss occurred."
    )
    if slack_webhook_url:
        send_slack_message(slack_webhook_url, msg, color="#8B0000", title="🚨 BUCKET DELETION ALERT")


def handle_versioning_change(detail, slack_webhook_url):
    """
    Detect disabling of versioning (data loss risk).
    """
    event_name = detail.get('eventName')
    request_params = detail.get('requestParameters', {})
    user_identity = detail.get('userIdentity', {})
    
    bucket_name = request_params.get('bucketName', 'Unknown')
    versioning_config = request_params.get('VersioningConfiguration', {})
    actor = user_identity.get('arn', 'Unknown')
    source_ip = detail.get('sourceIPAddress', 'Unknown')
    
    status = versioning_config.get('Status', 'Enabled')
    
    # Alert if versioning is suspended
    if status == 'Suspended':
        print(f"⚠️ VERSIONING SUSPENDED: {bucket_name}")
        
        try:
            # Re-enable versioning
            s3.put_bucket_versioning(
                Bucket=bucket_name,
                VersioningConfiguration={'Status': 'Enabled'}
            )
            
            msg = (
                f"⚠️ *VERSIONING RE-ENABLED*\n"
                f"*Bucket:* `{bucket_name}`\n"
                f"*Actor:* `{actor}`\n"
                f"*Source IP:* `{source_ip}`\n"
                f"*Attack:* Attempted to suspend versioning (data loss protection)\n"
                f"*Action Taken:* Versioning re-enabled"
            )
            if slack_webhook_url:
                send_slack_message(slack_webhook_url, msg, color="#ffa500")
                
        except Exception as e:
            print(f"Failed to re-enable versioning on {bucket_name}: {e}")


def handle_lifecycle_change(detail, slack_webhook_url):
    """
    Detect aggressive lifecycle policies (data deletion).
    """
    request_params = detail.get('requestParameters', {})
    user_identity = detail.get('userIdentity', {})
    
    bucket_name = request_params.get('bucketName', 'Unknown')
    lifecycle_config = request_params.get('LifecycleConfiguration', {})
    actor = user_identity.get('arn', 'Unknown')
    source_ip = detail.get('sourceIPAddress', 'Unknown')
    
    # Check for aggressive expiration rules
    rules = lifecycle_config.get('Rules', [])
    has_aggressive_deletion = False
    
    for rule in rules:
        expiration = rule.get('Expiration', {})
        days = expiration.get('Days', 9999)
        
        # Alert if objects expire in less than 7 days
        if days < 7:
            has_aggressive_deletion = True
            break
    
    if has_aggressive_deletion:
        print(f"⚠️ AGGRESSIVE LIFECYCLE POLICY: {bucket_name}")
        
        msg = (
            f"⚠️ *AGGRESSIVE LIFECYCLE POLICY DETECTED*\n"
            f"*Bucket:* `{bucket_name}`\n"
            f"*Actor:* `{actor}`\n"
            f"*Source IP:* `{source_ip}`\n"
            f"*Risk:* Lifecycle policy set to delete objects in < 7 days\n"
            f"*Potential Attack:* Data destruction or ransomware cleanup\n"
            f"*Action Required:* Review and validate this policy immediately"
        )
        if slack_webhook_url:
            send_slack_message(slack_webhook_url, msg, color="#ff6600", title="⚠️ Data Deletion Risk")
