import boto3
from datetime import datetime, timezone, timedelta
from collections import defaultdict
from praetor.utils import send_slack_message

iam = boto3.client('iam')
sts = boto3.client('sts')

# Track failed login attempts for brute force detection
failed_login_tracker = defaultdict(list)
BRUTE_FORCE_THRESHOLD = 5  # Failed attempts within time window
BRUTE_FORCE_WINDOW_MINUTES = 5


def process_iam_event(event, slack_webhook_url):
    """
    Route IAM-related CloudTrail events to specific handlers.
    """
    detail = event.get('detail', {})
    event_name = detail.get('eventName')
    
    # Route to specific handlers
    if event_name == 'ConsoleLogin':
        handle_console_login(detail, slack_webhook_url)
    elif event_name in ['AttachUserPolicy', 'PutUserPolicy', 'AttachRolePolicy', 'PutRolePolicy']:
        handle_privilege_escalation(detail, slack_webhook_url)
    elif event_name == 'CreateAccessKey':
        handle_access_key_creation(detail, slack_webhook_url)
    elif event_name in ['DeactivateMFADevice', 'DeleteVirtualMFADevice']:
        handle_mfa_removal(detail, slack_webhook_url)
    elif event_name == 'UpdateAccountPasswordPolicy':
        handle_password_policy_change(detail, slack_webhook_url)
    elif event_name in ['GetAuthorizationToken', 'AssumeRole']:
        # Detect brute force on service authentication
        handle_authentication_attempt(detail, slack_webhook_url)


def handle_console_login(detail, slack_webhook_url):
    """
    Detect root account usage and failed login attempts (brute force).
    """
    user_identity = detail.get('userIdentity', {})
    user_type = user_identity.get('type')
    source_ip = detail.get('sourceIPAddress', 'Unknown')
    user_agent = detail.get('userAgent', 'Unknown')
    response_elements = detail.get('responseElements', {})
    login_result = response_elements.get('ConsoleLogin', 'Unknown')
    username = user_identity.get('userName', user_identity.get('principalId', 'Unknown'))
    
    # 1. ROOT ACCOUNT USAGE (CRITICAL)
    if user_type == 'Root':
        print(f"🚨 CRITICAL: Root account login detected from {source_ip}")
        msg = (
            f"🚨 *CRITICAL ALERT: Root Account Login*\n"
            f"*Source IP:* `{source_ip}`\n"
            f"*User Agent:* `{user_agent}`\n"
            f"*Time:* {detail.get('eventTime', 'Unknown')}\n"
            f"*Action Required:* Immediately investigate this activity. Root account should NEVER be used for daily operations."
        )
        if slack_webhook_url:
            send_slack_message(slack_webhook_url, msg, color="#8B0000", title="🚨 ROOT ACCOUNT BREACH ALERT")
        return
    
    # 2. FAILED LOGIN ATTEMPTS (Brute Force Detection)
    if login_result == 'Failure':
        print(f"⚠️ Failed login attempt for user: {username} from {source_ip}")
        
        # Track failed attempts
        now = datetime.now(timezone.utc)
        failed_login_tracker[username].append({
            'timestamp': now,
            'source_ip': source_ip,
            'user_agent': user_agent
        })
        
        # Clean old attempts outside the time window
        cutoff = now - timedelta(minutes=BRUTE_FORCE_WINDOW_MINUTES)
        failed_login_tracker[username] = [
            attempt for attempt in failed_login_tracker[username]
            if attempt['timestamp'] > cutoff
        ]
        
        # Check if threshold exceeded
        if len(failed_login_tracker[username]) >= BRUTE_FORCE_THRESHOLD:
            print(f"🚨 BRUTE FORCE DETECTED: {len(failed_login_tracker[username])} failed attempts for {username}")
            
            # Disable user account
            try:
                # Create a deny-all policy and attach it
                policy_name = f"PraetorBruteForceBlock-{username}"
                deny_policy = {
                    "Version": "2012-10-17",
                    "Statement": [{
                        "Effect": "Deny",
                        "Action": "*",
                        "Resource": "*"
                    }]
                }
                
                iam.put_user_policy(
                    UserName=username,
                    PolicyName=policy_name,
                    PolicyDocument=str(deny_policy).replace("'", '"')
                )
                
                msg = (
                    f"🚨 *BRUTE FORCE ATTACK BLOCKED*\n"
                    f"*Target User:* `{username}`\n"
                    f"*Failed Attempts:* {len(failed_login_tracker[username])} in {BRUTE_FORCE_WINDOW_MINUTES} minutes\n"
                    f"*Source IPs:* {', '.join(set(a['source_ip'] for a in failed_login_tracker[username]))}\n"
                    f"*Action Taken:* User account locked with deny-all policy `{policy_name}`\n"
                    f"*Next Steps:* Investigate and manually remove policy when cleared."
                )
                if slack_webhook_url:
                    send_slack_message(slack_webhook_url, msg, color="#ff0000")
                
                # Clear tracker for this user
                failed_login_tracker[username] = []
                
            except Exception as e:
                print(f"Failed to lock account {username}: {e}")


def handle_privilege_escalation(detail, slack_webhook_url):
    """
    Detect and remediate privilege escalation attempts.
    """
    event_name = detail.get('eventName')
    request_params = detail.get('requestParameters', {})
    user_identity = detail.get('userIdentity', {})
    actor = user_identity.get('arn', 'Unknown')
    source_ip = detail.get('sourceIPAddress', 'Unknown')
    
    # Extract policy details
    policy_arn = request_params.get('policyArn')
    policy_document = request_params.get('policyDocument')
    user_name = request_params.get('userName')
    role_name = request_params.get('roleName')
    policy_name = request_params.get('policyName')
    
    target = user_name or role_name or 'Unknown'
    
    # Check if policy grants dangerous permissions
    is_dangerous = False
    if policy_document:
        # Inline policy - check for wildcard permissions
        if isinstance(policy_document, str):
            if '"Action":"*"' in policy_document or '"Action": "*"' in policy_document:
                is_dangerous = True
            if '"Resource":"*"' in policy_document or '"Resource": "*"' in policy_document:
                if '"Effect":"Allow"' in policy_document or '"Effect": "Allow"' in policy_document:
                    is_dangerous = True
    
    # Check for admin policy ARNs
    admin_policies = [
        'arn:aws:iam::aws:policy/AdministratorAccess',
        'arn:aws:iam::aws:policy/PowerUserAccess'
    ]
    if policy_arn in admin_policies:
        is_dangerous = True
    
    if is_dangerous:
        print(f"🚨 PRIVILEGE ESCALATION DETECTED: {event_name} on {target} by {actor}")
        
        try:
            # Remediate based on event type
            if event_name == 'AttachUserPolicy' and user_name:
                iam.detach_user_policy(UserName=user_name, PolicyArn=policy_arn)
                action = f"Detached policy `{policy_arn}` from user `{user_name}`"
            elif event_name == 'PutUserPolicy' and user_name and policy_name:
                iam.delete_user_policy(UserName=user_name, PolicyName=policy_name)
                action = f"Deleted inline policy `{policy_name}` from user `{user_name}`"
            elif event_name == 'AttachRolePolicy' and role_name:
                iam.detach_role_policy(RoleName=role_name, PolicyArn=policy_arn)
                action = f"Detached policy `{policy_arn}` from role `{role_name}`"
            elif event_name == 'PutRolePolicy' and role_name and policy_name:
                iam.delete_role_policy(RoleName=role_name, PolicyName=policy_name)
                action = f"Deleted inline policy `{policy_name}` from role `{role_name}`"
            else:
                action = "Unable to auto-remediate (unknown configuration)"
            
            msg = (
                f"🚨 *PRIVILEGE ESCALATION BLOCKED*\n"
                f"*Actor:* `{actor}`\n"
                f"*Target:* `{target}`\n"
                f"*Event:* {event_name}\n"
                f"*Source IP:* `{source_ip}`\n"
                f"*Dangerous Permission:* Admin/Wildcard policy detected\n"
                f"*Action Taken:* {action}"
            )
            if slack_webhook_url:
                send_slack_message(slack_webhook_url, msg, color="#ff0000")
                
        except Exception as e:
            print(f"Failed to remediate privilege escalation: {e}")


def handle_access_key_creation(detail, slack_webhook_url):
    """
    Detect and remediate unauthorized access key creation.
    """
    request_params = detail.get('requestParameters', {})
    response_elements = detail.get('responseElements', {})
    user_identity = detail.get('userIdentity', {})
    
    target_user = request_params.get('userName', 'Unknown')
    creator = user_identity.get('arn', 'Unknown')
    source_ip = detail.get('sourceIPAddress', 'Unknown')
    event_time = detail.get('eventTime', 'Unknown')
    
    # Extract the created access key ID
    access_key = response_elements.get('accessKey', {})
    access_key_id = access_key.get('accessKeyId', 'Unknown')
    
    # Heuristic: Block if created outside business hours or by non-admin
    try:
        event_dt = datetime.fromisoformat(event_time.replace('Z', '+00:00'))
        hour = event_dt.hour
        
        # Consider 9 AM - 6 PM UTC as business hours
        is_business_hours = 9 <= hour < 18
        is_self_creation = target_user in creator
        
        # Block if outside business hours or creating key for other users
        should_block = not is_business_hours or not is_self_creation
        
        if should_block:
            print(f"🚨 SUSPICIOUS ACCESS KEY CREATION: {access_key_id} for {target_user}")
            
            # Delete the access key
            iam.delete_access_key(UserName=target_user, AccessKeyId=access_key_id)
            
            msg = (
                f"🚨 *UNAUTHORIZED ACCESS KEY BLOCKED*\n"
                f"*Target User:* `{target_user}`\n"
                f"*Created By:* `{creator}`\n"
                f"*Access Key ID:* `{access_key_id}`\n"
                f"*Source IP:* `{source_ip}`\n"
                f"*Time:* {event_time}\n"
                f"*Reason:* {'Outside business hours' if not is_business_hours else 'Cross-user key creation'}\n"
                f"*Action Taken:* Access key immediately deleted"
            )
            if slack_webhook_url:
                send_slack_message(slack_webhook_url, msg, color="#ff4500")
                
    except Exception as e:
        print(f"Failed to remediate access key creation: {e}")


def handle_mfa_removal(detail, slack_webhook_url):
    """
    Detect MFA device removal and alert (optionally disable user).
    """
    event_name = detail.get('eventName')
    request_params = detail.get('requestParameters', {})
    user_identity = detail.get('userIdentity', {})
    
    user_name = request_params.get('userName', 'Unknown')
    serial_number = request_params.get('serialNumber', 'Unknown')
    actor = user_identity.get('arn', 'Unknown')
    source_ip = detail.get('sourceIPAddress', 'Unknown')
    
    print(f"🚨 MFA REMOVAL DETECTED: {event_name} for {user_name}")
    
    # Send critical alert (don't auto-disable to avoid lockout, but log for investigation)
    msg = (
        f"🚨 *MFA DEVICE REMOVED*\n"
        f"*User:* `{user_name}`\n"
        f"*Actor:* `{actor}`\n"
        f"*MFA Device:* `{serial_number}`\n"
        f"*Event:* {event_name}\n"
        f"*Source IP:* `{source_ip}`\n"
        f"*Action Required:* Immediately verify this change. MFA removal is a common precursor to account takeover."
    )
    if slack_webhook_url:
        send_slack_message(slack_webhook_url, msg, color="#ff0000", title="🚨 MFA REMOVAL ALERT")


def handle_password_policy_change(detail, slack_webhook_url):
    """
    Detect password policy weakening and revert to secure baseline.
    """
    request_params = detail.get('requestParameters', {})
    user_identity = detail.get('userIdentity', {})
    actor = user_identity.get('arn', 'Unknown')
    source_ip = detail.get('sourceIPAddress', 'Unknown')
    
    min_password_length = request_params.get('minimumPasswordLength', 14)
    require_symbols = request_params.get('requireSymbols', True)
    require_numbers = request_params.get('requireNumbers', True)
    require_uppercase = request_params.get('requireUppercaseCharacters', True)
    require_lowercase = request_params.get('requireLowercaseCharacters', True)
    
    # Check if policy is being weakened
    is_weakened = (
        min_password_length < 14 or
        not require_symbols or
        not require_numbers or
        not require_uppercase or
        not require_lowercase
    )
    
    if is_weakened:
        print(f"🚨 PASSWORD POLICY WEAKENED by {actor}")
        
        try:
            # Revert to secure baseline
            iam.update_account_password_policy(
                MinimumPasswordLength=14,
                RequireSymbols=True,
                RequireNumbers=True,
                RequireUppercaseCharacters=True,
                RequireLowercaseCharacters=True,
                AllowUsersToChangePassword=True,
                ExpirePasswords=True,
                MaxPasswordAge=90,
                PasswordReusePrevention=5
            )
            
            msg = (
                f"🚨 *PASSWORD POLICY ATTACK BLOCKED*\n"
                f"*Actor:* `{actor}`\n"
                f"*Source IP:* `{source_ip}`\n"
                f"*Attempted Change:* Weakened password requirements\n"
                f"*Action Taken:* Reverted to secure baseline policy (14 chars, complexity required, 90-day expiry)"
            )
            if slack_webhook_url:
                send_slack_message(slack_webhook_url, msg, color="#ff4500")
                
        except Exception as e:
            print(f"Failed to revert password policy: {e}")


def handle_authentication_attempt(detail, slack_webhook_url):
    """
    Detect brute force attempts on service authentication (ECR, AssumeRole, etc.).
    """
    event_name = detail.get('eventName')
    error_code = detail.get('errorCode')
    user_identity = detail.get('userIdentity', {})
    source_ip = detail.get('sourceIPAddress', 'Unknown')
    principal = user_identity.get('principalId', user_identity.get('arn', 'Unknown'))
    
    # Track failed auth attempts
    if error_code in ['UnauthorizedOperation', 'AccessDenied', 'InvalidClientTokenId']:
        now = datetime.now(timezone.utc)
        tracking_key = f"{principal}_{source_ip}"
        
        failed_login_tracker[tracking_key].append({
            'timestamp': now,
            'event': event_name,
            'error': error_code
        })
        
        # Clean old attempts
        cutoff = now - timedelta(minutes=BRUTE_FORCE_WINDOW_MINUTES)
        failed_login_tracker[tracking_key] = [
            attempt for attempt in failed_login_tracker[tracking_key]
            if attempt['timestamp'] > cutoff
        ]
        
        # Check threshold
        if len(failed_login_tracker[tracking_key]) >= BRUTE_FORCE_THRESHOLD:
            print(f"🚨 SERVICE BRUTE FORCE DETECTED: {event_name} from {source_ip}")
            
            msg = (
                f"🚨 *SERVICE AUTHENTICATION BRUTE FORCE*\n"
                f"*Principal:* `{principal}`\n"
                f"*Source IP:* `{source_ip}`\n"
                f"*Service:* {event_name}\n"
                f"*Failed Attempts:* {len(failed_login_tracker[tracking_key])} in {BRUTE_FORCE_WINDOW_MINUTES} minutes\n"
                f"*Action Required:* Consider blocking source IP via WAF/Security Groups"
            )
            if slack_webhook_url:
                send_slack_message(slack_webhook_url, msg, color="#ff6600")
            
            # Clear tracker
            failed_login_tracker[tracking_key] = []
