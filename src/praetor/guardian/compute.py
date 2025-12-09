"""
Praetor Guardian - Compute Security Module
"""

from typing import Dict, List, Optional, Any
import boto3
import json
import urllib.request
from botocore.exceptions import ClientError


def send_slack_message(webhook_url: str, message: str, color: str = "#36a64f", title: str = None) -> bool:
    """Send a Slack notification."""
    try:
        payload = {
            "attachments": [{
                "color": color,
                "text": message,
                "title": title or "Praetor Guardian Alert"
            }]
        }
        data = json.dumps(payload).encode('utf-8')
        req = urllib.request.Request(webhook_url, data=data, headers={'Content-Type': 'application/json'})
        urllib.request.urlopen(req, timeout=5)
        return True
    except Exception as e:
        print(f"Failed to send Slack message: {e}")
        return False


ec2 = boto3.client('ec2')

def process_compute_event(event: Dict[str, Any], slack_webhook_url: Optional[str]) -> None:
    """
    Route compute-related CloudTrail events to specific handlers.
    
    This function acts as the central dispatcher for all compute security events,
    analyzing CloudTrail events and routing them to appropriate specialized handlers
    based on the event type.
    
    Args:
        event: EventBridge event containing CloudTrail API call details
        slack_webhook_url: Slack webhook URL for sending security alerts
    
    Supported Events:
        - RunInstances: New EC2 instance launches
        - ModifyInstanceAttribute/ModifyInstanceMetadataOptions: IMDS changes
        - StopInstances/TerminateInstances: Instance lifecycle events
        - Security group modifications: Network tampering detection
    """
    detail = event.get('detail', {})
    event_name = detail.get('eventName')
    
    print(f"[Guardian Compute] Processing event: {event_name}")
    
    # Route to specific handlers
    if event_name == 'RunInstances':
        handle_instance_launch(detail, slack_webhook_url)
    elif event_name in ['ModifyInstanceAttribute', 'ModifyInstanceMetadataOptions']:
        handle_instance_modification(detail, slack_webhook_url)
    elif event_name == 'StopInstances':
        handle_instance_stop(detail, slack_webhook_url)
    elif event_name == 'TerminateInstances':
        handle_instance_termination(detail, slack_webhook_url)
    elif event_name in ['ModifySecurityGroupRules', 'RevokeSecurityGroupIngress', 'RevokeSecurityGroupEgress']:
        handle_security_group_tampering(detail, slack_webhook_url)
    else:
        print(f"[Guardian Compute] Unhandled event type: {event_name}")


def handle_instance_launch(detail: Dict[str, Any], slack_webhook_url: Optional[str]) -> None:
    """
    Detect unauthorized or suspicious EC2 instance launches.
    
    This function analyzes new instance launches for potential security threats including:
    - Expensive instance types that could indicate cryptomining
    - Launches in unusual regions
    - High-risk instance configurations
    
    Args:
        detail: CloudTrail event detail containing instance launch information
        slack_webhook_url: Slack webhook URL for sending alerts
    
    Detection Criteria:
        - GPU instances (p3, p4, g4, g5): High cryptomining risk
        - Inference instances (inf1, trn1): Expensive compute targets
        - Deep learning instances (dl1): High-cost instances
        - Regional anomalies: Launches outside normal operation regions
    
    Response Actions:
        - Immediate instance termination for high-risk types
        - Slack alerts with severity-based coloring
        - Detailed logging for investigation
    """
    user_identity = detail.get('userIdentity', {})
    request_params = detail.get('requestParameters', {})
    response_elements = detail.get('responseElements', {})
    
    actor = user_identity.get('arn', 'Unknown')
    source_ip = detail.get('sourceIPAddress', 'Unknown')
    region = detail.get('awsRegion', 'Unknown')
    event_time = detail.get('eventTime', 'Unknown')
    
    print(f"[Guardian Compute] Instance launch detected by {actor} from {source_ip}")
    
    # Extract instance details
    instances_set = response_elements.get('instancesSet', {}).get('items', [])
    
    for instance in instances_set:
        instance_id = instance.get('instanceId', 'Unknown')
        instance_type = instance.get('instanceType', 'Unknown')
        
        print(f"[Guardian Compute] Analyzing instance {instance_id} ({instance_type})")
        
        # Check for expensive instance types (potential cryptomining)
        expensive_families = ['p3', 'p4', 'g4', 'g5', 'inf1', 'trn1', 'dl1']
        is_expensive = any(instance_type.startswith(family) for family in expensive_families)
        
        # Check for unusual regions
        unusual_regions = ['ap-east-1', 'me-south-1', 'af-south-1', 'eu-south-1']
        is_unusual_region = region in unusual_regions
        
        if is_expensive or is_unusual_region:
            print(f"🚨 SUSPICIOUS INSTANCE LAUNCH: {instance_id} ({instance_type}) in {region}")
            
            try:
                # Terminate the instance immediately
                ec2.terminate_instances(InstanceIds=[instance_id])
                
                reason = []
                if is_expensive:
                    reason.append(f"Expensive instance type ({instance_type}) - potential cryptomining")
                if is_unusual_region:
                    reason.append(f"Unusual region ({region})")
                
                msg = (
                    f"🚨 *SUSPICIOUS INSTANCE TERMINATED*\n"
                    f"*Instance ID:* `{instance_id}`\n"
                    f"*Instance Type:* `{instance_type}`\n"
                    f"*Region:* `{region}`\n"
                    f"*Launched By:* `{actor}`\n"
                    f"*Source IP:* `{source_ip}`\n"
                    f"*Reason:* {' | '.join(reason)}\n"
                    f"*Action Taken:* Instance immediately terminated"
                )
                if slack_webhook_url:
                    send_slack_message(slack_webhook_url, msg, color="#ff0000")
                    
            except Exception as e:
                print(f"Failed to terminate suspicious instance {instance_id}: {e}")


def handle_instance_modification(detail, slack_webhook_url):
    """
    Detect IMDSv1 enabling (metadata service downgrade) or other dangerous modifications.
    """
    event_name = detail.get('eventName')
    request_params = detail.get('requestParameters', {})
    user_identity = detail.get('userIdentity', {})
    
    instance_id = request_params.get('instanceId', 'Unknown')
    actor = user_identity.get('arn', 'Unknown')
    source_ip = detail.get('sourceIPAddress', 'Unknown')
    
    # Check for IMDSv1 enabling (security downgrade)
    if event_name == 'ModifyInstanceMetadataOptions':
        metadata_options = request_params.get('metadataOptions', {})
        http_tokens = metadata_options.get('httpTokens')
        http_endpoint = metadata_options.get('httpEndpoint')
        
        # IMDSv1 is enabled when httpTokens is 'optional' or httpEndpoint is 'enabled' without requiring tokens
        is_imdsv1_enabled = http_tokens == 'optional' or (http_endpoint == 'enabled' and http_tokens != 'required')
        
        if is_imdsv1_enabled:
            print(f"🚨 IMDSv1 ENABLED: Security downgrade on {instance_id}")
            
            try:
                # Force IMDSv2
                ec2.modify_instance_metadata_options(
                    InstanceId=instance_id,
                    HttpTokens='required',
                    HttpEndpoint='enabled'
                )
                
                msg = (
                    f"🚨 *METADATA SERVICE ATTACK BLOCKED*\n"
                    f"*Instance ID:* `{instance_id}`\n"
                    f"*Actor:* `{actor}`\n"
                    f"*Source IP:* `{source_ip}`\n"
                    f"*Attack:* Attempted to enable IMDSv1 (allows SSRF attacks)\n"
                    f"*Action Taken:* Forced IMDSv2 (token-required mode)"
                )
                if slack_webhook_url:
                    send_slack_message(slack_webhook_url, msg, color="#ff4500")
                    
            except Exception as e:
                print(f"Failed to enforce IMDSv2 on {instance_id}: {e}")


def handle_instance_stop(detail, slack_webhook_url):
    """
    Detect mass instance stops (potential DoS or ransomware).
    """
    request_params = detail.get('requestParameters', {})
    user_identity = detail.get('userIdentity', {})
    
    instances_set = request_params.get('instancesSet', {}).get('items', [])
    instance_ids = [inst.get('instanceId') for inst in instances_set]
    
    actor = user_identity.get('arn', 'Unknown')
    source_ip = detail.get('sourceIPAddress', 'Unknown')
    
    # Alert if more than 3 instances stopped at once
    if len(instance_ids) > 3:
        print(f"🚨 MASS INSTANCE STOP: {len(instance_ids)} instances stopped")
        
        msg = (
            f"🚨 *MASS INSTANCE STOP DETECTED*\n"
            f"*Actor:* `{actor}`\n"
            f"*Source IP:* `{source_ip}`\n"
            f"*Instances Stopped:* {len(instance_ids)}\n"
            f"*Instance IDs:* {', '.join(instance_ids[:5])}{' ...' if len(instance_ids) > 5 else ''}\n"
            f"*Potential Attack:* DoS or ransomware activity\n"
            f"*Action Required:* Investigate immediately and consider restarting instances"
        )
        if slack_webhook_url:
            send_slack_message(slack_webhook_url, msg, color="#ff0000", title="🚨 MASS STOP ALERT")


def handle_instance_termination(detail, slack_webhook_url):
    """
    Detect mass instance terminations (potential data destruction).
    """
    request_params = detail.get('requestParameters', {})
    user_identity = detail.get('userIdentity', {})
    
    instances_set = request_params.get('instancesSet', {}).get('items', [])
    instance_ids = [inst.get('instanceId') for inst in instances_set]
    
    actor = user_identity.get('arn', 'Unknown')
    source_ip = detail.get('sourceIPAddress', 'Unknown')
    
    # Alert if more than 2 instances terminated at once (can't auto-remediate termination)
    if len(instance_ids) > 2:
        print(f"🚨 MASS INSTANCE TERMINATION: {len(instance_ids)} instances terminated")
        
        msg = (
            f"🚨 *CRITICAL: MASS INSTANCE TERMINATION*\n"
            f"*Actor:* `{actor}`\n"
            f"*Source IP:* `{source_ip}`\n"
            f"*Instances Terminated:* {len(instance_ids)}\n"
            f"*Instance IDs:* {', '.join(instance_ids[:5])}{' ...' if len(instance_ids) > 5 else ''}\n"
            f"*Potential Attack:* Data destruction or sabotage\n"
            f"*Action Required:* Immediate investigation required - check for backups/snapshots"
        )
        if slack_webhook_url:
            send_slack_message(slack_webhook_url, msg, color="#8B0000", title="🚨 MASS TERMINATION ALERT")


def handle_security_group_tampering(detail, slack_webhook_url):
    """
    Detect attempts to remove security group rules (disabling protection).
    """
    event_name = detail.get('eventName')
    request_params = detail.get('requestParameters', {})
    user_identity = detail.get('userIdentity', {})
    
    sg_id = request_params.get('groupId', 'Unknown')
    actor = user_identity.get('arn', 'Unknown')
    source_ip = detail.get('sourceIPAddress', 'Unknown')
    
    # Alert on rule removal (potential defense evasion)
    if 'Revoke' in event_name:
        print(f"⚠️ SECURITY GROUP RULE REMOVAL: {event_name} on {sg_id}")
        
        msg = (
            f"⚠️ *SECURITY GROUP RULE REMOVED*\n"
            f"*Security Group:* `{sg_id}`\n"
            f"*Event:* {event_name}\n"
            f"*Actor:* `{actor}`\n"
            f"*Source IP:* `{source_ip}`\n"
            f"*Potential Risk:* Defense evasion or security downgrade\n"
            f"*Action Required:* Verify this change is authorized"
        )
        if slack_webhook_url:
            send_slack_message(slack_webhook_url, msg, color="#ffa500", title="⚠️ Security Group Tampering")
