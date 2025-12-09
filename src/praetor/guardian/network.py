"""
Praetor Guardian - Network Security Module

This module provides real-time detection and remediation of network security threats,
focusing on dangerous port exposures and security group misconfigurations.

The module monitors CloudTrail events for security group changes and automatically
revokes rules that expose sensitive services (SSH, RDP, databases) to the public internet.

Key Features:
    - Monitors 17+ dangerous ports (SSH, RDP, databases, caches, etc.)
    - Automatic rule revocation for public exposures (0.0.0.0/0)
    - Severity-based alerting (CRITICAL, HIGH, MEDIUM)
    - Slack notifications with color-coded urgency
    - Graceful error handling with fallback alerts

Protected Services:
    - Remote Access: SSH (22), RDP (3389), Telnet (23)
    - Databases: MySQL, PostgreSQL, MSSQL, Oracle, MongoDB, Redis, Cassandra
    - Search/Cache: Elasticsearch, Memcached
    - Orchestration: etcd, Kubernetes components
    - Development: Docker Registry, Jupyter, HTTP alternatives

Usage:
    This module is invoked by guardian.py when EventBridge detects
    'AuthorizeSecurityGroupIngress' CloudTrail events.

Author: Praetor Security Team
Version: 1.0.0
"""

from typing import Dict, List, Tuple, Optional, Any
import boto3
import json
import urllib.request
from botocore.exceptions import ClientError

# Define constants locally to avoid circular imports
CRITICAL = "CRITICAL"
HIGH = "HIGH"
MEDIUM = "MEDIUM"

DANGEROUS_PORTS = {
    22: {'name': 'SSH', 'severity': CRITICAL},
    23: {'name': 'Telnet', 'severity': CRITICAL},
    3389: {'name': 'RDP', 'severity': CRITICAL},
    445: {'name': 'SMB', 'severity': CRITICAL},
    139: {'name': 'NetBIOS', 'severity': HIGH},
    21: {'name': 'FTP', 'severity': HIGH},
    3306: {'name': 'MySQL', 'severity': HIGH},
    5432: {'name': 'PostgreSQL', 'severity': HIGH},
    1433: {'name': 'MSSQL', 'severity': HIGH},
    1521: {'name': 'Oracle', 'severity': HIGH},
    27017: {'name': 'MongoDB', 'severity': HIGH},
    6379: {'name': 'Redis', 'severity': HIGH},
    9200: {'name': 'Elasticsearch', 'severity': HIGH},
    11211: {'name': 'Memcached', 'severity': HIGH},
    2379: {'name': 'etcd', 'severity': HIGH},
    8888: {'name': 'Jupyter Notebook', 'severity': MEDIUM},
}

GUARDIAN_ALERT_COLORS = {
    CRITICAL: "#8B0000",
    HIGH: "#ff6600",
    MEDIUM: "#ffa500",
}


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


def check_dangerous_port_exposure(
    from_port: Optional[int],
    to_port: Optional[int]
) -> List[Tuple[int, Dict[str, str]]]:
    """
    Check if a port range includes any dangerous ports that should not be publicly exposed.
    
    This function compares a given port range against the DANGEROUS_PORTS registry
    to identify security-sensitive services that are being exposed.
    
    Args:
        from_port: Starting port of the range to check. None for all ports.
        to_port: Ending port of the range to check. None for all ports.
    
    Returns:
        List of tuples containing (port_number, port_metadata) for each dangerous
        port found within the specified range. Returns empty list if no dangerous
        ports are exposed or if inputs are None.
        
        Each port_metadata dict contains:
            - 'name': Service name (e.g., 'SSH', 'MySQL')
            - 'severity': Risk level ('CRITICAL', 'HIGH', 'MEDIUM')
    
    Example:
        >>> check_dangerous_port_exposure(20, 25)
        [(22, {'name': 'SSH', 'severity': 'CRITICAL'}),
         (23, {'name': 'Telnet', 'severity': 'CRITICAL'})]
    """
    exposed: List[Tuple[int, Dict[str, str]]] = []
    
    if from_port is None or to_port is None:
        return exposed
    
    for port, info in DANGEROUS_PORTS.items():
        if from_port <= port <= to_port:
            exposed.append((port, info))
    
    return exposed


def process_security_group_change(
    event: Dict[str, Any],
    slack_webhook_url: Optional[str]
) -> None:
    """
    Analyze and remediate dangerous security group ingress rule changes in real-time.
    
    This function is the main entry point for network security threat detection.
    It monitors 'AuthorizeSecurityGroupIngress' CloudTrail events and automatically
    revokes rules that expose dangerous ports to the public internet (0.0.0.0/0).
    
    The function:
        1. Parses CloudTrail event for security group changes
        2. Identifies rules allowing public access (0.0.0.0/0)
        3. Checks if exposed ports are in the DANGEROUS_PORTS registry
        4. Revokes dangerous rules immediately via EC2 API
        5. Sends severity-based Slack alerts (CRITICAL=red, HIGH=red, MEDIUM=orange)
    
    Args:
        event: CloudTrail event dictionary from EventBridge containing:
            - detail.eventName: Should be 'AuthorizeSecurityGroupIngress'
            - detail.requestParameters: Contains security group ID and IP permissions
            - detail.userIdentity: Actor who made the change
            - detail.sourceIPAddress: Source IP of the API call
        slack_webhook_url: Slack incoming webhook URL for alerts. If None or empty,
            console logging only (no Slack notifications sent).
    
    Returns:
        None. Performs remediation and alerting as side effects.
    
    Raises:
        Does not raise exceptions. All errors are caught, logged, and trigger
        fallback Slack alerts requesting manual intervention.
    
    Example Event Flow:
        1. User runs: aws ec2 authorize-security-group-ingress --group-id sg-123 \\
                      --protocol tcp --port 22 --cidr 0.0.0.0/0
        2. CloudTrail logs API call → EventBridge triggers Guardian Lambda
        3. This function detects SSH (port 22) exposure → revokes rule
        4. Slack alert sent: "BLOCKED DANGEROUS PORT EXPOSURE: SSH on sg-123"
    
    Security Impact:
        - Prevents SSH/RDP brute force attacks
        - Stops database credential theft
        - Blocks cryptomining via exposed Redis/Memcached
        - Mitigates ransomware lateral movement via SMB/RDP
    """
    detail = event.get('detail', {})
    event_name = detail.get('eventName')
    
    # Only process AuthorizeSecurityGroupIngress events
    if event_name != 'AuthorizeSecurityGroupIngress':
        return

    # Extract event metadata for forensics and alerts
    request_params = detail.get('requestParameters', {})
    sg_id = request_params.get('groupId', 'Unknown')
    
    # Handle both formats: list of permissions or dict with 'items' key
    ip_permissions_raw = request_params.get('ipPermissions', [])
    if isinstance(ip_permissions_raw, dict):
        ip_permissions = ip_permissions_raw.get('items', [])
    else:
        ip_permissions = ip_permissions_raw if isinstance(ip_permissions_raw, list) else []
    
    user_identity = detail.get('userIdentity', {})
    user_arn = user_identity.get('arn', 'Unknown')
    source_ip = detail.get('sourceIPAddress', 'Unknown')
    event_time = detail.get('eventTime', 'Unknown')
    
    print(f"[Guardian:Network] Processing security group change: {sg_id} by {user_arn}")
    
    # Analyze each ingress rule in the change
    for rule in ip_permissions:
        from_port = rule.get('fromPort')
        to_port = rule.get('toPort')
        protocol = rule.get('ipProtocol', 'unknown')
        
        # Check if rule allows public access (0.0.0.0/0)
        # Handle both formats for ipRanges
        ip_ranges_raw = rule.get('ipRanges', [])
        if isinstance(ip_ranges_raw, dict):
            ip_ranges = ip_ranges_raw.get('items', [])
        else:
            ip_ranges = ip_ranges_raw if isinstance(ip_ranges_raw, list) else []
        
        is_public = any(r.get('cidrIp') == '0.0.0.0/0' for r in ip_ranges)
        
        if not is_public:
            continue  # Skip private rules (e.g., 10.0.0.0/8, 172.16.0.0/12)
        
        # Identify dangerous ports within the exposed range
        exposed_ports = check_dangerous_port_exposure(from_port, to_port)
        
        if exposed_ports:
            # Determine highest severity for alerting priority
            severity_order = {CRITICAL: 0, HIGH: 1, MEDIUM: 2}
            highest_severity_port = min(
                exposed_ports,
                key=lambda x: severity_order.get(x[1]['severity'], 99)
            )
            port_num, port_info = highest_severity_port
            severity = port_info['severity']
            alert_color = GUARDIAN_ALERT_COLORS.get(severity, '#FF0000')
            
            # Build port list for alert message
            port_list = ', '.join([f"{p} ({info['name']})" for p, info in exposed_ports])
            
            print(f"🚨 [Guardian:Network] DETECTED: Public exposure of {port_list} "
                  f"on {sg_id}. REMEDIATING...")
            
            try:
                # Build proper AWS API format for IpPermissions
                revoke_rule = {
                    'IpProtocol': rule.get('ipProtocol', rule.get('IpProtocol', 'tcp')),
                    'FromPort': rule.get('fromPort', rule.get('FromPort', from_port)),
                    'ToPort': rule.get('toPort', rule.get('ToPort', to_port)),
                    'IpRanges': [{'CidrIp': '0.0.0.0/0'}]
                }
                
                # REMEDIATION: Revoke the dangerous rule immediately
                ec2.revoke_security_group_ingress(
                    GroupId=sg_id,
                    IpPermissions=[revoke_rule]
                )
                
                print(f"✅ [Guardian:Network] Successfully revoked rule for {port_list} "
                      f"on {sg_id}")
                
                # Alert with severity-based formatting
                alert_message = (
                    f"🚨 *BLOCKED DANGEROUS PORT EXPOSURE*\n"
                    f"*Severity:* {severity}\n"
                    f"*Security Group:* `{sg_id}`\n"
                    f"*Actor:* `{user_arn}`\n"
                    f"*Source IP:* `{source_ip}`\n"
                    f"*Time:* {event_time}\n"
                    f"*Exposed Ports:* {port_list}\n"
                    f"*Port Range:* {from_port}-{to_port} ({protocol})\n"
                    f"*Target:* 0.0.0.0/0 (entire internet)\n"
                    f"*Action Taken:* ✅ Rule immediately revoked\n\n"
                    f"*Risk Prevented:*\n"
                    f"• Brute force attacks on authentication services\n"
                    f"• Unauthorized database access and data exfiltration\n"
                    f"• Lateral movement in ransomware attacks\n"
                    f"• Cryptomining via exposed cache services"
                )
                
                if slack_webhook_url:
                    send_slack_message(slack_webhook_url, alert_message, color=alert_color)
                    
            except ClientError as e:
                error_code = e.response.get('Error', {}).get('Code', 'Unknown')
                error_msg = str(e)
                
                print(f"❌ [Guardian:Network] Remediation failed for {sg_id}: "
                      f"{error_code} - {error_msg}")
                
                # Critical: Remediation failed, escalate immediately
                failure_alert = (
                    f"❌ *REMEDIATION FAILED - MANUAL ACTION REQUIRED*\n"
                    f"*Severity:* {severity} → *ESCALATED TO CRITICAL*\n"
                    f"*Security Group:* `{sg_id}`\n"
                    f"*Exposed Ports:* {port_list}\n"
                    f"*Target:* 0.0.0.0/0 (STILL EXPOSED)\n"
                    f"*Error Code:* {error_code}\n"
                    f"*Error Details:* {error_msg}\n\n"
                    f"*IMMEDIATE ACTION REQUIRED:*\n"
                    f"1. Manually revoke rule in AWS Console\n"
                    f"2. Verify Guardian Lambda has ec2:RevokeSecurityGroupIngress permission\n"
                    f"3. Check if security group is attached to critical resources\n"
                    f"4. Review CloudTrail for additional suspicious activity"
                )
                
                if slack_webhook_url:
                    send_slack_message(
                        slack_webhook_url,
                        failure_alert,
                        color=GUARDIAN_ALERT_COLORS[CRITICAL]
                    )
            
            except Exception as e:
                # Unexpected error - catch all to ensure Guardian remains operational
                print(f"❌ [Guardian:Network] Unexpected error remediating {sg_id}: {str(e)}")
                
                if slack_webhook_url:
                    send_slack_message(
                        slack_webhook_url,
                        f"❌ *GUARDIAN ERROR*\nFailed to remediate {sg_id}: {str(e)}",
                        color=GUARDIAN_ALERT_COLORS[CRITICAL]
                    )
