import boto3
from praetor.utils import send_slack_message

ec2 = boto3.client('ec2')

# Dangerous ports that should never be exposed to 0.0.0.0/0
DANGEROUS_PORTS = {
    22: {'name': 'SSH', 'severity': 'CRITICAL', 'color': '#8B0000'},
    3389: {'name': 'RDP', 'severity': 'CRITICAL', 'color': '#8B0000'},
    3306: {'name': 'MySQL', 'severity': 'HIGH', 'color': '#ff0000'},
    5432: {'name': 'PostgreSQL', 'severity': 'HIGH', 'color': '#ff0000'},
    1433: {'name': 'MSSQL', 'severity': 'HIGH', 'color': '#ff0000'},
    27017: {'name': 'MongoDB', 'severity': 'HIGH', 'color': '#ff0000'},
    6379: {'name': 'Redis', 'severity': 'HIGH', 'color': '#ff0000'},
    5984: {'name': 'CouchDB', 'severity': 'HIGH', 'color': '#ff0000'},
    9200: {'name': 'Elasticsearch', 'severity': 'HIGH', 'color': '#ff0000'},
    11211: {'name': 'Memcached', 'severity': 'HIGH', 'color': '#ff0000'},
    2379: {'name': 'etcd', 'severity': 'HIGH', 'color': '#ff0000'},
    8086: {'name': 'InfluxDB', 'severity': 'HIGH', 'color': '#ff0000'},
    9042: {'name': 'Cassandra', 'severity': 'HIGH', 'color': '#ff0000'},
    7000: {'name': 'Cassandra (Internode)', 'severity': 'HIGH', 'color': '#ff0000'},
    5000: {'name': 'Docker Registry', 'severity': 'MEDIUM', 'color': '#ff4500'},
    8080: {'name': 'HTTP Alt/Proxy', 'severity': 'MEDIUM', 'color': '#ff4500'},
    8888: {'name': 'Jupyter/HTTP Alt', 'severity': 'MEDIUM', 'color': '#ff4500'},
}

def check_dangerous_port_exposure(from_port, to_port):
    """
    Check if a port range includes any dangerous ports.
    Returns list of (port, port_info) tuples for exposed dangerous ports.
    """
    exposed = []
    if from_port is None or to_port is None:
        return exposed
    
    for port, info in DANGEROUS_PORTS.items():
        if from_port <= port <= to_port:
            exposed.append((port, info))
    
    return exposed

def process_security_group_change(event, slack_webhook_url):
    """
    Analyzes AuthorizeSecurityGroupIngress events and revokes dangerous rules.
    Protects SSH, RDP, databases, and other risky services from public exposure.
    """
    detail = event.get('detail', {})
    if detail.get('eventName') != 'AuthorizeSecurityGroupIngress':
        return

    # Extract details
    request_params = detail.get('requestParameters', {})
    sg_id = request_params.get('groupId')
    ip_permissions = request_params.get('ipPermissions', {}).get('items', [])
    user = detail.get('userIdentity', {}).get('arn', 'Unknown')
    source_ip = detail.get('sourceIPAddress', 'Unknown')
    
    for rule in ip_permissions:
        from_port = rule.get('fromPort')
        to_port = rule.get('toPort')
        
        # Check IP Ranges
        ip_ranges = rule.get('ipRanges', {}).get('items', [])
        is_public = any(r.get('cidrIp') == '0.0.0.0/0' for r in ip_ranges)
        
        if not is_public:
            continue
        
        # Check for dangerous port exposure
        exposed_ports = check_dangerous_port_exposure(from_port, to_port)
        
        if exposed_ports:
            # Get the most critical port for reporting
            highest_severity_port = max(exposed_ports, 
                                       key=lambda x: 0 if x[1]['severity'] == 'CRITICAL' 
                                                   else 1 if x[1]['severity'] == 'HIGH'
                                                   else 2)
            port_num, port_info = highest_severity_port
            
            port_list = ', '.join([f"{p} ({info['name']})" for p, info in exposed_ports])
            
            print(f"🚨 DETECTED: Public exposure of {port_list} on {sg_id}. REMEDIATING...")
            
            try:
                # Revoke the rule immediately
                ec2.revoke_security_group_ingress(
                    GroupId=sg_id,
                    IpPermissions=[rule] 
                )
                
                # Alert with severity-based color
                msg = (
                    f"🚨 *BLOCKED DANGEROUS PORT EXPOSURE*\n"
                    f"*Severity:* {port_info['severity']}\n"
                    f"*Security Group:* `{sg_id}`\n"
                    f"*Actor:* `{user}`\n"
                    f"*Source IP:* `{source_ip}`\n"
                    f"*Exposed Ports:* {port_list}\n"
                    f"*Port Range:* {from_port}-{to_port} opened to 0.0.0.0/0\n"
                    f"*Action Taken:* Rule immediately revoked\n"
                    f"*Risk:* These services are prime targets for exploitation and brute force attacks"
                )
                
                if slack_webhook_url:
                    send_slack_message(slack_webhook_url, msg, color=port_info['color'])
                    
            except Exception as e:
                print(f"Remediation failed for {sg_id}: {e}")
                error_msg = (
                    f"❌ *REMEDIATION FAILED*\n"
                    f"*Security Group:* `{sg_id}`\n"
                    f"*Ports:* {port_list}\n"
                    f"*Error:* {str(e)}\n"
                    f"*Action Required:* Manual intervention needed immediately"
                )
                if slack_webhook_url:
                    send_slack_message(slack_webhook_url, error_msg, color='#ff0000')
