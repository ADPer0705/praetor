"""Network and VPC security posture audits."""

# Audit VPCs for default VPC usage and security groups
def audit_vpc_security(inventory):
    """
    Audits VPCs for security best practices.
    """
    findings = []
    
    # Get all VPCs
    vpcs = inventory.get_vpcs()
    
    for vpc in vpcs:
        vpc_id = vpc.get('VpcId')
        is_default = vpc.get('IsDefault', False)
        
        # Flag default VPC usage (should use custom VPCs)
        if is_default:
            findings.append({
                "resource_id": vpc_id,
                "resource_type": "vpc",
                "issue": "Default VPC is in use. Default VPCs have less restrictive configurations.",
                "severity": "MEDIUM"
            })
    
    return findings


# Audit Network ACLs for overly permissive rules
def audit_network_acls(inventory):
    """
    Audits Network ACLs for overly permissive rules.
    """
    findings = []
    
    # Get all NACLs
    nacls = inventory.get_network_acls()
    
    for nacl in nacls:
        nacl_id = nacl.get('NetworkAclId')
        vpc_id = nacl.get('VpcId')
        
        # Check ingress rules
        for entry in nacl.get('Entries', []):
            if entry.get('Egress'):
                continue  # Skip egress rules
            
            rule_number = entry.get('RuleNumber')
            protocol = entry.get('Protocol', '-1')
            cidr = entry.get('CidrBlock', 'N/A')
            rule_action = entry.get('RuleAction')
            
            # Flag if allowing all traffic from anywhere
            if rule_action == 'allow' and cidr == '0.0.0.0/0' and protocol == '-1':
                findings.append({
                    "resource_id": nacl_id,
                    "resource_type": "network_acl",
                    "issue": f"NACL rule {rule_number} allows all traffic from 0.0.0.0/0",
                    "severity": "HIGH",
                    "metadata": {
                        "vpc_id": vpc_id,
                        "rule_number": rule_number
                    }
                })
    
    return findings


# Audit VPC Flow Logs
def audit_vpc_flow_logs(inventory):
    """
    Audits VPCs for Flow Logs enablement.
    """
    findings = []
    
    # Get all VPCs
    vpcs = inventory.get_vpcs()
    flow_logs = inventory.get_flow_logs()
    
    # Map flow logs to VPCs
    vpc_with_logs = set()
    for log in flow_logs:
        resource_id = log.get('ResourceId')
        if resource_id:
            vpc_with_logs.add(resource_id)
    
    for vpc in vpcs:
        vpc_id = vpc.get('VpcId')
        
        if vpc_id not in vpc_with_logs:
            findings.append({
                "resource_id": vpc_id,
                "resource_type": "vpc",
                "issue": "VPC Flow Logs are not enabled. Flow logs are essential for network forensics.",
                "severity": "HIGH"
            })
    
    return findings


# Audit Security Groups for default security group usage
def audit_default_security_groups(inventory, instances):
    """
    Audits EC2 instances for default security group usage.
    """
    findings = []
    
    for instance in instances:
        instance_id = instance.get('InstanceId')
        security_groups = instance.get('SecurityGroups', [])
        
        for sg in security_groups:
            sg_name = sg.get('GroupName', '')
            
            if sg_name == 'default':
                findings.append({
                    "resource_id": instance_id,
                    "resource_type": "ec2_instance",
                    "issue": "Instance is using default security group. Use custom security groups with least privilege.",
                    "severity": "MEDIUM",
                    "metadata": {
                        "security_group_id": sg.get('GroupId')
                    }
                })
    
    return findings


# Audit for overly permissive security group egress rules
def audit_security_group_egress(inventory, security_groups):
    """
    Audits security groups for overly permissive egress rules.
    """
    findings = []
    
    for sg in security_groups.values() if isinstance(security_groups, dict) else security_groups:
        sg_id = sg.get('GroupId')
        sg_name = sg.get('GroupName')
        
        for perm in sg.get('IpPermissionsEgress', []):
            protocol = perm.get('IpProtocol', '-1')
            ip_ranges = perm.get('IpRanges', [])
            
            # Flag if allowing all egress to anywhere
            for ip_range in ip_ranges:
                if ip_range.get('CidrIp') == '0.0.0.0/0' and protocol == '-1':
                    findings.append({
                        "resource_id": sg_id,
                        "resource_type": "security_group",
                        "issue": f"Security group '{sg_name}' allows all outbound traffic to 0.0.0.0/0",
                        "severity": "LOW",
                        "metadata": {
                            "security_group_name": sg_name
                        }
                    })
                    break  # Only report once per SG
    
    return findings


# Complete network audit
def network_complete_audit(inventory, instances=None, security_groups=None):
    """
    Complete network security audit combining all checks.
    """
    findings = []
    
    # VPC audits
    findings.extend(audit_vpc_security(inventory))
    findings.extend(audit_network_acls(inventory))
    findings.extend(audit_vpc_flow_logs(inventory))
    
    # Security Group audits
    if security_groups:
        findings.extend(audit_security_group_egress(inventory, security_groups))
    
    # Instance-level audits
    if instances:
        findings.extend(audit_default_security_groups(inventory, instances))
    
    return findings
