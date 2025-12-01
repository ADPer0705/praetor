"""EC2-specific audit routines for monitoring and security group hygiene."""

from typing import List, Dict, Set, Tuple, Optional, Union

from praetor.config.constants import (
    Finding,
    CRITICAL,
    HIGH,
    MEDIUM,
    LOW,
    INFO,
    DANGEROUS_PORTS,
)
from praetor.utils import create_finding, is_public_cidr


# ============================================================================
# MONITORING AUDITS
# ============================================================================

def audit_detailed_monitoring(instances) -> List[Finding]:
    """Checks if EC2 instances have detailed monitoring enabled."""
    findings = []
    for instance in instances:
        instance_id = instance['InstanceId']
        monitoring = instance.get('Monitoring', {}).get('State')
        
        if monitoring != 'enabled':
             findings.append({
                "resource_id": instance_id,
                "resource_type": "ec2_instance",
                "issue": "Detailed monitoring is disabled.",
                "severity": "LOW",
                "metadata": {
                    "monitoring_state": monitoring
                }
            })
    return findings

# Check for security groups that expose SSH to the internet.
def audit_public_ssh(
    inventory,
    instances,
    security_groups=None,
    return_metadata: bool = False
) -> Union[List[Finding], Tuple[List[Finding], Set[str]]]:
    """Detect security groups that expose SSH to the internet and flag affected instances."""
    findings: List[Finding] = []
    exposed_groups: Set[str] = set()
    
    # Collect all SG IDs to fetch them in bulk (optimization)
    all_sg_ids = []
    for instance in instances:
        all_sg_ids.extend([sg['GroupId'] for sg in instance.get('SecurityGroups', [])])
    
    if not all_sg_ids:
        return (findings, exposed_groups) if return_metadata else findings

    # Fetch SG details
    if security_groups is None:
        sgs = inventory.get_security_groups(all_sg_ids)
        sg_map = {sg['GroupId']: sg for sg in sgs}
    else:
        sg_map = security_groups if isinstance(security_groups, dict) else {sg['GroupId']: sg for sg in security_groups}

    for instance in instances:
        instance_id = instance['InstanceId']
        instance_sgs = [sg['GroupId'] for sg in instance.get('SecurityGroups', [])]
        
        for sg_id in instance_sgs:
            sg = sg_map.get(sg_id)
            if not sg:
                continue
                
            for perm in sg.get('IpPermissions', []):
                from_port = perm.get('FromPort')
                to_port = perm.get('ToPort')
                ip_ranges = perm.get('IpRanges', [])
                ip_protocol = perm.get('IpProtocol')

                is_ssh_exposed = False
                
                # Check if port 22 is covered
                if ip_protocol == '-1':  # All traffic
                    is_ssh_exposed = True
                elif ip_protocol == 'tcp' and from_port is not None and to_port is not None:
                    if from_port <= 22 <= to_port:
                        is_ssh_exposed = True
                
                if is_ssh_exposed:
                    for ip_range in ip_ranges:
                        if is_public_cidr(ip_range.get('CidrIp', '')):
                            exposed_groups.add(sg_id)
                            findings.append(create_finding(
                                resource_id=instance_id,
                                resource_type="ec2_instance",
                                issue=f"Security Group {sg_id} allows SSH from 0.0.0.0/0",
                                severity=CRITICAL,
                                metadata={"security_group_id": sg_id}
                            ))
                            # Break inner loops to avoid duplicate findings for same instance/SG
                            break
    if return_metadata:
        return findings, exposed_groups
    return findings


# ============================================================================
# IMDS (Instance Metadata Service) AUDITS
# ============================================================================

def audit_imdsv2(
    inventory,
    instances,
    require_imdsv2: bool = True
) -> List[Finding]:
    """
    Check if EC2 instances require IMDSv2 (more secure metadata service).
    
    IMDSv2 provides better protection against SSRF attacks.
    
    Args:
        inventory: AWSInventory instance
        instances: List of EC2 instances
        require_imdsv2: Whether to require IMDSv2
        
    Returns:
        List of finding dictionaries
    """
    findings: List[Finding] = []
    
    if not require_imdsv2:
        return findings
    
    for instance in instances:
        instance_id = instance.get('InstanceId')
        state = instance.get('State', {}).get('Name', 'unknown')
        
        # Skip terminated instances
        if state == 'terminated':
            continue
        
        metadata_options = instance.get('MetadataOptions', {})
        http_tokens = metadata_options.get('HttpTokens', 'optional')
        
        if http_tokens != 'required':
            findings.append(create_finding(
                resource_id=instance_id,
                resource_type="ec2_instance",
                issue="Instance does not require IMDSv2 (HttpTokens=optional). Enable IMDSv2 for SSRF protection.",
                severity=HIGH,
                metadata={
                    "http_tokens": http_tokens,
                    "state": state
                }
            ))
    
    return findings


# ============================================================================
# EBS ENCRYPTION AUDITS
# ============================================================================

def audit_ebs_encryption(
    inventory,
    require_encryption: bool = True
) -> List[Finding]:
    """
    Check EBS volumes for encryption.
    
    Args:
        inventory: AWSInventory instance
        require_encryption: Whether to require encryption
        
    Returns:
        List of finding dictionaries
    """
    findings: List[Finding] = []
    
    if not require_encryption:
        return findings
    
    volumes = inventory.get_ebs_volumes()
    
    for volume in volumes:
        volume_id = volume.get('VolumeId')
        encrypted = volume.get('Encrypted', False)
        state = volume.get('State', 'unknown')
        
        if state == 'deleted':
            continue
        
        if not encrypted:
            # Check if it's attached
            attachments = volume.get('Attachments', [])
            attached_to = [a.get('InstanceId') for a in attachments if a.get('State') == 'attached']
            
            findings.append(create_finding(
                resource_id=volume_id,
                resource_type="ebs_volume",
                issue="EBS volume is not encrypted.",
                severity=HIGH,
                metadata={
                    "attached_to": attached_to,
                    "size_gb": volume.get('Size'),
                    "volume_type": volume.get('VolumeType')
                }
            ))
    
    return findings


def audit_ebs_snapshot_encryption(inventory) -> List[Finding]:
    """
    Check EBS snapshots for encryption.
    
    Args:
        inventory: AWSInventory instance
        
    Returns:
        List of finding dictionaries
    """
    findings: List[Finding] = []
    
    snapshots = inventory.get_ebs_snapshots()
    
    for snapshot in snapshots:
        snapshot_id = snapshot.get('SnapshotId')
        encrypted = snapshot.get('Encrypted', False)
        
        if not encrypted:
            findings.append(create_finding(
                resource_id=snapshot_id,
                resource_type="ebs_snapshot",
                issue="EBS snapshot is not encrypted.",
                severity=MEDIUM,
                metadata={
                    "volume_id": snapshot.get('VolumeId'),
                    "size_gb": snapshot.get('VolumeSize')
                }
            ))
    
    return findings


def audit_ebs_snapshot_public(inventory) -> List[Finding]:
    """
    Check EBS snapshots for public sharing.
    
    Args:
        inventory: AWSInventory instance
        
    Returns:
        List of finding dictionaries
    """
    findings: List[Finding] = []
    
    snapshots = inventory.get_ebs_snapshots()
    
    for snapshot in snapshots:
        snapshot_id = snapshot.get('SnapshotId')
        # Note: To check if public, we'd need describe_snapshot_attribute
        # For now, we'll check if there are any permissions set
        # This is a simplified check
    
    return findings


# ============================================================================
# AMI AUDITS
# ============================================================================

def audit_ami_public(inventory) -> List[Finding]:
    """
    Check for public AMIs owned by the account.
    
    Args:
        inventory: AWSInventory instance
        
    Returns:
        List of finding dictionaries
    """
    findings: List[Finding] = []
    
    amis = inventory.get_amis()
    
    for ami in amis:
        image_id = ami.get('ImageId')
        is_public = ami.get('Public', False)
        name = ami.get('Name', 'Unnamed')
        
        if is_public:
            findings.append(create_finding(
                resource_id=image_id,
                resource_type="ami",
                issue="AMI is publicly accessible. Verify this is intentional.",
                severity=HIGH,
                metadata={
                    "ami_name": name,
                    "description": ami.get('Description', '')
                }
            ))
    
    return findings


def audit_ami_encryption(inventory) -> List[Finding]:
    """
    Check AMIs for encrypted snapshots.
    
    Args:
        inventory: AWSInventory instance
        
    Returns:
        List of finding dictionaries
    """
    findings: List[Finding] = []
    
    amis = inventory.get_amis()
    
    for ami in amis:
        image_id = ami.get('ImageId')
        name = ami.get('Name', 'Unnamed')
        block_devices = ami.get('BlockDeviceMappings', [])
        
        unencrypted_volumes = []
        for device in block_devices:
            ebs = device.get('Ebs', {})
            if ebs and not ebs.get('Encrypted', False):
                unencrypted_volumes.append(device.get('DeviceName', 'Unknown'))
        
        if unencrypted_volumes:
            findings.append(create_finding(
                resource_id=image_id,
                resource_type="ami",
                issue=f"AMI has unencrypted volumes: {', '.join(unencrypted_volumes)}",
                severity=MEDIUM,
                metadata={
                    "ami_name": name,
                    "unencrypted_volumes": unencrypted_volumes
                }
            ))
    
    return findings


# ============================================================================
# ELASTIC IP AUDITS
# ============================================================================

def audit_unassociated_eips(inventory) -> List[Finding]:
    """
    Check for unassociated Elastic IPs (cost and security concern).
    
    Args:
        inventory: AWSInventory instance
        
    Returns:
        List of finding dictionaries
    """
    findings: List[Finding] = []
    
    eips = inventory.get_elastic_ips()
    
    for eip in eips:
        allocation_id = eip.get('AllocationId')
        public_ip = eip.get('PublicIp')
        association_id = eip.get('AssociationId')
        
        if not association_id:
            findings.append(create_finding(
                resource_id=allocation_id or public_ip,
                resource_type="elastic_ip",
                issue=f"Elastic IP {public_ip} is not associated with any resource. This incurs charges.",
                severity=LOW,
                metadata={"public_ip": public_ip}
            ))
    
    return findings


# ============================================================================
# INSTANCE STATE AUDITS
# ============================================================================

def audit_stopped_instances(inventory, instances) -> List[Finding]:
    """
    Check for stopped instances that may be incurring EBS charges.
    
    Args:
        inventory: AWSInventory instance
        instances: List of EC2 instances
        
    Returns:
        List of finding dictionaries
    """
    findings: List[Finding] = []
    
    for instance in instances:
        instance_id = instance.get('InstanceId')
        state = instance.get('State', {}).get('Name', 'unknown')
        
        if state == 'stopped':
            # Calculate how long it's been stopped (would need CloudTrail for accuracy)
            findings.append(create_finding(
                resource_id=instance_id,
                resource_type="ec2_instance",
                issue="Instance is stopped. Stopped instances incur EBS charges. Consider terminating if unused.",
                severity=LOW,
                metadata={
                    "instance_type": instance.get('InstanceType'),
                    "state": state
                }
            ))
    
    return findings


def audit_instance_termination_protection(inventory, instances) -> List[Finding]:
    """
    Check for instances without termination protection (for critical workloads).
    
    Args:
        inventory: AWSInventory instance
        instances: List of EC2 instances
        
    Returns:
        List of finding dictionaries
    """
    findings: List[Finding] = []
    
    # This would require describe_instance_attribute for each instance
    # which is expensive. Skipping for now.
    
    return findings


# ============================================================================
# DANGEROUS PORTS AUDIT
# ============================================================================


def audit_dangerous_ports_exposed(inventory, security_groups) -> List[Finding]:
    """
    Check security groups for dangerous ports exposed to the internet.
    
    Args:
        inventory: AWSInventory instance
        security_groups: Dict of security groups keyed by GroupId
        
    Returns:
        List of finding dictionaries
    """
    findings: List[Finding] = []
    
    if isinstance(security_groups, list):
        sg_list = security_groups
    else:
        sg_list = security_groups.values() if security_groups else []
    
    for sg in sg_list:
        sg_id = sg.get('GroupId')
        sg_name = sg.get('GroupName')
        
        for perm in sg.get('IpPermissions', []):
            from_port = perm.get('FromPort')
            to_port = perm.get('ToPort')
            protocol = perm.get('IpProtocol', '-1')
            
            ip_ranges = perm.get('IpRanges', [])
            is_public = any(is_public_cidr(r.get('CidrIp', '')) for r in ip_ranges)
            
            if not is_public:
                continue
            
            # Check for all traffic
            if protocol == '-1':
                findings.append(create_finding(
                    resource_id=sg_id,
                    resource_type="security_group",
                    issue=f"Security group '{sg_name}' allows ALL traffic from 0.0.0.0/0",
                    severity=CRITICAL,
                    metadata={"security_group_name": sg_name}
                ))
                continue
            
            # Check specific dangerous ports
            if from_port is None or to_port is None:
                continue
            
            for port, info in DANGEROUS_PORTS.items():
                if from_port <= port <= to_port:
                    findings.append(create_finding(
                        resource_id=sg_id,
                        resource_type="security_group",
                        issue=f"Security group '{sg_name}' exposes {info['name']} (port {port}) to 0.0.0.0/0",
                        severity=info['severity'],
                        metadata={
                            "security_group_name": sg_name,
                            "port": port,
                            "service": info['name']
                        }
                    ))
    
    return findings


# ============================================================================
# COMPLETE EC2 AUDIT
# ============================================================================

def ec2_complete_audit(
    inventory,
    instances,
    security_groups=None,
    return_metadata: bool = False,
    require_imdsv2: bool = True,
    require_ebs_encryption: bool = True
) -> Union[List[Finding], Tuple[List[Finding], Set[str]]]:
    """
    Complete EC2 audit combining multiple checks.
    
    Args:
        inventory: AWSInventory instance
        instances: List of EC2 instance dictionaries
        security_groups: Pre-fetched security groups keyed by GroupId
        return_metadata: Set True to also return exposed security group ids
        require_imdsv2: Whether to require IMDSv2
        require_ebs_encryption: Whether to require EBS encryption
        
    Returns:
        List of findings, and optionally a set of exposed security group ids
    """
    findings: List[Finding] = []
    
    # Audit for detailed monitoring
    findings.extend(audit_detailed_monitoring(instances))
    
    # Audit for public SSH exposure
    ssh_result = audit_public_ssh(
        inventory,
        instances,
        security_groups=security_groups,
        return_metadata=return_metadata
    )
    if return_metadata:
        ssh_findings, exposed_groups = ssh_result
    else:
        ssh_findings = ssh_result
        exposed_groups = set()
    findings.extend(ssh_findings)
    
    # IMDSv2 check
    findings.extend(audit_imdsv2(inventory, instances, require_imdsv2))
    
    # EBS encryption check
    findings.extend(audit_ebs_encryption(inventory, require_ebs_encryption))
    findings.extend(audit_ebs_snapshot_encryption(inventory))
    
    # AMI checks
    findings.extend(audit_ami_public(inventory))
    findings.extend(audit_ami_encryption(inventory))
    
    # Elastic IP check
    findings.extend(audit_unassociated_eips(inventory))
    
    # Stopped instances check
    findings.extend(audit_stopped_instances(inventory, instances))
    
    # Dangerous ports check
    if security_groups:
        findings.extend(audit_dangerous_ports_exposed(inventory, security_groups))
    
    if return_metadata:
        return findings, exposed_groups
    return findings


# ============================================================================
# BACKWARDS COMPATIBILITY ALIASES
# ============================================================================
# These aliases maintain backwards compatibility with existing code that uses
# the old check_* function names. They will be deprecated in a future version.

check_detailed_monitoring = audit_detailed_monitoring
check_public_ssh = audit_public_ssh
check_imdsv2 = audit_imdsv2
check_ebs_encryption = audit_ebs_encryption
check_ebs_snapshot_encryption = audit_ebs_snapshot_encryption
check_ebs_snapshot_public = audit_ebs_snapshot_public
check_ami_public = audit_ami_public
check_ami_encryption = audit_ami_encryption
check_unassociated_eips = audit_unassociated_eips
check_stopped_instances = audit_stopped_instances
check_instance_termination_protection = audit_instance_termination_protection
check_dangerous_ports_exposed = audit_dangerous_ports_exposed