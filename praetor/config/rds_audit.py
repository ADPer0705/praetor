"""RDS database security audit routines."""


def audit_rds_encryption(inventory, require_encryption=True):
    """
    Audit RDS instances for encryption at rest.
    
    Args:
        inventory: AWSInventory instance
        require_encryption: Whether to require encryption
        
    Returns:
        list: Finding dictionaries
    """
    findings = []
    instances = inventory.get_rds_instances()
    
    for instance in instances:
        db_id = instance.get('DBInstanceIdentifier', 'Unknown')
        db_arn = instance.get('DBInstanceArn')
        encrypted = instance.get('StorageEncrypted', False)
        engine = instance.get('Engine', 'Unknown')
        
        if require_encryption and not encrypted:
            findings.append({
                "resource_id": db_id,
                "resource_type": "rds_instance",
                "issue": "RDS instance storage is not encrypted at rest.",
                "severity": "HIGH",
                "metadata": {
                    "db_arn": db_arn,
                    "engine": engine
                }
            })
    
    return findings


def audit_rds_public_access(inventory):
    """
    Audit RDS instances for public accessibility.
    
    Args:
        inventory: AWSInventory instance
        
    Returns:
        list: Finding dictionaries
    """
    findings = []
    instances = inventory.get_rds_instances()
    
    for instance in instances:
        db_id = instance.get('DBInstanceIdentifier', 'Unknown')
        db_arn = instance.get('DBInstanceArn')
        publicly_accessible = instance.get('PubliclyAccessible', False)
        engine = instance.get('Engine', 'Unknown')
        
        if publicly_accessible:
            findings.append({
                "resource_id": db_id,
                "resource_type": "rds_instance",
                "issue": "RDS instance is publicly accessible. Restrict access to VPC only.",
                "severity": "CRITICAL",
                "metadata": {
                    "db_arn": db_arn,
                    "engine": engine
                }
            })
    
    return findings


def audit_rds_backup_retention(inventory, min_retention_days=7):
    """
    Audit RDS instances for backup retention configuration.
    
    Args:
        inventory: AWSInventory instance
        min_retention_days: Minimum backup retention period in days
        
    Returns:
        list: Finding dictionaries
    """
    findings = []
    instances = inventory.get_rds_instances()
    
    for instance in instances:
        db_id = instance.get('DBInstanceIdentifier', 'Unknown')
        db_arn = instance.get('DBInstanceArn')
        backup_retention = instance.get('BackupRetentionPeriod', 0)
        engine = instance.get('Engine', 'Unknown')
        
        if backup_retention == 0:
            findings.append({
                "resource_id": db_id,
                "resource_type": "rds_instance",
                "issue": "RDS instance has automated backups disabled.",
                "severity": "HIGH",
                "metadata": {
                    "db_arn": db_arn,
                    "engine": engine
                }
            })
        elif backup_retention < min_retention_days:
            findings.append({
                "resource_id": db_id,
                "resource_type": "rds_instance",
                "issue": f"RDS backup retention is {backup_retention} days (minimum: {min_retention_days}).",
                "severity": "MEDIUM",
                "metadata": {
                    "db_arn": db_arn,
                    "engine": engine,
                    "backup_retention_days": backup_retention
                }
            })
    
    return findings


def audit_rds_multi_az(inventory, require_multi_az=False):
    """
    Audit RDS instances for Multi-AZ deployment.
    
    Args:
        inventory: AWSInventory instance
        require_multi_az: Whether to require Multi-AZ
        
    Returns:
        list: Finding dictionaries
    """
    findings = []
    
    if not require_multi_az:
        return findings
    
    instances = inventory.get_rds_instances()
    
    for instance in instances:
        db_id = instance.get('DBInstanceIdentifier', 'Unknown')
        db_arn = instance.get('DBInstanceArn')
        multi_az = instance.get('MultiAZ', False)
        engine = instance.get('Engine', 'Unknown')
        db_class = instance.get('DBInstanceClass', 'Unknown')
        
        # Skip db.t2/t3 micro instances (Multi-AZ adds cost)
        if 'micro' in db_class.lower():
            continue
        
        if not multi_az:
            findings.append({
                "resource_id": db_id,
                "resource_type": "rds_instance",
                "issue": "RDS instance is not deployed in Multi-AZ configuration.",
                "severity": "MEDIUM",
                "metadata": {
                    "db_arn": db_arn,
                    "engine": engine,
                    "db_instance_class": db_class
                }
            })
    
    return findings


def audit_rds_deletion_protection(inventory, require_deletion_protection=True):
    """
    Audit RDS instances for deletion protection.
    
    Args:
        inventory: AWSInventory instance
        require_deletion_protection: Whether to require deletion protection
        
    Returns:
        list: Finding dictionaries
    """
    findings = []
    
    if not require_deletion_protection:
        return findings
    
    instances = inventory.get_rds_instances()
    
    for instance in instances:
        db_id = instance.get('DBInstanceIdentifier', 'Unknown')
        db_arn = instance.get('DBInstanceArn')
        deletion_protection = instance.get('DeletionProtection', False)
        engine = instance.get('Engine', 'Unknown')
        
        if not deletion_protection:
            findings.append({
                "resource_id": db_id,
                "resource_type": "rds_instance",
                "issue": "RDS instance does not have deletion protection enabled.",
                "severity": "MEDIUM",
                "metadata": {
                    "db_arn": db_arn,
                    "engine": engine
                }
            })
    
    return findings


def audit_rds_iam_auth(inventory):
    """
    Audit RDS instances for IAM database authentication.
    
    Args:
        inventory: AWSInventory instance
        
    Returns:
        list: Finding dictionaries
    """
    findings = []
    instances = inventory.get_rds_instances()
    
    # Engines that support IAM authentication
    iam_supported_engines = ['mysql', 'postgres', 'aurora-mysql', 'aurora-postgresql']
    
    for instance in instances:
        db_id = instance.get('DBInstanceIdentifier', 'Unknown')
        db_arn = instance.get('DBInstanceArn')
        engine = instance.get('Engine', 'Unknown').lower()
        iam_auth_enabled = instance.get('IAMDatabaseAuthenticationEnabled', False)
        
        if engine in iam_supported_engines and not iam_auth_enabled:
            findings.append({
                "resource_id": db_id,
                "resource_type": "rds_instance",
                "issue": "RDS instance supports IAM authentication but it's not enabled.",
                "severity": "LOW",
                "metadata": {
                    "db_arn": db_arn,
                    "engine": engine
                }
            })
    
    return findings


def audit_rds_minor_version_upgrade(inventory):
    """
    Audit RDS instances for auto minor version upgrade setting.
    
    Args:
        inventory: AWSInventory instance
        
    Returns:
        list: Finding dictionaries
    """
    findings = []
    instances = inventory.get_rds_instances()
    
    for instance in instances:
        db_id = instance.get('DBInstanceIdentifier', 'Unknown')
        db_arn = instance.get('DBInstanceArn')
        auto_upgrade = instance.get('AutoMinorVersionUpgrade', False)
        engine = instance.get('Engine', 'Unknown')
        engine_version = instance.get('EngineVersion', 'Unknown')
        
        if not auto_upgrade:
            findings.append({
                "resource_id": db_id,
                "resource_type": "rds_instance",
                "issue": "RDS auto minor version upgrade is disabled. Enable to receive security patches.",
                "severity": "MEDIUM",
                "metadata": {
                    "db_arn": db_arn,
                    "engine": engine,
                    "engine_version": engine_version
                }
            })
    
    return findings


def audit_rds_performance_insights(inventory):
    """
    Audit RDS instances for Performance Insights configuration.
    
    Args:
        inventory: AWSInventory instance
        
    Returns:
        list: Finding dictionaries
    """
    findings = []
    instances = inventory.get_rds_instances()
    
    for instance in instances:
        db_id = instance.get('DBInstanceIdentifier', 'Unknown')
        db_arn = instance.get('DBInstanceArn')
        pi_enabled = instance.get('PerformanceInsightsEnabled', False)
        db_class = instance.get('DBInstanceClass', 'Unknown')
        
        # Skip small instances where PI may not be worth it
        if 'micro' in db_class.lower() or 'small' in db_class.lower():
            continue
        
        if not pi_enabled:
            findings.append({
                "resource_id": db_id,
                "resource_type": "rds_instance",
                "issue": "RDS Performance Insights is not enabled. Enable for better monitoring.",
                "severity": "LOW",
                "metadata": {
                    "db_arn": db_arn,
                    "db_instance_class": db_class
                }
            })
    
    return findings


def audit_rds_default_port(inventory):
    """
    Audit RDS instances for using default ports.
    
    Args:
        inventory: AWSInventory instance
        
    Returns:
        list: Finding dictionaries
    """
    findings = []
    instances = inventory.get_rds_instances()
    
    # Default ports for common engines
    default_ports = {
        'mysql': 3306,
        'aurora-mysql': 3306,
        'mariadb': 3306,
        'postgres': 5432,
        'aurora-postgresql': 5432,
        'oracle-ee': 1521,
        'oracle-se2': 1521,
        'sqlserver-ee': 1433,
        'sqlserver-se': 1433,
        'sqlserver-ex': 1433,
        'sqlserver-web': 1433
    }
    
    for instance in instances:
        db_id = instance.get('DBInstanceIdentifier', 'Unknown')
        db_arn = instance.get('DBInstanceArn')
        engine = instance.get('Engine', 'Unknown').lower()
        port = instance.get('Endpoint', {}).get('Port')
        
        default_port = default_ports.get(engine)
        
        if default_port and port == default_port:
            findings.append({
                "resource_id": db_id,
                "resource_type": "rds_instance",
                "issue": f"RDS instance uses default port {port}. Consider using a non-standard port.",
                "severity": "LOW",
                "metadata": {
                    "db_arn": db_arn,
                    "engine": engine,
                    "port": port
                }
            })
    
    return findings


def audit_rds_security_groups(inventory):
    """
    Audit RDS instances for security group configuration.
    
    Args:
        inventory: AWSInventory instance
        
    Returns:
        list: Finding dictionaries
    """
    findings = []
    instances = inventory.get_rds_instances()
    
    for instance in instances:
        db_id = instance.get('DBInstanceIdentifier', 'Unknown')
        db_arn = instance.get('DBInstanceArn')
        vpc_sgs = instance.get('VpcSecurityGroups', [])
        
        if not vpc_sgs:
            findings.append({
                "resource_id": db_id,
                "resource_type": "rds_instance",
                "issue": "RDS instance has no VPC security groups attached.",
                "severity": "HIGH",
                "metadata": {
                    "db_arn": db_arn
                }
            })
    
    return findings


def audit_rds_clusters(inventory):
    """
    Audit Aurora RDS clusters for security configuration.
    
    Args:
        inventory: AWSInventory instance
        
    Returns:
        list: Finding dictionaries
    """
    findings = []
    clusters = inventory.get_rds_clusters()
    
    for cluster in clusters:
        cluster_id = cluster.get('DBClusterIdentifier', 'Unknown')
        cluster_arn = cluster.get('DBClusterArn')
        engine = cluster.get('Engine', 'Unknown')
        
        # Check encryption
        encrypted = cluster.get('StorageEncrypted', False)
        if not encrypted:
            findings.append({
                "resource_id": cluster_id,
                "resource_type": "rds_cluster",
                "issue": "Aurora cluster storage is not encrypted at rest.",
                "severity": "HIGH",
                "metadata": {
                    "cluster_arn": cluster_arn,
                    "engine": engine
                }
            })
        
        # Check deletion protection
        deletion_protection = cluster.get('DeletionProtection', False)
        if not deletion_protection:
            findings.append({
                "resource_id": cluster_id,
                "resource_type": "rds_cluster",
                "issue": "Aurora cluster does not have deletion protection enabled.",
                "severity": "MEDIUM",
                "metadata": {
                    "cluster_arn": cluster_arn,
                    "engine": engine
                }
            })
        
        # Check backup retention
        backup_retention = cluster.get('BackupRetentionPeriod', 0)
        if backup_retention < 7:
            findings.append({
                "resource_id": cluster_id,
                "resource_type": "rds_cluster",
                "issue": f"Aurora cluster backup retention is {backup_retention} days (minimum: 7).",
                "severity": "MEDIUM",
                "metadata": {
                    "cluster_arn": cluster_arn,
                    "engine": engine,
                    "backup_retention_days": backup_retention
                }
            })
    
    return findings


def rds_complete_audit(inventory, require_encryption=True, require_multi_az=False,
                       require_deletion_protection=True, min_retention_days=7):
    """
    Complete RDS audit combining all checks.
    
    Args:
        inventory: AWSInventory instance
        require_encryption: Whether to require encryption
        require_multi_az: Whether to require Multi-AZ
        require_deletion_protection: Whether to require deletion protection
        min_retention_days: Minimum backup retention in days
        
    Returns:
        list: All findings
    """
    findings = []
    
    # Instance audits
    findings.extend(audit_rds_encryption(inventory, require_encryption))
    findings.extend(audit_rds_public_access(inventory))
    findings.extend(audit_rds_backup_retention(inventory, min_retention_days))
    findings.extend(audit_rds_multi_az(inventory, require_multi_az))
    findings.extend(audit_rds_deletion_protection(inventory, require_deletion_protection))
    findings.extend(audit_rds_iam_auth(inventory))
    findings.extend(audit_rds_minor_version_upgrade(inventory))
    findings.extend(audit_rds_performance_insights(inventory))
    findings.extend(audit_rds_default_port(inventory))
    findings.extend(audit_rds_security_groups(inventory))
    
    # Cluster audits (Aurora)
    findings.extend(audit_rds_clusters(inventory))
    
    return findings
