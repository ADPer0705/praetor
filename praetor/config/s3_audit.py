"""S3-specific audit routines for encryption, public access, and versioning."""


def audit_encryption_compliance(inventory, buckets, encryption_cache=None):
    """
    Audits S3 buckets for Server-Side Encryption (SSE).
    
    Args:
        inventory (AWSInventory): The inventory object to make calls.
        buckets (list): List of bucket dictionaries.
        encryption_cache (dict, optional): Pre-fetched encryption configs keyed by bucket.
        
    Returns:
        list: A list of finding dictionaries.
    """
    findings = []
    
    for bucket in buckets:
        bucket_name = bucket['Name']
        if encryption_cache is not None:
            encryption = encryption_cache.get(bucket_name)
        else:
            encryption = inventory.get_bucket_encryption(bucket_name)
        
        if not encryption:
            findings.append({
                "resource_id": bucket_name,
                "resource_type": "s3_bucket",
                "issue": "Bucket is not encrypted by default.",
                "severity": "HIGH"
            })
            
    return findings


def audit_public_access_block(inventory, buckets, public_access_cache=None):
    """
    Audits S3 buckets for Public Access Block configuration.
    
    Checks that all four public access block settings are enabled:
    - BlockPublicAcls
    - IgnorePublicAcls
    - BlockPublicPolicy
    - RestrictPublicBuckets
    
    Args:
        inventory (AWSInventory): The inventory object to make calls.
        buckets (list): List of bucket dictionaries.
        public_access_cache (dict, optional): Pre-fetched public access configs keyed by bucket.
        
    Returns:
        list: A list of finding dictionaries.
    """
    findings = []
    
    required_blocks = [
        'BlockPublicAcls',
        'IgnorePublicAcls',
        'BlockPublicPolicy',
        'RestrictPublicBuckets'
    ]
    
    for bucket in buckets:
        bucket_name = bucket['Name']
        if public_access_cache is not None:
            config = public_access_cache.get(bucket_name)
        else:
            config = inventory.get_bucket_public_access_block(bucket_name)
        
        if not config:
            findings.append({
                "resource_id": bucket_name,
                "resource_type": "s3_bucket",
                "issue": "No Public Access Block configured. Bucket may be publicly accessible.",
                "severity": "CRITICAL"
            })
            continue
        
        # Check each required setting
        missing_blocks = []
        for block in required_blocks:
            if not config.get(block, False):
                missing_blocks.append(block)
        
        if missing_blocks:
            findings.append({
                "resource_id": bucket_name,
                "resource_type": "s3_bucket",
                "issue": f"Public Access Block incomplete. Missing: {', '.join(missing_blocks)}",
                "severity": "HIGH"
            })
            
    return findings


def audit_versioning(inventory, buckets, versioning_cache=None):
    """
    Audits S3 buckets for versioning configuration.
    
    Versioning is important for data protection and recovery from:
    - Accidental deletions
    - Ransomware attacks
    - Data corruption
    
    Args:
        inventory (AWSInventory): The inventory object to make calls.
        buckets (list): List of bucket dictionaries.
        versioning_cache (dict, optional): Pre-fetched versioning status keyed by bucket.
        
    Returns:
        list: A list of finding dictionaries.
    """
    findings = []
    
    for bucket in buckets:
        bucket_name = bucket['Name']
        if versioning_cache is not None:
            status = versioning_cache.get(bucket_name)
        else:
            status = inventory.get_bucket_versioning(bucket_name)
        
        if status == 'Suspended':
            findings.append({
                "resource_id": bucket_name,
                "resource_type": "s3_bucket",
                "issue": "Versioning is suspended. Data recovery capability is compromised.",
                "severity": "HIGH"
            })
        elif status != 'Enabled':
            findings.append({
                "resource_id": bucket_name,
                "resource_type": "s3_bucket",
                "issue": "Versioning is not enabled. Enable for data protection.",
                "severity": "MEDIUM"
            })
            
    return findings


def audit_access_logging(inventory, buckets, logging_cache=None):
    """
    Audits S3 buckets for access logging configuration.
    
    Access logging provides detailed records for security auditing and
    access pattern analysis.
    
    Args:
        inventory (AWSInventory): The inventory object to make calls.
        buckets (list): List of bucket dictionaries.
        logging_cache (dict, optional): Pre-fetched logging configs keyed by bucket.
        
    Returns:
        list: A list of finding dictionaries.
    """
    findings = []
    
    for bucket in buckets:
        bucket_name = bucket['Name']
        if logging_cache is not None:
            logging_config = logging_cache.get(bucket_name)
        else:
            logging_config = inventory.get_bucket_logging(bucket_name)
        
        if not logging_config:
            findings.append({
                "resource_id": bucket_name,
                "resource_type": "s3_bucket",
                "issue": "Access logging is not enabled for this bucket.",
                "severity": "LOW"
            })
            
    return findings


def s3_complete_audit(inventory, buckets, encryption_cache=None, 
                      public_access_cache=None, versioning_cache=None,
                      logging_cache=None):
    """
    Complete S3 audit combining multiple security checks.
    
    Args:
        inventory (AWSInventory): The inventory object to make calls.
        buckets (list): List of bucket dictionaries.
        encryption_cache (dict, optional): Pre-fetched encryption configs keyed by bucket.
        public_access_cache (dict, optional): Pre-fetched public access configs keyed by bucket.
        versioning_cache (dict, optional): Pre-fetched versioning status keyed by bucket.
        logging_cache (dict, optional): Pre-fetched logging configs keyed by bucket.
        
    Returns:
        list: A list of finding dictionaries.
    """
    findings = []
    
    # Audit for encryption compliance
    enc_findings = audit_encryption_compliance(inventory, buckets, encryption_cache)
    findings.extend(enc_findings)
    
    # Audit for public access block configuration
    public_access_findings = audit_public_access_block(inventory, buckets, public_access_cache)
    findings.extend(public_access_findings)
    
    # Audit for versioning
    versioning_findings = audit_versioning(inventory, buckets, versioning_cache)
    findings.extend(versioning_findings)
    
    # Audit for access logging
    logging_findings = audit_access_logging(inventory, buckets, logging_cache)
    findings.extend(logging_findings)
    
    return findings