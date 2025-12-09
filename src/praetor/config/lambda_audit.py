"""Lambda function security audit routines."""

import json
from typing import List

from praetor.config.constants import (
    Finding,
    CRITICAL,
    HIGH,
    MEDIUM,
    LOW,
    INFO,
    DEPRECATED_RUNTIMES,
    EOL_SOON_RUNTIMES,
    DEFAULT_THRESHOLDS,
)
from praetor.utils import create_finding, is_sensitive_name


def audit_lambda_runtime(inventory) -> List[Finding]:
    """
    Audit Lambda functions for deprecated or outdated runtimes.
    
    Args:
        inventory: AWSInventory instance
        
    Returns:
        List of finding dictionaries
    """
    findings: List[Finding] = []
    functions = inventory.get_lambda_functions()
    
    for func in functions:
        func_name = func.get('FunctionName', 'Unknown')
        func_arn = func.get('FunctionArn')
        runtime = func.get('Runtime', 'Unknown')
        
        if runtime in DEPRECATED_RUNTIMES:
            findings.append(create_finding(
                resource_id=func_name,
                resource_type="lambda_function",
                issue=f"Lambda function uses deprecated runtime: {runtime}. Upgrade immediately.",
                severity=HIGH,
                metadata={
                    "function_arn": func_arn,
                    "runtime": runtime
                }
            ))
        elif runtime in EOL_SOON_RUNTIMES:
            findings.append(create_finding(
                resource_id=func_name,
                resource_type="lambda_function",
                issue=f"Lambda function uses runtime approaching EOL: {runtime}. Plan upgrade.",
                severity=MEDIUM,
                metadata={
                    "function_arn": func_arn,
                    "runtime": runtime
                }
            ))
    
    return findings


def audit_lambda_timeout(inventory, max_timeout_seconds: int = None) -> List[Finding]:
    """
    Audit Lambda functions for excessive timeout configuration.
    
    Long timeouts can indicate inefficient code or potential cost issues.
    
    Args:
        inventory: AWSInventory instance
        max_timeout_seconds: Maximum recommended timeout
        
    Returns:
        List of finding dictionaries
    """
    if max_timeout_seconds is None:
        max_timeout_seconds = DEFAULT_THRESHOLDS['max_lambda_timeout_seconds']
    
    findings: List[Finding] = []
    functions = inventory.get_lambda_functions()
    
    for func in functions:
        func_name = func.get('FunctionName', 'Unknown')
        func_arn = func.get('FunctionArn')
        timeout = func.get('Timeout', 3)
        
        # Flag if timeout is at maximum (15 minutes)
        if timeout >= max_timeout_seconds:
            findings.append(create_finding(
                resource_id=func_name,
                resource_type="lambda_function",
                issue="Lambda function has maximum timeout (15 minutes). Review if necessary.",
                severity=LOW,
                metadata={
                    "function_arn": func_arn,
                    "timeout_seconds": timeout
                }
            ))
    
    return findings


def audit_lambda_memory(inventory):
    """
    Audit Lambda functions for memory configuration.
    
    Args:
        inventory: AWSInventory instance
        
    Returns:
        list: Finding dictionaries
    """
    findings = []
    functions = inventory.get_lambda_functions()
    
    for func in functions:
        func_name = func.get('FunctionName', 'Unknown')
        func_arn = func.get('FunctionArn')
        memory = func.get('MemorySize', 128)
        
        # Very high memory might indicate inefficiency
        if memory >= 8192:
            findings.append({
                "resource_id": func_name,
                "resource_type": "lambda_function",
                "issue": f"Lambda function has very high memory ({memory}MB). Verify if needed.",
                "severity": "LOW",
                "metadata": {
                    "function_arn": func_arn,
                    "memory_mb": memory
                }
            })
    
    return findings


def audit_lambda_vpc_config(inventory, check_vpc_config=True):
    """
    Audit Lambda functions for VPC configuration issues.
    
    Args:
        inventory: AWSInventory instance
        check_vpc_config: Whether to check VPC configurations
        
    Returns:
        list: Finding dictionaries
    """
    findings = []
    
    if not check_vpc_config:
        return findings
    
    functions = inventory.get_lambda_functions()
    
    for func in functions:
        func_name = func.get('FunctionName', 'Unknown')
        func_arn = func.get('FunctionArn')
        vpc_config = func.get('VpcConfig', {})
        
        subnet_ids = vpc_config.get('SubnetIds', [])
        sg_ids = vpc_config.get('SecurityGroupIds', [])
        
        # Check if VPC configured but only one subnet (no HA)
        if subnet_ids and len(subnet_ids) == 1:
            findings.append({
                "resource_id": func_name,
                "resource_type": "lambda_function",
                "issue": "Lambda in VPC has only one subnet. Use multiple subnets for HA.",
                "severity": "MEDIUM",
                "metadata": {
                    "function_arn": func_arn,
                    "subnet_count": len(subnet_ids)
                }
            })
        
        # Check if VPC configured but no security groups
        if subnet_ids and not sg_ids:
            findings.append({
                "resource_id": func_name,
                "resource_type": "lambda_function",
                "issue": "Lambda in VPC has no security groups configured.",
                "severity": "HIGH",
                "metadata": {
                    "function_arn": func_arn
                }
            })
    
    return findings


def audit_lambda_env_secrets(inventory) -> List[Finding]:
    """
    Audit Lambda functions for secrets in environment variables.
    
    Args:
        inventory: AWSInventory instance
        
    Returns:
        List of finding dictionaries
    """
    findings: List[Finding] = []
    functions = inventory.get_lambda_functions()
    
    for func in functions:
        func_name = func.get('FunctionName', 'Unknown')
        func_arn = func.get('FunctionArn')
        env_vars = func.get('Environment', {}).get('Variables', {})
        
        suspicious_vars = [
            var_name for var_name in env_vars.keys()
            if is_sensitive_name(var_name)
        ]
        
        if suspicious_vars:
            # Check if KMS encryption is used
            kms_key = func.get('KMSKeyArn')
            
            if not kms_key:
                findings.append(create_finding(
                    resource_id=func_name,
                    resource_type="lambda_function",
                    issue=f"Lambda has potential secrets in env vars ({', '.join(suspicious_vars)}) without KMS encryption.",
                    severity=HIGH,
                    metadata={
                        "function_arn": func_arn,
                        "suspicious_variables": suspicious_vars
                    }
                ))
            else:
                findings.append(create_finding(
                    resource_id=func_name,
                    resource_type="lambda_function",
                    issue=f"Lambda has potential secrets in env vars ({', '.join(suspicious_vars)}). Consider Secrets Manager.",
                    severity=MEDIUM,
                    metadata={
                        "function_arn": func_arn,
                        "suspicious_variables": suspicious_vars,
                        "kms_encrypted": True
                    }
                ))
    
    return findings


def audit_lambda_dead_letter_queue(inventory):
    """
    Audit Lambda functions for dead letter queue configuration.
    
    Args:
        inventory: AWSInventory instance
        
    Returns:
        list: Finding dictionaries
    """
    findings = []
    functions = inventory.get_lambda_functions()
    
    for func in functions:
        func_name = func.get('FunctionName', 'Unknown')
        func_arn = func.get('FunctionArn')
        dlq_config = func.get('DeadLetterConfig', {})
        
        if not dlq_config.get('TargetArn'):
            findings.append({
                "resource_id": func_name,
                "resource_type": "lambda_function",
                "issue": "Lambda function has no dead letter queue configured.",
                "severity": "LOW",
                "metadata": {
                    "function_arn": func_arn
                }
            })
    
    return findings


def audit_lambda_tracing(inventory):
    """
    Audit Lambda functions for X-Ray tracing configuration.
    
    Args:
        inventory: AWSInventory instance
        
    Returns:
        list: Finding dictionaries
    """
    findings = []
    functions = inventory.get_lambda_functions()
    
    for func in functions:
        func_name = func.get('FunctionName', 'Unknown')
        func_arn = func.get('FunctionArn')
        tracing = func.get('TracingConfig', {}).get('Mode', 'PassThrough')
        
        if tracing != 'Active':
            findings.append({
                "resource_id": func_name,
                "resource_type": "lambda_function",
                "issue": "Lambda X-Ray tracing is not active. Enable for better observability.",
                "severity": "LOW",
                "metadata": {
                    "function_arn": func_arn,
                    "tracing_mode": tracing
                }
            })
    
    return findings


def audit_lambda_reserved_concurrency(inventory):
    """
    Audit Lambda functions for reserved concurrency configuration.
    
    Args:
        inventory: AWSInventory instance
        
    Returns:
        list: Finding dictionaries
    """
    findings = []
    functions = inventory.get_lambda_functions()
    
    for func in functions:
        func_name = func.get('FunctionName', 'Unknown')
        func_arn = func.get('FunctionArn')
        
        # Check for zero reserved concurrency (function disabled)
        # This is in the Concurrency field if set
        # Unfortunately, we'd need a separate API call for this
        # For now, we'll skip this check
    
    return findings


def audit_lambda_public_url(inventory):
    """
    Audit Lambda functions for public function URLs.
    
    Args:
        inventory: AWSInventory instance
        
    Returns:
        list: Finding dictionaries
    """
    findings = []
    functions = inventory.get_lambda_functions()
    
    for func in functions:
        func_name = func.get('FunctionName', 'Unknown')
        func_arn = func.get('FunctionArn')
        
        # Check for function URL
        url_config = inventory.get_lambda_function_url_config(func_name)
        
        if url_config:
            auth_type = url_config.get('AuthType', 'NONE')
            cors = url_config.get('Cors', {})
            
            if auth_type == 'NONE':
                findings.append({
                    "resource_id": func_name,
                    "resource_type": "lambda_function",
                    "issue": "Lambda function URL has no authentication (publicly accessible).",
                    "severity": "HIGH",
                    "metadata": {
                        "function_arn": func_arn,
                        "function_url": url_config.get('FunctionUrl'),
                        "auth_type": auth_type
                    }
                })
            
            # Check CORS configuration
            allow_origins = cors.get('AllowOrigins', [])
            if '*' in allow_origins:
                findings.append({
                    "resource_id": func_name,
                    "resource_type": "lambda_function",
                    "issue": "Lambda function URL allows CORS from any origin (*).",
                    "severity": "MEDIUM",
                    "metadata": {
                        "function_arn": func_arn,
                        "allow_origins": allow_origins
                    }
                })
    
    return findings


def audit_lambda_resource_policy(inventory):
    """
    Audit Lambda functions for overly permissive resource policies.
    
    Args:
        inventory: AWSInventory instance
        
    Returns:
        list: Finding dictionaries
    """
    findings = []
    functions = inventory.get_lambda_functions()
    account_id = inventory.get_account_id()
    
    for func in functions:
        func_name = func.get('FunctionName', 'Unknown')
        func_arn = func.get('FunctionArn')
        
        policy_str = inventory.get_lambda_function_policy(func_name)
        if not policy_str:
            continue
        
        try:
            policy = json.loads(policy_str)
        except json.JSONDecodeError:
            continue
        
        statements = policy.get('Statement', [])
        
        for stmt in statements:
            effect = stmt.get('Effect', 'Deny')
            if effect != 'Allow':
                continue
            
            principal = stmt.get('Principal', {})
            condition = stmt.get('Condition', {})
            
            # Check for wildcard principal without conditions
            if principal == '*' or principal.get('AWS') == '*' or principal.get('Service') == '*':
                if not condition:
                    findings.append({
                        "resource_id": func_name,
                        "resource_type": "lambda_function",
                        "issue": "Lambda resource policy allows invocation from any principal without conditions.",
                        "severity": "HIGH",
                        "metadata": {
                            "function_arn": func_arn,
                            "statement_id": stmt.get('Sid', 'Unknown')
                        }
                    })
            
            # Check for cross-account access
            aws_principal = principal.get('AWS', '')
            if isinstance(aws_principal, str) and aws_principal and aws_principal != '*':
                if account_id and account_id not in aws_principal:
                    findings.append({
                        "resource_id": func_name,
                        "resource_type": "lambda_function",
                        "issue": f"Lambda has cross-account invocation access: {aws_principal}",
                        "severity": "INFO",
                        "metadata": {
                            "function_arn": func_arn,
                            "cross_account_principal": aws_principal
                        }
                    })
    
    return findings


def lambda_complete_audit(
    inventory,
    max_timeout_seconds: int = None,
    check_vpc_config: bool = True
) -> List[Finding]:
    """
    Complete Lambda audit combining all checks.
    
    Args:
        inventory: AWSInventory instance
        max_timeout_seconds: Maximum recommended timeout
        check_vpc_config: Whether to check VPC configurations
        
    Returns:
        List of all findings
    """
    if max_timeout_seconds is None:
        max_timeout_seconds = DEFAULT_THRESHOLDS['max_lambda_timeout_seconds']
    
    findings: List[Finding] = []
    
    findings.extend(audit_lambda_runtime(inventory))
    findings.extend(audit_lambda_timeout(inventory, max_timeout_seconds))
    findings.extend(audit_lambda_memory(inventory))
    findings.extend(audit_lambda_vpc_config(inventory, check_vpc_config))
    findings.extend(audit_lambda_env_secrets(inventory))
    findings.extend(audit_lambda_dead_letter_queue(inventory))
    findings.extend(audit_lambda_tracing(inventory))
    findings.extend(audit_lambda_public_url(inventory))
    findings.extend(audit_lambda_resource_policy(inventory))
    
    return findings
