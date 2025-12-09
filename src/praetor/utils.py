"""
Shared utilities for Praetor audit modules.

This module provides common helper functions used across the various
audit modules to reduce code duplication and ensure consistency.
"""

import json
import urllib.request
from datetime import datetime, timezone
from typing import Optional, Dict, Any, List

from praetor.config.constants import SENSITIVE_PATTERNS, Finding


# ============================================================================
# DATE/TIME UTILITIES
# ============================================================================

def calculate_age_days(date_value: Optional[datetime], reference: Optional[datetime] = None) -> Optional[int]:
    """
    Calculate age in days from a date value to a reference date.
    
    Args:
        date_value: The datetime to calculate age from
        reference: The reference datetime (defaults to now UTC)
        
    Returns:
        Number of days between date_value and reference, or None if date_value is None
    """
    if not date_value:
        return None
    if reference is None:
        reference = datetime.now(timezone.utc)
    if isinstance(date_value, datetime):
        # Ensure timezone awareness
        if date_value.tzinfo is None:
            date_value = date_value.replace(tzinfo=timezone.utc)
        delta = reference - date_value
        return delta.days
    return None


# ============================================================================
# FINDING UTILITIES
# ============================================================================

def create_finding(
    resource_id: str,
    resource_type: str,
    issue: str,
    severity: str,
    metadata: Optional[Dict[str, Any]] = None
) -> Finding:
    """
    Create a standardized finding dictionary.
    
    Args:
        resource_id: Identifier for the affected resource
        resource_type: Type of resource (e.g., 'ec2_instance', 's3_bucket')
        issue: Description of the security issue
        severity: One of 'CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'INFO'
        metadata: Optional additional context
        
    Returns:
        Finding dictionary with standardized structure
    """
    finding: Finding = {
        "resource_id": resource_id,
        "resource_type": resource_type,
        "issue": issue,
        "severity": severity,
    }
    if metadata:
        finding["metadata"] = metadata
    return finding


def merge_findings(*finding_lists: List[Finding]) -> List[Finding]:
    """
    Merge multiple finding lists into a single list.
    
    Args:
        *finding_lists: Variable number of finding lists
        
    Returns:
        Combined list of all findings
    """
    result = []
    for findings in finding_lists:
        if findings:
            result.extend(findings)
    return result


# ============================================================================
# PATTERN MATCHING UTILITIES
# ============================================================================

def is_sensitive_name(name: str, patterns: Optional[List[str]] = None) -> bool:
    """
    Check if a name suggests sensitive data based on common patterns.
    
    Args:
        name: The variable/parameter name to check
        patterns: Optional custom patterns (defaults to SENSITIVE_PATTERNS)
        
    Returns:
        True if the name matches any sensitive pattern
    """
    if patterns is None:
        patterns = SENSITIVE_PATTERNS
    name_lower = name.lower()
    return any(pattern in name_lower for pattern in patterns)


def is_public_cidr(cidr: str) -> bool:
    """
    Check if a CIDR block represents public/internet access.
    
    Args:
        cidr: CIDR block string
        
    Returns:
        True if the CIDR allows access from anywhere
    """
    return cidr in ('0.0.0.0/0', '::/0')


# ============================================================================
# SLACK UTILITIES
# ============================================================================

def send_slack_payload(webhook_url, payload):
    """
    Sends a JSON payload to the Slack Webhook URL.
    """
    if not webhook_url:
        print("No Slack Webhook URL provided.")
        return
        
    req = urllib.request.Request(
        webhook_url, 
        data=json.dumps(payload).encode('utf-8'),
        headers={'Content-Type': 'application/json'}
    )
    
    try:
        with urllib.request.urlopen(req) as response:
            print(f"Slack notification sent. Status: {response.getcode()}")
    except Exception as e:
        print(f"Failed to send Slack notification: {e}")

def send_slack_message(webhook_url, message, color="#ff0000", title="🛡️ Guardian Auto-Remediation"):
    """
    Sends a simple formatted message to Slack (used by Guardian).
    """
    payload = {
        "attachments": [{
            "color": color,
            "title": title,
            "text": message
        }]
    }
    send_slack_payload(webhook_url, payload)
