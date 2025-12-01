# guardian_app.py
import os
from praetor.guardian import network, iam, compute, storage

def lambda_handler(event, context):
    """
    Main Guardian entry point - routes CloudTrail events to appropriate handlers.
    """
    slack_url = os.environ.get('SLACK_WEBHOOK_URL')
    
    # Determine event source and route accordingly
    detail = event.get('detail', {})
    event_source = detail.get('eventSource', '')
    event_name = detail.get('eventName', '')
    
    # Route to appropriate guardian module
    if event_source == 'ec2.amazonaws.com':
        # Route based on specific EC2 events
        if event_name == 'AuthorizeSecurityGroupIngress':
            # Network security events (SSH exposure, etc.)
            network.process_security_group_change(event, slack_url)
        else:
            # Compute events (instance launches, modifications, etc.)
            compute.process_compute_event(event, slack_url)
            
    elif event_source == 's3.amazonaws.com':
        # Storage events (bucket policies, encryption, etc.)
        storage.process_storage_event(event, slack_url)
        
    elif event_source == 'iam.amazonaws.com' or event_source == 'signin.amazonaws.com':
        # IAM events (privilege escalation, root login, etc.)
        iam.process_iam_event(event, slack_url)
        
    elif event_source == 'sts.amazonaws.com':
        # STS events (AssumeRole, brute force, etc.)
        iam.process_iam_event(event, slack_url)
        
    else:
        print(f"Unhandled event source: {event_source}, event: {event_name}")

    return {"status": "Guardian Active"}
