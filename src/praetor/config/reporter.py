from html import escape
from pathlib import Path

import boto3
from botocore.exceptions import ClientError

from praetor.utils import send_slack_payload as send_slack_alert


def save_html_report_to_s3(bucket_name, object_key, report_body):
    """
    Persist a rendered HTML report in S3 for dashboard hosting.
    
    Args:
        bucket_name (str): The S3 bucket name.
        object_key (str): The object key (path) in the bucket.
        report_body (str): The HTML content to upload.
        
    Returns:
        dict: Contains 's3_uri' and 'presigned_url' on success, None on failure.
    """
    try:
        s3_client = boto3.client('s3')
        s3_client.put_object(
            Bucket=bucket_name,
            Key=object_key,
            Body=report_body,
            ContentType='text/html; charset=utf-8'
        )
        s3_uri = f"s3://{bucket_name}/{object_key}"
        print(f"Report uploaded to {s3_uri}")
        
        # Generate pre-signed URL (default 7 days expiry)
        presigned_url = generate_presigned_url(bucket_name, object_key)
        
        return {
            's3_uri': s3_uri,
            'presigned_url': presigned_url
        }
    except ClientError as e:
        print(f"Error uploading report to s3://{bucket_name}/{object_key}: {e}")
        return None


def generate_presigned_url(bucket_name, object_key, expiration_seconds=604800):
    """
    Generate a pre-signed URL for accessing the report.
    
    Args:
        bucket_name (str): The S3 bucket name.
        object_key (str): The object key (path) in the bucket.
        expiration_seconds (int): URL expiration time in seconds (default: 7 days).
        
    Returns:
        str: Pre-signed URL or None on failure.
    """
    try:
        s3_client = boto3.client('s3')
        url = s3_client.generate_presigned_url(
            'get_object',
            Params={'Bucket': bucket_name, 'Key': object_key},
            ExpiresIn=expiration_seconds
        )
        return url
    except ClientError as e:
        print(f"Error generating pre-signed URL: {e}")
        return None


# Format findings into multiple Slack Block Kit messages grouped by service
def format_slack_messages(findings, report_url=None, severity_counts=None, duration=None):
    """
    Formats findings into multiple Slack block kit messages grouped by service.
    This avoids message truncation and ensures the report link is always visible.
    
    Args:
        findings (list): List of finding dictionaries.
        report_url (str, optional): Pre-signed URL for the HTML report download.
        severity_counts (dict, optional): Dictionary of severity level counts.
        duration (float, optional): Audit duration in seconds.
        
    Returns:
        list: List of Slack Block Kit message payloads to send separately.
    """
    total_findings = len(findings) if findings else 0
    
    if not findings:
        message = {
            "blocks": [
                {
                    "type": "header",
                    "text": {
                        "type": "plain_text",
                        "text": "Praetor Security Audit Report :shield:"
                    }
                },
                {
                    "type": "section",
                    "text": {
                        "type": "mrkdwn",
                        "text": ":white_check_mark: *No security issues found!* Your AWS environment looks healthy."
                    }
                }
            ]
        }
        
        if report_url:
            message["blocks"].append({
                "type": "section",
                "text": {
                    "type": "mrkdwn",
                    "text": f":page_facing_up: *<{report_url}|Download Full HTML Report>* _(expires in 7 days)_"
                }
            })
        
        return [message]
    
    # Build severity summary
    severity_summary = ""
    if severity_counts:
        severity_parts = []
        if severity_counts.get('CRITICAL', 0) > 0:
            severity_parts.append(f":red_circle: {severity_counts['CRITICAL']} Critical")
        if severity_counts.get('HIGH', 0) > 0:
            severity_parts.append(f":warning: {severity_counts['HIGH']} High")
        if severity_counts.get('MEDIUM', 0) > 0:
            severity_parts.append(f":large_yellow_circle: {severity_counts['MEDIUM']} Medium")
        if severity_counts.get('LOW', 0) > 0:
            severity_parts.append(f":large_green_circle: {severity_counts['LOW']} Low")
        if severity_counts.get('INFO', 0) > 0:
            severity_parts.append(f":information_source: {severity_counts['INFO']} Info")
        severity_summary = " | ".join(severity_parts)
    
    # Group findings by service/category
    service_groups = {
        "Network": [],
        "Storage": [],
        "Compute": [],
        "IAM": [],
        "Logging": [],
        "Database": [],
        "Secrets": [],
        "Other": []
    }
    
    for finding in findings:
        resource_type = finding.get('resource_type', '').lower()
        if 'security_group' in resource_type or 'network' in resource_type or 'vpc' in resource_type:
            service_groups["Network"].append(finding)
        elif 's3' in resource_type or 'bucket' in resource_type:
            service_groups["Storage"].append(finding)
        elif 'ec2' in resource_type or 'instance' in resource_type or 'lambda' in resource_type:
            service_groups["Compute"].append(finding)
        elif 'iam' in resource_type or 'user' in resource_type or 'role' in resource_type:
            service_groups["IAM"].append(finding)
        elif 'cloudtrail' in resource_type or 'cloudwatch' in resource_type or 'log' in resource_type:
            service_groups["Logging"].append(finding)
        elif 'rds' in resource_type or 'database' in resource_type:
            service_groups["Database"].append(finding)
        elif 'secret' in resource_type or 'kms' in resource_type:
            service_groups["Secrets"].append(finding)
        else:
            service_groups["Other"].append(finding)
    
    # Remove empty groups
    service_groups = {k: v for k, v in service_groups.items() if v}
    
    messages = []
    
    # Message 1: Summary Header + Report Link
    summary_blocks = [
        {
            "type": "header",
            "text": {
                "type": "plain_text",
                "text": "🛡️ Praetor Security Audit Report"
            }
        },
        {
            "type": "section",
            "text": {
                "type": "mrkdwn",
                "text": f"*{total_findings} security issues found*" + (f" in {duration:.1f}s" if duration else "")
            }
        }
    ]
    
    if severity_summary:
        summary_blocks.append({
            "type": "section",
            "text": {
                "type": "mrkdwn",
                "text": severity_summary
            }
        })
    
    # Always put report link in the first message
    if report_url:
        summary_blocks.append({"type": "divider"})
        summary_blocks.append({
            "type": "section",
            "text": {
                "type": "mrkdwn",
                "text": f":page_facing_up: *<{report_url}|📥 Download Full HTML Report>*\n_Link expires in 7 days_"
            }
        })
    
    summary_blocks.append({"type": "divider"})
    summary_blocks.append({
        "type": "section",
        "text": {
            "type": "mrkdwn",
            "text": f"*Found issues in {len(service_groups)} service categories:*\n" + 
                    ", ".join([f"{k} ({len(v)})" for k, v in service_groups.items()])
        }
    })
    
    messages.append({"blocks": summary_blocks})
    
    # Message 2+: One message per service group
    for service_name, service_findings in service_groups.items():
        service_icon = {
            "Network": "🌐",
            "Storage": "💾",
            "Compute": "⚙️",
            "IAM": "👤",
            "Logging": "📊",
            "Database": "🗄️",
            "Secrets": "🔐",
            "Other": "📦"
        }.get(service_name, "📦")
        
        service_blocks = [
            {
                "type": "header",
                "text": {
                    "type": "plain_text",
                    "text": f"{service_icon} {service_name} Issues ({len(service_findings)})"
                }
            }
        ]
        
        # Show up to 8 findings per service (to avoid truncation)
        for finding in service_findings[:8]:
            severity = finding.get('severity', 'INFO')
            if severity == "CRITICAL":
                severity_icon = ":red_circle:"
            elif severity == "HIGH":
                severity_icon = ":warning:"
            elif severity == "MEDIUM":
                severity_icon = ":large_yellow_circle:"
            elif severity == "LOW":
                severity_icon = ":large_green_circle:"
            else:
                severity_icon = ":information_source:"
            
            service_blocks.append({
                "type": "section",
                "fields": [
                    {
                        "type": "mrkdwn",
                        "text": f"*{severity_icon} {finding['resource_type']}*"
                    },
                    {
                        "type": "mrkdwn",
                        "text": f"`{finding['resource_id']}`"
                    }
                ],
                "text": {
                    "type": "mrkdwn",
                    "text": f"_{finding['issue']}_"
                }
            })
        
        if len(service_findings) > 8:
            service_blocks.append({
                "type": "section",
                "text": {
                    "type": "mrkdwn",
                    "text": f"_... and {len(service_findings) - 8} more {service_name.lower()} findings. See full report for details._"
                }
            })
        
        messages.append({"blocks": service_blocks})
    
    return messages


# Legacy function for backward compatibility (single message)
def format_slack_message(findings, report_url=None, severity_counts=None, duration=None):
    """
    DEPRECATED: Use format_slack_messages() instead for better message handling.
    Returns only the first message from the new multi-message format.
    """
    messages = format_slack_messages(findings, report_url, severity_counts, duration)
    return messages[0] if messages else {"blocks": []}

# Build an HTML report from findings and resource snapshot
def build_html_report(findings, resource_snapshot):
    """Render an inline CSS/JS dashboard that visualizes resources and findings."""
    severity_order = ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"]
    severity_palette = {
        "CRITICAL": "#ff4d4f",
        "HIGH": "#f39c12",
        "MEDIUM": "#f1c40f",
        "LOW": "#2ecc71",
        "INFO": "#3498db"
    }
    severity_counts = {level: 0 for level in severity_order}
    for finding in findings:
        sev = (finding.get('severity') or 'INFO').upper()
        severity_counts.setdefault(sev, 0)
        severity_counts[sev] += 1

    def _badge(label):
        sev = label.upper()
        color = severity_palette.get(sev, '#95a5a6')
        return f"<span class=\"badge\" style=\"background:{color}\">{escape(sev)}</span>"

    finding_rows = []
    for finding in findings:
        sev = (finding.get('severity') or 'INFO').upper()
        finding_rows.append(
            """
            <tr class="finding-row" data-severity="{severity}">
                <td>{badge}</td>
                <td>{rtype}</td>
                <td>{rid}</td>
                <td>{issue}</td>
            </tr>
            """.format(
                severity=escape(sev),
                badge=_badge(sev),
                rtype=escape(finding.get('resource_type', 'unknown')),
                rid=escape(str(finding.get('resource_id'))),
                issue=escape(finding.get('issue', ''))
            )
        )

    s3_section = _render_s3_section(resource_snapshot)
    ec2_section = _render_ec2_section(resource_snapshot)
    iam_section = _render_iam_section(resource_snapshot)

    generated_at = escape(resource_snapshot.get('generated_at', 'Unknown'))
    total_resources = (
        resource_snapshot.get('s3', {}).get('total', 0)
        + resource_snapshot.get('ec2', {}).get('total', 0)
        + resource_snapshot.get('iam', {}).get('total', 0)
    )
    total_findings = len(findings)

    all_filter_buttons = '\n'.join(
        f"<button class=\"filter-btn\" data-filter=\"{escape(level)}\">{escape(level)} ({severity_counts.get(level, 0) if level != 'ALL' else len(findings)})</button>"
        for level in ["ALL"] + severity_order
    )

    findings_table = """
        <div class="card">
            <div class="card-title">Findings</div>
            <div class="filter-group">{filters}</div>
            {table_or_empty}
        </div>
    """.format(
        filters=all_filter_buttons,
        table_or_empty=''.join([
            "<div class=\"table-wrapper\">",
            "<table>",
            "<thead><tr><th>Severity</th><th>Resource</th><th>ID</th><th>Issue</th></tr></thead>",
            f"<tbody>{''.join(finding_rows)}</tbody>",
            "</table></div>"
        ]) if finding_rows else "<p class=\"empty\">No findings detected.</p>"
    )

    html_doc = f"""<!DOCTYPE html>
<html lang=\"en\">
<head>
    <meta charset=\"utf-8\" />
    <title>Praetor Security Audit</title>
    <style>
        body {{
            font-family: 'Segoe UI', Arial, sans-serif;
            background: #080b13;
            color: #f8f9fb;
            margin: 0;
            padding: 0;
        }}
        header {{
            background: #111a2c;
            padding: 2rem;
            border-bottom: 1px solid rgba(255,255,255,0.1);
        }}
        header h1 {{
            margin: 0 0 0.5rem;
            font-size: 2rem;
        }}
        .meta {{
            color: #a0aec0;
            font-size: 0.95rem;
        }}
        main {{
            padding: 2rem;
        }}
        .card-grid {{
            display: grid;
            grid-template-columns: repeat(auto-fit, minmax(220px, 1fr));
            gap: 1rem;
            margin-bottom: 2rem;
        }}
        .card {{
            background: #111a2c;
            border: 1px solid rgba(255,255,255,0.05);
            border-radius: 12px;
            padding: 1.5rem;
            box-shadow: 0 10px 30px rgba(0,0,0,0.35);
        }}
        .card-title {{
            font-weight: 600;
            margin-bottom: 1rem;
        }}
        .stat {{
            font-size: 2rem;
            font-weight: 700;
        }}
        table {{
            width: 100%;
            border-collapse: collapse;
            font-size: 0.9rem;
        }}
        th, td {{
            text-align: left;
            padding: 0.6rem 0.4rem;
            border-bottom: 1px solid rgba(255,255,255,0.05);
        }}
        th {{
            text-transform: uppercase;
            letter-spacing: 0.05em;
            font-size: 0.75rem;
            color: #94a3b8;
        }}
        .table-wrapper {{
            overflow-x: auto;
        }}
        .badge {{
            display: inline-block;
            padding: 0.2rem 0.6rem;
            border-radius: 999px;
            font-size: 0.75rem;
            text-transform: uppercase;
            letter-spacing: 0.05em;
            color: #0a0d14;
            font-weight: 600;
        }}
        .filter-group {{
            display: flex;
            flex-wrap: wrap;
            gap: 0.5rem;
            margin-bottom: 1rem;
        }}
        .filter-btn {{
            border: 1px solid rgba(255,255,255,0.2);
            background: transparent;
            color: #f8f9fb;
            padding: 0.4rem 0.8rem;
            border-radius: 999px;
            cursor: pointer;
            transition: all 0.2s ease;
        }}
        .filter-btn.active {{
            background: #2563eb;
            border-color: #2563eb;
        }}
        .empty {{
            color: #94a3b8;
            margin: 0;
        }}
        .chips {{
            display: flex;
            flex-wrap: wrap;
            gap: 0.4rem;
        }}
        .chip {{
            background: rgba(255,255,255,0.08);
            padding: 0.2rem 0.6rem;
            border-radius: 999px;
            font-size: 0.75rem;
        }}
        .mt {{
            margin-top: 1rem;
        }}
    </style>
</head>
<body>
    <header>
        <h1>Praetor Security Audit</h1>
        <div class="meta">Generated at {generated_at} · {total_findings} findings · {total_resources} resources analyzed</div>
    </header>
    <main>
        <section class="card-grid">
            {''.join(_build_stat_cards(resource_snapshot, severity_counts))}
        </section>
        {findings_table}
        {s3_section}
        {ec2_section}
        {iam_section}
    </main>
    <script>
        function setSeverityFilter(level) {{
            const rows = document.querySelectorAll('.finding-row');
            rows.forEach(row => {{
                if (level === 'ALL' || row.dataset.severity === level) {{
                    row.style.display = '';
                }} else {{
                    row.style.display = 'none';
                }}
            }});
            document.querySelectorAll('.filter-btn').forEach(btn => {{
                btn.classList.toggle('active', btn.dataset.filter === level);
            }});
        }}
        document.querySelectorAll('.filter-btn').forEach(btn => {{
            btn.addEventListener('click', () => setSeverityFilter(btn.dataset.filter));
        }});
        setSeverityFilter('ALL');
    </script>
</body>
</html>
"""
    return html_doc


def _build_stat_cards(snapshot, severity_counts):
    """Yield small summary cards for the hero grid."""
    cards = []
    s3_total = snapshot.get('s3', {}).get('total', 0)
    ec2_total = snapshot.get('ec2', {}).get('total', 0)
    iam_total = snapshot.get('iam', {}).get('total', 0)
    cards.append(
        f"<div class=\"card\"><div class=\"card-title\">S3 Buckets</div><div class=\"stat\">{s3_total}</div></div>"
    )
    cards.append(
        f"<div class=\"card\"><div class=\"card-title\">EC2 Instances</div><div class=\"stat\">{ec2_total}</div></div>"
    )
    cards.append(
        f"<div class=\"card\"><div class=\"card-title\">IAM Users</div><div class=\"stat\">{iam_total}</div></div>"
    )
    for severity, count in severity_counts.items():
        cards.append(
            f"<div class=\"card\"><div class=\"card-title\">{escape(severity.title())} Findings</div><div class=\"stat\">{count}</div></div>"
        )
    return cards


def _render_s3_section(snapshot):
    """Render the S3 resource overview card."""
    buckets = snapshot.get('s3', {}).get('buckets', [])
    if not buckets:
        return """
            <div class="card">
                <div class="card-title">S3 Inventory</div>
                <p class="empty">No buckets discovered.</p>
            </div>
        """

    rows = []
    for bucket in buckets:
        issues = bucket.get('issues', [])
        rows.append(
            """
            <tr>
                <td>{name}</td>
                <td>{region}</td>
                <td>{created}</td>
                <td>{encrypted}</td>
                <td>{issue_badges}</td>
            </tr>
            """.format(
                name=escape(bucket.get('name', 'unknown')),
                region=escape(bucket.get('region', 'unknown')),
                created=escape(bucket.get('created', 'unknown') or 'unknown'),
                encrypted="Yes" if bucket.get('encrypted') else "No",
                issue_badges=' '.join(
                    f"<span class=\"chip\">{escape(item.get('severity', 'INFO'))}: {escape(item.get('issue', ''))}</span>"
                    for item in issues
                ) or "N/A"
            )
        )

    return """
        <div class="card">
            <div class="card-title">S3 Inventory</div>
            <div class="table-wrapper">
                <table>
                    <thead>
                        <tr>
                            <th>Name</th>
                            <th>Region</th>
                            <th>Created</th>
                            <th>Encrypted</th>
                            <th>Issues</th>
                        </tr>
                    </thead>
                    <tbody>
                        {rows}
                    </tbody>
                </table>
            </div>
        </div>
    """.format(rows=''.join(rows))

# Render EC2 instance and security group summaries.
def _render_ec2_section(snapshot):
    """Render EC2 instance and security group summaries."""
    ec2_data = snapshot.get('ec2', {})
    instances = ec2_data.get('instances', [])
    security_groups = ec2_data.get('security_groups', [])

    def _instance_rows():
        rows = []
        for instance in instances:
            sg_badges = ' '.join(
                f"<span class=\"chip\">{escape(sg.get('name') or sg.get('group_id'))}{' (SSH)' if sg.get('exposes_ssh') else ''}</span>"
                for sg in instance.get('security_groups', [])
            ) or 'N/A'
            issues = ' '.join(
                f"<span class=\"chip\">{escape(item.get('severity', 'INFO'))}: {escape(item.get('issue', ''))}</span>"
                for item in instance.get('issues', [])
            ) or 'N/A'
            rows.append(
                """
                <tr>
                    <td>{instance_id}</td>
                    <td>{itype}</td>
                    <td>{state}</td>
                    <td>{public_ip}</td>
                    <td>{monitoring}</td>
                    <td>{groups}</td>
                    <td>{issues}</td>
                </tr>
                """.format(
                    instance_id=escape(instance.get('instance_id', 'unknown')),
                    itype=escape(instance.get('instance_type', 'unknown')),
                    state=escape(instance.get('state', 'unknown')),
                    public_ip=escape(instance.get('public_ip') or 'N/A'),
                    monitoring=escape(instance.get('monitoring') or 'disabled'),
                    groups=sg_badges,
                    issues=issues
                )
            )
        if not rows:
            return "<p class=\"empty\">No EC2 instances discovered.</p>"
        return """
            <div class="table-wrapper">
                <table>
                    <thead>
                        <tr>
                            <th>Instance</th>
                            <th>Type</th>
                            <th>State</th>
                            <th>Public IP</th>
                            <th>Monitoring</th>
                            <th>Security Groups</th>
                            <th>Issues</th>
                        </tr>
                    </thead>
                    <tbody>
                        {rows}
                    </tbody>
                </table>
            </div>
        """.format(rows=''.join(rows))

    def _sg_rows():
        rows = []
        for sg in security_groups:
            ingress_lines = []
            for rule in sg.get('ingress', []):
                cidr = ', '.join(rule.get('cidr', [])) or 'N/A'
                ingress_lines.append(
                    f"<div>{escape(str(rule.get('protocol', '-1')))} {escape(str(rule.get('from_port', '*')))} - {escape(str(rule.get('to_port', '*')))} -> {escape(cidr)}</div>"
                )
            rows.append(
                """
                <tr>
                    <td>{name}</td>
                    <td>{group_id}</td>
                    <td>{description}</td>
                    <td>{ingress}</td>
                </tr>
                """.format(
                    name=escape(sg.get('name') or 'unnamed'),
                    group_id=escape(sg.get('group_id', 'unknown')),
                    description=escape(sg.get('description') or 'N/A'),
                    ingress=''.join(ingress_lines) or 'N/A'
                )
            )
        if not rows:
            return "<p class=\"empty\">No security groups analyzed.</p>"
        return """
            <div class="table-wrapper mt">
                <table>
                    <thead>
                        <tr>
                            <th>Name</th>
                            <th>ID</th>
                            <th>Description</th>
                            <th>Ingress</th>
                        </tr>
                    </thead>
                    <tbody>
                        {rows}
                    </tbody>
                </table>
            </div>
        """.format(rows=''.join(rows))

    return """
        <div class="card">
            <div class="card-title">EC2 Inventory</div>
            {instance_table}
            <div class="card-title" style="margin-top:1.5rem;">Security Groups</div>
            {sg_table}
        </div>
    """.format(instance_table=_instance_rows(), sg_table=_sg_rows())

# Render IAM user posture table
def _render_iam_section(snapshot):
    """Render IAM user posture table."""
    iam_data = snapshot.get('iam', {})
    users = iam_data.get('users', [])
    if not users:
        return """
            <div class="card">
                <div class="card-title">IAM Inventory</div>
                <p class="empty">No IAM users discovered.</p>
            </div>
        """

    rows = []
    for user in users:
        issues = ' '.join(
            f"<span class=\"chip\">{escape(item.get('severity', 'INFO'))}: {escape(item.get('issue', ''))}</span>"
            for item in user.get('issues', [])
        ) or 'N/A'
        mfa_devices = ' '.join(
            f"<span class=\"chip\">{escape(device)}</span>"
            for device in user.get('mfa_devices', [])
        ) or 'N/A'
        access_keys = ' '.join(
            f"<span class=\"chip\">{escape(key.get('key_id', 'unknown'))} ({escape(key.get('status', 'unknown'))}, {escape(str(key.get('age_days', 'N/A')))}d)</span>"
            for key in user.get('access_keys', [])
        ) or 'N/A'
        rows.append(
            """
            <tr>
                <td>{username}</td>
                <td>{mfa_state}</td>
                <td>{mfa_devices}</td>
                <td>{access_keys}</td>
                <td>{created}</td>
                <td>{issues}</td>
            </tr>
            """.format(
                username=escape(user.get('username', 'unknown')),
                mfa_state="Enabled" if user.get('mfa_enabled') else "Missing",
                mfa_devices=mfa_devices,
                access_keys=access_keys,
                created=escape(user.get('created') or 'N/A'),
                issues=issues
            )
        )

    return """
        <div class="card">
            <div class="card-title">IAM Inventory</div>
            <div class="table-wrapper">
                <table>
                    <thead>
                        <tr>
                            <th>User</th>
                            <th>MFA</th>
                            <th>MFA Devices</th>
                            <th>Access Keys</th>
                            <th>Created</th>
                            <th>Issues</th>
                        </tr>
                    </thead>
                    <tbody>
                        {rows}
                    </tbody>
                </table>
            </div>
        </div>
    """.format(rows=''.join(rows))

# Build and persist an HTML report to disk (for local testing/development)
def persist_html_report_to_disk(html_body, output_path=None):
    """
    Write the rendered HTML to disk for local preview or artifact storage.
    
    This function is primarily used for local development and testing.
    For production Lambda deployments, use save_html_report_to_s3() instead.
    
    Args:
        html_body (str): The HTML content to write.
        output_path (str, optional): File path. Defaults to /tmp/praetor-report.html.
        
    Returns:
        str: The path where the report was saved, or None on failure.
    """
    target_path = Path(output_path) if output_path else Path('/tmp/praetor-report.html')
    try:
        target_path.parent.mkdir(parents=True, exist_ok=True)
        target_path.write_text(html_body, encoding='utf-8')
        print(f"HTML report saved to {target_path}")
        return str(target_path)
    except OSError as exc:
        print(f"Failed to persist HTML report: {exc}")
        return None
        return None
