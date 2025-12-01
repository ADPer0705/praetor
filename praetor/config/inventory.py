"""
Praetor Config Auditor - AWS Inventory Data Access Layer

This module provides a comprehensive data access layer for AWS resources using boto3.
It handles all boto3 client interactions, pagination, error handling, and caching
to support security auditing across multiple AWS services.

The AWSInventory class is the primary interface for retrieving AWS resource information
needed by audit modules. It supports:
    - Core services: S3, EC2, IAM
    - Logging & monitoring: CloudTrail, CloudWatch Logs
    - Databases: RDS
    - Security: KMS, Secrets Manager, Systems Manager
    - Serverless: Lambda
    - Networking: VPC, Flow Logs

Key Features:
    - Automatic pagination handling for large result sets
    - Graceful error handling with fallback values
    - Consistent return types (empty lists/None on errors)
    - Regional resource support

Usage Example:
    from praetor.config.inventory import AWSInventory
    
    # Initialize with default region from AWS config/environment
    inventory = AWSInventory()
    
    # Or specify a region explicitly
    inventory = AWSInventory(region_name='us-east-1')
    
    # Fetch resources
    buckets = inventory.get_s3_buckets()
    instances = inventory.get_ec2_instances()
    users = inventory.get_iam_users()

Author: Praetor Security Team
Version: 1.0.0
"""

import boto3
from botocore.exceptions import ClientError

# Data Access Layer for AWS Resources using boto3.
class AWSInventory:
    """
    Comprehensive AWS Resource Data Access Layer.
    
    This class provides a unified interface for retrieving AWS resource information
    across multiple services. It initializes boto3 clients for all supported services
    and provides methods for fetching resource details with proper error handling.
    
    The class handles:
        - Client initialization for 15+ AWS services
        - Automatic pagination for large result sets
        - Error handling with graceful degradation
        - Regional resource queries
    
    Attributes:
        session (boto3.Session): Boto3 session with configured credentials
        region (str): AWS region for regional resources
        <service>_client: Boto3 clients for each supported AWS service
    """

    def __init__(self, region_name=None):
        """
        Initialize boto3 clients for all supported AWS services.
        
        Args:
            region_name (str, optional): AWS region name (e.g., 'us-east-1').
                If not provided, uses default from AWS config or environment.
        
        Note:
            Requires valid AWS credentials configured via environment variables,
            AWS credentials file, or IAM role.
        """
        self.session = boto3.Session(region_name=region_name)
        self.region = region_name or self.session.region_name
        
        # Core services
        self.s3_client = self.session.client('s3')
        self.ec2_client = self.session.client('ec2')
        self.iam = self.session.client('iam')
        self.sts = self.session.client('sts')
        
        # Logging and monitoring
        self.cloudtrail = self.session.client('cloudtrail')
        self.logs = self.session.client('logs')
        self.config = self.session.client('config')
        self.cloudwatch = self.session.client('cloudwatch')
        
        # Database services
        self.rds = self.session.client('rds')
        
        # Security services
        self.kms = self.session.client('kms')
        self.secretsmanager = self.session.client('secretsmanager')
        self.ssm = self.session.client('ssm')
        
        # Compute services
        self.lambda_client = self.session.client('lambda')
        self.ecs = self.session.client('ecs')
        self.ecr = self.session.client('ecr')
        
        # Storage services
        self.ebs = self.session.client('ec2')  # EBS uses EC2 client
        self.efs = self.session.client('efs')
        
        # Networking
        self.elb = self.session.client('elbv2')
        self.route53 = self.session.client('route53')
        
        # SNS/SQS
        self.sns = self.session.client('sns')
        self.sqs = self.session.client('sqs')

    # =========================================================================
    # ACCOUNT INFORMATION
    # =========================================================================
    
    def get_account_id(self):
        """Get the current AWS account ID."""
        try:
            return self.sts.get_caller_identity()['Account']
        except ClientError as e:
            print(f"Error getting account ID: {e}")
            return None

    def get_account_alias(self):
        """Get the AWS account alias if set."""
        try:
            response = self.iam.list_account_aliases()
            aliases = response.get('AccountAliases', [])
            return aliases[0] if aliases else None
        except ClientError:
            return None

    # S3 Methods
    def get_s3_buckets(self):
        """
        List all S3 buckets in the account.
        Returns a list of bucket dictionaries.
        """
        try:
            response = self.s3_client.list_buckets()
            return response.get('Buckets', [])
        except ClientError as e:
            print(f"Error fetching S3 buckets: {e}")
            return []

    def get_bucket_encryption(self, bucket_name):
        """
        Get encryption configuration for a specific bucket.
        Returns the encryption rules or None if not configured/error.
        """
        try:
            response = self.s3_client.get_bucket_encryption(Bucket=bucket_name)
            return response.get('ServerSideEncryptionConfiguration', {}).get('Rules', [])
        except ClientError:
            # ServerSideEncryptionConfigurationNotFoundError is common if no encryption
            return None

    def get_bucket_region(self, bucket_name):
        """Return the bucket's region, defaulting to us-east-1 when AWS omits it."""
        try:
            response = self.s3_client.get_bucket_location(Bucket=bucket_name)
            region = response.get('LocationConstraint') or 'us-east-1'
            return region
        except ClientError as e:
            print(f"Error fetching region for bucket {bucket_name}: {e}")
            return "unknown"

    # EC2 Methods
    def get_ec2_instances(self):
        """
        List all EC2 instances.
        Handles pagination if necessary.
        Returns a list of instance dictionaries.
        """
        instances = []
        try:
            paginator = self.ec2_client.get_paginator('describe_instances')
            for page in paginator.paginate():
                for reservation in page['Reservations']:
                    instances.extend(reservation.get('Instances', []))
        except ClientError as e:
            print(f"Error fetching EC2 instances: {e}")
        
        return instances
    
    def get_security_groups(self, group_ids):
        """
        Describe security groups by IDs.
        """
        if not group_ids:
            return []
        try:
            # Remove duplicates
            unique_ids = list(set(group_ids))
            response = self.ec2_client.describe_security_groups(GroupIds=unique_ids)
            return response.get('SecurityGroups', [])
        except ClientError as e:
            print(f"Error fetching Security Groups: {e}")
            return []

    # IAM Methods
    def get_iam_users(self):
        """Return all IAM users with metadata such as CreateDate."""
        users = []
        try:
            paginator = self.iam.get_paginator('list_users')
            for page in paginator.paginate():
                users.extend(page.get('Users', []))
        except Exception as exc:
            print(f"[Error] IAM List Users failed: {exc}")
        return users

    def get_user_mfa(self, username):
        """Return MFA devices for the given IAM username."""
        try:
            response = self.iam.list_mfa_devices(UserName=username)
            return response.get('MFADevices', [])
        except Exception:
            return []

    def get_user_access_keys(self, username):
        """Return access key metadata for a given IAM username."""
        try:
            response = self.iam.list_access_keys(UserName=username)
            return response.get('AccessKeyMetadata', [])
        except Exception:
            return []

    # VPC and Network Methods
    def get_vpcs(self):
        """Return all VPCs in the region."""
        try:
            response = self.ec2_client.describe_vpcs()
            return response.get('Vpcs', [])
        except ClientError as e:
            print(f"Error fetching VPCs: {e}")
            return []

    def get_network_acls(self):
        """Return all Network ACLs in the region."""
        try:
            response = self.ec2_client.describe_network_acls()
            return response.get('NetworkAcls', [])
        except ClientError as e:
            print(f"Error fetching Network ACLs: {e}")
            return []

    def get_flow_logs(self):
        """Return all VPC Flow Logs."""
        try:
            response = self.ec2_client.describe_flow_logs()
            return response.get('FlowLogs', [])
        except ClientError as e:
            print(f"Error fetching Flow Logs: {e}")
            return []

    # Logging Methods
    def get_cloudtrail_trails(self):
        """Return all CloudTrail trails and their status."""
        trails = []
        try:
            # Get trail list
            response = self.cloudtrail.describe_trails()
            trail_list = response.get('trailList', [])
            
            # Get status for each trail
            for trail in trail_list:
                trail_arn = trail.get('TrailARN')
                try:
                    status = self.cloudtrail.get_trail_status(Name=trail_arn)
                    trail['IsLogging'] = status.get('IsLogging', False)
                except:
                    trail['IsLogging'] = False
                trails.append(trail)
        except ClientError as e:
            print(f"Error fetching CloudTrail trails: {e}")
        return trails

    def get_bucket_logging(self, bucket_name):
        """Get S3 bucket logging configuration."""
        try:
            response = self.s3_client.get_bucket_logging(Bucket=bucket_name)
            return response.get('LoggingEnabled')
        except ClientError:
            return None

    def get_bucket_public_access_block(self, bucket_name):
        """Get S3 bucket public access block configuration."""
        try:
            response = self.s3_client.get_public_access_block(Bucket=bucket_name)
            return response.get('PublicAccessBlockConfiguration')
        except ClientError as e:
            # NoSuchPublicAccessBlockConfiguration means no block is set
            if e.response.get('Error', {}).get('Code') == 'NoSuchPublicAccessBlockConfiguration':
                return None
            print(f"Error fetching public access block for {bucket_name}: {e}")
            return None

    def get_bucket_versioning(self, bucket_name):
        """Get S3 bucket versioning status."""
        try:
            response = self.s3_client.get_bucket_versioning(Bucket=bucket_name)
            return response.get('Status')  # 'Enabled', 'Suspended', or None (never enabled)
        except ClientError as e:
            print(f"Error fetching versioning for {bucket_name}: {e}")
            return None

    def get_cloudwatch_log_groups(self):
        """Return all CloudWatch Log Groups."""
        log_groups = []
        try:
            paginator = self.logs.get_paginator('describe_log_groups')
            for page in paginator.paginate():
                log_groups.extend(page.get('logGroups', []))
        except ClientError as e:
            print(f"Error fetching CloudWatch Log Groups: {e}")
        return log_groups

    def get_config_status(self):
        """Return AWS Config recording status."""
        try:
            response = self.config.describe_configuration_recorder_status()
            recorders = response.get('ConfigurationRecordersStatus', [])
            if recorders:
                return recorders[0]
            return None
        except ClientError:
            return None

    # =========================================================================
    # IAM EXTENDED METHODS
    # =========================================================================

    def get_account_password_policy(self):
        """Get the account password policy."""
        try:
            response = self.iam.get_account_password_policy()
            return response.get('PasswordPolicy')
        except ClientError as e:
            if e.response.get('Error', {}).get('Code') == 'NoSuchEntity':
                return None  # No custom password policy set
            print(f"Error fetching password policy: {e}")
            return None

    def get_account_summary(self):
        """Get IAM account summary with resource counts."""
        try:
            response = self.iam.get_account_summary()
            return response.get('SummaryMap', {})
        except ClientError as e:
            print(f"Error fetching account summary: {e}")
            return {}

    def get_iam_roles(self):
        """Return all IAM roles."""
        roles = []
        try:
            paginator = self.iam.get_paginator('list_roles')
            for page in paginator.paginate():
                roles.extend(page.get('Roles', []))
        except ClientError as e:
            print(f"Error fetching IAM roles: {e}")
        return roles

    def get_role_policies(self, role_name):
        """Get inline policies for a role."""
        try:
            response = self.iam.list_role_policies(RoleName=role_name)
            return response.get('PolicyNames', [])
        except ClientError:
            return []

    def get_attached_role_policies(self, role_name):
        """Get managed policies attached to a role."""
        try:
            response = self.iam.list_attached_role_policies(RoleName=role_name)
            return response.get('AttachedPolicies', [])
        except ClientError:
            return []

    def get_user_policies(self, username):
        """Get inline policies for a user."""
        try:
            response = self.iam.list_user_policies(UserName=username)
            return response.get('PolicyNames', [])
        except ClientError:
            return []

    def get_attached_user_policies(self, username):
        """Get managed policies attached to a user."""
        try:
            response = self.iam.list_attached_user_policies(UserName=username)
            return response.get('AttachedPolicies', [])
        except ClientError:
            return []

    def get_user_groups(self, username):
        """Get groups a user belongs to."""
        try:
            response = self.iam.list_groups_for_user(UserName=username)
            return response.get('Groups', [])
        except ClientError:
            return []

    def get_credential_report(self):
        """Generate and get IAM credential report."""
        try:
            # Generate the report
            self.iam.generate_credential_report()
            # Get the report (may need to wait)
            import time
            for _ in range(10):
                try:
                    response = self.iam.get_credential_report()
                    import csv
                    from io import StringIO
                    content = response['Content'].decode('utf-8')
                    reader = csv.DictReader(StringIO(content))
                    return list(reader)
                except ClientError as e:
                    if e.response['Error']['Code'] == 'ReportNotPresent':
                        time.sleep(1)
                    else:
                        raise
            return []
        except ClientError as e:
            print(f"Error fetching credential report: {e}")
            return []

    def get_iam_policies(self, scope='Local'):
        """Get IAM policies (Local = customer managed, AWS = AWS managed)."""
        policies = []
        try:
            paginator = self.iam.get_paginator('list_policies')
            for page in paginator.paginate(Scope=scope):
                policies.extend(page.get('Policies', []))
        except ClientError as e:
            print(f"Error fetching IAM policies: {e}")
        return policies

    def get_policy_version(self, policy_arn, version_id):
        """Get a specific version of an IAM policy."""
        try:
            response = self.iam.get_policy_version(
                PolicyArn=policy_arn,
                VersionId=version_id
            )
            return response.get('PolicyVersion', {})
        except ClientError:
            return {}

    # =========================================================================
    # EC2 EXTENDED METHODS
    # =========================================================================

    def get_ebs_volumes(self):
        """Return all EBS volumes."""
        volumes = []
        try:
            paginator = self.ec2_client.get_paginator('describe_volumes')
            for page in paginator.paginate():
                volumes.extend(page.get('Volumes', []))
        except ClientError as e:
            print(f"Error fetching EBS volumes: {e}")
        return volumes

    def get_ebs_snapshots(self, owner_ids=None):
        """Return EBS snapshots owned by the account."""
        snapshots = []
        try:
            if owner_ids is None:
                owner_ids = ['self']
            paginator = self.ec2_client.get_paginator('describe_snapshots')
            for page in paginator.paginate(OwnerIds=owner_ids):
                snapshots.extend(page.get('Snapshots', []))
        except ClientError as e:
            print(f"Error fetching EBS snapshots: {e}")
        return snapshots

    def get_amis(self, owner_ids=None):
        """Return AMIs owned by the account."""
        images = []
        try:
            if owner_ids is None:
                owner_ids = ['self']
            response = self.ec2_client.describe_images(Owners=owner_ids)
            images = response.get('Images', [])
        except ClientError as e:
            print(f"Error fetching AMIs: {e}")
        return images

    def get_elastic_ips(self):
        """Return all Elastic IPs."""
        try:
            response = self.ec2_client.describe_addresses()
            return response.get('Addresses', [])
        except ClientError as e:
            print(f"Error fetching Elastic IPs: {e}")
            return []

    def get_instance_metadata_options(self, instance_id):
        """Get instance metadata options (IMDS settings)."""
        try:
            response = self.ec2_client.describe_instances(InstanceIds=[instance_id])
            reservations = response.get('Reservations', [])
            if reservations and reservations[0].get('Instances'):
                return reservations[0]['Instances'][0].get('MetadataOptions', {})
        except ClientError:
            pass
        return {}

    def get_launch_templates(self):
        """Return all EC2 launch templates."""
        templates = []
        try:
            paginator = self.ec2_client.get_paginator('describe_launch_templates')
            for page in paginator.paginate():
                templates.extend(page.get('LaunchTemplates', []))
        except ClientError as e:
            print(f"Error fetching launch templates: {e}")
        return templates

    # =========================================================================
    # RDS METHODS
    # =========================================================================

    def get_rds_instances(self):
        """Return all RDS database instances."""
        instances = []
        try:
            paginator = self.rds.get_paginator('describe_db_instances')
            for page in paginator.paginate():
                instances.extend(page.get('DBInstances', []))
        except ClientError as e:
            print(f"Error fetching RDS instances: {e}")
        return instances

    def get_rds_clusters(self):
        """Return all RDS clusters (Aurora)."""
        clusters = []
        try:
            paginator = self.rds.get_paginator('describe_db_clusters')
            for page in paginator.paginate():
                clusters.extend(page.get('DBClusters', []))
        except ClientError as e:
            print(f"Error fetching RDS clusters: {e}")
        return clusters

    def get_rds_snapshots(self, snapshot_type='manual'):
        """Return RDS snapshots."""
        snapshots = []
        try:
            paginator = self.rds.get_paginator('describe_db_snapshots')
            for page in paginator.paginate(SnapshotType=snapshot_type):
                snapshots.extend(page.get('DBSnapshots', []))
        except ClientError as e:
            print(f"Error fetching RDS snapshots: {e}")
        return snapshots

    def get_rds_security_groups(self):
        """Return RDS DB security groups (for non-VPC instances)."""
        try:
            response = self.rds.describe_db_security_groups()
            return response.get('DBSecurityGroups', [])
        except ClientError:
            return []

    def get_rds_subnet_groups(self):
        """Return RDS subnet groups."""
        try:
            response = self.rds.describe_db_subnet_groups()
            return response.get('DBSubnetGroups', [])
        except ClientError as e:
            print(f"Error fetching RDS subnet groups: {e}")
            return []

    # =========================================================================
    # KMS METHODS
    # =========================================================================

    def get_kms_keys(self):
        """Return all KMS keys."""
        keys = []
        try:
            paginator = self.kms.get_paginator('list_keys')
            for page in paginator.paginate():
                keys.extend(page.get('Keys', []))
        except ClientError as e:
            print(f"Error fetching KMS keys: {e}")
        return keys

    def get_kms_key_details(self, key_id):
        """Get detailed information about a KMS key."""
        try:
            response = self.kms.describe_key(KeyId=key_id)
            return response.get('KeyMetadata', {})
        except ClientError:
            return {}

    def get_kms_key_rotation_status(self, key_id):
        """Check if automatic key rotation is enabled."""
        try:
            response = self.kms.get_key_rotation_status(KeyId=key_id)
            return response.get('KeyRotationEnabled', False)
        except ClientError:
            return False

    def get_kms_key_policy(self, key_id, policy_name='default'):
        """Get the key policy for a KMS key."""
        try:
            response = self.kms.get_key_policy(KeyId=key_id, PolicyName=policy_name)
            return response.get('Policy')
        except ClientError:
            return None

    def get_kms_aliases(self):
        """Return all KMS key aliases."""
        aliases = []
        try:
            paginator = self.kms.get_paginator('list_aliases')
            for page in paginator.paginate():
                aliases.extend(page.get('Aliases', []))
        except ClientError as e:
            print(f"Error fetching KMS aliases: {e}")
        return aliases

    # =========================================================================
    # SECRETS MANAGER METHODS
    # =========================================================================

    def get_secrets(self):
        """Return all secrets from Secrets Manager."""
        secrets = []
        try:
            paginator = self.secretsmanager.get_paginator('list_secrets')
            for page in paginator.paginate():
                secrets.extend(page.get('SecretList', []))
        except ClientError as e:
            print(f"Error fetching secrets: {e}")
        return secrets

    def get_secret_rotation_status(self, secret_id):
        """Get rotation configuration for a secret."""
        try:
            response = self.secretsmanager.describe_secret(SecretId=secret_id)
            return {
                'rotation_enabled': response.get('RotationEnabled', False),
                'rotation_lambda_arn': response.get('RotationLambdaARN'),
                'rotation_rules': response.get('RotationRules', {}),
                'last_rotated_date': response.get('LastRotatedDate'),
                'last_accessed_date': response.get('LastAccessedDate')
            }
        except ClientError:
            return {}

    # =========================================================================
    # SSM PARAMETER STORE METHODS
    # =========================================================================

    def get_ssm_parameters(self):
        """Return all SSM parameters."""
        parameters = []
        try:
            paginator = self.ssm.get_paginator('describe_parameters')
            for page in paginator.paginate():
                parameters.extend(page.get('Parameters', []))
        except ClientError as e:
            print(f"Error fetching SSM parameters: {e}")
        return parameters

    # =========================================================================
    # LAMBDA METHODS
    # =========================================================================

    def get_lambda_functions(self):
        """Return all Lambda functions."""
        functions = []
        try:
            paginator = self.lambda_client.get_paginator('list_functions')
            for page in paginator.paginate():
                functions.extend(page.get('Functions', []))
        except ClientError as e:
            print(f"Error fetching Lambda functions: {e}")
        return functions

    def get_lambda_function_policy(self, function_name):
        """Get the resource policy for a Lambda function."""
        try:
            response = self.lambda_client.get_policy(FunctionName=function_name)
            return response.get('Policy')
        except ClientError:
            return None

    def get_lambda_function_url_config(self, function_name):
        """Get function URL configuration if exists."""
        try:
            response = self.lambda_client.get_function_url_config(FunctionName=function_name)
            return response
        except ClientError:
            return None

    # =========================================================================
    # ELB METHODS
    # =========================================================================

    def get_load_balancers(self):
        """Return all Application/Network Load Balancers (v2)."""
        lbs = []
        try:
            paginator = self.elb.get_paginator('describe_load_balancers')
            for page in paginator.paginate():
                lbs.extend(page.get('LoadBalancers', []))
        except ClientError as e:
            print(f"Error fetching load balancers: {e}")
        return lbs

    def get_load_balancer_listeners(self, lb_arn):
        """Get listeners for a load balancer."""
        try:
            response = self.elb.describe_listeners(LoadBalancerArn=lb_arn)
            return response.get('Listeners', [])
        except ClientError:
            return []

    def get_load_balancer_attributes(self, lb_arn):
        """Get attributes for a load balancer."""
        try:
            response = self.elb.describe_load_balancer_attributes(LoadBalancerArn=lb_arn)
            return {attr['Key']: attr['Value'] for attr in response.get('Attributes', [])}
        except ClientError:
            return {}

    # =========================================================================
    # SNS/SQS METHODS
    # =========================================================================

    def get_sns_topics(self):
        """Return all SNS topics."""
        topics = []
        try:
            paginator = self.sns.get_paginator('list_topics')
            for page in paginator.paginate():
                topics.extend(page.get('Topics', []))
        except ClientError as e:
            print(f"Error fetching SNS topics: {e}")
        return topics

    def get_sns_topic_attributes(self, topic_arn):
        """Get attributes for an SNS topic."""
        try:
            response = self.sns.get_topic_attributes(TopicArn=topic_arn)
            return response.get('Attributes', {})
        except ClientError:
            return {}

    def get_sqs_queues(self):
        """Return all SQS queue URLs."""
        try:
            response = self.sqs.list_queues()
            return response.get('QueueUrls', [])
        except ClientError as e:
            print(f"Error fetching SQS queues: {e}")
            return []

    def get_sqs_queue_attributes(self, queue_url):
        """Get attributes for an SQS queue."""
        try:
            response = self.sqs.get_queue_attributes(
                QueueUrl=queue_url,
                AttributeNames=['All']
            )
            return response.get('Attributes', {})
        except ClientError:
            return {}

    # =========================================================================
    # S3 EXTENDED METHODS
    # =========================================================================

    def get_bucket_policy(self, bucket_name):
        """Get the bucket policy."""
        try:
            response = self.s3_client.get_bucket_policy(Bucket=bucket_name)
            return response.get('Policy')
        except ClientError as e:
            if e.response.get('Error', {}).get('Code') == 'NoSuchBucketPolicy':
                return None
            return None

    def get_bucket_acl(self, bucket_name):
        """Get the bucket ACL."""
        try:
            response = self.s3_client.get_bucket_acl(Bucket=bucket_name)
            return response.get('Grants', [])
        except ClientError:
            return []

    def get_bucket_lifecycle(self, bucket_name):
        """Get bucket lifecycle configuration."""
        try:
            response = self.s3_client.get_bucket_lifecycle_configuration(Bucket=bucket_name)
            return response.get('Rules', [])
        except ClientError:
            return []

    def get_bucket_replication(self, bucket_name):
        """Get bucket replication configuration."""
        try:
            response = self.s3_client.get_bucket_replication(Bucket=bucket_name)
            return response.get('ReplicationConfiguration')
        except ClientError:
            return None

    def get_bucket_cors(self, bucket_name):
        """Get bucket CORS configuration."""
        try:
            response = self.s3_client.get_bucket_cors(Bucket=bucket_name)
            return response.get('CORSRules', [])
        except ClientError:
            return []

    # =========================================================================
    # ECS/ECR METHODS
    # =========================================================================

    def get_ecs_clusters(self):
        """Return all ECS cluster ARNs."""
        try:
            response = self.ecs.list_clusters()
            return response.get('clusterArns', [])
        except ClientError as e:
            print(f"Error fetching ECS clusters: {e}")
            return []

    def get_ecr_repositories(self):
        """Return all ECR repositories."""
        repos = []
        try:
            paginator = self.ecr.get_paginator('describe_repositories')
            for page in paginator.paginate():
                repos.extend(page.get('repositories', []))
        except ClientError as e:
            print(f"Error fetching ECR repositories: {e}")
        return repos

    def get_ecr_image_scan_findings(self, repository_name, image_digest):
        """Get scan findings for an ECR image."""
        try:
            response = self.ecr.describe_image_scan_findings(
                repositoryName=repository_name,
                imageId={'imageDigest': image_digest}
            )
            return response.get('imageScanFindings', {})
        except ClientError:
            return {}
