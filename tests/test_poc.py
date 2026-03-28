"""
test_poc.py — Scrumconnect AWS DevOps SC POC
90+ standalone pytest tests covering IAM, Terraform, EKS, and CI/CD modules.
No live API calls — all tests use local data / mocks.
"""

import sys
import json
from pathlib import Path

REPO_ROOT = Path(__file__).parent.parent
sys.path.insert(0, str(REPO_ROOT / "src"))

from iam_manager import (
    validate_policy_document,
    is_least_privilege,
    build_role_trust_policy,
    estimate_policy_size,
    exceeds_policy_size_limit,
    extract_allowed_actions,
    has_mfa_condition,
    build_eks_node_role_policy,
    build_s3_read_policy,
    sanitise_role_name,
    simulate_permission_check,
)
from terraform_validator import (
    validate_s3_backend,
    validate_dynamodb_lock_table,
    check_provider_versions,
    validate_resource_name,
    generate_resource_name,
    lint_module_sources,
    validate_variable_definitions,
    parse_plan_summary,
    is_plan_destructive,
    calculate_drift_score,
)
from eks_manager import (
    validate_cluster_config,
    build_rbac_role,
    build_cluster_role_binding,
    validate_rbac_verbs,
    build_helm_release,
    validate_helm_release,
    build_default_deny_policy,
    build_allow_namespace_policy,
    validate_autoscaling_config,
    calculate_autoscaling_headroom,
    validate_instance_type,
    build_node_group_config,
)
from cicd_pipeline import (
    validate_workflow_structure,
    validate_job_runner,
    build_aws_oidc_step,
    validate_oidc_config,
    build_environment_protection_rule,
    validate_environment_protection,
    parse_declarative_pipeline,
    validate_pipeline_stages,
    build_jenkins_agent_config,
    has_post_failure_notification,
    validate_secret_reference,
    validate_aws_secret_arn,
    extract_secret_names_from_steps,
    estimate_pipeline_duration,
    count_parallel_jobs,
)


# ===========================================================================
# IAM Manager Tests
# ===========================================================================

def test_valid_policy_document_passes():
    policy = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Action": "s3:GetObject", "Resource": "*"}],
    }
    valid, errors = validate_policy_document(policy)
    assert valid is True
    assert errors == []


def test_policy_missing_version():
    policy = {"Statement": [{"Effect": "Allow", "Action": "s3:GetObject", "Resource": "*"}]}
    valid, errors = validate_policy_document(policy)
    assert valid is False
    assert any("Version" in e for e in errors)


def test_policy_unsupported_version():
    policy = {
        "Version": "1999-01-01",
        "Statement": [{"Effect": "Allow", "Action": "s3:GetObject", "Resource": "*"}],
    }
    valid, errors = validate_policy_document(policy)
    assert valid is False


def test_policy_empty_statement():
    policy = {"Version": "2012-10-17", "Statement": []}
    valid, errors = validate_policy_document(policy)
    assert valid is False


def test_policy_invalid_effect():
    policy = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Maybe", "Action": "s3:GetObject", "Resource": "*"}],
    }
    valid, errors = validate_policy_document(policy)
    assert valid is False


def test_policy_missing_action():
    policy = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Resource": "*"}],
    }
    valid, errors = validate_policy_document(policy)
    assert valid is False


def test_policy_missing_resource():
    policy = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Action": "s3:GetObject"}],
    }
    valid, errors = validate_policy_document(policy)
    assert valid is False


def test_is_least_privilege_clean():
    policy = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Action": ["s3:GetObject", "s3:ListBucket"], "Resource": "*"}],
    }
    assert is_least_privilege(policy) is True


def test_is_least_privilege_wildcard_fails():
    policy = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Action": "*", "Resource": "*"}],
    }
    assert is_least_privilege(policy) is False


def test_is_least_privilege_iam_star_fails():
    policy = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Action": "iam:*", "Resource": "*"}],
    }
    assert is_least_privilege(policy) is False


def test_build_role_trust_policy_service():
    trust = build_role_trust_policy("eks.amazonaws.com")
    assert trust["Statement"][0]["Principal"]["Service"] == "eks.amazonaws.com"
    assert trust["Statement"][0]["Action"] == "sts:AssumeRole"


def test_build_role_trust_policy_cross_account():
    trust = build_role_trust_policy("ec2.amazonaws.com", account_id="123456789012")
    assert "AWS" in trust["Statement"][0]["Principal"]
    assert "123456789012" in trust["Statement"][0]["Principal"]["AWS"]


def test_estimate_policy_size_nonempty():
    policy = {"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Action": "s3:GetObject", "Resource": "*"}]}
    size = estimate_policy_size(policy)
    assert size > 0


def test_exceeds_policy_size_limit_small():
    policy = {"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Action": "s3:GetObject", "Resource": "*"}]}
    assert exceeds_policy_size_limit(policy) is False


def test_extract_allowed_actions():
    policy = {
        "Version": "2012-10-17",
        "Statement": [
            {"Effect": "Allow", "Action": ["s3:GetObject", "s3:PutObject"], "Resource": "*"},
            {"Effect": "Deny", "Action": "s3:DeleteObject", "Resource": "*"},
        ],
    }
    actions = extract_allowed_actions(policy)
    assert "s3:GetObject" in actions
    assert "s3:PutObject" in actions
    assert "s3:DeleteObject" not in actions


def test_has_mfa_condition_true():
    stmt = {
        "Effect": "Allow",
        "Action": "sts:AssumeRole",
        "Resource": "*",
        "Condition": {"Bool": {"aws:MultiFactorAuthPresent": "true"}},
    }
    assert has_mfa_condition(stmt) is True


def test_has_mfa_condition_false():
    stmt = {"Effect": "Allow", "Action": "sts:AssumeRole", "Resource": "*"}
    assert has_mfa_condition(stmt) is False


def test_build_eks_node_role_policy_structure():
    policy = build_eks_node_role_policy()
    valid, _ = validate_policy_document(policy)
    assert valid is True
    assert is_least_privilege(policy) is True


def test_build_s3_read_policy():
    policy = build_s3_read_policy("arn:aws:s3:::my-gov-bucket")
    valid, _ = validate_policy_document(policy)
    assert valid is True
    actions = extract_allowed_actions(policy)
    assert "s3:GetObject" in actions
    assert "s3:ListBucket" in actions


def test_sanitise_role_name_clean():
    assert sanitise_role_name("my-role-name") == "my-role-name"


def test_sanitise_role_name_spaces():
    result = sanitise_role_name("my role name!")
    assert " " not in result
    assert "!" not in result


def test_sanitise_role_name_max_length():
    long_name = "a" * 100
    assert len(sanitise_role_name(long_name)) <= 64


def test_simulate_permission_check_allowed():
    policy = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Action": "s3:GetObject", "Resource": "arn:aws:s3:::my-bucket/*"}],
    }
    assert simulate_permission_check(policy, "s3:GetObject", "arn:aws:s3:::my-bucket/*") is True


def test_simulate_permission_check_denied():
    policy = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Action": "s3:GetObject", "Resource": "arn:aws:s3:::my-bucket/*"}],
    }
    assert simulate_permission_check(policy, "s3:DeleteObject", "arn:aws:s3:::my-bucket/*") is False


def test_policy_2008_version_valid():
    policy = {
        "Version": "2008-10-17",
        "Statement": [{"Effect": "Allow", "Action": "s3:GetObject", "Resource": "*"}],
    }
    valid, errors = validate_policy_document(policy)
    assert valid is True


# ===========================================================================
# Terraform Validator Tests
# ===========================================================================

def test_valid_s3_backend():
    config = {
        "bucket": "tfstate-gov-prod",
        "key": "env/prod/terraform.tfstate",
        "region": "eu-west-2",
        "dynamodb_table": "tfstate-lock",
        "encrypt": True,
    }
    valid, errors = validate_s3_backend(config)
    assert valid is True
    assert errors == []


def test_s3_backend_missing_encrypt():
    config = {
        "bucket": "tfstate-gov-prod",
        "key": "env/prod/terraform.tfstate",
        "region": "eu-west-2",
        "dynamodb_table": "tfstate-lock",
        "encrypt": False,
    }
    valid, errors = validate_s3_backend(config)
    assert valid is False
    assert any("encrypt" in e for e in errors)


def test_s3_backend_missing_bucket():
    config = {
        "key": "env/prod/terraform.tfstate",
        "region": "eu-west-2",
        "dynamodb_table": "tfstate-lock",
        "encrypt": True,
    }
    valid, errors = validate_s3_backend(config)
    assert valid is False


def test_s3_backend_invalid_region():
    config = {
        "bucket": "b",
        "key": "k",
        "region": "notaregion",
        "dynamodb_table": "t",
        "encrypt": True,
    }
    valid, errors = validate_s3_backend(config)
    assert valid is False
    assert any("region" in e.lower() for e in errors)


def test_valid_dynamodb_lock_table():
    config = {"hash_key": "LockID", "billing_mode": "PAY_PER_REQUEST"}
    valid, errors = validate_dynamodb_lock_table(config)
    assert valid is True


def test_dynamodb_wrong_hash_key():
    config = {"hash_key": "ID", "billing_mode": "PAY_PER_REQUEST"}
    valid, errors = validate_dynamodb_lock_table(config)
    assert valid is False


def test_dynamodb_invalid_billing_mode():
    config = {"hash_key": "LockID", "billing_mode": "UNKNOWN"}
    valid, errors = validate_dynamodb_lock_table(config)
    assert valid is False


def test_check_provider_versions_match():
    providers = {"aws": {"version": "~> 5.0"}}
    warnings = check_provider_versions(providers)
    assert warnings == []


def test_check_provider_versions_mismatch():
    providers = {"aws": {"version": "~> 4.0"}}
    warnings = check_provider_versions(providers)
    assert len(warnings) > 0


def test_check_provider_versions_missing():
    providers = {"aws": {}}
    warnings = check_provider_versions(providers)
    assert len(warnings) > 0


def test_validate_resource_name_valid():
    assert validate_resource_name("my-app-prod-euw2") is True


def test_validate_resource_name_uppercase_fails():
    assert validate_resource_name("MyApp-Prod") is False


def test_validate_resource_name_starts_with_digit_fails():
    assert validate_resource_name("1app-prod") is False


def test_generate_resource_name():
    name = generate_resource_name("eks", "prod", "euw2")
    assert name == "eks-prod-euw2"


def test_generate_resource_name_with_suffix():
    name = generate_resource_name("rds", "staging", "euw2", suffix="primary")
    assert "primary" in name


def test_lint_module_sources_versioned():
    modules = [{"source": "terraform-aws-modules/eks/aws", "version": "19.0.0"}]
    issues = lint_module_sources(modules)
    assert issues == []


def test_lint_module_sources_unversioned_warns():
    modules = [{"source": "terraform-aws-modules/eks/aws"}]
    issues = lint_module_sources(modules)
    assert len(issues) > 0


def test_lint_module_sources_local_ok():
    modules = [{"source": "./modules/vpc"}]
    issues = lint_module_sources(modules)
    assert issues == []


def test_validate_variable_definitions_complete():
    variables = {"env": {"type": "string", "description": "Environment name"}}
    issues = validate_variable_definitions(variables)
    assert issues == []


def test_validate_variable_definitions_missing_desc():
    variables = {"env": {"type": "string"}}
    issues = validate_variable_definitions(variables)
    assert len(issues) > 0


def test_parse_plan_summary_add():
    text = "Plan: 3 to add, 1 to change, 0 to destroy."
    result = parse_plan_summary(text)
    assert result["add"] == 3
    assert result["change"] == 1
    assert result["destroy"] == 0


def test_is_plan_destructive_false():
    assert is_plan_destructive({"add": 2, "change": 0, "destroy": 0}) is False


def test_is_plan_destructive_true():
    assert is_plan_destructive({"add": 0, "change": 0, "destroy": 1}) is True


def test_calculate_drift_score_zero():
    expected = {"region": "eu-west-2", "encrypt": True}
    actual = {"region": "eu-west-2", "encrypt": True}
    assert calculate_drift_score(expected, actual) == 0


def test_calculate_drift_score_nonzero():
    expected = {"region": "eu-west-2", "encrypt": True}
    actual = {"region": "us-east-1", "encrypt": False}
    assert calculate_drift_score(expected, actual) == 2


# ===========================================================================
# EKS Manager Tests
# ===========================================================================

def test_valid_cluster_config():
    config = {
        "kubernetes_version": "1.29",
        "desired_node_count": 3,
        "private_endpoint_enabled": True,
        "secrets_encryption_enabled": True,
    }
    valid, errors = validate_cluster_config(config)
    assert valid is True


def test_cluster_config_bad_version():
    config = {
        "kubernetes_version": "1.20",
        "desired_node_count": 3,
        "private_endpoint_enabled": True,
        "secrets_encryption_enabled": True,
    }
    valid, errors = validate_cluster_config(config)
    assert valid is False


def test_cluster_config_insufficient_nodes():
    config = {
        "kubernetes_version": "1.29",
        "desired_node_count": 1,
        "private_endpoint_enabled": True,
        "secrets_encryption_enabled": True,
    }
    valid, errors = validate_cluster_config(config)
    assert valid is False


def test_cluster_config_no_private_endpoint():
    config = {
        "kubernetes_version": "1.29",
        "desired_node_count": 2,
        "private_endpoint_enabled": False,
        "secrets_encryption_enabled": True,
    }
    valid, errors = validate_cluster_config(config)
    assert valid is False


def test_build_rbac_role_structure():
    role = build_rbac_role("dev-read", "default", [{"apiGroups": [""], "resources": ["pods"], "verbs": ["get", "list"]}])
    assert role["kind"] == "Role"
    assert role["metadata"]["name"] == "dev-read"


def test_build_cluster_role_binding():
    binding = build_cluster_role_binding("cluster-admin", "system-account")
    assert binding["kind"] == "ClusterRoleBinding"
    assert binding["roleRef"]["name"] == "cluster-admin"


def test_validate_rbac_verbs_valid():
    assert validate_rbac_verbs(["get", "list", "watch"]) == []


def test_validate_rbac_verbs_invalid():
    invalid = validate_rbac_verbs(["get", "execute", "hack"])
    assert "execute" in invalid
    assert "hack" in invalid


def test_build_helm_release_structure():
    release = build_helm_release("nginx", "nginx", "https://charts.example.com", "1.2.3")
    assert release["name"] == "nginx"
    assert release["version"] == "1.2.3"


def test_validate_helm_release_valid():
    release = build_helm_release("cert-manager", "cert-manager", "https://charts.jetstack.io", "1.13.0")
    valid, errors = validate_helm_release(release)
    assert valid is True


def test_validate_helm_release_missing_version():
    release = {"name": "x", "chart": "y", "repository": "z", "version": ""}
    valid, errors = validate_helm_release(release)
    assert valid is False


def test_build_default_deny_policy():
    policy = build_default_deny_policy("production")
    assert policy["kind"] == "NetworkPolicy"
    assert policy["metadata"]["namespace"] == "production"
    assert "Ingress" in policy["spec"]["policyTypes"]
    assert "Egress" in policy["spec"]["policyTypes"]


def test_build_allow_namespace_policy():
    policy = build_allow_namespace_policy("production", "monitoring")
    assert policy["kind"] == "NetworkPolicy"
    assert "allow-from-monitoring" in policy["metadata"]["name"]


def test_validate_autoscaling_config_valid():
    config = {"min_nodes": 2, "max_nodes": 10, "desired_nodes": 4}
    valid, errors = validate_autoscaling_config(config)
    assert valid is True


def test_validate_autoscaling_config_desired_exceeds_max():
    config = {"min_nodes": 2, "max_nodes": 5, "desired_nodes": 8}
    valid, errors = validate_autoscaling_config(config)
    assert valid is False


def test_validate_autoscaling_config_min_zero():
    config = {"min_nodes": 0, "max_nodes": 5, "desired_nodes": 2}
    valid, errors = validate_autoscaling_config(config)
    assert valid is False


def test_calculate_autoscaling_headroom():
    headroom = calculate_autoscaling_headroom(6, 10, headroom_pct=0.2)
    assert headroom >= 0


def test_validate_instance_type_valid():
    assert validate_instance_type("m5.xlarge") is True
    assert validate_instance_type("c6i.2xlarge") is True


def test_validate_instance_type_invalid():
    assert validate_instance_type("t2.micro") is False
    assert validate_instance_type("invalid") is False


def test_build_node_group_config():
    ng = build_node_group_config("workers", "m5.xlarge", 2, 10, labels={"role": "worker"})
    assert ng["name"] == "workers"
    assert ng["instance_type"] == "m5.xlarge"
    assert ng["labels"]["role"] == "worker"


# ===========================================================================
# CI/CD Pipeline Tests
# ===========================================================================

def test_validate_workflow_structure_valid():
    workflow = {
        "name": "deploy",
        "on": {"push": {"branches": ["main"]}},
        "jobs": {"build": {"runs-on": "ubuntu-latest", "steps": []}},
    }
    valid, errors = validate_workflow_structure(workflow)
    assert valid is True


def test_validate_workflow_structure_missing_jobs():
    workflow = {"name": "deploy", "on": {"push": {}}}
    valid, errors = validate_workflow_structure(workflow)
    assert valid is False


def test_validate_workflow_structure_empty_jobs():
    workflow = {"name": "deploy", "on": {"push": {}}, "jobs": {}}
    valid, errors = validate_workflow_structure(workflow)
    assert valid is False


def test_validate_job_runner_valid():
    job = {"runs-on": "ubuntu-latest", "steps": []}
    assert validate_job_runner(job) is True


def test_validate_job_runner_invalid():
    job = {"runs-on": "windows-latest", "steps": []}
    assert validate_job_runner(job) is False


def test_build_aws_oidc_step():
    step = build_aws_oidc_step("arn:aws:iam::123456789012:role/gh-actions-role")
    assert step["uses"].startswith("aws-actions/configure-aws-credentials")
    assert "role-to-assume" in step["with"]


def test_validate_oidc_config_valid():
    config = {
        "role_arn": "arn:aws:iam::123456789012:role/gh-actions-deploy",
        "thumbprint": "abc123",
        "url": "https://token.actions.githubusercontent.com",
    }
    valid, errors = validate_oidc_config(config)
    assert valid is True


def test_validate_oidc_config_bad_arn():
    config = {
        "role_arn": "not-an-arn",
        "thumbprint": "abc123",
        "url": "https://token.actions.githubusercontent.com",
    }
    valid, errors = validate_oidc_config(config)
    assert valid is False


def test_validate_oidc_config_wrong_issuer():
    config = {
        "role_arn": "arn:aws:iam::123456789012:role/role",
        "thumbprint": "abc",
        "url": "https://other-issuer.example.com",
    }
    valid, errors = validate_oidc_config(config)
    assert valid is False


def test_build_environment_protection_rule():
    rule = build_environment_protection_rule("production", ["alice", "bob"], 10)
    assert rule["environment"] == "production"
    assert "alice" in rule["required_reviewers"]
    assert rule["wait_timer_minutes"] == 10


def test_validate_environment_protection_valid():
    rule = build_environment_protection_rule("prod", ["reviewer1"])
    valid, errors = validate_environment_protection(rule)
    assert valid is True


def test_validate_environment_protection_no_reviewers():
    rule = {
        "environment": "prod",
        "required_reviewers": [],
        "wait_timer_minutes": 5,
        "deployment_branch_policy": {"protected_branches": True},
    }
    valid, errors = validate_environment_protection(rule)
    assert valid is False


def test_parse_declarative_pipeline():
    pipeline = {
        "stages": [
            {"name": "Checkout"},
            {"name": "Build"},
            {"name": "Test"},
            {"name": "Deploy"},
        ]
    }
    stages = parse_declarative_pipeline(pipeline)
    assert stages == ["Checkout", "Build", "Test", "Deploy"]


def test_validate_pipeline_stages_valid():
    warnings = validate_pipeline_stages(["Checkout", "Build", "Test", "Deploy"])
    assert warnings == []


def test_validate_pipeline_stages_unknown():
    warnings = validate_pipeline_stages(["Checkout", "Compile", "Deploy"])
    assert any("Compile" in w for w in warnings)


def test_build_jenkins_agent_label_only():
    config = build_jenkins_agent_config("linux-agent")
    assert config["agent"]["label"] == "linux-agent"


def test_build_jenkins_agent_with_docker():
    config = build_jenkins_agent_config("docker-agent", docker_image="python:3.11")
    assert config["agent"]["docker"]["image"] == "python:3.11"


def test_has_post_failure_notification_true():
    pipeline = {"post": {"failure": [{"step": "notify-slack"}]}}
    assert has_post_failure_notification(pipeline) is True


def test_has_post_failure_notification_false():
    pipeline = {"post": {"success": []}}
    assert has_post_failure_notification(pipeline) is False


def test_validate_secret_reference_valid():
    assert validate_secret_reference("${{secrets.AWS_ACCESS_KEY}}") is True


def test_validate_secret_reference_invalid():
    assert validate_secret_reference("secrets.AWS_ACCESS_KEY") is False
    assert validate_secret_reference("${{env.AWS_KEY}}") is False


def test_validate_aws_secret_arn_valid():
    arn = "arn:aws:secretsmanager:eu-west-2:123456789012:secret:prod/db-password"
    assert validate_aws_secret_arn(arn) is True


def test_validate_aws_secret_arn_invalid():
    assert validate_aws_secret_arn("not-an-arn") is False


def test_extract_secret_names_from_steps():
    steps = [
        {"name": "step1", "env": {"DB_PASS": "${{secrets.DB_PASSWORD}}", "KEY": "${{secrets.API_KEY}}"}},
        {"name": "step2", "env": {"FOO": "bar"}},
    ]
    names = extract_secret_names_from_steps(steps)
    assert "DB_PASSWORD" in names
    assert "API_KEY" in names


def test_estimate_pipeline_duration():
    stages = [
        {"name": "Checkout", "estimated_minutes": 1},
        {"name": "Build", "estimated_minutes": 5},
        {"name": "Test", "estimated_minutes": 10},
    ]
    assert estimate_pipeline_duration(stages) == 16


def test_count_parallel_jobs():
    workflow = {
        "jobs": {
            "build": {"runs-on": "ubuntu-latest"},
            "test": {"runs-on": "ubuntu-latest"},
            "deploy": {"needs": "test", "runs-on": "ubuntu-latest"},
        }
    }
    assert count_parallel_jobs(workflow) == 2


def test_estimate_policy_size_large_policy():
    policy = {
        "Version": "2012-10-17",
        "Statement": [
            {"Effect": "Allow", "Action": [f"s3:Action{i}" for i in range(100)], "Resource": "*"}
        ],
    }
    size = estimate_policy_size(policy)
    assert size > 100


def test_build_s3_read_policy_resources():
    arn = "arn:aws:s3:::secure-gov-bucket"
    policy = build_s3_read_policy(arn)
    resources = policy["Statement"][0]["Resource"]
    assert arn in resources
    assert f"{arn}/*" in resources


def test_validate_cluster_config_all_versions():
    for ver in ["1.27", "1.28", "1.29", "1.30"]:
        config = {
            "kubernetes_version": ver,
            "desired_node_count": 3,
            "private_endpoint_enabled": True,
            "secrets_encryption_enabled": True,
        }
        valid, _ = validate_cluster_config(config)
        assert valid is True, f"Version {ver} should be valid"


def test_generate_resource_name_lowercase():
    name = generate_resource_name("RDS", "PROD", "EUW2")
    assert name == name.lower()


def test_build_cluster_role_binding_default_namespace():
    binding = build_cluster_role_binding("view", "ci-bot")
    subjects = binding["subjects"]
    assert subjects[0]["namespace"] == "default"


def test_validate_helm_release_bad_semver():
    release = {"name": "n", "chart": "c", "repository": "r", "version": "latest"}
    valid, errors = validate_helm_release(release)
    assert valid is False


def test_count_parallel_jobs_all_parallel():
    workflow = {
        "jobs": {
            "lint": {"runs-on": "ubuntu-latest"},
            "test": {"runs-on": "ubuntu-latest"},
        }
    }
    assert count_parallel_jobs(workflow) == 2


def test_extract_allowed_actions_multiple_statements():
    policy = {
        "Version": "2012-10-17",
        "Statement": [
            {"Effect": "Allow", "Action": "ec2:DescribeInstances", "Resource": "*"},
            {"Effect": "Allow", "Action": ["ec2:StartInstances", "ec2:StopInstances"], "Resource": "*"},
        ],
    }
    actions = extract_allowed_actions(policy)
    assert "ec2:DescribeInstances" in actions
    assert "ec2:StartInstances" in actions
    assert len(actions) == 3


def test_validate_autoscaling_max_equals_min():
    config = {"min_nodes": 3, "max_nodes": 3, "desired_nodes": 3}
    valid, errors = validate_autoscaling_config(config)
    assert valid is True


def test_sanitise_role_name_special_chars():
    result = sanitise_role_name("role@company.com")
    assert "@" not in result
    assert "." not in result


def test_drift_score_partial():
    expected = {"a": 1, "b": 2, "c": 3}
    actual = {"a": 1, "b": 99, "c": 3}
    assert calculate_drift_score(expected, actual) == 1


def test_validate_resource_name_short_fails():
    assert validate_resource_name("ab") is False


def test_parse_plan_summary_no_match():
    result = parse_plan_summary("No changes.")
    assert result == {"add": 0, "change": 0, "destroy": 0}


def test_validate_s3_backend_all_keys_present():
    config = {
        "bucket": "b",
        "key": "k",
        "region": "eu-west-1",
        "dynamodb_table": "t",
        "encrypt": True,
    }
    valid, errors = validate_s3_backend(config)
    assert valid is True
