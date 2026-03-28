"""
cicd_pipeline.py
Simulates GitHub Actions / Jenkins CI/CD pipeline helpers for AWS deployments:
- GitHub Actions workflow YAML structure validation
- OIDC AWS integration config checker
- Environment protection rule validator
- Jenkins declarative pipeline parser
- Pipeline stage dependency resolution
- Secrets Manager reference validator
"""

from __future__ import annotations
import re
from typing import Any


# ---------------------------------------------------------------------------
# GitHub Actions
# ---------------------------------------------------------------------------

REQUIRED_WORKFLOW_KEYS = {"name", "on", "jobs"}
VALID_RUNNERS = {
    "ubuntu-latest",
    "ubuntu-22.04",
    "ubuntu-20.04",
    "self-hosted",
}


def validate_workflow_structure(workflow: dict) -> tuple[bool, list[str]]:
    """Validate top-level GitHub Actions workflow structure."""
    errors = []
    missing = REQUIRED_WORKFLOW_KEYS - set(workflow.keys())
    for key in sorted(missing):
        errors.append(f"Workflow missing required key: '{key}'")
    jobs = workflow.get("jobs", {})
    if not isinstance(jobs, dict) or len(jobs) == 0:
        errors.append("Workflow must define at least one job")
    return len(errors) == 0, errors


def validate_job_runner(job: dict) -> bool:
    """Return True if the job uses an approved runner."""
    runs_on = job.get("runs-on", "")
    if isinstance(runs_on, list):
        return any(r in VALID_RUNNERS for r in runs_on)
    return runs_on in VALID_RUNNERS


def build_aws_oidc_step(role_arn: str, region: str = "eu-west-2") -> dict:
    """Build a GitHub Actions step for AWS OIDC authentication."""
    return {
        "name": "Configure AWS credentials (OIDC)",
        "uses": "aws-actions/configure-aws-credentials@v4",
        "with": {
            "role-to-assume": role_arn,
            "aws-region": region,
            "role-session-name": "github-actions-session",
        },
    }


def validate_oidc_config(config: dict) -> tuple[bool, list[str]]:
    """Validate OIDC configuration for GitHub Actions → AWS."""
    errors = []
    role_arn = config.get("role_arn", "")
    if not re.match(r"^arn:aws:iam::\d{12}:role/[\w\-/]+$", role_arn):
        errors.append(f"Invalid role ARN format: '{role_arn}'")
    if not config.get("thumbprint"):
        errors.append("OIDC provider thumbprint is required")
    issuer = config.get("url", "")
    if "token.actions.githubusercontent.com" not in issuer:
        errors.append("OIDC issuer URL should reference token.actions.githubusercontent.com")
    return len(errors) == 0, errors


def build_environment_protection_rule(env_name: str, reviewers: list[str], wait_timer: int = 5) -> dict:
    """Build an environment protection rule config."""
    return {
        "environment": env_name,
        "required_reviewers": reviewers,
        "wait_timer_minutes": wait_timer,
        "deployment_branch_policy": {"protected_branches": True},
    }


def validate_environment_protection(rule: dict) -> tuple[bool, list[str]]:
    """Validate an environment protection rule."""
    errors = []
    if not rule.get("required_reviewers"):
        errors.append("At least one reviewer required for environment protection")
    if rule.get("wait_timer_minutes", 0) < 0:
        errors.append("wait_timer_minutes cannot be negative")
    policy = rule.get("deployment_branch_policy", {})
    if not policy.get("protected_branches"):
        errors.append("Deployment must be restricted to protected branches")
    return len(errors) == 0, errors


# ---------------------------------------------------------------------------
# Jenkins
# ---------------------------------------------------------------------------

VALID_JENKINS_STAGES = {"Checkout", "Build", "Test", "Security Scan", "Deploy", "Notify"}


def parse_declarative_pipeline(pipeline: dict) -> list[str]:
    """Return ordered list of stage names from a declarative pipeline dict."""
    stages = pipeline.get("stages", [])
    return [s.get("name", "unnamed") for s in stages]


def validate_pipeline_stages(stage_names: list[str]) -> list[str]:
    """Return warnings for stages not in the approved set."""
    warnings = []
    for name in stage_names:
        if name not in VALID_JENKINS_STAGES:
            warnings.append(f"Stage '{name}' is not in the approved stage catalogue")
    return warnings


def build_jenkins_agent_config(label: str, docker_image: str | None = None) -> dict:
    """Build a Jenkins agent configuration block."""
    if docker_image:
        return {"agent": {"docker": {"image": docker_image, "label": label}}}
    return {"agent": {"label": label}}


def has_post_failure_notification(pipeline: dict) -> bool:
    """Return True if pipeline defines a post-failure notification step."""
    post = pipeline.get("post", {})
    return "failure" in post


# ---------------------------------------------------------------------------
# Secrets Manager references
# ---------------------------------------------------------------------------

SM_REF_PATTERN = re.compile(r"^\$\{\{secrets\.[A-Z_][A-Z0-9_]*\}\}$")
AWS_SM_ARN_PATTERN = re.compile(r"^arn:aws:secretsmanager:[a-z0-9\-]+:\d{12}:secret:[\w/\-]+$")


def validate_secret_reference(ref: str) -> bool:
    """Return True if a GitHub Actions secret reference is correctly formatted."""
    return bool(SM_REF_PATTERN.match(ref))


def validate_aws_secret_arn(arn: str) -> bool:
    """Return True if an AWS Secrets Manager ARN is valid."""
    return bool(AWS_SM_ARN_PATTERN.match(arn))


def extract_secret_names_from_steps(steps: list[dict]) -> list[str]:
    """Return list of secret names referenced in step env blocks."""
    secrets = []
    for step in steps:
        env = step.get("env", {})
        for key, value in env.items():
            if isinstance(value, str) and value.startswith("${{secrets."):
                name = value.replace("${{secrets.", "").rstrip("}}")
                secrets.append(name)
    return sorted(set(secrets))


# ---------------------------------------------------------------------------
# Pipeline metrics
# ---------------------------------------------------------------------------

def estimate_pipeline_duration(stages: list[dict]) -> int:
    """Sum estimated_minutes from each stage dict."""
    return sum(s.get("estimated_minutes", 0) for s in stages)


def count_parallel_jobs(workflow: dict) -> int:
    """Count jobs that have no 'needs' dependency (i.e. run in parallel at root)."""
    jobs = workflow.get("jobs", {})
    return sum(1 for j in jobs.values() if not j.get("needs"))
