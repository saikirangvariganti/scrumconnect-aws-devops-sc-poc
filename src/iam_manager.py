"""
iam_manager.py
Simulates AWS IAM least-privilege policy management for UK Government workloads.
Covers policy document validation, role trust relationships, and permission boundary logic.
"""

from __future__ import annotations
import json
import re
from typing import Any


# ---------------------------------------------------------------------------
# Constants
# ---------------------------------------------------------------------------
VALID_EFFECTS = {"Allow", "Deny"}
VALID_PRINCIPALS = {"Service", "AWS", "Federated"}
WILDCARD_ACTIONS = {"*", "iam:*", "s3:*", "ec2:*"}
MAX_POLICY_SIZE_BYTES = 6_144  # AWS managed-policy character limit


# ---------------------------------------------------------------------------
# Policy document helpers
# ---------------------------------------------------------------------------

def validate_policy_document(policy: dict) -> tuple[bool, list[str]]:
    """Return (is_valid, list_of_errors) for an IAM policy document."""
    errors: list[str] = []
    if "Version" not in policy:
        errors.append("Missing Version field")
    elif policy["Version"] not in ("2012-10-17", "2008-10-17"):
        errors.append(f"Unsupported policy version: {policy['Version']}")

    statements = policy.get("Statement", [])
    if not isinstance(statements, list) or len(statements) == 0:
        errors.append("Statement must be a non-empty list")
        return False, errors

    for idx, stmt in enumerate(statements):
        effect = stmt.get("Effect")
        if effect not in VALID_EFFECTS:
            errors.append(f"Statement[{idx}]: invalid Effect '{effect}'")
        if "Action" not in stmt and "NotAction" not in stmt:
            errors.append(f"Statement[{idx}]: missing Action or NotAction")
        if "Resource" not in stmt and "NotResource" not in stmt:
            errors.append(f"Statement[{idx}]: missing Resource or NotResource")

    return len(errors) == 0, errors


def is_least_privilege(policy: dict) -> bool:
    """Return True if policy contains no overly broad wildcard actions."""
    for stmt in policy.get("Statement", []):
        actions = stmt.get("Action", [])
        if isinstance(actions, str):
            actions = [actions]
        for action in actions:
            if action in WILDCARD_ACTIONS:
                return False
    return True


def build_role_trust_policy(service: str, account_id: str | None = None) -> dict:
    """Build a trust policy document for an AWS service or cross-account principal."""
    principal: dict[str, Any]
    if account_id:
        principal = {"AWS": f"arn:aws:iam::{account_id}:root"}
    else:
        principal = {"Service": service}
    return {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Principal": principal,
                "Action": "sts:AssumeRole",
            }
        ],
    }


def estimate_policy_size(policy: dict) -> int:
    """Return the JSON byte size of the policy document."""
    return len(json.dumps(policy, separators=(",", ":")))


def exceeds_policy_size_limit(policy: dict) -> bool:
    """Return True if the policy exceeds the AWS size limit."""
    return estimate_policy_size(policy) > MAX_POLICY_SIZE_BYTES


def extract_allowed_actions(policy: dict) -> list[str]:
    """Return a sorted list of all explicitly allowed actions."""
    allowed = []
    for stmt in policy.get("Statement", []):
        if stmt.get("Effect") == "Allow":
            actions = stmt.get("Action", [])
            if isinstance(actions, str):
                actions = [actions]
            allowed.extend(actions)
    return sorted(set(allowed))


def has_mfa_condition(stmt: dict) -> bool:
    """Return True if statement enforces MFA via condition."""
    conditions = stmt.get("Condition", {})
    return "Bool" in conditions and "aws:MultiFactorAuthPresent" in conditions.get("Bool", {})


def build_eks_node_role_policy() -> dict:
    """Return a minimal policy for EKS worker nodes."""
    return {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Action": [
                    "ec2:DescribeInstances",
                    "ec2:DescribeRegions",
                    "ecr:GetDownloadUrlForLayer",
                    "ecr:BatchGetImage",
                    "ecr:GetAuthorizationToken",
                ],
                "Resource": "*",
            }
        ],
    }


def build_s3_read_policy(bucket_arn: str) -> dict:
    """Return a policy allowing read-only access to a specific S3 bucket."""
    return {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Action": ["s3:GetObject", "s3:ListBucket"],
                "Resource": [bucket_arn, f"{bucket_arn}/*"],
            }
        ],
    }


def sanitise_role_name(name: str) -> str:
    """Return a role name safe for AWS (alphanumeric, hyphens, underscores only)."""
    return re.sub(r"[^A-Za-z0-9_\-]", "-", name)[:64]


def simulate_permission_check(policy: dict, action: str, resource: str) -> bool:
    """
    Naive simulation: return True if any Allow statement covers the action/resource.
    Does not evaluate conditions or Deny statements (for unit-test purposes only).
    """
    for stmt in policy.get("Statement", []):
        if stmt.get("Effect") != "Allow":
            continue
        actions = stmt.get("Action", [])
        if isinstance(actions, str):
            actions = [actions]
        resources = stmt.get("Resource", [])
        if isinstance(resources, str):
            resources = [resources]
        action_match = action in actions or "*" in actions
        resource_match = resource in resources or "*" in resources
        if action_match and resource_match:
            return True
    return False
