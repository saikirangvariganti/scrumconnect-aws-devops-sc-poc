"""
terraform_validator.py
Simulates Terraform IaC validation utilities:
- HCL-like structure parsing (dict-based representation)
- S3/DynamoDB remote state config validation
- Module reference linting
- Provider version constraint checking
- Resource naming convention enforcement (GDS standards)
"""

from __future__ import annotations
import re
from typing import Any


# ---------------------------------------------------------------------------
# Remote state helpers
# ---------------------------------------------------------------------------

REQUIRED_BACKEND_KEYS = {"bucket", "key", "region", "dynamodb_table", "encrypt"}


def validate_s3_backend(config: dict) -> tuple[bool, list[str]]:
    """Validate Terraform S3 backend configuration block."""
    errors: list[str] = []
    missing = REQUIRED_BACKEND_KEYS - set(config.keys())
    for key in sorted(missing):
        errors.append(f"Missing required backend key: {key}")
    if config.get("encrypt") is not True:
        errors.append("Backend encryption must be enabled (encrypt = true)")
    region = config.get("region", "")
    if not re.match(r"^[a-z]{2}-[a-z]+-\d$", region):
        errors.append(f"Invalid AWS region format: '{region}'")
    return len(errors) == 0, errors


def validate_dynamodb_lock_table(config: dict) -> tuple[bool, list[str]]:
    """Validate the DynamoDB lock table config (key schema)."""
    errors: list[str] = []
    if config.get("hash_key") != "LockID":
        errors.append("DynamoDB lock table hash_key must be 'LockID'")
    if config.get("billing_mode") not in ("PAY_PER_REQUEST", "PROVISIONED"):
        errors.append("billing_mode must be PAY_PER_REQUEST or PROVISIONED")
    return len(errors) == 0, errors


# ---------------------------------------------------------------------------
# Provider version governance
# ---------------------------------------------------------------------------

PINNED_PROVIDERS = {
    "aws": "~> 5.0",
    "kubernetes": "~> 2.20",
    "helm": "~> 2.10",
    "random": "~> 3.5",
}


def check_provider_versions(required_providers: dict) -> list[str]:
    """Return list of warnings for providers that deviate from pinned versions."""
    warnings = []
    for provider, config in required_providers.items():
        version = config.get("version", "")
        pinned = PINNED_PROVIDERS.get(provider)
        if pinned and version != pinned:
            warnings.append(
                f"Provider '{provider}': expected '{pinned}', got '{version}'"
            )
        if not version:
            warnings.append(f"Provider '{provider}' has no version constraint")
    return warnings


# ---------------------------------------------------------------------------
# Resource naming
# ---------------------------------------------------------------------------

GDS_NAME_PATTERN = re.compile(r"^[a-z][a-z0-9\-]{1,62}[a-z0-9]$")


def validate_resource_name(name: str) -> bool:
    """Enforce GDS kebab-case naming convention."""
    return bool(GDS_NAME_PATTERN.match(name))


def generate_resource_name(service: str, env: str, region_short: str, suffix: str = "") -> str:
    """Generate a GDS-compliant resource name."""
    parts = [service.lower(), env.lower(), region_short.lower()]
    if suffix:
        parts.append(suffix.lower())
    return "-".join(parts)


# ---------------------------------------------------------------------------
# Module linting
# ---------------------------------------------------------------------------

def lint_module_sources(modules: list[dict]) -> list[str]:
    """Warn if modules reference non-registry or unversioned sources."""
    issues = []
    for mod in modules:
        source = mod.get("source", "")
        version = mod.get("version", "")
        if source.startswith("./") or source.startswith("../"):
            pass  # local modules are fine
        elif "registry.terraform.io" in source or "/" in source:
            if not version:
                issues.append(f"Module '{source}' has no version pin")
        else:
            issues.append(f"Module source '{source}' is not a recognised registry path")
    return issues


# ---------------------------------------------------------------------------
# Variable validation
# ---------------------------------------------------------------------------

def validate_variable_definitions(variables: dict) -> list[str]:
    """Check that all variables have a description and type."""
    issues = []
    for var_name, var_cfg in variables.items():
        if not var_cfg.get("description"):
            issues.append(f"Variable '{var_name}' missing description")
        if not var_cfg.get("type"):
            issues.append(f"Variable '{var_name}' missing type annotation")
    return issues


# ---------------------------------------------------------------------------
# Plan summary parser (simulated)
# ---------------------------------------------------------------------------

def parse_plan_summary(summary_text: str) -> dict:
    """
    Parse a simulated `terraform plan` summary line.
    e.g. 'Plan: 3 to add, 1 to change, 0 to destroy.'
    """
    result = {"add": 0, "change": 0, "destroy": 0}
    match = re.search(
        r"Plan:\s*(\d+)\s*to add,\s*(\d+)\s*to change,\s*(\d+)\s*to destroy",
        summary_text,
    )
    if match:
        result["add"] = int(match.group(1))
        result["change"] = int(match.group(2))
        result["destroy"] = int(match.group(3))
    return result


def is_plan_destructive(summary: dict) -> bool:
    """Return True if plan destroys any resources."""
    return summary.get("destroy", 0) > 0


def calculate_drift_score(expected: dict, actual: dict) -> int:
    """Count the number of keys where actual differs from expected config."""
    score = 0
    for key in expected:
        if expected[key] != actual.get(key):
            score += 1
    return score
