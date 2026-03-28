"""
eks_manager.py
Simulates AWS EKS cluster management utilities:
- Cluster config validation
- RBAC role/binding helpers
- Helm release manifest builder
- Network policy generator
- Autoscaling config checker
- Node group lifecycle helpers
"""

from __future__ import annotations
import re
from typing import Any


# ---------------------------------------------------------------------------
# Cluster validation
# ---------------------------------------------------------------------------

SUPPORTED_K8S_VERSIONS = {"1.27", "1.28", "1.29", "1.30"}
MIN_NODES = 2  # HA minimum for government workloads


def validate_cluster_config(config: dict) -> tuple[bool, list[str]]:
    """Validate an EKS cluster configuration dict."""
    errors: list[str] = []
    version = config.get("kubernetes_version", "")
    if version not in SUPPORTED_K8S_VERSIONS:
        errors.append(f"Unsupported Kubernetes version: '{version}'")

    node_count = config.get("desired_node_count", 0)
    if node_count < MIN_NODES:
        errors.append(f"desired_node_count ({node_count}) must be >= {MIN_NODES} for HA")

    if not config.get("private_endpoint_enabled", False):
        errors.append("Private endpoint must be enabled for government workloads")

    if not config.get("secrets_encryption_enabled", False):
        errors.append("Secrets encryption (KMS) must be enabled")

    return len(errors) == 0, errors


# ---------------------------------------------------------------------------
# RBAC helpers
# ---------------------------------------------------------------------------

VALID_VERBS = {"get", "list", "watch", "create", "update", "patch", "delete"}


def build_rbac_role(name: str, namespace: str, rules: list[dict]) -> dict:
    """Build a Kubernetes RBAC Role manifest."""
    return {
        "apiVersion": "rbac.authorization.k8s.io/v1",
        "kind": "Role",
        "metadata": {"name": name, "namespace": namespace},
        "rules": rules,
    }


def build_cluster_role_binding(role_name: str, subject_name: str, subject_kind: str = "ServiceAccount", namespace: str = "default") -> dict:
    """Build a ClusterRoleBinding manifest."""
    return {
        "apiVersion": "rbac.authorization.k8s.io/v1",
        "kind": "ClusterRoleBinding",
        "metadata": {"name": f"{role_name}-binding"},
        "roleRef": {
            "apiGroup": "rbac.authorization.k8s.io",
            "kind": "ClusterRole",
            "name": role_name,
        },
        "subjects": [
            {"kind": subject_kind, "name": subject_name, "namespace": namespace}
        ],
    }


def validate_rbac_verbs(verbs: list[str]) -> list[str]:
    """Return list of invalid verbs."""
    return [v for v in verbs if v not in VALID_VERBS]


# ---------------------------------------------------------------------------
# Helm release builder
# ---------------------------------------------------------------------------

def build_helm_release(name: str, chart: str, repo: str, version: str, values: dict | None = None) -> dict:
    """Return a Helm release specification dict."""
    release: dict[str, Any] = {
        "name": name,
        "chart": chart,
        "repository": repo,
        "version": version,
        "values": values or {},
    }
    return release


def validate_helm_release(release: dict) -> tuple[bool, list[str]]:
    """Validate a Helm release spec."""
    errors = []
    for field in ("name", "chart", "repository", "version"):
        if not release.get(field):
            errors.append(f"Helm release missing required field: '{field}'")
    if not re.match(r"^\d+\.\d+\.\d+", release.get("version", "")):
        errors.append("Helm chart version must follow semver (X.Y.Z)")
    return len(errors) == 0, errors


# ---------------------------------------------------------------------------
# Network policy generator
# ---------------------------------------------------------------------------

def build_default_deny_policy(namespace: str) -> dict:
    """Build a default-deny-all NetworkPolicy for a namespace."""
    return {
        "apiVersion": "networking.k8s.io/v1",
        "kind": "NetworkPolicy",
        "metadata": {"name": "default-deny-all", "namespace": namespace},
        "spec": {"podSelector": {}, "policyTypes": ["Ingress", "Egress"]},
    }


def build_allow_namespace_policy(namespace: str, from_namespace: str) -> dict:
    """Build a NetworkPolicy allowing ingress from a specific namespace."""
    return {
        "apiVersion": "networking.k8s.io/v1",
        "kind": "NetworkPolicy",
        "metadata": {"name": f"allow-from-{from_namespace}", "namespace": namespace},
        "spec": {
            "podSelector": {},
            "ingress": [
                {
                    "from": [
                        {
                            "namespaceSelector": {
                                "matchLabels": {"kubernetes.io/metadata.name": from_namespace}
                            }
                        }
                    ]
                }
            ],
            "policyTypes": ["Ingress"],
        },
    }


# ---------------------------------------------------------------------------
# Autoscaling
# ---------------------------------------------------------------------------

def validate_autoscaling_config(config: dict) -> tuple[bool, list[str]]:
    """Validate cluster autoscaler configuration."""
    errors = []
    min_nodes = config.get("min_nodes", 0)
    max_nodes = config.get("max_nodes", 0)
    desired = config.get("desired_nodes", 0)

    if min_nodes < 1:
        errors.append("min_nodes must be >= 1")
    if max_nodes < min_nodes:
        errors.append("max_nodes must be >= min_nodes")
    if not (min_nodes <= desired <= max_nodes):
        errors.append(f"desired_nodes ({desired}) must be between min ({min_nodes}) and max ({max_nodes})")

    return len(errors) == 0, errors


def calculate_autoscaling_headroom(current: int, max_nodes: int, headroom_pct: float = 0.2) -> int:
    """Return how many additional nodes can be provisioned before hitting max."""
    headroom = int(max_nodes * headroom_pct)
    available = max_nodes - current
    return min(headroom, available)


# ---------------------------------------------------------------------------
# Node group helpers
# ---------------------------------------------------------------------------

VALID_INSTANCE_FAMILIES = {"m5", "m6i", "c5", "c6i", "r5", "r6i"}


def validate_instance_type(instance_type: str) -> bool:
    """Return True if instance type belongs to an approved family."""
    parts = instance_type.split(".")
    if len(parts) != 2:
        return False
    return parts[0] in VALID_INSTANCE_FAMILIES


def build_node_group_config(name: str, instance_type: str, min_size: int, max_size: int, labels: dict | None = None) -> dict:
    """Build a node group configuration dict."""
    return {
        "name": name,
        "instance_type": instance_type,
        "min_size": min_size,
        "max_size": max_size,
        "labels": labels or {},
        "taints": [],
    }
