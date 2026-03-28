# scrumconnect-aws-devops-sc-poc

Proof-of-concept Python project demonstrating AWS DevOps engineering skills
aligned to the Scrumconnect Consulting AWS DevOps Engineer (SC Cleared) role for
UK Government digital programmes.

## Tech Stack (from JD)

- **AWS EKS** — cluster management, RBAC, Helm, network policies, autoscaling
- **Terraform** — modular IaC, S3/DynamoDB remote state, provider version governance
- **CloudFormation** — stack and change-set management
- **GitHub Actions** — workflow authoring, AWS OIDC integration, environment protection rules
- **Jenkins** — declarative pipeline authoring, shared libraries, agent management
- **AWS IAM** — least-privilege policy management, role trust relationships
- **AWS Secrets Manager / KMS** — secrets reference validation, encryption enforcement
- **GDS Service Standard** — resource naming conventions, documentation standards
- **NCSC Cloud Security Principles** — security control simulation

## Project Structure

```
scrumconnect-aws-devops-sc-poc/
├── README.md
├── requirements.txt
├── src/
│   ├── __init__.py
│   ├── iam_manager.py        # IAM policy validation, trust policies, permission simulation
│   ├── terraform_validator.py # S3 backend, provider versions, module linting, plan parsing
│   ├── eks_manager.py        # EKS cluster config, RBAC, Helm, network policies, autoscaling
│   └── cicd_pipeline.py      # GitHub Actions workflow, OIDC, Jenkins pipeline, secrets
└── tests/
    ├── __init__.py
    └── test_poc.py           # 90+ standalone pytest tests
```

## Setup

```bash
pip install -r requirements.txt
```

## Run Tests

```bash
pytest tests/ -v
```

All tests are standalone functions, use no live API calls, and rely only on
local data and mocks.

## Key Modules

| Module | Purpose |
|--------|---------|
| `iam_manager.py` | Validates IAM policy documents, checks least-privilege, builds trust policies |
| `terraform_validator.py` | Validates S3 remote state config, provider pinning, module sources, plan summaries |
| `eks_manager.py` | Validates EKS cluster config, generates RBAC/NetworkPolicy manifests, Helm releases |
| `cicd_pipeline.py` | Validates GitHub Actions workflows, OIDC config, Jenkins stages, secrets references |
