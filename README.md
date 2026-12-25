# BoundaryDiff

Trust Boundary Extraction + Drift Detector

## What it does

BoundaryDiff infers trust boundaries from code/config, writes a versioned boundary graph, and diffs two snapshots to detect trust-boundary drift.

BoundaryDiff is alpha software (0.1.0). The CLI, artifact formats, and policy
rules may change before 1.0.

## Current Scope

- Kubernetes manifests (`.yaml`, `.yml`)
  - `Service`, `Deployment`, `Ingress`, `IngressClass`, `Namespace`, `NetworkPolicy`
  - `ServiceAccount`, `Role`, `ClusterRole`, `RoleBinding`, `ClusterRoleBinding`
  - Inferred app-to-app calls from deployment environment variables
  - Workload identity assumptions (`Deployment -> ServiceAccount`) and RBAC grant edges
- Terraform (`.tf`)
  - `aws_security_group`, `aws_security_group_rule`, `aws_lb`
  - IAM resources (`aws_iam_role`, `aws_iam_policy`, `aws_iam_instance_profile`, attachments)
  - Workload identity assumptions for EC2/Lambda/ECS task definitions
  - Detects security-group ingress/egress to other security groups and public CIDRs (`0.0.0.0/0`, `::/0`)
- Output formats
  - `boundaries.json`, `boundaries.dot`, `boundaries.md`, `boundaries.html`
  - `diff.json` and `diff.md` include risk score, severity, and finding breakdowns

## Quickstart

BoundaryDiff requires Python 3.12 or later. It is not published on PyPI, so
install it from a clone. The `--ref` option and the `pr-diff` command need `git`
on `PATH`. Rego policies need an `opa` executable; the test suite pins OPA 1.23.3.

```bash
git clone https://github.com/will-bates11/BoundaryDiff.git
cd BoundaryDiff
pip install .

boundarydiff scan --path /path/to/repo --out /output/dir
# Scan a specific git ref snapshot:
boundarydiff scan --path /path/to/repo --ref origin/main --out /output/main

boundarydiff diff --base /base/dir --head /head/dir --out /diff/dir

# Git-aware PR diff (auto-detects refs in CI when possible):
boundarydiff pr-diff --repo /path/to/repo --out /diff/dir

boundarydiff policy --diff /diff/dir/diff.json --policy /path/to/policy.yaml

# Summarize the highest-risk findings in a diff:
boundarydiff explain --diff /diff/dir/diff.json
```

## Example Policy

```yaml
rules:
  - type: no_new_public_ingress
    description: Block public or unresolved ingress
    unknown_exposure: block
    edge_types: ["calls", "crosses_boundary"]
    public_markers: ["public", "internet", "0.0.0.0/0", "::/0"]
  - type: max_total_risk_score
    threshold: 20
  - type: block_severity_at_or_above
    severity: high
```

## Example Output Files

- `boundaries.json`: machine-readable boundary graph
- `boundaries.dot`: Graphviz/DOT graph
- `boundaries.html`: standalone SVG graph and expandable relationship evidence
- `boundaries.md`: human-readable summary
- `diff.json`: structured diff + risk findings (`low`, `medium`, `high`, `critical`)
- `diff.md`: before-and-after evidence, coverage, and risk summary
- `policy.md`: optional policy decision and supporting evidence

## Threat-Model Use Cases

- Detect new public endpoints
- Identify new trust-boundary crossings
- Monitor identity and access assumptions over time

## Resolved inputs

Use explicit scan options to evaluate existing artifacts without invoking a provider,
renderer, cluster, or deployment:

```bash
boundarydiff scan --terraform-plan /secure/plan.json --out plan-scan --require-complete
boundarydiff scan --rendered-kubernetes rendered.yaml --rendered-by helm --out manifest-scan
```

The Terraform input must be a `terraform show -json` plan of format 1.x with
`planned_values.root_module` and `resource_changes`. It uses post-change values.
The resolved network scope covers AWS security groups, inline rules, standalone
ingress and egress rules, world CIDRs, and load-balancer scheme. Provider security
group IDs can establish relationships within the supplied plan, including child
modules. IAM and other unsupported workload contexts, unknown or sensitive modeled
values, and references outside the supplied plan produce coverage diagnostics.
Sensitive values are omitted from graph evidence. **Keep plan JSON private**, as
Terraform plan files can contain secrets and unrelated resource data.

Pass one rendered YAML file or a directory and label its producer as `helm` or
`kustomize`. Rendering, including any dependencies or template functions, happens
before the scan. The provenance label records the declared origin of the input.
You can combine a plan and rendered manifests in one resolved scan. Use
`--path` independently for source-mode scans. `--require-complete` writes
diagnostics and exits nonzero if analysis has known gaps.

## Scan and diff behavior

Scan only files in a stable local checkout or an explicitly selected Git ref. Scan
ignores Git metadata and Terraform cache directories and rejects symlinked directories, linked or non-regular
manifest files, and invalid manifests. If a supported file cannot be read or parsed,
scan exits nonzero with a diagnostic. Use fresh output directories and stop on
command failure before consuming artifacts. Manifest files are limited to 8 MiB
and Git exports to 128 MiB.

Diffs keep the existing JSON shape. A modified node or relationship appears in both
the removed and added lists. Comparisons include the inferred Ingress route and
backend port, the inferred security group rule port range and protocol, and
available role or policy metadata. Evidence paths are relative and excluded from
drift identity. Regenerate both sides with the same BoundaryDiff version before
using them as a baseline. The added side of a modification contributes to risk.

Kubernetes NetworkPolicy relationships describe declared permissions. Ingress and
egress can select modeled workloads by namespace and pod labels, combine label
expressions, or specify CIDR peers with exclusions. A rule with unrestricted peers
is represented explicitly. Missing pod or namespace labels that matter to a selector
produce a warning. Kubernetes only applies NetworkPolicy through a supporting network
plugin. BoundaryDiff does not simulate combined ingress and egress policy, live routing,
controller configuration, or authentication. Terraform modules, external
account state and dynamic rule expressions still require resolution outside source mode.

Emitted ingress relationships can carry optional `exposure` with a `state` of
`public`, `private` or `unknown` and a `basis` describing the declaration.
For example, a world-CIDR ingress rule is public and an explicit internal scheme
under a recognized AWS ALB Ingress class is private. A hostname or unrecognized
controller leaves Ingress exposure unknown. The `no_new_public_ingress` rule
blocks unknown exposure by default. Set `unknown_exposure: warn` to report it without
blocking or `unknown_exposure: allow` to permit it. `public_markers` only apply to
relationships from older artifacts that lack structured evidence. Re-scan both
sides with the same version when adopting these classifications.

Policy requires all four diff collections and a nonempty set of valid rules.
For changes whose risk depends on existing graph context, provide both
`--base-snapshot` and `--head-snapshot` with the corresponding `boundaries.json`
files. Policy recomputes and checks the change set and score using those snapshots.
Without snapshots it can only verify what the diff contains. Supply snapshots
from a trusted scan step in the same job or from a verified source. Keep the
scanner and policy configuration under the gate owner's control.

Use `--report output/policy.md` to preserve a policy decision alongside the
before and after relationships, source references, and scan coverage. When
multiple relationships share the same endpoints and type, the report shows
them as individual additions and removals unless there is one clear pair.
The JSON diff remains available for integrations. The policy report is written
for pass and block decisions, including blocks caused by incomplete coverage.

Rego policies use OPA with Rego v1 syntax and must define `data.boundarydiff.deny`
as a collection of strings. Run trusted policy files only. The command exits nonzero
if OPA is unavailable, an evaluation fails, or a policy reports a violation.

## Scan coverage

The scan records the source-relative paths it evaluated for modeled resources.
The JSON and Markdown diff reports show coverage for the base and head
independently, even if the change set is empty. Known gaps include unresolved
security-group references, unexpanded or unmodeled Terraform rules, unavailable
Ingress evidence, and incomplete NetworkPolicy selectors. Each diagnostic has a
stable code, source path, resource name, and message.

- **Complete** means there are no known gaps in the modeled input.
- **Incomplete** means at least one modeled resource or relationship could not be evaluated.
- **Empty** means the scan found no modeled input and no known gaps.
- **Unavailable** means the artifact predates coverage reporting or lacks that data.

To block known gaps and unavailable coverage, add this rule to a YAML policy:

```yaml
rules:
  - type: require_complete_coverage
```

The rule checks both sides and permits explicitly empty scans. Use trusted base
and head snapshots when gating changes. A snapshot pair makes it possible to
verify both the change set and coverage, and to evaluate a legacy diff against
newly generated coverage. Coverage is limited to what source-mode analyzers
can identify. It describes analysis of the supplied files.

The [labeled drift corpus](tests/drift_cases/README.md) specifies expected graph
changes, coverage, and policy outcomes. It runs through the CLI in the
installed-wheel validation suite.

## CI Snippet

Pass the event's base and head commit SHAs explicitly. Stop if either SHA is
unavailable, and publish diagnostic artifacts even when the policy rejects the change.

```bash
boundarydiff pr-diff --repo . --base-ref "$BASE_SHA" --head-ref "$HEAD_SHA" \
  --keep-scan-outputs --out diff
boundarydiff policy --diff diff/diff.json --policy examples/policy.yaml \
  --base-snapshot diff/base/boundaries.json --head-snapshot diff/head/boundaries.json \
  --report diff/policy.md
```

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md) for guidelines on how to get started.

## CI/CD Integration

Templates for your CI pipelines are available in `examples/ci/`:
- [GitHub Actions](examples/ci/github-action.yml)
- [GitLab CI](examples/ci/gitlab-ci.yml)

## Security

See [SECURITY.md](SECURITY.md) for how to report a vulnerability and for the
trust assumptions BoundaryDiff makes about its inputs.

## License

BoundaryDiff is released under the [MIT License](LICENSE).
