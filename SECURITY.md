# Security Policy

## Supported versions

BoundaryDiff is pre-1.0 and has no maintained release branches. Security fixes
are made on the `main` branch.

## Reporting a vulnerability

Do not open a public issue for a suspected vulnerability. Use the
[Report a vulnerability](https://github.com/will-bates11/BoundaryDiff/security/advisories/new)
form, which only the maintainer can read. If you cannot use it, email
william.bates11@outlook.com. Include:

- the commit or version you tested
- the command line and the smallest input that reproduces the problem
- what you expected and what happened
- the impact you believe it has

Please allow time for a fix before disclosing the problem publicly.

## Trust assumptions

BoundaryDiff is meant to run in CI against content that a change author
controls. These inputs are treated as untrusted:

- scanned Kubernetes manifests and Terraform files, including the contents of a
  selected Git ref
- Terraform plan JSON, the configuration directory given with it, and rendered
  Kubernetes manifests
- `boundaries.json` and `diff.json` artifacts passed to `diff`, `explain`, and
  `policy`

Problems of the following kinds in the handling of those inputs are in scope:

- code execution, or reading or writing files outside the selected input and
  output paths
- a policy decision that passes when the documented rules should block it
- script or markup injection in the generated HTML or Markdown reports
- unbounded resource use from a crafted input

These are operating assumptions rather than vulnerabilities:

- Policy files are trusted. YAML and Rego policies, the scanner version, and the
  base and head snapshots given to `policy` must be controlled by the owner of
  the gate, as described in the README.
- Terraform plan JSON can contain secrets. BoundaryDiff omits sensitive values
  from graph evidence, but the plan file itself must be kept private.
- Coverage is limited to the resource types listed in the README. A boundary
  change in an unmodeled resource is a feature gap; report it as a regular issue.
