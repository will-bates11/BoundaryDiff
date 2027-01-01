# BoundaryDiff

Trust Boundary Extraction + Drift Detector

## What it does

BoundaryDiff infers trust boundaries from code/config, writes a versioned boundary graph, and diffs two snapshots to detect trust-boundary drift.

BoundaryDiff is alpha software (0.52.0). The CLI, artifact formats, and policy
rules may change before 1.0.

## Current Scope

- Kubernetes manifests (`.yaml`, `.yml`, `.json`)
  - `Service`, `Endpoints`, `EndpointSlice`, `Ingress`, `IngressClass`,
    `Namespace`, `NetworkPolicy`
  - `AdminNetworkPolicy`, `BaselineAdminNetworkPolicy`, and
    `ClusterNetworkPolicy` of `policy.networking.k8s.io` (see
    [Cluster-wide network policies](#cluster-wide-network-policies))
  - Gateway API: `Gateway`, `GatewayClass`, `ListenerSet`, `HTTPRoute`,
    `GRPCRoute`, `TLSRoute`, `TCPRoute`, `UDPRoute`, `ReferenceGrant`, and
    the resources that configure the load balancer or Service of a Gateway:
    the `LoadBalancerConfiguration` of the AWS Load Balancer Controller, the
    `EnvoyProxy` of Envoy Gateway, the `CiliumGatewayClassConfig` of Cilium,
    the `NginxProxy` of NGINX Gateway Fabric, and the `ConfigMap` of an
    Istio Gateway
  - `ServiceAccount`, `Role`, `ClusterRole`, `RoleBinding`, `ClusterRoleBinding`
  - A `Secret` that holds a service account token, without its data, and the
    `aws-auth` `ConfigMap` of EKS
  - Workloads: `Deployment`, `StatefulSet`, `DaemonSet`, `ReplicaSet`,
    `ReplicationController`, `Job`, `CronJob`, and `Pod`
  - Inferred app-to-app calls from workload environment variable values that
    name a Service, including `<service>.<namespace>` cluster DNS names
  - Workload identity assumptions (workload to ServiceAccount) and RBAC grant edges
  - The cloud identity that an annotation gives a ServiceAccount on EKS, GKE,
    and AKS, related to the Terraform IAM role of that name when the trust
    policy of the role lets the ServiceAccount in
  - Service exposure through `type: LoadBalancer`, `type: NodePort`, and `externalIPs`
  - What a Service sends its traffic to: the workloads that its selector takes,
    the addresses of an `Endpoints` or an `EndpointSlice`, and an `externalName`
  - Workloads that run a known datastore image, and the Services that select
    them, typed as datastores
  - The `boundarydiff/datastore` annotation, which declares a workload or a
    Service a datastore or not one
- Terraform and OpenTofu (`.tf`, `.tofu`, and the JSON syntax in `.tf.json` and
  `.tofu.json`)
  - `aws_security_group`, `aws_security_group_rule`,
    `aws_vpc_security_group_ingress_rule`,
    `aws_vpc_security_group_egress_rule`, `aws_lb`, `aws_alb`
  - Which security groups an instance, a load balancer, or a function is in
  - Of `aws_default_security_group`, `aws_eks_cluster`, and
    `aws_lambda_function_url`, what is open to the internet
  - `aws_iam_role`, `aws_iam_policy`, `aws_iam_role_policy`,
    `aws_iam_role_policy_attachment`, `aws_iam_instance_profile`
  - The `managed_policy_arns`, `inline_policy`, and `permissions_boundary`
    arguments of `aws_iam_role`
  - `aws_instance`, `aws_lambda_function`, `aws_ecs_task_definition`
  - Workload identity assumptions for EC2/Lambda/ECS task definitions
  - `aws_eks_pod_identity_association`, which gives a ServiceAccount a role,
    and the roles that an `aws_eks_addon` gives its service accounts
  - `google_service_account_iam_member`, `google_service_account_iam_binding`,
    `google_service_account_iam_policy`, and, in a plan,
    `azurerm_federated_identity_credential`, compared with the annotated
    ServiceAccounts of the scan and nothing else
  - `google_project_iam_member`, `google_project_iam_binding`, and
    `google_project_iam_policy`, for the ServiceAccounts that they name
  - `aws_db_instance`, `aws_rds_cluster`, `aws_rds_cluster_instance`,
    `aws_redshift_cluster`, `aws_elasticache_cluster`,
    `aws_elasticache_replication_group`, `aws_docdb_cluster`,
    `aws_docdb_cluster_instance`, `aws_neptune_cluster`,
    `aws_neptune_cluster_instance`, `aws_memorydb_cluster`,
    `aws_opensearch_domain`, `aws_elasticsearch_domain`,
    `aws_elasticache_serverless_cache`, `aws_docdbelastic_cluster`,
    `aws_dax_cluster`, `aws_redshiftserverless_workgroup`,
    `aws_timestreaminfluxdb_db_instance`,
    `aws_timestreaminfluxdb_db_cluster`, `aws_msk_cluster`,
    `aws_msk_serverless_cluster`, `aws_mq_broker`, `aws_rds_shard_group`,
    `aws_lightsail_database`, `aws_neptunegraph_graph`, typed as datastores,
    with the security groups they are in and whether they are reached from
    the internet
  - `aws_efs_mount_target`, `aws_s3files_mount_target`,
    `aws_fsx_lustre_file_system`, `aws_fsx_ontap_file_system`,
    `aws_fsx_openzfs_file_system`, `aws_fsx_windows_file_system`,
    `aws_fsx_file_cache`, `aws_finspace_kx_cluster`, typed as datastores,
    with the security groups they are in
  - `aws_db_proxy`, `aws_db_proxy_endpoint`, `aws_redshift_endpoint_access`,
    `aws_redshiftserverless_endpoint_access`,
    `aws_neptunegraph_private_graph_endpoint`,
    `aws_opensearch_vpc_endpoint`, `aws_elasticsearch_vpc_endpoint`,
    `aws_opensearchserverless_vpc_endpoint`, `aws_msk_vpc_connection`, typed
    as datastores, because what reaches one of them reaches the datastore
    behind it
  - `aws_db_proxy_target`, which says what database is behind a proxy
  - `aws_opensearch_domain_policy` and `aws_elasticsearch_domain_policy`, and
    the `access_policies` argument of a domain: who the access policy of a
    domain outside a VPC lets in
  - `aws_opensearchserverless_collection`, typed as a datastore, with
    `aws_opensearchserverless_security_policy` and
    `aws_opensearchserverless_access_policy`: whether a network policy puts
    it on the internet
  - `aws_s3_bucket` and `aws_dynamodb_table`, typed as datastores, with the
    IAM policies whose statements allow reading or writing them (see
    [Buckets and tables](#buckets-and-tables))
  - `aws_s3_directory_bucket`, `aws_dsql_cluster`, `aws_keyspaces_table`,
    `aws_timestreamwrite_table`,
    `aws_s3tables_table_bucket`, and `aws_s3vectors_vector_bucket`, typed as
    datastores and related to IAM policies in the same way
  - `aws_s3_bucket_policy`, `aws_s3_bucket_acl`,
    `aws_s3_bucket_public_access_block`,
    `aws_s3_account_public_access_block`, and
    `aws_dynamodb_resource_policy`, `aws_dsql_cluster_policy`,
    `aws_s3tables_table_bucket_policy`, `aws_s3tables_table_policy`, and
    `aws_s3vectors_vector_bucket_policy`: whether a bucket is public, and which
    accounts, roles, and other principals its own policy lets in (see
    [Bucket policies and ACLs](#bucket-policies-and-acls))
  - IAM policy documents written as JSON, `jsonencode`, a JSON file, or an
    `aws_iam_policy_document` data source, classified for broad grants and
    recorded statement by statement
  - Detects security-group ingress/egress to other security groups and public CIDRs (`0.0.0.0/0`, `::/0`)
- Output formats
  - `boundaries.json`, `boundaries.dot`, `boundaries.md`, `boundaries.html`
  - `diff.json` and `diff.md` include risk score, severity, and finding breakdowns

## Quickstart

BoundaryDiff requires Python 3.12 or later. It is not published on PyPI, so
install a release from its tag, or a clone with `pip install .`. The `--ref`
option and the `pr-diff` command need `git` on `PATH`. Rego policies
need an `opa` executable; the test suite pins OPA 1.23.3. The
[Docker image](#docker) has both.

```bash
pip install "git+https://github.com/will-bates11/BoundaryDiff@v0.52.0"

boundarydiff scan --path /path/to/repo --out /output/dir
# Scan a specific git ref snapshot:
boundarydiff scan --path /path/to/repo --ref origin/main --out /output/main

boundarydiff diff --base /base/dir --head /head/dir --out /diff/dir

# Git-aware PR diff. Without --base-ref and --head-ref it takes them from the
# environment of GitHub Actions or GitLab CI, else the main branch and HEAD:
boundarydiff pr-diff --repo /path/to/repo --out /diff/dir

boundarydiff policy --diff /diff/dir/diff.json --policy /path/to/policy.yaml

# Summarize the ten highest-risk findings in a diff. With the two graphs the
# diff was computed from, the scores are those of diff.md:
boundarydiff explain --diff /diff/dir/diff.json \
  --base-snapshot /base/dir/boundaries.json --head-snapshot /head/dir/boundaries.json

boundarydiff --version
```

## Docker

The `Dockerfile` of this repository builds an image with the CLI, `git`, and
OPA 1.23.3, so every command works in it, `--ref`, `pr-diff`, and Rego policies
included. The image is not published to a registry. Build it from a clone:

```bash
docker build -t boundarydiff .
```

The image holds the installed package and nothing else of the source tree, and
`.dockerignore` keeps the Git history, local environments, and caches out of the
build. The container runs as an unprivileged user (UID 10001), not as root.

Mount the checkout read-only and a directory for the output, and run as the
owner of the checkout:

```bash
mkdir -p out
docker run --rm --user "$(id -u):$(id -g)" \
  -v "$PWD:/repo:ro" -v "$PWD/out:/out" \
  boundarydiff pr-diff --repo /repo --base-ref origin/main --out /out/diff

docker run --rm --user "$(id -u):$(id -g)" \
  -v "$PWD:/repo:ro" -v "$PWD/out:/out" \
  boundarydiff scan --path /repo --ref origin/main --out /out/main

docker run --rm --user "$(id -u):$(id -g)" \
  -v "$PWD:/repo:ro" -v "$PWD/out:/out" \
  boundarydiff policy --diff /out/diff/diff.json --policy /repo/policy.rego
```

`--user` does two things. The output is written as you, into a directory that
you own. And Git reads a repository only for its owner: `--ref` and `pr-diff`
run `git` in the container, and Git refuses a checkout that another user owns.
BoundaryDiff then stops with

```
Git refuses the repository at '/repo' because it is owned by another user.
```

On a Linux host, `--user` as above makes the owner match. Where the mount does
not carry the owner of the checkout into the container, as with Docker Desktop
on Windows, where every mounted file belongs to root, Git still refuses. Then
name the mounted path in Git's `safe.directory` setting for that one run:

```bash
docker run --rm \
  -e GIT_CONFIG_COUNT=1 -e GIT_CONFIG_KEY_0=safe.directory -e GIT_CONFIG_VALUE_0=/repo \
  -v "$PWD:/repo:ro" -v "$PWD/out:/out" \
  boundarydiff pr-diff --repo /repo --base-ref origin/main --out /out/diff
```

This sets the check aside for `/repo` alone, so name only a checkout whose
`.git` directory you trust: Git then reads the configuration in it. The image
trusts no path on its own. Do not set `safe.directory` to `*`.

`scan --path` without `--ref`, `diff`, `explain`, and `policy` do not run `git`
and need none of this.

## Example Policy

```yaml
rules:
  - type: no_new_public_ingress
    description: Block public or unresolved ingress
    unknown_exposure: block
    restricted_access: block
    edge_types: ["calls", "crosses_boundary"]
  - type: max_total_risk_score
    threshold: 20
  - type: block_severity_at_or_above
    severity: high
```

### Policy rules

A YAML policy is a mapping with a `rules` key, holding a nonempty list, and an
optional `exceptions` key (see [Exceptions](#exceptions)). Every rule has a
`type` and may have a `description`. Unknown keys, unknown rule types, and
unknown settings are rejected, and the file is limited to 1 MiB.

| Rule type | Settings | Blocks when |
| --- | --- | --- |
| `no_new_public_ingress` | `edge_types` (default `calls`, `crosses_boundary`), `unknown_exposure` (`block`, `warn`, or `allow`; default `block`), `restricted_access` (`block`, `warn`, or `allow`; default `block`), `public_markers` (default none; see [Name matching](#name-matching)) | An added relationship of a listed type has public exposure, or unknown exposure under `block`. `restricted_access` decides for a public relationship whose `admits` is `addresses` or `principals`. |
| `require_complete_coverage` | none | Either side has a coverage gap or no coverage data. |
| `require_same_version` | none | The two scans do not record the same BoundaryDiff version, or either records none. See [Artifact versions](#artifact-versions). |
| `no_new_excluded_inputs` | none | The head lists a file under an excluded path that the base does not, or either scan does not record such files. See [Files that appear under an excluded path](#files-that-appear-under-an-excluded-path). |
| `no_new_coverage_gaps` | `changed` (`block` or `allow`; default `allow`) | The head has a coverage gap that the base does not, or either side has no coverage data. Under `block`, also when something changed behind a gap of both sides. See [Changes behind a gap](#changes-behind-a-gap). |
| `require_network_isolation` | `directions` (`ingress`, `egress`; default both), `namespaces` (default every namespace) | A Kubernetes workload that the change adds is not isolated by a NetworkPolicy in a listed direction, or an existing workload loses isolation in one. |
| `max_total_risk_score` | `threshold` (required, non-negative integer), `severity` (label for the violation, default `high`) | The sum of all finding scores is greater than `threshold`. |
| `block_severity_at_or_above` | `severity` (`low`, `medium`, `high`, or `critical`; default `high`) | Any finding is at or above `severity`. |
| `max_findings_at_or_above` | `count` (required, non-negative integer), `severity` (default `high`) | More than `count` findings are at or above `severity`. |

### Exceptions

A rule applies to everything a change adds. To accept one reviewed
relationship or node and keep the rules for everything else, name it in an
`exceptions` list beside `rules`:

```yaml
rules:
  - type: no_new_public_ingress
  - type: block_severity_at_or_above
    severity: high
exceptions:
  - from_node: endpoint:www.example.com
    to_node: workload:web:site
    type: calls
    reason: Public website, reviewed in SEC-123
    expires: 2027-06-30
  - node: endpoint:www.example.com
    reason: Hostname of the public website
  - excluded_input: chart/templates/web.yaml
    reason: Reviewed in the chart migration, CI scans the rendered output
    expires: 2027-03-31
  - gap: terraform.resource_type_unmodeled
    file: infra/queue.tf
    resource: aws_sqs_queue_policy.jobs
    reason: Lets in the account of the build system, reviewed in SEC-124
```

An entry names a relationship by `from_node`, `to_node`, and `type`, a node by
`node`, a file under an excluded path by `excluded_input`, or a coverage gap by
`gap`, `file`, and `resource`. The IDs are those
of `diff.json` and `diff.md`, the file is named as in the
`coverage.excluded_inputs` of the head, a gap as in its `coverage.gaps`, where
`gap` is the `code`, and all of them are compared exactly:
there are no patterns.

| Field | Required | Meaning |
| --- | --- | --- |
| `from_node`, `to_node`, `type` | all three, or another form | The relationship that is accepted. `type` is a relationship type, such as `calls`. |
| `node` | or another form | The node that is accepted. |
| `excluded_input` | or another form | The file that is accepted under an excluded path (see [Files that appear under an excluded path](#files-that-appear-under-an-excluded-path)). |
| `gap`, `file`, `resource` | all three, or another form | The coverage gap that is accepted (see [Changes behind a gap](#changes-behind-a-gap)). |
| `scope` | for an RBAC binding | Where the accepted binding grants its role: `namespace:<name>` for a RoleBinding, `cluster` for a ClusterRoleBinding. It is the `to_boundary` of the relationship. |
| `reason` | yes | Why it is accepted. It is shown wherever the exception is used. |
| `expires` | no | The last day the exception applies, as `YYYY-MM-DD`. The day is compared in UTC. From the next day on, the rules evaluate what it names again. |

Unknown fields are rejected, and so are an entry that names two of the four or
none, an `expires` that is not a date, and a second entry for the same thing.

While an exception applies:

- `no_new_public_ingress` does not evaluate the relationship, whatever its
  exposure is.
- `require_network_isolation` does not evaluate the node.
- `max_total_risk_score`, `block_severity_at_or_above`, and
  `max_findings_at_or_above` do not count the finding of the node or
  relationship.
- `no_new_excluded_inputs` does not count the file, and neither does the
  finding `scan:excluded_inputs`. That finding is counted by the rules above
  until every new file is accepted. A side that does not record its excluded
  files is blocked in any case.
- `no_new_coverage_gaps` does not count the gap, and neither does the finding
  `scan:changed_gaps`, which is counted until every gap in it is accepted. A
  side without coverage is blocked in any case.
- `require_complete_coverage` and `require_same_version` are unchanged. They
  are about the scans and not about a node or a relationship.

Three things follow from how exceptions are matched:

- A relationship and its nodes are separate findings. A new public Ingress
  adds the relationship and the endpoint of its hostname, and both are high
  when the exposure is public. The example above accepts both. With the first
  entry alone, `no_new_public_ingress` passes and the severity rule still
  blocks on the endpoint.
- An exception names a node or a relationship, not one state of it. While it
  applies, every change to what it names passes: another path on the accepted
  Ingress, another rule in an accepted Role. Keep exceptions few, and give
  each an `expires`.
- An entry for a relationship covers every added relationship of that type
  between the two nodes. For an RBAC binding it covers those of the `scope` it
  names alone. A review of `admin` in the namespace `dev` says nothing about
  `admin` in `kube-system` or in the whole cluster, so an entry without a
  scope accepts no binding, and the output names the scopes that the change
  grants.

```yaml
exceptions:
  - from_node: identity:sa:dev:ci
    to_node: boundary:rbac_cluster_role:admin
    type: crosses_boundary
    scope: namespace:dev
    reason: CI deploys to its own namespace
```

Each exception that names something in the diff is printed by
`boundarydiff policy` and listed in the report written with `--report`, with
its reason, as applied, as expired, or as lacking a scope. One that names
something of a snapshot that the change does not touch is not mentioned, which
is the usual case once the accepted change is merged. One that names nothing
in either snapshot is printed as such, because the name can be mistyped. That
takes `--base-snapshot` and `--head-snapshot`, and it does not change the
decision.

Exceptions are read from the policy file and from nowhere else. No
annotation, label, or file in the scanned source can add one. Read the policy
from the base revision or from a location the change author cannot edit, as
[CI/CD Integration](#cicd-integration) shows: a policy that comes from the
change under review lets that change accept itself. With the policy read from
the base revision, an exception has to be merged before the change it accepts
can pass.

Rego policies do not read exceptions. Write the condition into the policy.

### Risk scoring

Additions are scored. A node or relationship that exists on both sides and
differs is scored through its head state, exactly like an addition, so editing
a resource cannot pass a gate that adding it would not. Its finding has
`"change": "modified"` in place of `"added"`. The one exception is a Role or
ClusterRole whose change adds no grant, described below. Removals score
zero, except for NetworkPolicy isolation and for an IAM policy with a `Deny`,
both described below.

- An added relationship starts at 2 for `calls`, 3 for `reads` or `writes`, and
  4 for `assumes_identity` or `crosses_boundary`. It gains 4 for a public
  source, 2 for an identity assumption, 3 for a sensitive destination, and 1
  when a network rule declares it (`network_exposure_rule`). A relationship
  with public exposure whose `admits` is `addresses` or `principals` does not
  gain the 4 for a public source (see [Datastores](#datastores)).
- A network rule is an Ingress rule, a Gateway API route, a NetworkPolicy
  rule, or a security group rule. The scan records which relationships come
  from one, as `network_rule` with the direction `ingress` or `egress` in
  `boundaries.json` and `diff.json`. Nothing else decides the point: the
  words of a reason do not, so a Service named `ingress-nginx-controller` or
  an environment variable named `EGRESS_PROXY` does not add it to a call.
- An added node scores 3 for an endpoint (6 when public), 4 for an identity,
  3 for a boundary, 3 for a bucket or table with a policy of its own
  (`resource_policy`), and 1 otherwise. A modified bucket or table scores 3
  when its policy is what changed.
- A node that was a datastore in the base and is not one in the head gains 3
  and carries `datastore_retyped`; see [Datastores](#datastores).
- A workload that a NetworkPolicy isolated in the base and that is no longer
  isolated in the head gains 6 for ingress and 3 for egress. Losing ingress
  isolation is therefore `high` on its own, and losing both is `critical`.
- A new workload that is not isolated gains the same 6 and 3 when the change
  removes a workload from its namespace that was isolated in that direction.
  This covers a workload that is renamed away from the NetworkPolicy that
  selected it.
- A workload whose network policies are not shown to admit the same pods or
  fewer gains 3 for ingress and 1 for egress, and so does one on which a
  cluster-wide `Deny` covers less than before. See
  [What the policies of a workload select](#what-the-policies-of-a-workload-select)
  and [What a cluster-wide Deny covers](#what-a-cluster-wide-deny-covers).
- A role or policy node with a privilege flag gains 3, and so does a grant
  relationship that leads to one. A grant gains another 3 when its subject is
  everyone (`system:unauthenticated`, `system:anonymous`,
  `system:authenticated`, or `system:serviceaccounts`) and 1 when it comes
  from a ClusterRoleBinding. A modified role that everyone holds already gains
  the same 3, because its new rules reach them without a new binding.
- A RoleBinding grants its role in its own namespace. The namespace is part of
  the relationship, so binding the same ServiceAccount to the same ClusterRole
  in another namespace is a new grant.
- A binding to a role that the scan does not hold grants something unknown. It
  is a `k8s.role_unresolved` coverage gap that names the role, and the grant
  scores without a privilege flag. The roles that every cluster has and whose
  rules are known are no gap: `cluster-admin`, `admin`, `edit`, `view`,
  `system:auth-delegator`, `system:basic-user`, `system:discovery`,
  `system:kube-dns`, `system:monitoring`, `system:public-info-viewer`, and the
  Role `extension-apiserver-authentication-reader` of `kube-system`.
- A workload that gains access to its node, and a namespace that enforces a
  lower Pod Security level, gain 3 or 6. See
  [Kubernetes workloads](#kubernetes-workloads).
- A relationship in which a workload or an identity assumes an identity gains
  3 when that identity is granted a role or policy with a privilege flag. It
  carries `privileged_identity` and one `identity_privilege=<flag>` for each
  flag. A new workload that runs as an administrator role is therefore
  `critical`. See
  [Privileges held through another node](#privileges-held-through-another-node).
- A modified IAM role gains the same 3, with the same signals, when it holds a
  privilege flag and its trust policy or its permissions boundary may let more
  through. See [Changes to a role that holds a privilege](#changes-to-a-role-that-holds-a-privilege).
- An IAM policy with a `Deny` that is deleted, detached, or loses the `Deny`
  is a finding. See
  [An IAM Deny that is gone](#an-iam-deny-that-is-gone).
- Inputs that the head no longer reads while files are new under an excluded
  path score 5, as one finding for the diff that names no node. See
  [Files that appear under an excluded path](#files-that-appear-under-an-excluded-path).

Each finding lists its signals in `diff.json` and in the Markdown reports. A
score is capped at 10. Severity is `critical` from 9, `high` from 6,
`medium` from 3, and `low` below that. The total is the sum of all findings.

A source is public when the relationship carries `public` exposure evidence.
A relationship without exposure evidence has a public source only when it
starts at `endpoint:public`, `endpoint:cidr:0.0.0.0/0`, or
`endpoint:cidr:::/0`. Those are the nodes that a scan creates for the internet
and for every address, and an artifact of an older version records their
relationships without exposure. No name makes a source public: a call from a
workload named `public-holidays-api` is an ordinary call. An endpoint node
that no relationship gives exposure evidence for is public by the same three
IDs only.

A destination is sensitive when its node type is `datastore`, in the head or
in the base side of a node that the change modifies, when it is a security
group that a datastore is in or an IAM policy that allows reading or writing
one, or when its name
matches one of `db`, `database`, `redis`, `rds`, `postgres`, `postgresql`,
`mysql`, `mongo`, `mongodb`, `sql`, `s3`, `bucket`, `secret`, `secrets`, or
`kms`.

The finding of a modified node says what changed:

- Its reason names the parts that differ, as in `node modified: rules changed`.
  The parts are `type`, `name`, and each metadata key.
- Its signals carry `modified_endpoint`, `modified_identity`, or
  `modified_boundary` in place of the `new_` signal, one `changed=<part>` for
  each part, `privilege_added=<flag>` for a privilege flag that the base
  did not have, and `datastore_retyped` for a datastore that is no longer
  one.
- Lost NetworkPolicy isolation keeps its own reason.

A relationship is modified when exactly one relationship of its type between
the same two nodes is on each side.

A modified Role or ClusterRole is also compared grant by grant, so that
removing a permission is not reported like adding one:

- Each rule is read as its grants: every combination of API group, resource,
  resource name, and verb, or of URL and verb. A grant is added when the base
  neither writes it nor covers it with `*` or with a rule that names no
  resource. The finding carries `grants_added=<count>` and
  `grants_removed=<count>`, and its reason ends with them, as in
  `node modified: rules changed, 1 grant removed`.
- When no grant is added, no privilege flag is gained, and nothing but the
  rules differs, the role scores 1 in place of its head score and carries the
  signal `access_not_widened`. Rules that are written differently and grant
  the same score 1 too.
- Any added grant keeps the head score, so a role that swaps one verb for
  another is scored as a widening.

A ClusterRole can grant more than its own rules show. One with an
`aggregationRule` receives the rules of every ClusterRole its selectors match,
and any ClusterRole can add its rules to another through its labels. A
ClusterRole node therefore records two more things:

- `aggregation_rule` holds the `aggregationRule` as written, when there is
  one.
- `aggregation_labels` holds the labels that can decide aggregation: those
  whose key starts with `rbac.authorization.k8s.io/aggregate-to-`, which the
  built-in `admin`, `edit`, and `view` roles select, and those whose key a
  selector of an `aggregationRule` in the same scan names. Other labels, such
  as a chart version, are not recorded and do not change the node.

A change to either is a modification of the ClusterRole, with its head score.
A ClusterRole is compared grant by grant only when neither side has an
`aggregationRule` and its aggregation labels are the same on both sides.

An aggregating ClusterRole that is not in the scanned files, for example one
that an operator installs, can select on a label key that the scan has no way
to learn. Name such a key with `--aggregation-label-key`, on `scan` and on
`pr-diff`:

```bash
boundarydiff scan --path . --out scan \
  --aggregation-label-key example.test/extends-operator \
  --aggregation-label-key 'rbac.example.test/aggregate-to-*'
```

- Labels with a named key are recorded in `aggregation_labels` like the
  others. A key that ends in `*` names every key that starts with the text
  before it.
- The named keys are recorded on each ClusterRole node as
  `aggregation_label_keys`. Two scans that were given different keys report
  every declared ClusterRole as modified, and none of them is compared grant
  by grant, because a label that one scan did not keep cannot be told from a
  label that is absent. Give both sides of a comparison the same keys.
- A label whose key is neither built in, selected in the scanned files, nor
  named is not recorded. Adding it is not reported and does not stop a
  ClusterRole from being scored as narrowed.

The head score is kept whenever the direction is not established:

- A rule that Kubernetes would reject, a rule with a key or a value that is
  not read, or more than 10,000 grants on one side.
- A Role or ClusterRole that either scan found declared more than once
  (`k8s.node_id_collision`), because only its first declaration is read.
- A ClusterRole with an `aggregationRule` on either side, whose rules the
  cluster fills in, and one whose aggregation labels change with its rules.
- A ClusterRole from an artifact that does not record aggregation labels,
  which every version before 0.8.0 wrote.
- A pattern other than the plain `*`, such as `pods/*` or `/healthz/*`, covers
  only an identical pattern. Verbs and resources are compared as written.
- Every node that is not a Role, a ClusterRole, or one of the IAM nodes
  below; see [Known limitations](#known-limitations).

A modified IAM policy, inline role policy, or IAM role is compared in the same
way. The scan records the statements of the policy document on the node as
`policy_statements`, as they are written. For a role they are the statements
of its trust policy, so the comparison is of who can assume the role.

- A statement with the effect `Allow` and nothing but `Action`, `Resource`,
  `Principal`, `Condition`, and `Sid` is read as its grants: every combination
  of principal, action, and resource, each under the conditions of the
  statement. A grant is added when the base neither
  writes it nor covers it with a pattern. `*` and `?` are matched in the name
  of an action and in each part of an ARN, so `s3:*` covers `s3:GetObject`
  and `arn:aws:s3:::app/*` covers `arn:aws:s3:::app/logs/*`. The action `*`
  and the resource `*` cover everything. Actions are compared without regard
  to case, resources and principals as written.
- A pattern covers another value only where its meaning is not in doubt. A
  wildcard in the service prefix of an action, as in `s*:GetObject`, and an
  ARN with fewer than six parts, as in `arn:aws:s3:*`, cover only themselves.
- A principal is covered by the same principal, and an AWS principal by `"*"`
  and by `{"AWS": "*"}`. An account does not cover a role in it, and `"*"` is
  not taken to cover a service or a federated principal.
- A grant covers one that asks for the same conditions and for more, so adding
  a `Condition` narrows and removing one widens. A condition also covers one
  with the same operator and key and fewer values, for the operators
  `StringEquals`, `StringEqualsIgnoreCase`, `StringLike`, `ArnEquals`,
  `ArnLike`, and `IpAddress`, with `ForAnyValue:`, `ForAllValues:`, and
  `IfExists`. In `StringLike` a value covers those that it matches, so
  `repo:acme/*` covers `repo:acme/app`. Any other change of a condition counts
  as a grant that is added and one that is removed.
- What the base denies has to be denied by the head as well. A `Deny` that is
  new, that covers more, or that has another `Sid` does not stop the
  comparison and is no grant.
- When no grant is added, no privilege flag is gained, and nothing but the
  document differs, the node scores 1 in place of its head score and carries
  `access_not_widened`, as in
  `node modified: policy_sha256, policy_statements changed, 1 grant removed`.
  A document that is rewritten and grants the same scores 1 too.
- Any added grant keeps the head score.

For these nodes the head score is kept whenever the direction is not
established:

- A `Deny` of the base that the head does not show to be denied still. See
  [An IAM Deny that is gone](#an-iam-deny-that-is-gone).
- Every other statement has to be the same on both sides: an `Allow` with
  `NotAction`, `NotResource`, or `NotPrincipal`, and one with a `Condition` of
  a shape that is not read. A change to any such statement keeps the head
  score whatever the rest of the change does.
- A value in the statements that Terraform fills in, such as a reference to a
  variable or to another resource, even when the same reference is on both
  sides, because what it refers to can change. A policy variable such as
  `${aws:username}` counts as one. The one exception is a principal that is
  the ARN of a role declared beside it, such as `aws_iam_role.ci.arn`, which
  is compared by its address. A source scan records a policy variable with the
  escape of
  the file, `$${aws:username}`, and a plan holds it without.
- A document that cannot be read, for example one that is passed in as a
  variable, which records no statements, and more than 10,000 grants on one
  side.
- An IAM resource that either scan found declared more than once
  (`terraform.node_id_collision`). One such resource stops the comparison of
  every IAM node in the diff, because an inline role policy cannot be matched
  to the report of it.
- A role whose `permissions_boundary` differs. The boundary is recorded on
  the role as written, and adding, removing, or replacing it is a
  modification of the role, with its head score. See
  [below](#changes-to-a-role-that-holds-a-privilege) for an edit of its policy.
- A role with a managed policy that does not resolve, or with generated
  inline policies, when they differ. They add no relationship, so a hash of
  them is recorded on the role as `unmodeled_policies_sha256`. See
  [Terraform references](#terraform-references).
- A node from an artifact that does not record statements, which every
  version through 0.8.1 wrote.

The statements are copied from the Terraform source, or with
`--terraform-plan` from the planned documents, in which Terraform has filled
in every value. Account IDs and ARNs that are written there appear in
`boundaries.json` and, for a modified node, in `diff.json` and `diff.md`. A
document that a plan marks sensitive is not read.

#### Changes to a role that holds a privilege

Who can assume a role matters as much as what the role can do. A modified IAM
role that holds a privilege flag in the head, itself or through its policies,
therefore scores 7 in place of 4, which is `high`, when

- its trust policy differs and the comparison above does not show that nobody
  new is let in: another account, a removed `sts:ExternalId`, a principal `*`
  with a condition, or a trust policy that cannot be compared, or
- its `permissions_boundary` is removed or is another one.

The finding carries `privileged_identity` and one `identity_privilege=<flag>`
for each flag. A principal that is removed, a condition or a `Deny` that is
added, and a boundary where there was none do not gain the 3. A role without a
flag scores as before.

An edit of the policy that serves as the boundary can open the same access, and
is a finding for that policy. It scores at least 7 with
`permissions_boundary_widened` and the signals above when a role that holds a
flag has the policy as its boundary on both sides and the comparison does not
show that the policy allows nothing more. The reason names the roles. The role
records the policy as `permissions_boundary_policy` when the scan holds it: a
policy of the same directory or plan that `permissions_boundary` refers to, or
whose name its ARN has. The account of such an ARN is not compared. A boundary
that AWS manages, or that is declared elsewhere, is known by its ARN alone, and
an edit of it is not seen.

#### An IAM Deny that is gone

A `Deny` holds whatever else a role is allowed, so taking it away can open what
it kept out. It is a finding with the signal `denial_removed` when an IAM
policy

- is deleted while a role that had it stays, or without a role in the scan that
  had it: the change `removed` of the policy, which scores 3,
- is detached from a role while both stay: the change `removed` of the
  relationship, which scores 4, or
- stays and no longer denies what it denied: the modified policy, whose score
  is that of its head state.

Each gains 3 with `privileged_identity` when a role that lost the `Deny` holds a
privilege flag in the head, which makes it `high`. A policy that is deleted or
detached and whose statements were not read counts as one with a `Deny`. A
policy that is only named, such as one that AWS manages, does not.

Nothing is reported when the role goes as well, when the policy holds `Allow`
statements alone, and when the other policies of the role in the head deny the
same or more. A `Deny` with a reference to another resource counts only for what
is written the same. An exception accepts such a finding by the
node or by the relationship.

Privilege flags describe what a role or policy grants:

| Flag | Meaning |
| --- | --- |
| `rbac_builtin_admin` | The built-in `cluster-admin`, `admin`, or `edit` ClusterRole, or the group `system:masters`. |
| `rbac_wildcard_verbs`, `rbac_wildcard_resources` | A rule with `*` as a verb or as a resource. |
| `rbac_secrets` | Read access to `secrets`. |
| `rbac_exec` | Access to `pods/exec` or `pods/attach`, also as `*/exec` or `*/attach`. |
| `rbac_escalation` | The `bind`, `escalate`, or `impersonate` verb. |
| `rbac_token` | Creating `serviceaccounts/token`, also as `*/token`, which signs in as any service account in the scope of the grant. |
| `rbac_nodes` | The `get` or `create` verb on `nodes/proxy`, also as `*/proxy`, which reaches the kubelet and through it every pod of a node. |
| `rbac_webhooks` | Creating or changing `mutatingwebhookconfigurations`, `validatingwebhookconfigurations`, `mutatingadmissionpolicies`, or `mutatingadmissionpolicybindings`, which see or change what everyone else submits. |
| `all_actions` | An IAM Allow statement with action `*` or with `NotAction`. |
| `google_basic_role` | The Google role `roles/owner` or `roles/editor` of a project. |
| `iam_escalation` | An IAM action that lets a principal raise its own privileges, allowed on every role, user, group, or policy that it is about. Also a Google role that does (see [Kubernetes workloads](#kubernetes-workloads)). |
| `iam_secrets` | Reading the value of every secret of AWS Secrets Manager, or of a Google project. |
| `iam_exec` | Running commands or code on every instance, task, or function. |
| `service_wildcard` | Every action of a sensitive service, such as `s3:*`, allowed on resource `*`, or an AWS managed policy that allows it. |
| `wildcard_principal` | An IAM trust policy that allows principal `*` without a condition. |
| `wildcard_subject` | An IAM trust policy that lets every subject of an OIDC provider assume the role, such as every service account of a cluster: `sts:AssumeRoleWithWebIdentity` with no condition but one on the audience, or with a pattern for the subject that names neither a namespace nor an organization, such as `system:serviceaccount:*:*` or `repo:*/*`. Also one for Amazon Cognito, Google, Facebook or Login with Amazon without a condition on the audience, because these sign for the applications of everyone. |
| `aws_managed_admin` | The AWS managed `AdministratorAccess`, `PowerUserAccess`, or `IAMFullAccess` policy. |

A role that can create or change pods, or what makes them, such as
Deployments and Jobs, can run a pod as any service account of the namespace.
Nearly every role that deploys something can do that, so it is no flag and
adds nothing to a score. The finding for the role carries the signal
`starts_workloads`. Approving certificate requests, creating persistent
volumes, and changing the labels of a namespace can also lead to more rights,
and nothing is said about them.

`service_wildcard` applies to `cloudformation`, `dynamodb`, `ec2`, `ecs`,
`eks`, `kms`, `lambda`, `organizations`, `rds`, `s3`, `secretsmanager`, `ssm`,
and `sts`. A wildcard for another service, such as `logs:*`, a pattern for
part of a service, such as `s3:Get*`, and a wildcard on named resources are
not flagged.

Three flags stand for a list of actions. An action counts when a statement
allows it, or allows a pattern that covers it such as `iam:Put*`, on every
resource of its kind: on `*`, or on an ARN such as `arn:aws:iam::*:role/*` or
`arn:aws:lambda:eu-west-1:111122223333:function:*` that covers all of one
account or region.

| Flag | On every | Actions |
| --- | --- | --- |
| `iam_escalation` | role | `iam:AttachRolePolicy`, `iam:DeleteRolePermissionsBoundary`, `iam:DeleteRolePolicy`, `iam:DetachRolePolicy`, `iam:PassRole`, `iam:PutRolePermissionsBoundary`, `iam:PutRolePolicy`, `iam:UpdateAssumeRolePolicy` |
| | policy | `iam:CreatePolicyVersion`, `iam:SetDefaultPolicyVersion` |
| | group | `iam:AddUserToGroup`, `iam:AttachGroupPolicy`, `iam:PutGroupPolicy` |
| | user | `iam:AttachUserPolicy`, `iam:CreateAccessKey`, `iam:CreateLoginProfile`, `iam:DeleteUserPermissionsBoundary`, `iam:DeleteUserPolicy`, `iam:DetachUserPolicy`, `iam:PutUserPermissionsBoundary`, `iam:PutUserPolicy`, `iam:UpdateLoginProfile` |
| `iam_secrets` | secret | `secretsmanager:BatchGetSecretValue`, `secretsmanager:GetSecretValue` |
| `iam_exec` | EC2 instance | `ssm:SendCommand`, `ssm:StartSession` |
| | ECS task | `ecs:ExecuteCommand` |
| | Lambda function | `lambda:UpdateFunctionCode`, `lambda:UpdateFunctionConfiguration` |

- The same action on one named resource, or on names that start alike such as
  `role/app-*`, carries no flag, even where that resource is an administrator
  role or the role of the policy itself. The policy scores as any other.
- Every flag adds the same 3, once.
- A wildcard for a whole service, such as `lambda:*`, carries `service_wildcard`
  and not the flag of the single action.
- Other ways to read a secret or to run code are not flagged, such as
  `ssm:GetParameter`, `kms:Decrypt`, or creating a function or an instance with
  a role, for which `iam:PassRole` is needed as well.

For the flags of this list and `service_wildcard` a statement with `NotResource`
counts as one on every resource, unless it leaves every resource out. In
Terraform source a resource is followed through locals and through the default
of a variable. When it can still turn out to be a wildcard, such as a variable
without that default, a module output, or a function call, and one of these
flags hangs on it, the document is a `terraform.iam_policy_unresolved` gap. A
reference within an ARN, as in `arn:aws:iam::${var.account}:role/${var.name}`,
is taken to stand for a name.

An AWS managed policy is attached by ARN, and its document is not in the
scan, so the ones that carry a flag are known by name. `aws_managed_admin` is
listed in the table. `service_wildcard` is carried by `AmazonS3FullAccess`,
`AmazonEC2FullAccess`, `AmazonDynamoDBFullAccess`,
`AmazonDynamoDBFullAccess_v2`, `AmazonRDSFullAccess`, `AWSLambda_FullAccess`,
`AWSLambdaFullAccess`, `SecretsManagerReadWrite`, `AmazonSSMFullAccess`,
`AmazonECS_FullAccess`, `AWSCloudFormationFullAccess`,
`AWSOrganizationsFullAccess`, `job-function/DataScientist`,
`job-function/DatabaseAdministrator`, and
`service-role/AmazonElasticMapReduceforEC2Role`. Each has a statement that allows every action
of one of the services above on every resource, without a condition. The
names match an ARN of the AWS account in any partition. AWS adds and renames
managed policies, and one that is not named here carries no flag.

What any other policy that is attached by ARN allows is not known: a customer
managed policy that the scan does not declare, or an AWS managed policy that
is on none of the lists of the scan. Its node records `policy_not_in_scan`, and
the findings for the policy and for its attachment carry the signal of the
same name. It adds nothing to a score and is no coverage gap, so read such a
policy where it is kept. The common AWS managed policies that are known to
carry no flag, such as `AWSLambdaBasicExecutionRole`, do not get it. Neither
does a policy that is detached: one that is known by its name alone is not
reported when it goes, even if it held a `Deny`. A policy of
your own with the name or the label of one that the scan knows is another node,
`boundary:iam_policy:customer:<name>`, and has the flags of its own document.

#### Wider access to a datastore

The relationship of an IAM policy to a bucket or a table says that the policy
allows reading or writing it, and not how much of it. A policy that is
modified and had that relationship before gains 3 and the signal
`datastore_access_widened` when it may allow more on the service of the
datastore than it did, which makes it `high`: a condition such as
`aws:SourceVpce` is gone, `ledger/public/*` becomes `ledger/*`, an action is
added, or a `Deny` about the service is gone.

- Only the statements that are new or changed and that are about an action of
  that service count. Adding a statement for `logs:PutLogEvents` keeps the
  score.
- They are compared as described above. A statement with a reference is taken
  to allow what one that is written the same allowed, so that adding a
  condition to it does not count. Any other change to it does.
- What cannot be read or compared counts as more.

#### Privileges held through another node

Two kinds of node hold more than their own record shows:

- A ClusterRole with an `aggregationRule` has the flags of every ClusterRole
  in the scan that its selectors match, and of what those roles aggregate in
  turn. `matchLabels` and `matchExpressions` are both read, and a selector
  without requirements matches every ClusterRole. The finding for such a
  role, and for a binding to it, carries `aggregated_privilege` next to the
  flags. A ClusterRole that exists only in the cluster adds nothing, and
  labels are known as far as the scan records them, as described under
  [Risk scoring](#risk-scoring).
- An identity holds the flags of every role or policy it is granted, and so
  does a workload or an identity that assumes it, through any number of
  identities: a workload holds what is attached to the IAM role that its
  service account is annotated with. A Kubernetes service account also holds
  what is granted to the
  groups `system:serviceaccounts`, `system:serviceaccounts:<namespace>`, and
  `system:authenticated`. `wildcard_principal` and `wildcard_subject` are not
  passed on, because they say who may use a role and not what the role may do.

Both are read from the head graph. `diff` and `pr-diff` have it, and `policy`
and `explain` have it when they are given `--base-snapshot` and
`--head-snapshot`. A diff file alone holds only the change, so a grant or an
aggregated role that the change does not touch is not seen. `explain` then
reports the plain score and says that context was not counted, and `policy`
rejects the diff file, because it cannot reproduce the scores recorded in it.

Matching the selectors of very many aggregated ClusterRoles is bounded. Past
one million label lookups, each remaining aggregated role is taken to select
every ClusterRole in the scan.

#### Datastores

A Kubernetes workload is a `datastore` node when one of its containers runs
one of these images: `cassandra`, `clickhouse-server`, `cockroach`, `couchdb`,
`elasticsearch`, `etcd`, `influxdb`, `keydb`, `mariadb`, `memcached`, `minio`,
`mongo`, `mongodb`, `mysql`, `neo4j`, `opensearch`, `percona`, `postgis`,
`postgres`, `postgresql`, `redis`, `scylla`, `timescaledb`, or `valkey`. A
message broker holds the messages of its clients and is one too: `activemq`,
`activemq-artemis`, `activemq-classic`, `cp-kafka`, `cp-server`, `kafka`,
`kafka-native`, `pulsar`, `pulsar-all`, `rabbitmq`, or `redpanda`. The
image is the last path component of the reference without its tag or digest,
so `registry.example.com/bitnami/postgresql:16` is a datastore and
`postgres-exporter` is not. A Service whose selector matches the pod labels of
such a workload in the same namespace is a datastore as well. The node ID
keeps its `workload:` prefix, and the type is recorded in `boundaries.json`.
Some images also run something other than the server, as `kafka` does for a
Kafka Connect worker. Annotate such a workload with
`boundarydiff/datastore: "false"`, as described below.

The image decides for a Deployment, StatefulSet, DaemonSet, ReplicaSet,
ReplicationController, and Pod. It does not decide for a Job or a CronJob:
they run to completion, and commonly run the client of a datastore from the
image of that datastore, as a backup with `pg_dump` does. A Job or CronJob is
a datastore only when it is annotated as one.

These Terraform resource types are `datastore` nodes, in source mode and with
`--terraform-plan`. The node ID carries the type, as in
`datastore:aws_db_instance:ledger`:

| Type | Security groups | Public access |
| --- | --- | --- |
| `aws_db_instance` | `vpc_security_group_ids` | `publicly_accessible`, false when unset |
| `aws_rds_cluster` | `vpc_security_group_ids` | `publicly_accessible`, see below |
| `aws_rds_cluster_instance` | those of its cluster, which is its own node | `publicly_accessible`, false when unset |
| `aws_redshift_cluster` | `vpc_security_group_ids` | `publicly_accessible`, unknown when unset |
| `aws_elasticache_cluster` | `security_group_ids`, or those of its replication group | none |
| `aws_elasticache_replication_group` | `security_group_ids` | none |
| `aws_docdb_cluster` | `vpc_security_group_ids` | none |
| `aws_docdb_cluster_instance` | those of its cluster, which is its own node | none |
| `aws_neptune_cluster` | `vpc_security_group_ids` | none |
| `aws_neptune_cluster_instance` | those of its cluster, which is its own node | `publicly_accessible`, false when unset |
| `aws_memorydb_cluster` | `security_group_ids` | none |
| `aws_opensearch_domain` | `security_group_ids` in `vpc_options` | public without `vpc_options`, for whom its access policy lets in |
| `aws_elasticsearch_domain` | `security_group_ids` in `vpc_options` | public without `vpc_options`, for whom its access policy lets in |
| `aws_elasticache_serverless_cache` | `security_group_ids` | `connection_type = "public"`, see below |
| `aws_docdbelastic_cluster` | `vpc_security_group_ids` | none |
| `aws_dax_cluster` | `security_group_ids` | none |
| `aws_redshiftserverless_workgroup` | `security_group_ids` | `publicly_accessible`, false when unset |
| `aws_timestreaminfluxdb_db_instance` | `vpc_security_group_ids` | `publicly_accessible`, false when unset |
| `aws_timestreaminfluxdb_db_cluster` | `vpc_security_group_ids` | `publicly_accessible`, false when unset |
| `aws_msk_cluster` | `security_groups` in `broker_node_group_info` | `public_access` in `connectivity_info`, see below |
| `aws_msk_serverless_cluster` | `security_group_ids` in each `vpc_config` | none |
| `aws_mq_broker` | `security_groups` | `publicly_accessible`, false when unset |
| `aws_rds_shard_group` | those of its cluster, which is its own node | `publicly_accessible`, unknown when unset |
| `aws_lightsail_database` | none, see below | `publicly_accessible`, false when unset |
| `aws_neptunegraph_graph` | those of its private graph endpoints, which are their own nodes | `public_connectivity`, false when unset |
| `aws_neptunegraph_private_graph_endpoint` | `vpc_security_group_ids` | none |
| `aws_efs_mount_target` | `security_groups` | none |
| `aws_s3files_mount_target` | `security_groups` | none |
| `aws_fsx_lustre_file_system` | `security_group_ids` | none |
| `aws_fsx_ontap_file_system` | `security_group_ids` | none |
| `aws_fsx_openzfs_file_system` | `security_group_ids` | none |
| `aws_fsx_windows_file_system` | `security_group_ids` | none |
| `aws_fsx_file_cache` | `security_group_ids` | none |
| `aws_finspace_kx_cluster` | `security_group_ids` in `vpc_configuration` | none |
| `aws_db_proxy` | `vpc_security_group_ids` | none |
| `aws_db_proxy_endpoint` | `vpc_security_group_ids` | none |
| `aws_redshift_endpoint_access` | `vpc_security_group_ids` | none |
| `aws_redshiftserverless_endpoint_access` | `vpc_security_group_ids` | none |
| `aws_opensearch_vpc_endpoint` | `security_group_ids` in `vpc_options` | none |
| `aws_elasticsearch_vpc_endpoint` | `security_group_ids` in `vpc_options` | none |
| `aws_opensearchserverless_vpc_endpoint` | `security_group_ids` | none |
| `aws_msk_vpc_connection` | `security_groups` | none |

A message broker is in the table because it holds the messages of its
clients. An SQS queue is not: IAM alone reaches it. A proxy or a VPC endpoint
in front of a datastore is in the table because what reaches it reaches the
data, as a Kubernetes Service in front of a datastore is one. A file system is in the table by the resource
that has the security groups: for EFS and S3 Files that is the mount target,
and one file system can have a mount target in each zone.

- **Security groups.** A datastore is related to each security group it is
  in, from the group to the datastore, as `crosses_boundary` with the reason
  `Datastore is in security group`. The group decides what reaches the
  datastore, so a relationship into the group carries
  `sensitive_destination`: a rule from another group into it scores 8 (high)
  where it scores 5 into a group without a datastore. A datastore that joins
  a group is itself a high finding (7), because everything that the group
  admits now reaches it. A change that takes the datastore out of the group
  ends this, also for a rule that the same change adds.
- **What is behind a proxy or an endpoint.** A proxy is related to the
  database that an `aws_db_proxy_target` names for it, an
  `aws_db_proxy_endpoint` to its proxy, an `aws_redshift_endpoint_access` to
  its cluster, and an `aws_redshiftserverless_endpoint_access` to its
  workgroup, as `calls` with the reason
  `Datastore is behind this proxy or endpoint`. The other one is named by a
  reference, or by the name that one resource of the directory or the plan
  states. Anything else is the coverage gap
  `terraform.datastore_behind_unresolved`, and so is a proxy without a target.
  What is behind the endpoints of the other types in the table is not
  recorded.
- **A group that does not resolve.** In source mode a group resolves when it
  is a reference to an `aws_security_group` of the same directory, and with a
  plan when its ID is that of a group in the plan. Any other entry, and
  `security_group_names` on a replication group, is a
  `terraform.datastore_security_group_unresolved` coverage gap. So is a
  `broker_node_group_info` or `vpc_config` block of an MSK cluster, or a
  `vpc_options` block of a VPC endpoint, that a `dynamic` block generates.
- **A datastore that names no group.** It is in the default security group of
  its VPC, whose rules are outside the scan, so what reaches it is not known:
  it gets no relationship and a `terraform.datastore_security_group_default`
  coverage gap. This holds for an argument that is unset, `null`, or an empty
  list, in source mode and with a plan, for a domain whose `vpc_options` block
  lists no group, and for an MSK cluster or a VPC endpoint whose block lists
  none. It does not hold for a serverless cache with a public connection type,
  which is in no VPC. It also does not hold for an instance of a cluster, and
  not for an `aws_elasticache_cluster` with a `replication_group_id`, which
  are in the groups of the cluster or the replication group. Name the groups
  of the datastore to close the gap.
- **Public access.** `publicly_accessible = true` adds a relationship from
  `endpoint:public` to the datastore with public exposure, a critical finding
  (10) that `no_new_public_ingress` blocks. A value that is not a literal
  boolean is unknown exposure and a
  `terraform.datastore_public_access_unresolved` gap. So is an unset value on
  an `aws_redshift_cluster`, whose provider default was true before version 6
  and is false from it. With a plan, the planned value decides, and one that
  is unknown, absent, or not boolean is unknown exposure with a
  `terraform.plan_value_unavailable` or `terraform.plan_value_unmodeled` gap.
  A plan does not show the default of an `aws_rds_cluster_instance`, of an
  `aws_redshiftserverless_workgroup`, and of the two `aws_timestreaminfluxdb`
  types. For these, a planned `null` is false, and so is a value that is
  unknown because the configuration of a new resource does not write it.
- **`aws_rds_shard_group`.** AWS makes a shard group public by default where
  the VPC of its cluster has an internet gateway, which the resource does not
  say. An unset `publicly_accessible` is unknown exposure with a
  `terraform.datastore_public_access_unresolved` gap, and with a plan a
  `terraform.plan_value_unavailable` gap. Write the argument to close it.
- **`aws_lightsail_database`.** A database that is not public is reached by
  the other Lightsail resources of the account in its region. No security
  group is around it, and nothing more is reported about it.
- **`aws_neptunegraph_graph`.** `public_connectivity = true` gives the
  relationship from `endpoint:public`. A value that is not a literal boolean
  is unknown exposure with a gap, as for `publicly_accessible`, and a value
  that a plan leaves unknown because the configuration of a new graph does
  not write it is false.
- **`aws_elasticache_serverless_cache` and `aws_msk_cluster`.** These have no
  `publicly_accessible`. A cache with `connection_type = "public"` and an MSK
  cluster whose `broker_node_group_info`, `connectivity_info`, and
  `public_access` blocks give the `type` `SERVICE_PROVIDED_EIPS` get the same
  relationship from `endpoint:public`. An unset value, `vpc`, and `DISABLED`
  are private. Any other value, and a block on that path that a `dynamic`
  block generates, is unknown exposure with a
  `terraform.datastore_public_access_unresolved` gap, or with a plan a
  `terraform.plan_value_unavailable` or `terraform.plan_value_unmodeled` gap.
  A plan that creates an MSK cluster leaves an unset `connectivity_info`
  unknown. That is private, because MSK turns on public access only for a
  cluster that exists. The security groups of a public MSK cluster still have
  to admit the client.
- **`aws_rds_cluster`.** An Aurora cluster (an `engine` that starts with
  `aurora`) has no public access of its own, and its instances decide. Any
  other cluster is a Multi-AZ DB cluster, which the provider makes public by
  default unless `db_subnet_group_name` names a subnet group other than
  `default`. An unset `publicly_accessible` follows that rule, and is unknown
  exposure with a gap when the engine or the subnet group name is not a
  literal. A reference to an `aws_db_subnet_group` resource counts as a group
  other than `default`.
- **`aws_opensearch_domain` and `aws_elasticsearch_domain`.** A domain with a
  `vpc_options` block is inside a VPC and is related to the security groups
  that the block lists. A domain without the block has an endpoint on the
  internet: it gets a relationship from `endpoint:public` with public
  exposure, like a database with `publicly_accessible = true`, and its
  access policy decides who is let in (see the next entry). A
  `vpc_options` block that a `dynamic` block generates may or may not exist,
  so the domain gets unknown exposure and a
  `terraform.datastore_public_access_unresolved` gap. With a plan, the
  planned blocks decide, and a `vpc_options` value that is unknown, absent,
  or not a list of blocks is unknown exposure with a
  `terraform.plan_value_unavailable` or `terraform.plan_value_unmodeled` gap.
- **The access policy of a domain outside a VPC.** The relationship from
  `endpoint:public` records who the policy lets in, as `admits`:

  | `admits` | The policy | Reason of the relationship | New domain |
  | --- | --- | --- | --- |
  | `anyone` | An `Allow` statement for every principal (`"*"`, or `AWS = "*"`) without a `Condition`, or with source addresses that are the whole internet, in one block or in several together | `Datastore is publicly accessible` | critical (10) |
  | `addresses` | An `Allow` statement for every principal whose one `Condition` is `IpAddress` on `aws:SourceIp` | `Datastore endpoint is public and admits listed addresses alone` | high (7) |
  | `principals` | Every other policy, and no policy at all | `Datastore endpoint is public and admits IAM principals alone` | high (7) |

  The widest statement decides. A domain that admits principals takes
  requests that an IAM principal signed, so a domain without an access
  policy, which only an identity policy of its account opens, counts as
  `principals` too. The endpoint is on the internet in all three cases, so
  the exposure stays public: `admits` says what stands between the internet
  and the data. A change from one state to another is a new relationship
  with its own finding, and any other edit of the policy is a low finding
  for the domain, whose node records `access_policy_sha256`.
  - **What is read.** The `access_policies` argument of the domain and every
    `aws_opensearch_domain_policy` or `aws_elasticsearch_domain_policy` of
    the same directory that refers to the domain or writes the same
    `domain_name` as the domain does. With a plan, the planned documents,
    and a policy resource is matched by its planned `domain_name`. A policy
    resource whose domain is not found is a
    `terraform.domain_policy_unresolved` gap and decides nothing.
  - **What counts as everyone.** A statement is read on the safe side: one
    with `NotPrincipal`, with `NotAction`, with an action or an `Effect`
    that is not a literal, or with a wildcard for the service counts like
    one for `es:*`. Only a statement with the effect `Deny`, or with actions
    of other services alone, is left out.
  - **What is not decided.** A document that is not written out (a
    variable, a module output, `templatefile()`) or has no `Statement`, a statement
    without a principal or an action, a principal that is a variable, a
    local, or a module output, and any `Condition` on a statement for every
    principal other than the one above and those on fixed values of the keys
    under [Bucket policies and ACLs](#bucket-policies-and-acls), which let
    in `principals`, give unknown exposure with a
    `terraform.datastore_public_access_unresolved` gap, unless another
    statement admits anyone. With a plan, a policy that is unknown until
    apply is unknown exposure with a `terraform.plan_value_unavailable` gap.
    None of this matters to a domain that demands a login.
    A policy resource that names the ARN of a domain which the same plan
    creates is one of these, and a source scan reads it.
    A new domain whose configuration writes no `access_policies` has none.
  - **A login of the domain.** A domain with fine-grained access control
    (`advanced_security_options` with `enabled = true`) asks for a user name
    and a password or for a signed request, whatever its policy says. It
    counts as `principals`, and where the policy alone would let in more or
    cannot be read, the reason is
    `Datastore endpoint is public and admits authenticated users alone`.
    With `anonymous_auth_enabled = true` requests get past the login, and
    the policy decides as it does without one. A setting that is not a
    literal, a generated block, or a planned value that is not known gives
    unknown exposure with a gap where the policy lets everyone in, and
    changes nothing elsewhere. Which user can read what is not evaluated.
  - **What is not evaluated.** What a `Deny` statement takes away, the
    `Resource` of a statement, and conditions on a statement that names
    principals. A domain can therefore admit fewer than is reported, and not
    more than its statements say.
  - **The policy rule.** `no_new_public_ingress` blocks a new domain in
    every state. Set `restricted_access: allow` on the rule to pass a public
    relationship that admits `addresses` or `principals`, or
    `restricted_access: warn` to report it without blocking. A relationship
    that admits anyone is blocked whatever the setting.
  - A domain inside a VPC is reached through its security groups, and its
    access policy changes no relationship.

An OpenSearch Serverless collection, `aws_opensearchserverless_collection`, is
a datastore without a security group. The network policies that name it
(`aws_opensearchserverless_security_policy` of the type `network`) say whether
it is on the internet:

- With `AllowFromPublic = true` in one of them the collection has a
  relationship from `endpoint:public` with public exposure and
  `"admits": "principals"`, because a data access policy names the IAM
  principals and the SAML identities that it lets in and there is no access
  without one. A new one is a high finding (7), and `restricted_access` of
  `no_new_public_ingress` covers it. Where one policy makes a collection
  public and another does not, AWS makes it public. The dashboard of a
  collection counts like its endpoint.
- With `AllowFromPublic = false` in every one, VPC endpoints and services
  alone reach it, and it has no such relationship. The security groups of an
  `aws_opensearchserverless_vpc_endpoint` that `SourceVPCEs` lists are related
  to the collection as to a datastore that is in them, by a reference to the
  endpoint, or with a plan by its ID. An endpoint ID that the scan does not
  declare relates nothing. A value that is not written out is a
  `terraform.collection_policy_unresolved` gap.
- A data access policy that names it (`aws_opensearchserverless_access_policy`)
  relates each of its principals to it: `reads` with the reason
  `Data access policy allows reading`, `writes` with
  `Data access policy allows writing`, or one of each. `aoss:ReadDocument` and
  the permissions that start with `aoss:Describe` read, `aoss:*` does both,
  and every other one writes. A role is the node that it has elsewhere in the
  graph, and a user or a SAML identity is `identity:aws_principal:<principal>`.
  A new relationship is a high finding (6). It says what the data access
  policy allows: AWS also asks for `aoss:APIAccessAll` in an IAM policy of the
  principal, which is not evaluated.
- A policy names a collection by its name or by the start of one with a `*` at
  the end, as in `collection/logs-*`. A reference to the `name` of a declared
  collection and a local are followed, and any other interpolation is compared
  as it is written: `collection/${var.env}-logs` names the collection whose
  `name` is `"${var.env}-logs"`.
- A policy that is not written out, one that may name the collection, an
  `AllowFromPublic` that is not a literal, and a collection that no network
  policy names give unknown exposure with a
  `terraform.datastore_public_access_unresolved` gap, unless another policy
  makes it public. With a plan, a policy that is unknown until apply does too,
  with a `terraform.plan_value_unavailable` gap. That is the case for one that
  refers to the ID of a VPC endpoint which the same plan creates, unless
  `--terraform-configuration` shows
  [the document](#policy-documents-that-are-unknown-until-apply).
- The node records `network_policy_sha256` and `access_policy_sha256`, so an
  edit of a policy that names the collection is a low finding for it.
- A policy that names no collection of its directory, or of the plan, is a
  `terraform.collection_policy_unresolved` gap, and so is a data access policy
  that is not written out, may name the collection, or has a principal or a
  permission that is not written out. An encryption policy lets nobody in and is no gap.

An S3 bucket and a DynamoDB table are datastores that no security group is
around. IAM alone reaches them, as it does Aurora DSQL clusters, Keyspaces and
Timestream tables, S3 directory buckets, S3 table buckets, and S3 vector
buckets.
[Buckets and tables](#buckets-and-tables) describes how a policy is related
to them.

These AWS types are not datastore nodes:

- `aws_rds_global_cluster`, `aws_docdb_global_cluster`,
  `aws_neptune_global_cluster`, `aws_memorydb_multi_region_cluster`, and
  `aws_elasticache_global_replication_group` are containers. They have no
  security group and no public setting, and the clusters in them are typed
  themselves. They are counted as resources that are not modeled.
- `aws_efs_file_system` and `aws_s3files_file_system` are in no security
  group. Their mount targets are typed, and the file systems themselves are
  counted. Their file system policies are not evaluated.
- `aws_qldb_ledger` is counted, because AWS has withdrawn the documentation of
  the service and its actions cannot be checked.

The image list cannot know every datastore, so a workload of any kind or a
Service can declare what it is with an annotation in its own `metadata`:

```yaml
metadata:
  name: ledger
  annotations:
    boundarydiff/datastore: "true"
```

- `"true"` makes the node a datastore whatever image it runs, and a call to
  it carries `sensitive_destination`. On a workload it also makes the
  Services that select its pods datastores.
- `"false"` makes the node an ordinary workload, whatever image it runs and
  whatever a Service selects. On a workload, the Services that select its
  pods are no longer datastores because of it.
- A declaration on a Service decides for that Service alone. A workload and
  a Service of one name in one namespace are one node, and when their
  declarations differ, `"true"` wins.
- The value is compared without case and surrounding spaces, and an unquoted
  `true` or `false` reads the same way. Any other value decides nothing and is
  recorded as a `k8s.datastore_annotation_invalid` coverage gap, which
  `--require-complete` and `require_complete_coverage` block.
- An annotation on the pod template is not read.

Adding or removing the annotation changes the node's type, so the diff shows
the node as modified. Annotate both sides of a comparison, or expect that
change once.

The image and the annotation are part of the scanned source, so the author
of a change can set them. A change that retypes a datastore, by setting
`"false"` or by swapping its image for one the scan does not know, cannot
lower its own score:

- The retyped node is a medium finding (4) with `changed=type` and
  `datastore_retyped`. A Service that stops being a datastore with its
  workload is one too.
- A relationship that the same change adds to the node still carries
  `sensitive_destination`, because the base called the node a datastore.

Once the retyping is in the base, the node is an ordinary workload and later
calls to it are ordinary calls, so the retyping is the finding to gate.
A rule `block_severity_at_or_above` with `severity: medium`, or
`max_findings_at_or_above` with `severity: medium` and `count: 0`, blocks it;
`examples/policy.yaml` blocks from high and lets it pass. Declaring a workload a datastore with `"true"` gains nothing.

#### Buckets and tables

`aws_s3_bucket` and `aws_dynamodb_table` are `datastore` nodes, in source
mode and with `--terraform-plan`: `datastore:aws_s3_bucket:<label>` and
`datastore:aws_dynamodb_table:<label>`. They are in no security group, so the
scan reads what reaches them from IAM. A policy whose document has an `Allow`
statement that names a bucket or a table is related to it, from the policy to
the datastore:

```hcl
resource "aws_s3_bucket" "ledger" {
  bucket = "ledger"
}

resource "aws_iam_role_policy" "read" {
  name = "read"
  role = aws_iam_role.app.id
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect   = "Allow"
      Action   = ["s3:GetObject"]
      Resource = "${aws_s3_bucket.ledger.arn}/*"
    }]
  })
}
```

```text
identity:iam_role:app -> boundary:iam_policy_inline:read   crosses_boundary  IAM inline role policy
boundary:iam_policy_inline:read -> datastore:aws_s3_bucket:ledger   reads   IAM policy allows reading
```

Other datastores that IAM alone reaches are nodes and are related in the same
way. What this section says of a bucket or a table holds for each, except
where it names S3 or DynamoDB:

| Type | Service of the actions | Name in the ARN |
| --- | --- | --- |
| `aws_s3_bucket` | `s3` | `bucket` |
| `aws_s3_directory_bucket` | `s3express` | `bucket` |
| `aws_dynamodb_table` | `dynamodb` | `name` |
| `aws_dsql_cluster` | `dsql` | `identifier`, which AWS gives and only a plan of an existing cluster knows |
| `aws_keyspaces_table` | `cassandra` | `keyspace_name` and `table_name` |
| `aws_timestreamwrite_table` | `timestream` | `database_name` and `table_name` |
| `aws_s3tables_table_bucket` | `s3tables` | `name` |
| `aws_s3vectors_vector_bucket` | `s3vectors` | `vector_bucket_name` |

A table of Keyspaces or Timestream that no resource declares has both names in
its node ID, as in `datastore:aws_keyspaces_table:shop/table/orders`. A
statement for a keyspace or a database with a wildcard after it is matched
against the tables in it, and one for the keyspace or the database alone names
no table. In source mode the ARN of an `aws_s3vectors_index` or an
`aws_s3tables_table` stands for the bucket that it is in, and a reference to
the name or the ARN of an `aws_keyspaces_keyspace` or an
`aws_timestreamwrite_database` for the literal name that it has.

The documents are those of `aws_iam_policy`, `aws_iam_role_policy`, and the
`inline_policy` blocks of a role, written in any of the ways that the scan
reads a document. The trust policy of a role says who may use the role and
is not read for this.

- **Reads and writes.** The relationship is `reads` with the reason
  `IAM policy allows reading`, `writes` with `IAM policy allows writing`, or
  one of each. The name of the action decides. An action of the service
  whose name starts with `Get`, `List`, `Describe`, `BatchGet`, `Query`,
  `Scan`, `ConditionCheck`, or `PartiQLSelect` reads, and so does one that
  starts with `Select` for Keyspaces, and with `Select`, `PrepareQuery`, or
  `Unload` for Timestream. `dsql:DbConnect` and `dsql:DbConnectAdmin` open a
  connection and count as both, because the database decides what the role
  that connects may do. `s3express:CreateSession` counts as both too: the
  session reads and writes the objects of a directory bucket, unless a
  `Condition` on `s3express:SessionMode` limits it, which is not evaluated.
  Every other action writes, which includes deleting, tagging, and changing
  the configuration or the policy of the datastore, so an action that the
  list does not know is not shown as less than it is. A wildcard counts for everything it can
  match: `s3:Get*` reads, `s3:Put*` writes, and `s3:*`, `*`, and `s3:*Object`
  do both. Only actions of its own service relate a policy to a datastore. A
  `NotAction` allows both, unless it lists the
  whole service (`s3:*`) or `*`.
- **A `Resource` that names one datastore.** A reference to the `arn` of a
  declared bucket or table, with or without a path after it, as in
  `"${aws_s3_bucket.ledger.arn}/*"` and
  `"${aws_dynamodb_table.orders.arn}/index/*"`. A reference to its name
  inside a written ARN, as in `"arn:aws:s3:::${aws_s3_bucket.ledger.id}/*"`.
  A whole value that is a local for one of these. A literal ARN whose name
  is the `bucket` argument of a declared bucket or the `name` argument of a
  declared table. The partition, the region, and the account of an ARN are
  not compared, and may be interpolated.
- **A wildcard.** `"*"` relates the policy to every bucket and table of its
  directory that the actions cover. A pattern such as `arn:aws:s3:::logs-*`
  or `arn:aws:dynamodb:*:*:table/*` is matched against the name arguments
  of the declared buckets or tables, with `*` and `?` as IAM reads them. A
  wildcard relates nothing to a datastore that the scan does not declare,
  because the scan has no node for it: the policy keeps its privilege flag,
  such as `service_wildcard`, and that is what its findings show.
- **A bucket of another directory.** The name of a bucket is unique across
  accounts and regions, so a literal ARN that names one is related to the
  bucket of that name wherever the scan declares it, as
  `datastore:aws_s3_bucket:<directory>/<label>`, and to each of them where
  two directories declare the name. The name of a table is unique only in an
  account and a region, and two directories can be two of those, so a table
  is not looked for in another directory. Neither does a wildcard reach
  another directory.
- **A data source.** `data.aws_s3_bucket` and `data.aws_dynamodb_table` stand
  for the literal ARN of the name that they state: the `arn` and the `id` of
  one, its `bucket` or `name`, and the `stream_arn` of a table. The `bucket`
  or `name` argument has to be a literal, or a local for one.
- **A datastore outside the scan.** A literal ARN that names one bucket that
  no directory declares, or one table that the directory of the policy does
  not declare, for example one of another repository, gives a node by that name, `datastore:aws_s3_bucket:<name>` or
  `datastore:aws_dynamodb_table:<name>`, without evidence. Every policy of
  the scan that names it is related to the same node. A bucket or table
  that the scan path itself declares has no directory in its ID either, so
  it is that node when its label is its name, also for a statement of a
  subdirectory. When the ID is that of a declared datastore that carries
  another name, or a name that is not a literal, the grant is a coverage gap
  in place of a relationship to the wrong node.
- **`NotResource`.** The statement is related to every declared bucket or
  table of the service that it does not leave out whole, which takes an
  entry that covers the datastore and everything in it.
- **An AWS managed policy.** The document of one is not in the scan, so what
  the common ones allow is known by name. When a role is attached to
  `arn:aws:iam::aws:policy/<name>` with one of the names below, the policy is
  related like one that is written out with `"*"` as its `Resource`:

  | Managed policy | Buckets | Tables |
  | --- | --- | --- |
  | `AdministratorAccess`, `PowerUserAccess`, `job-function/DataScientist`, `job-function/DatabaseAdministrator`, `service-role/AmazonElasticMapReduceforEC2Role` | reads, writes | reads, writes |
  | `ReadOnlyAccess` | reads | reads |
  | `AmazonS3FullAccess`, `AWSBackupServiceRolePolicyForS3Backup`, `service-role/AmazonEC2RoleforSSM` | reads, writes | |
  | `AmazonS3ReadOnlyAccess` | reads | |
  | `AmazonDynamoDBFullAccess`, `AmazonDynamoDBFullAccess_v2` | | reads, writes |
  | `AmazonDynamoDBReadOnlyAccess` | | reads |

  `AdministratorAccess` and `PowerUserAccess` are also related to the other
  types of this section, as reads and writes. The rest of the table is about
  S3 and DynamoDB alone.

  Any other managed policy is related to nothing and is no coverage gap, and
  its node says so when the scan does not know it (see
  [Risk scoring](#risk-scoring)). That includes those that read names and configurations alone, such as
  `ViewOnlyAccess`, and those that reach buckets of a certain name, such as
  `AmazonAthenaFullAccess`. AWS changes its policies, and the table is from
  December 2026.
- **What is not evaluated.** A relationship says what the document allows. A
  `Deny` statement, a `Condition`, a permissions boundary, a service control
  policy, and a `Deny` in the resource policy of the bucket or table can take
  access away, and none of them removes a relationship. A statement with a
  `Condition` is related like one without.

- **A connection to a relational database.** IAM can stand in for the login of
  a database, so a policy is related as `reads` and `writes` to each database
  that one of these statements names:

  | Action | Datastores | `Resource` |
  | --- | --- | --- |
  | `rds-db:connect` | `aws_db_instance`, `aws_rds_cluster`, `aws_db_proxy` | `arn:aws:rds-db:<region>:<account>:dbuser:<resource ID>/<login>` |
  | `rds-data:ExecuteStatement`, `BatchExecuteStatement`, `ExecuteSql` | `aws_rds_cluster` | `arn:aws:rds:<region>:<account>:cluster:<cluster_identifier>` |

  `"*"` names each of them. AWS gives the resource ID, so it is known from a
  reference to `resource_id` or `cluster_resource_id`, from the plan of a
  database that exists, or for a wildcard that covers every ID of a kind, such
  as `cluster-*`. An ARN that names a database which the scan does not hold,
  or whose ID it does not know, is a coverage gap and gives no node. A
  statement that allows every action, with `"*"` or `NotAction`, is related
  only where its `Resource` is the ARN of a cluster or a login. With `"*"`
  there as well it names no database, and its privilege flags are about it.

A `Resource` that the scan cannot match is the coverage gap
`terraform.datastore_grant_unresolved`, recorded once for a policy and a
cause, and only for a statement whose actions cover one of the services above:

- a variable, a module output, a data source whose name argument is not a
  literal or that looks up something else, a function call, or an
  interpolation in the place of the name, as in `var.bucket_arn` and
  `"arn:aws:s3:::${var.env}-ledger"`;
- a reference to a bucket or table that the directory does not declare;
- a value with a wildcard that is not an ARN, such as `arn:aws:s3*`, which
  IAM may or may not match against a bucket;
- a wildcard in the place of the name, such as `arn:aws:s3:::logs-*`, while
  the directory declares a bucket whose name is not a literal (a
  `bucket_prefix`, a variable): the pattern may or may not name it. `"*"`
  and `arn:aws:s3:::*` name it either way and are related;
- wildcards that cost more to compare than the scan allows for one directory
  or one plan, 20 million characters. A reference and a written name are
  looked up and cost nothing, so only a generated or hostile input reaches
  this. What was matched before the limit is related.

A reference to the `arn` of a managed resource of another service, such as
`aws_kms_key.ledger.arn`, is not a bucket or a table and is no gap. A
reference to another resource of one of the services, such as
`aws_s3_object.report.arn`, or to any other attribute, is a value that is
not written out. A document that the scan cannot read at all is
`terraform.iam_policy_unresolved` and is not reported a second time.

In source mode a statement is matched against the buckets and tables of its
own directory, like every other Terraform reference, and a bucket that it
names against those of the whole scan. With `--terraform-plan`
it is matched against every bucket and table of the plan, by the planned
`bucket` or `name`, and a name that is unknown until apply or sensitive is
treated like one that the source does not write out. The node ID of a
datastore in a module is its address, as for the other resources of a plan.
A document that takes the ARN of a bucket or table that the same plan
creates is unknown until apply. **Name the configuration with
`--terraform-configuration`** to have it read from the files, as described
under [Policy documents](#policy-documents-that-are-unknown-until-apply).
Without the option it is the gap `terraform.plan_value_unavailable`, and
nothing is related until the bucket or table exists.

A new relationship is scored like any other: 3 for `reads` or `writes`, and
3 more because the destination is a datastore, a high finding (6). A policy
with such a relationship is itself a sensitive destination, like a security
group that a datastore is in: attaching it to a role scores 7 (high) where an
attachment scores 4.

A policy that is narrowed can gain a relationship. A document that allowed
`s3:*` on `"*"` is related to no bucket when the directory declares none, and
once it names `arn:aws:s3:::ledger/*` it is related to that bucket. The
statements are compared as described under [Risk scoring](#risk-scoring),
and when the change is known to add no grant, the new relationship scores 1
and carries `access_not_widened` in place of its signals. This holds for a
datastore that the base had or that is a node by name. A bucket or table
that the change itself declares is new to the reach of the policy, and the
relationship to it keeps its score, so editing a policy cannot lower the
score of a datastore that the same change adds. A wildcard policy that the
change does not touch gains a relationship to each bucket or table that the
change declares, at the full score: the policy now reaches a new datastore.

[examples/policies/no_new_datastore_grant.rego](examples/policies/no_new_datastore_grant.rego)
is a Rego rule that refuses a policy that is newly allowed to write a
datastore.

#### Bucket policies and ACLs

An IAM policy says what a role may reach. The policy of a bucket or a table
says who may reach it, and that can be everyone or another account. The scan
reads it in source mode and with `--terraform-plan`:

```hcl
resource "aws_s3_bucket_policy" "ledger" {
  bucket = aws_s3_bucket.ledger.id
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Principal = "*"
      Action    = "s3:GetObject"
      Resource  = "${aws_s3_bucket.ledger.arn}/*"
    }]
  })
}
```

```text
endpoint:public -> datastore:aws_s3_bucket:ledger   crosses_boundary  Datastore is publicly accessible
```

- **Public.** A bucket has a relationship from `endpoint:public` with public
  exposure and `"admits": "anyone"` when an `Allow` statement of its policy
  names every principal (`"*"`, `{ AWS = "*" }`, or a `NotPrincipal`), or its
  ACL lets everyone or every AWS account in: `public-read`,
  `public-read-write`, `authenticated-read`, or a grant to the group
  `AllUsers` or `AuthenticatedUsers`. A new one is a critical finding (10),
  and `no_new_public_ingress` blocks it.
- **Source addresses.** With a `Condition` on `aws:SourceIp` alone the
  relationship has `"admits": "addresses"`, a high finding (7) that
  `restricted_access` covers.
- **Conditions on who is let in.** AWS does not call a policy public that asks
  every request for a fixed value of certain keys. A statement for every
  principal with such a `Condition` gives no public exposure, and what the
  value names is related to the bucket like a principal, a high finding (6)
  when it is new:

  | Key | Related |
  | --- | --- |
  | `aws:PrincipalOrgID` | `identity:aws_organization:<id>` |
  | `aws:PrincipalArn` | The principal, as below |
  | `aws:PrincipalAccount`, `aws:SourceAccount`, `aws:SourceOwner`, `s3:DataAccessPointAccount` | `identity:aws_account:<id>` |
  | `s3:DataAccessPointArn` | The account of the access point. Its name can hold a wildcard. |
  | `aws:SourceVpc` | `identity:aws_vpc:<id>` |
  | `aws:SourceVpce` | `identity:aws_vpc_endpoint:<id>` |
  | `aws:SourceArn` | `identity:aws_resource:<arn>` |

  The operator is `StringEquals`, `StringEqualsIgnoreCase`, `StringLike`,
  `ArnEquals`, or `ArnLike`, and each value is written out, without a
  wildcard, a reference, or a policy variable. One such key is enough: the
  other tests of the `Condition` can only let in fewer, and are not evaluated.
  With any other `Condition`, such as one on `aws:PrincipalTag` or with
  `StringEqualsIfExists`, the exposure is unknown, with a
  `terraform.datastore_public_access_unresolved` gap.
- **Public access blocks.** `restrict_public_buckets = true`, on the bucket
  or on the account, takes a public policy out of effect, and
  `ignore_public_acls = true` a public ACL. The bucket then has no such
  relationship. `block_public_policy` and `block_public_acls` refuse a policy
  or an ACL that is new and leave one that is there in effect, so they change
  nothing here. A policy with source addresses is not public to AWS and stays
  in effect too. An argument that is not a literal gives unknown exposure
  with a gap where the policy or the ACL is public, and is no gap elsewhere.
  A block with a `for_each`, or with a `count` that is not a positive number,
  counts as one that may not exist, unless its bucket is written with the
  same one. In source mode one node stands for every instance of a bucket, so
  a block for one of them, such as `aws_s3_bucket.logs["eu"]`, gives unknown
  exposure with a gap as well, unless the source shows that there is no other
  instance.
- **The account block** covers the buckets whose policy or ACL is in the same
  directory, or plan, with the same `provider`. One with an `account_id`
  other than `data.aws_caller_identity` may be about another account, and
  counts as not known. So does one that takes it from a data source with
  another `provider`.
- **A bucket without a block** is taken to have none. AWS turns all four
  settings on for a new bucket, so applying a public policy to one without a
  block resource can fail where the scan reports it as public.
- **Principals.** Each AWS principal that an `Allow` statement names is
  related to the bucket or table as `reads` or `writes`, with the reason
  `Resource policy allows reading` or `Resource policy allows writing`. A role
  is the node that it has elsewhere in the graph. An account is
  `identity:aws_account:<id>`, and any other principal, such as a user, is
  `identity:aws_principal:<arn>`. A new relationship is a high finding (6).
  AWS services, federated and canonical users, and the account of
  `data.aws_caller_identity` are not related and are no gap: letting the own
  account in leaves the decision to its IAM policies. A data source with
  another `provider` than the policy can be about another account, and is a
  principal that is not known. A `Condition` does not remove a relationship.
- **Directory buckets.** An `aws_s3_bucket_policy` also applies to an
  `aws_s3_directory_bucket`, by a reference or by a name that ends with
  `--x-s3`. AWS blocks all public access to one, and that cannot be changed,
  so it is never public.
- **Other datastores.** `aws_dynamodb_resource_policy`,
  `aws_dsql_cluster_policy`, `aws_s3tables_table_bucket_policy`,
  `aws_s3tables_table_policy`, and `aws_s3vectors_vector_bucket_policy` are
  read in the same way. AWS refuses a public policy on each of these, so a
  statement for everyone gives no public exposure there. A `table_bucket_arn`
  that is taken from an `aws_s3tables_namespace` or an `aws_s3tables_table` is
  followed to the bucket. The policy of one
  table in an S3 table bucket is related to the bucket, which is the node. A
  relationship says what the document allows: Aurora DSQL, for one, does not
  serve another account that a policy names yet.
- **The datastore** is found by a reference, by its literal name or ARN,
  whichever the argument takes, or, for a bucket, by the same expression as
  its own `bucket` argument. The
  name of a bucket is looked for in every directory of the scan. One that
  nothing declares is a node by its name. Anything else is a
  `terraform.resource_policy_unresolved` gap, and so are a policy and a
  principal that are not written out. A policy that is not written out gives
  unknown exposure as well, unless a block restricts it.
- **The arguments of the bucket.** `policy`, `acl`, and `grant` of
  `aws_s3_bucket` are read like the resources. With a plan they count only
  where the configuration writes them, because the provider reads back what
  the bucket has.
- **Changes.** The node of the bucket or table records the statements, a hash
  of the ACL, and the arguments of the block. A change of the policy scores 3
  (medium) with the signal `resource_policy`, like that of an IAM policy, and
  1 with `access_not_widened` when the statements show that no grant is
  added. The relationship of a principal that such a change names in place of
  everyone scores 1 too. What a statement allows everyone counts only where the
  policy was in effect: behind `restrict_public_buckets`, and on a datastore
  that takes no public policy, naming an account in its place is a new grant.
  Two policies of one bucket are not compared. A
  change of an ACL or a block that changes no exposure scores 1.
- **In a plan** a policy that takes the ARN of a bucket which the same plan
  creates is unknown until apply, as described above. Without
  `--terraform-configuration` the bucket then has unknown exposure unless a
  block restricts public policies.

Not evaluated: the `Resource` of a statement, a `Deny`, the policy of an
access point, and `aws_s3_bucket_ownership_controls`, with which an ACL can
have no effect.

#### Name matching

Names are matched in two places. A sensitive destination is read from the
markers above when the node is not a datastore. A public source is read from
a name only by a `no_new_public_ingress` rule that sets `public_markers`,
and only for a relationship without exposure evidence. Risk scoring never
reads a public source from a name.

A marker is compared with the resource's own name, which is the last part of
the node ID. The Kubernetes namespace and the Terraform directory in front of
it are not matched, so `kube-public` and a directory named `public-zone` or
`rds` change nothing.

- The name of a role or policy counts only where its content does not answer
  the question. It decides nothing for an IAM policy whose statements name
  every action that they allow and none of a service that holds data or
  secrets, for an IAM role with policies that are all like that, and for an
  RBAC role whose rules are in the scan and that aggregates no others. So
  `s3_metrics`, which allows `cloudwatch:PutMetricData` alone, scores like
  `app_metrics`. A policy that is not in the scan, that was not read, or that
  allows everything but a list (`NotAction`) is still judged by its name.
- A marker made of letters and digits has to be a whole word of the name.
  Words are separated by any other character: `db` matches `orders-db` and
  `user_db`, and does not match `feedback`.
- Any other marker, such as a CIDR, has to be the whole name: `0.0.0.0/0`
  matches `endpoint:cidr:0.0.0.0/0` and does not match `10.0.0.0/0`.
- Matching ignores case.

The `public_markers` of the `no_new_public_ingress` rule are matched the same
way. The rule has none by default. A rule that sets them, for example
`public_markers: ["public", "dmz"]`, also blocks a relationship without
exposure evidence whose source name matches one, in addition to the three
node IDs above. A name is a convention and not evidence, so prefer the
`boundarydiff/datastore` annotation to renaming a workload; see
[Known limitations](#known-limitations).

## Example Output Files

`scan` writes `boundaries.json`. Its `--format` option selects one other form of
the graph in place of it, `dot`, `html`, or `md`, or all four with `all`. `diff`,
`explain`, and `policy` read the JSON form alone.

- `boundaries.json`: machine-readable boundary graph
- `boundaries.dot`: Graphviz/DOT graph
- `boundaries.html`: standalone SVG graph and expandable relationship evidence
- `boundaries.md`: human-readable summary
- `diff.json`: structured diff + risk findings (`low`, `medium`, `high`, `critical`)
- `diff.md`: before-and-after evidence, coverage, and risk summary
- `policy.md`: optional policy decision and supporting evidence

[docs/formats.md](docs/formats.md) is the reference for `boundaries.json` and
`diff.json`: every field, the forms of node IDs, the coverage gap codes, and
the risk signals with their points. Both formats have a JSON Schema in
[docs/schemas](docs/schemas), which the test suite validates real output
against.

## Threat-Model Use Cases

- Detect new public endpoints
- Identify new trust-boundary crossings
- Monitor identity and access assumptions over time

Coverage of each use case is partial. Read [Known limitations](#known-limitations)
before relying on a passing result.

## Resolved inputs

Use explicit scan options to evaluate existing artifacts without invoking a provider,
renderer, cluster, or deployment:

```bash
boundarydiff scan --terraform-plan /secure/plan.json --out plan-scan --require-complete
boundarydiff scan --terraform-plan /secure/plan.json --terraform-configuration infra --out plan-scan
boundarydiff scan --rendered-kubernetes rendered.yaml --rendered-by helm --out manifest-scan
```

The Terraform input must be a `terraform show -json` plan of format 1.x with
`planned_values.root_module` and `resource_changes`. It uses post-change values.
The plan of a configuration without resources lacks `resource_changes` and
gives an empty graph.
The resolved scope covers AWS security groups, inline rules, standalone
ingress and egress rules, world CIDRs, load-balancer scheme, the
[datastore types](#datastores) with their security groups and public access,
[buckets and tables](#buckets-and-tables) with the policies that reach them and
[their own](#bucket-policies-and-acls), IAM roles, policies, attachments, and
workload roles (see [IAM in a plan](#iam-in-a-plan)), and the bindings of an
annotated Google or Azure identity (see
[Kubernetes workloads](#kubernetes-workloads)). Provider security group IDs can
establish relationships within the supplied plan, including child modules. A role,
policy, or security group that is unknown until apply is followed to the
resource that it refers to; see
[Values that are unknown until apply](#values-that-are-unknown-until-apply).
Any other unknown value, sensitive modeled values, and security groups outside
the supplied plan produce coverage diagnostics.
Sensitive values are omitted from graph evidence. **Keep plan JSON private**, as
Terraform plan files can contain secrets and unrelated resource data.

`--terraform-configuration` names the directory of the root module that the
plan was made from. A plan leaves out four things that decide coverage: a
`dynamic` block whose `for_each` is unknown until apply, how many entries a
list has that is unknown until apply, the text or the function around a
reference that is unknown until apply, and
[a policy document](#policy-documents-that-are-unknown-until-apply) that is
unknown until apply. The scan looks for these in the files of the directory
and takes nothing else from them. See [IAM in a plan](#iam-in-a-plan) and
[Values that are unknown until apply](#values-that-are-unknown-until-apply)
for what it finds. Run it in the directory where `terraform init` ran, so that
every module is there:

- A module with a local source (`./` or `../`) is read where the source
  leads, also beside the directory. Any other module is read where
  `.terraform/modules/modules.json` records it, below the directory. A link
  is not followed.
- A file that cannot be parsed ends the scan, as in a source scan.

Pass one rendered YAML file or a directory and label its producer as `helm` or
`kustomize`. Rendering, including any dependencies or template functions, happens
before the scan. The provenance label records the declared origin of the input.
You can combine a plan and rendered manifests in one resolved scan. A
directory of rendered manifests can hold one directory for each environment;
see [Kubernetes environments](#kubernetes-environments). Use
`--path` independently for source-mode scans. `--require-complete` writes
diagnostics and exits nonzero if analysis has known gaps.

### Values that are unknown until apply

Terraform cannot know the ARN or the ID of a resource before it creates it. A
plan has no value for an argument that takes one, but its `configuration`
section lists what the argument refers to. A plan scan follows that to a
resource of the same plan, also through the variables of a module call and
the outputs of a module:

```hcl
resource "aws_iam_role" "app" {
  name               = "app"
  assume_role_policy = data.aws_iam_policy_document.trust.json
}

resource "aws_lambda_function" "fn" {
  function_name = "fn"
  role          = aws_iam_role.app.arn # identity:iam_role:app, also before the first apply
  # ...
}
```

This covers the arguments that name an IAM role, a managed policy, or an
instance profile (see [IAM in a plan](#iam-in-a-plan)), the groups and peers
of security group rules, and the security groups of a datastore. The plan
lists the references of an expression and not its text, so a scan follows a
value only where **all** of these hold:

- The expression refers to one resource and to nothing else. A second
  resource, a variable of the root module, a local value, or a data source in
  the same expression leaves it a gap, and so does a condition that chooses
  between two roles.
- The reference is to an attribute that identifies the resource: `arn`, `id`,
  or `name` of a role, policy, or instance profile, and `id` of a security
  group. That attribute is itself unknown until apply.
- The instance is clear. A reference with a literal key, such as
  `aws_iam_role.app[0].arn` or `aws_iam_role.app["web"].arn`, is. So is
  `aws_iam_role.app[each.key].arn`, which is the instance with the key of the
  resource or module call that uses it. An index that is computed, such as
  `count.index`, is not, because `[count.index]` and `[count.index - 1]` look
  the same in a plan.

Anything else stays a `terraform.plan_value_unavailable` gap, and nothing is
related. A sensitive value is never followed.

**What the plan does not show.** Text and functions around a single reference
are not in the plan. `replace(aws_iam_role.app.arn, "app", "admin")` is read
as the role `app`, without a gap, unless `--terraform-configuration` names the
files. Then an argument is followed only where the files write it as one
reference and nothing else, also in each module call and output on the way,
and any other one is a gap, as is one that the files do not hold. A literal beside a reference in a list is
not in the plan either: `[aws_security_group.db.id]` and
`["sg-0123", aws_security_group.db.id]` look the same. So a list is related to
the resource that it refers to and stays a gap that says so. This holds for
`managed_policy_arns`, the security groups of a datastore, and
`security_groups` in an inline rule. **Name the configuration with
`--terraform-configuration`** to close it: the gap goes away where the
resource itself writes the list with that one entry. Some resources, such as
`aws_opensearchserverless_vpc_endpoint`, plan the entries of a list apart. One
unknown entry among known ones is then followed without the option.

The provider also records on a security group that exists the rules of
separate resources. A rule whose resource the plan destroys, replaces, or edits
is left out of that record, unless the group writes its rules itself. As for an
inline policy, a `dynamic` block can write the same rule, so without
`--terraform-configuration` this is a `terraform.plan_removal_unconfirmed` gap.

The inline rules of a security group are followed where their peer groups are
the only thing that is unknown, and all of them refer to the same group. Rules
that a `dynamic` block generates with an unknown peer leave the direction a
gap, and so do rules of a block whose `for_each` is unknown. A group that the
plan creates and that writes no block for a direction has no rule there, which
is no gap, although the plan holds the direction as unknown. For a group that
exists, or in a plan without its `configuration` section, it is a gap.

#### Policy documents that are unknown until apply

A policy that takes the ARN of a resource which the same plan creates is
unknown as a whole, and the plan lists only what it refers to. With
`--terraform-configuration` the document is read from the files:

```hcl
variable "stage" {
  default = "dev"
}

resource "aws_s3_bucket" "ledger" {
  bucket_prefix = "ledger-"
}

resource "aws_iam_policy" "read" {
  name = "read"
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect   = "Allow"
      Action   = "s3:GetObject"
      Resource = "${aws_s3_bucket.ledger.arn}/${var.stage}/*"
    }]
  })
}
```

`boundary:iam_policy:read` reads `datastore:aws_s3_bucket:ledger`. In a plan
made with `-var stage=prod`, its recorded `Resource` is
`${aws_s3_bucket.ledger.arn}/prod/*`.

- **Which documents.** The policies of IAM policies, roles, and `inline_policy`
  blocks, the trust policy of a role, and the policies of the
  [datastores](#datastores): of buckets, tables, domains, and collections.
- **What is read.** `jsonencode`, JSON text, and an
  `aws_iam_policy_document` data source that the plan reads during apply. A
  local, a variable, a module argument or output, `each.key`, and
  `count.index` are followed where the reference is on its own or in a text.
- **Values come from the plan.** That is the value of a variable, an attribute
  of a resource, and what a data source found. The files hold only how a
  document is put together. An attribute that is unknown as well stays a
  reference to the address of its resource.
- **What is not read.** Any other expression: a function, a condition, a
  `for`, `each.value`, `path.module`, or a `file`. Where that is a part of a
  document, the rest is read, and a `terraform.plan_value_unavailable` gap
  says that the directory does not show all of it. A trust policy and the
  policy of an `inline_policy` block are read whole or not at all. Where nothing of a document can be read, or its
  resource is declared twice (as with an override file) or not at all, the gap
  is the same as without the option.
- **Sensitive values.** A document that the plan marks as sensitive, or that
  uses a sensitive variable, attribute, or output, or the `sensitive` or
  `nonsensitive` function, is not read and not written to the artifact. A plan
  does not mark every such document itself.
- **Differences.** The directory has to be the one that the plan was made
  from. The scan cannot tell whether a file was edited since. The recorded
  statements hold references until the resource exists and ARNs after that, so
  a later plan shows the policy as changed.

### IAM in a plan

A plan scan evaluates the IAM resource types of a source scan:
`aws_iam_role`, `aws_iam_policy`, `aws_iam_role_policy`,
`aws_iam_role_policy_attachment`, `aws_iam_instance_profile`, and the roles
of `aws_instance`, `aws_lambda_function`, `aws_ecs_task_definition`,
`aws_eks_addon`, and `aws_eks_pod_identity_association`. It makes the same
relationships, with the same reasons, statements, and privilege flags. Terraform has resolved every reference in a plan, so a role
that reaches a function through a variable or the output of a module is a
plain name or ARN there, and resolves. While the role does not exist yet, it
is found
[by reference](#values-that-are-unknown-until-apply). Both functions of this
example resolve in any plan of the stack:

```hcl
variable "deploy_role_arn" {
  type    = string
  default = "arn:aws:iam::123456789012:role/deploy"
}

module "iam" {
  source = "./iam"
}

resource "aws_lambda_function" "fn" {
  function_name = "fn"
  role          = module.iam.role_arn # identity:iam_role:module.iam.aws_iam_role.app
  filename      = "fn.zip"
  handler       = "index.handler"
  runtime       = "python3.12"
}

resource "aws_lambda_function" "deploy" {
  function_name = "deploy"
  role          = var.deploy_role_arn # identity:iam_role:deploy
  filename      = "fn.zip"
  handler       = "index.handler"
  runtime       = "python3.12"
}
```

- **Node IDs.** A resource of the root module has the ID of a source scan of
  the root directory, as in `identity:iam_role:app`. A resource of a child
  module, and each instance of a resource with `count` or `for_each`,
  carries its address: `identity:iam_role:module.iam.aws_iam_role.app`,
  `identity:iam_role:aws_iam_role.app[0]`. This holds for every node of a
  plan scan.
- **Names and ARNs.** A value names a role or a policy of the plan when it is
  the ARN that the plan holds for that resource, or its name while the plan
  does not know its ARN yet. The account in such an ARN is not compared. An
  instance profile is found by its name. A name that several roles,
  policies, or instance profiles of the plan carry does not resolve.
- **Outside the plan.** A role or policy that the plan names and does not
  hold is a node by its name, as in source mode: `identity:iam_role:deploy`,
  or `boundary:iam_policy:AdministratorAccess` with its flag for an AWS
  managed policy. When a resource of the plan already has that ID, because
  its label is the name of another role or policy, the value does not
  resolve. An instance profile that is not in the plan does not resolve,
  because the plan does not say which role it holds.
- **Unknown until apply.** The ARN of a role that the same plan creates is
  not known before apply. A role, policy, or instance profile that an argument
  takes in this way is the resource that the argument
  [refers to](#values-that-are-unknown-until-apply), and so is the policy of a
  permissions boundary. A value that cannot be
  followed is a coverage gap, `terraform.plan_value_unavailable`, and no node
  or relationship is made for it. So is a policy document that `--terraform-configuration` does not
  [show](#policy-documents-that-are-unknown-until-apply). A sensitive value is a gap as well, and is not
  written to the artifact.
- **Policies in the arguments of a role.** `managed_policy_arns` and the
  `inline_policy` blocks of a role are read as the plan holds them, and are
  modeled as in [Terraform references](#terraform-references). The provider
  fills both in when the configuration does not write them:
  - For a role that the plan creates they are then unknown. That is no gap,
    because the `configuration` section of the plan shows that nothing
    writes them. The same holds for the `iam_instance_profile` of an
    instance. In a plan without that section, such a value is a gap.
  - For a role that exists, the provider lists what the role had when it was
    last read, including policies that were attached outside the
    configuration. An inline policy that has its own `aws_iam_role_policy`
    in the plan is one node, that of the resource.
  - That list still has a policy whose own resource the same plan destroys or
    replaces. An entry of `managed_policy_arns` is left out when that resource
    is the `aws_iam_role_policy_attachment` of that role and ARN, and an inline
    policy when it is the `aws_iam_role_policy` of that role and name. A
    `dynamic` block of the role can have taken the inline policy over, which
    only `--terraform-configuration` shows: the policy stays where the files
    have such a block. Without the option it is left out where its document
    is the one that the resource had, with a
    `terraform.plan_removal_unconfirmed` gap, and stays where it differs. A
    policy also stays when the role writes the argument itself, when
    another role of the plan has the same name, and when Terraform only
    forgets the resource (`removed` with `destroy = false`).
  - A `dynamic "inline_policy"` block with a known `for_each` is read block
    by block. While its `for_each` is unknown until apply, the plan of a new
    role is the same as for a role that writes no inline policy. **Name the
    configuration with `--terraform-configuration`** to tell them apart: a
    role that generates its inline policies is then a
    `terraform.plan_value_unavailable` gap, and so is one whose module is not
    found there. Without the option such a role is no gap. For a role that
    exists it is a gap either way, because the provider keeps what the role
    has unless something writes it.
- **Policy documents.** A planned document is JSON. `policy_sha256` is the
  hash of the document in a plan scan and of the argument as it is written
  in a source scan, so compare plan scans with plan scans.
- **Service accounts.** With `--rendered-kubernetes`, the role that an
  `eks.amazonaws.com/role-arn` annotation names is the role of the plan that
  carries the name, as described under
  [Kubernetes workloads](#kubernetes-workloads).

| Code | Reported for IAM in a plan when |
| --- | --- |
| `terraform.plan_value_unavailable` | A role, policy ARN, instance profile, policy document, or permissions boundary is sensitive, or is unknown until apply and does not lead to one resource, or `managed_policy_arns` may list more than the policy that it refers to, or the inline policies of a role are generated from an unknown value. |
| `terraform.workload_role_unresolved` | The role or instance profile of a workload names nothing, names several resources of the plan, or names an instance profile that is not in the plan or whose role is unknown. |
| `terraform.iam_attachment_unresolved` | The role or the policy of an `aws_iam_role_policy_attachment`, or an entry of `managed_policy_arns`, names nothing or names several resources of the plan. Each unresolved end is one gap. |
| `terraform.iam_inline_role_unresolved` | The role of an `aws_iam_role_policy` names nothing or names several roles of the plan. |
| `terraform.iam_policy_unresolved` | A planned policy document is not a JSON document that the scan can evaluate. |
| `terraform.plan_value_unmodeled` | `managed_policy_arns` is not a list of ARNs, or an `inline_policy` block has a document and no name. |

## Scan and diff behavior

Scan only files in a stable local checkout or an explicitly selected Git ref. Scan
ignores Git metadata and Terraform cache directories and rejects symlinked directories, linked or non-regular
manifest files, and invalid manifests. If a supported file cannot be read or parsed,
scan exits nonzero with a diagnostic. To leave such a path out of a scan, see
[Excluding paths](#excluding-paths). Use fresh output directories and stop on
command failure before consuming artifacts. Manifest files are limited to 8 MiB
and Git snapshots to 128 MiB.

Each output file is written under a temporary name beside it and moved into
place once it is complete. A command that fails while writing leaves the file
as it was: absent, or holding the complete output of an earlier run. It does
not remove what an earlier run wrote, which is why a fresh output directory
matters. A symbolic link at the path of an output file is replaced by the
file, not written through.

Manifests are read the way Kubernetes reads them, which differs from YAML 1.1
in both directions. Kubernetes converts a manifest to JSON before the API
server sees it, and the scan follows the rules of that conversion
(`sigs.k8s.io/yaml`). The [recorded readings](tests/kubernetes_yaml/README.md)
of about 1,500 values hold it to them.

- An unquoted date or timestamp such as `2001-01-01`, a number in base 60
  such as `12:30`, and a bare `=` are text, exactly as written. A resource can
  therefore be named like a date, and a label value written with or without
  quotes is the same value.
- `y`, `Y`, `n`, and `N` are booleans, like `yes`, `no`, `on`, and `off`.
- `0o10` and `010` are the integer 8, and so is `08`. `1e3` is 1000 and `-.5`
  is a number. A decimal without a fraction is an integer, so a port written
  `80.0` is the port `80`.
- A mapping key is text, as in JSON. A label key written `on` is the key
  `true`, and one written `08` is the key `8`.
- A value with an explicit tag is read as that type, and one that does not
  fit its tag, such as `!!int abc`, is invalid YAML.

A resource whose name or namespace reads as a boolean or a number, such as a
ServiceAccount named `y`, is rejected as an invalid resource shape, as the API
server rejects it. Quote the name to keep it text.

Two readings differ from Kubernetes. A key that is a fraction of a million or
more is written as Python writes it, not with an exponent. A value tagged
`!!timestamp` or `!!binary` is read as a date or as bytes, where Kubernetes
reads text.

YAML still reads some values as types that JSON does not have. Where such a
value is recorded, it is recorded as text:

- In the rules of a Role or ClusterRole, a value tagged `!!timestamp` becomes
  its ISO form, a number that is not finite becomes `nan`, `inf`, or `-inf`,
  and a `!!set` becomes a mapping of its members. A rule changed this way may
  not be one that Kubernetes accepts, in which case it is not compared grant
  by grant.
- An Ingress host, a route hostname, a service account name, a binding subject, or a role
  reference that YAML reads as a number or a boolean is recorded as the text
  in its node ID. One that is a list or a mapping is rejected as an invalid
  manifest.

`--ref` and `pr-diff` read the files of the selected commit directly from the Git
object database. The snapshot is the committed content: `.gitattributes`
settings such as `export-ignore`, `export-subst`, and end-of-line conversion do
not apply. A commit that contains a symbolic link is rejected unless the link
is [excluded](#excluding-paths), and submodule contents are not scanned.

`--path` and `--repo` can name a directory below the top of the repository, as
in `scan --path infra --ref origin/main`. Only the files that the commit has in
that directory are read, and paths and node IDs start at it, as in a scan of
the working tree. What the rest of the commit holds does not matter. A commit
without the directory is an empty snapshot, and one that has a file or a link
in its place is rejected.

A commit is also rejected, with `Git snapshot contains an unsupported path`,
when a file in it has a path that Windows cannot hold because of a name: a
directory or file name that Windows reserves for a device, with any extension
and in any case (`NUL`, `aux.yaml`, `com1.tf`), a name that ends with a dot or
a space, or a name with one of the characters `" * : < > ? \ |` or a control
character below a space, such as the `Icon` file of macOS, whose name ends
with a carriage return. The commit is rejected on every system, so that it
gives one result wherever it is scanned. A file under an
[excluded](#excluding-paths) path is not checked.

### Excluding paths

A source scan reads every `.yaml` and `.yml` file, every `.json` file that
holds [Kubernetes manifests](#kubernetes-workloads), and every
[Terraform or OpenTofu file](#terraform-and-opentofu-files) below `--path`,
and stops at the first one it cannot parse. Most repositories hold files that a
scan cannot read as manifests: Helm templates, CloudFormation templates with
tags such as `!Ref`, vendored trees, and links. Name those paths with
`--exclude`, on `scan` and on `pr-diff`, once for each path:

```bash
boundarydiff scan --path . --out scan --require-complete \
  --exclude charts/web/templates --exclude '**/node_modules'
boundarydiff pr-diff --repo . --base-ref "$BASE_SHA" --head-ref "$HEAD_SHA" \
  --exclude charts/web/templates --exclude '**/node_modules' --out diff
```

Quote a pattern so that the shell does not expand it before the scan reads
it. On Windows, `cmd.exe` and PowerShell do not expand a pattern, and the
command does not either: it takes every argument as written, with no
expansion of a pattern, of a leading `~`, or of a reference to an environment
variable. In `cmd.exe`, put a pattern in double quotes or in none, because a
single quote is an ordinary character there.

A pattern is a path below the scan root, with `/` between its parts:

- It is matched from the scan root. `templates` is the entry of that name in
  the root, and `**/templates` is an entry of that name at any depth.
- `*` and `?` match within one part of the path. A part that is `**` matches
  any number of parts, including none, and at the end of a pattern at least
  one. Every other character stands for itself, and names are compared as
  written.
- A pattern that matches a directory excludes everything in it.
- A pattern that starts with `/`, or that has a backslash, an empty part, `.`,
  or `..`, is refused.

An excluded path is not read at all. It can hold invalid YAML, a link, or an
entry of a commit that a scan otherwise rejects, and nothing in it is in the
graph. `--exclude` applies to a source `--path`, not to resolved inputs.

The scan records what it left out:

- `boundaries.json` lists the paths as `coverage.excluded`, and `diff.json`
  lists them for the base and the head. The field is absent when nothing was
  excluded.
- The summary counts them, as in
  `complete (4 inputs, 0 gaps, 2 paths excluded)`, and `diff.md` names them.
- A directory is listed once, with a trailing `/`. A file is listed if the
  scan would have read it: a `.yaml`, `.yml`, or `.json` file, or a
  [Terraform or OpenTofu file](#terraform-and-opentofu-files). A link is
  listed by its name. A pattern that matches nothing lists nothing.
- `coverage.excluded_inputs` lists the files under those paths that the scan
  would otherwise have read, at any depth of an excluded directory: every
  `.yaml`, `.yml`, and `.json` file and every
  [Terraform or OpenTofu file](#terraform-and-opentofu-files). They are
  found by name, so a `.json` file that holds no manifest is listed too.
  Nothing is opened, and a link is listed by its name and not
  followed. The list is written whenever a path is excluded, also when it is
  empty. An excluded directory that cannot be listed ends the scan.

An exclusion is not a coverage gap. The scan stays complete, and
`--require-complete` and `require_complete_coverage` pass. Completeness then
describes only what was not excluded, so review the list.

Without `--exclude` nothing changes: a file that cannot be parsed, and a link,
still end the scan.

When the scan is a gate:

- Set the patterns where the author of a change cannot edit them, as with the
  policy. `pr-diff` reads both sides with the same patterns.
- What an excluded directory holds is up to the author of a change. A
  resource that a change moves under an excluded path leaves the graph, and
  the diff shows it as removed. Keep the patterns narrow, and see
  [Files that appear under an excluded path](#files-that-appear-under-an-excluded-path).
- For a Helm chart, excluding the templates means that the chart is not
  evaluated. To evaluate it, render it and scan the result with
  `--rendered-kubernetes`, as in [Resolved inputs](#resolved-inputs).

#### Files that appear under an excluded path

An excluded file is not read, so a manifest that is moved into an excluded
directory is no longer evaluated, whatever it declares there. A diff compares
`coverage.excluded_inputs` of its two sides to show this:

- `diff.md` names the files that are under an excluded path of the head and
  not of the base, as `New under an excluded path`, up to 20 of them.
- When the head also no longer reads an input file that the base read, the
  diff raises one finding with the ID `scan:excluded_inputs`, the kind
  `inputs`, and the score 5, which is `medium`. An input file is one that
  held a resource the scan evaluated. The reason names up to five files of
  each list, as in
  `1 input is no longer read (db.yaml) and 1 file is new under an excluded path (chart/templates/db.yaml)`,
  and the fields `removed_inputs` and `excluded_inputs` name all of them.
- The finding counts in the total score and under the severity rules like
  any other. An [exception](#exceptions) can name a new file that was
  reviewed. The policy then does not count that file, nor the finding once
  every new file is accepted.
- A new file alone raises no finding, since adding a template to a chart is
  an ordinary change. Neither does an edit or a removal under an excluded
  path, nor an input that is removed while nothing appears there.

The files are compared by name. The scan cannot tell a moved manifest from a
new template beside an unrelated removal, and it cannot tell what a file
under an excluded path declares. To block every new file there, add the rule
`no_new_excluded_inputs` to the policy:

```yaml
rules:
  - type: no_new_excluded_inputs
```

It blocks when the head lists a file under an excluded path that the base
does not, whether or not an input left the scan, so it also blocks a manifest
that is written there to begin with. A change that it blocks needs a path for
the file that the scan reads, or a look at the file and an
[exception](#exceptions) with `excluded_input`. The exception accepts the name
and not the contents, which the scan does not read. Once the file is merged it
is not new any more, and an edit of it is not reported.

A scan of a version before 0.41.0 that excluded a path records no list. A
diff with such a scan on either side raises no such finding, and
`no_new_excluded_inputs` blocks it, as it blocks a side without coverage.
Regenerate both scans with one version.

### Size limits

What is scanned can be written to hold up the gate, so a scan or a diff that
would grow far beyond its input ends with an error and exit code 1. It does
not leave a part out, which would hide access.

| Limit | Applies to |
| --- | --- |
| 64 MiB | `boundaries.json` and `diff.json`. `scan` and `diff` do not write a larger one, because the command that reads it refuses it. An earlier file at that path stays as it was. |
| 4 MiB | What the YAML aliases and merge keys of one file repeat. |
| 250,000 relationships | One `NetworkPolicy`, and all cluster-wide network policies together, and all Services to what they send their traffic to. |
| 10,000 relationships | One Gateway API route: its hostnames times its backends, for each parent. |

A `NetworkPolicy` that admits every pod of its own namespace gives a
relationship for each pair of workloads. About 340 workloads in one such
namespace reach the 64 MiB, and a larger one cannot be scanned. Two scans of
its parts would not show the relationships between them.

### Artifact versions

How a resource is classified changes between releases, so two scans written by
different versions of BoundaryDiff differ where the infrastructure does not.
Each artifact records what wrote it:

- `boundaries.json` has `generator`, an object with the `name` `boundarydiff`
  and the `version` that ran the scan.
- `diff.json` has the same `generator` for the build that computed the diff,
  and `snapshot_generators`, which holds the `generator` of the `base` and of
  the `head` scan. A scan without a record is `null` there.

An artifact written before 0.30.0 has no record and is still read. A scan run
from a checkout that was not installed has none either, since its version is
not known.

`diff` compares the two records. Scans are of one version when both records
are present and equal, name and version, compared as they are written. When
they are not, `diff` prints a warning and `diff.md` carries it, with what wrote
each side:

```text
Warning: The base and head scans were written by different versions: boundarydiff 0.28.1 and boundarydiff 0.30.0
```

To fail instead:

- `diff --require-same-version` writes the diff and exits nonzero, as
  `scan --require-complete` does for an incomplete scan.
- The policy rule `require_same_version` blocks. Given `--base-snapshot` and
  `--head-snapshot`, `policy` takes the records from the snapshots and rejects
  a `diff.json` whose `snapshot_generators` disagree with them.

Both treat a scan without a record as a mismatch, so a baseline written before
0.30.0 has to be regenerated once before the check is turned on. `pr-diff`
scans both sides itself, with one version.

The check compares the two scans with each other. It does not compare them
with the build that runs `diff` or `policy`.

### Node identity

The diff compares nodes by ID, so an ID has to name one resource.

A Terraform resource is identified by its kind, the directory that holds it
relative to the scan path, and its label. `aws_security_group.web` is
`boundary:web` in the scan path itself and `boundary:envs/prod/web` in
`envs/prod`. A directory is the unit Terraform evaluates, so:

- References resolve within one directory. A reference to a resource that
  another directory declares is unresolved.
- Moving a resource between files of one directory changes nothing. Moving it
  to another directory, or giving it another label, is a removal and an
  addition unless [a `moved` block](#renamed-terraform-resources) says that it
  is the same resource.
- Both sides of a comparison have to be scanned with the same path.

A datastore ID carries its resource type, as in
`datastore:aws_db_instance:ledger`. A load balancer ID carries its resource
type as well, as in `endpoint:aws_lb:web`, which
keeps it apart from two reserved nodes: `endpoint:public`, which stands for the
internet, and `endpoint:private`, which stands for the private network around
a cluster or a load balancer. An inline role policy is identified by its
resource label, not by its `name`.

A Kubernetes resource is identified by kind, namespace, and name, wherever its
manifest is. Overlays of several environments under one scan path declare the
same resource more than once, and those declarations merge into one node
unless the scan is told which directories are environments.

#### Renamed Terraform resources

A resource with another label has another ID, so on its own a rename reads as a
new resource. Terraform is told of a rename by a `moved` block, and a plan names
the `previous_address` of the resource. The scan of the head records both, and
the diff compares the resource with what it was under the former address. A
rename that changes nothing else has no finding, and `diff.md` lists it under
"Renamed Resources". One that also changes a rule, a policy, or a relationship
has the same findings as that change without a rename.

A move is followed only where it can stand for the same resource:

- The base has the former address and lacks the new one. A `moved` block that
  stays in the files says nothing later.
- The head no longer has the former address. In source mode a block with
  `count = 0` still counts as having it.
- Both addresses have one resource type, and no other move that applies has one
  of the two. Several blocks in a row are followed to the end.

Anything else is ignored, and the resource shows as new. In source mode an
address can go through `module` blocks whose `source` is a directory of the
scan, so moving a resource into or out of such a module is followed. Moving a
whole module needs nothing, because the ID holds the directory and not the name
of the call.

What still shows after a rename: a policy document that names the resource
by a reference changes with it in source mode, and a coverage gap of the
resource is a gap under another name, which `no_new_coverage_gaps` blocks.

#### Kubernetes environments

Name the directory of each environment with `--kubernetes-environment`, on
`scan` and on `pr-diff`, once for each:

```bash
boundarydiff scan --path . --out out --require-complete \
  --kubernetes-environment overlays/dev --kubernetes-environment overlays/prod
boundarydiff pr-diff --base-ref origin/main --head-ref HEAD --out diff \
  --kubernetes-environment overlays/dev --kubernetes-environment overlays/prod
```

The manifests below such a directory are scanned as a cluster of their own.
The ID of each of their nodes carries the directory in front of the
namespace, or in front of the name where the ID has no namespace:

| Without the option | In `overlays/prod` |
| --- | --- |
| `workload:shop:web` | `workload:overlays/prod/shop:web` |
| `identity:sa:shop:app` | `identity:sa:overlays/prod/shop:app` |
| `boundary:rbac_role:shop:reader` | `boundary:rbac_role:overlays/prod/shop:reader` |
| `boundary:rbac_cluster_role:admin` | `boundary:rbac_cluster_role:overlays/prod/admin` |
| `identity:user:alice` | `identity:user:overlays/prod/alice` |
| `identity:group:system:authenticated` | `identity:group:overlays/prod/system:authenticated` |
| `endpoint:www.example.com` | `endpoint:overlays/prod/www.example.com` |

The Deployment `web` of `dev` and the one of `prod` are then two nodes, and a
change to `prod` alone is reported for `prod`.

- An environment is closed. A Service, a binding, a NetworkPolicy, a route,
  and the aggregation of a ClusterRole reach the resources of their own
  environment only. A service account is in the groups of its own
  environment, and a group such as `system:authenticated` is as broad in each
  environment as it is without the option.
- `endpoint:public`, `endpoint:private`, `endpoint:network:any`, and
  `endpoint:cidr:<block>` stay one node for every environment. The internet
  and a block of addresses are the same thing everywhere. So is the cloud
  identity that an annotation of a ServiceAccount names: an IAM role, a
  Google service account, or an Azure identity is one node whichever
  environment names it.
- The pods that a network policy names outside the scan belong to the
  environment of the policy: `endpoint:namespace:overlays/prod/monitoring`
  and `endpoint:pods:overlays/prod/team=ops:app=scraper`.
- Manifests outside every named directory are scanned together as one more
  cluster, with the IDs they have without the option.
- A directory is named from the scan path down, with `/` between its parts
  and spelled as in the repository. A name with a `.` or `..` part, a
  backslash, a colon, `*`, or `?` is rejected, and so is an environment inside
  another. A directory that does not exist is an environment without
  resources, so a comparison can span the change that adds it.
- The scan does not run Kustomize or Helm. An overlay that patches a base in
  another directory holds only the patches, so render each environment into a
  directory of its own and name those:
  `--rendered-kubernetes rendered --rendered-by kustomize
  --kubernetes-environment dev --kubernetes-environment prod`. The option
  needs a directory, not a single rendered file.
- Every other scan option, such as `--kubernetes-provider`, applies to every
  environment. The `namespaces` of `require_network_isolation` name a
  namespace in every environment.
- A resource that one environment declares twice is still a collision. Its
  gap names it with the directory, as in `Deployment overlays/prod/shop/web`.
- Scan both sides of a comparison with the same environments. The same
  resource has one ID with the option and another without, and the diff would
  report it as removed and added.

No cluster accepts a slash in a namespace or in the name of a ServiceAccount,
a Role, or a ClusterRole, so the directory of such an ID ends at the last
slash before the namespace or the name. Outside an environment, a manifest
that declares one of them with a slash is read the same way: a ServiceAccount
of namespace `team/shop` holds what the group
`team/system:serviceaccounts:shop` is granted, and a group named
`team/system:authenticated` is scored as broad. If such a resource produces
the ID of a resource of an environment, that is a `k8s.node_id_collision`.

A workload of any kind and a Service share one form of ID,
`workload:<namespace>:<name>`. A workload and the Service of the same name
are one node on purpose: the Service is the address of those pods. Two
workloads of different kinds with one name, such as a CronJob and a Job named
`backup`, are two sets of pods in one node, which is a merge like any other.

A merge is never silent. The scan records a coverage gap, which
`require_complete_coverage` blocks:

| Code | Recorded when |
| --- | --- |
| `k8s.node_id_collision` | A kind, namespace, and name is declared more than once in one environment or outside every environment, two workloads of different kinds share a namespace and name, an Ingress host or a route hostname is `public`, is `private`, or contains a colon, or a resource outside every environment produces the ID of one inside. |
| `terraform.node_id_collision` | One directory declares a resource twice, for example in an override file, or two declarations otherwise produce one ID. |
| `scan.node_id_collision` | A Kubernetes and a Terraform resource produce one ID, for example a namespace named `lambda`. |

Diffs keep the existing JSON shape. A modified node or relationship appears in both
the removed and added lists. Comparisons include the inferred Ingress route and
backend port, the inferred security group rule port range and protocol, and
available role or policy metadata. Evidence paths are relative and excluded from
drift identity. Regenerate both sides with the same BoundaryDiff version before
using them as a baseline; [Artifact versions](#artifact-versions) describes the
check for it. The added side of a modification contributes to risk,
and its finding is marked as modified.

Kubernetes NetworkPolicy relationships describe declared permissions. Ingress and
egress can select modeled workloads by namespace and pod labels, combine label
expressions, or specify CIDR peers with exclusions. A rule with unrestricted peers
is represented explicitly, and a peer that selects no workload of the scan is a
node of its own (see
[Network policy peers outside the scan](#network-policy-peers-outside-the-scan)).
Missing pod or namespace labels that matter to a selector
produce a warning. Kubernetes only applies NetworkPolicy through a supporting network
plugin. BoundaryDiff does not simulate combined ingress and egress policy, live routing,
controller configuration, or authentication. Terraform modules, external
account state and dynamic rule expressions still require resolution outside source mode.

Kubernetes leaves a pod open to every peer until a NetworkPolicy selects it, so
deleting the last selecting policy widens access while only removing
relationships. Each workload node therefore records `network_isolation` with an
`ingress` and an `egress` state: `isolated` when at least one policy of that
type selects the workload, `unrestricted` when none does, and `unknown` when
the manifests do not establish it:

- Selection depends on labels the manifests do not show.
- A policy selects pods on the host network (see
  [Kubernetes workloads](#kubernetes-workloads)).
- A policy selects the workload, and the scan holds a policy of another kind
  that can reach it and is not evaluated (see
  [Policies of other kinds](#policies-of-other-kinds)), or a cluster-wide
  policy that is not evaluated (see
  [Cluster-wide network policies](#cluster-wide-network-policies)).

A Service has the state of the pods it selects. If the scan holds them, a
policy is compared with the labels that all of them carry, and otherwise with
the selector of the Service, which leaves out what it does not name. A
workload with the name of a Service is one node with it and keeps the state of
its own pods.

A default-deny policy
makes its workloads `isolated` without adding relationships. A change from
`isolated` to any other state is a risk finding. So is a change from `unknown`
to `unrestricted`, unless the pods were on the host network: a policy that
selected the workload, or may have, is gone. So is a new workload that is
not isolated when the change removes an isolated workload from the same
namespace, because isolation is compared by node ID and a renamed workload has
no earlier state. Any other new workload that no policy selects is reported as
a new node only, since a repository without NetworkPolicy would otherwise flag
every workload.

The `require_network_isolation` policy rule blocks such a workload. It is
opt-in:

- Every Kubernetes workload that the change adds has to be `isolated` in each
  direction listed in `directions`.
- A workload that exists on both sides is blocked only for a direction in
  which it was isolated before, so a change is not blocked for what was
  already open.
- `namespaces` limits the rule to the listed namespaces, so a cluster can
  adopt it one namespace at a time. With `--base-snapshot` and
  `--head-snapshot`, `policy` warns about a listed namespace in which neither
  snapshot has a workload, since a mistyped name checks nothing. The warning
  does not change the decision.
- A state that is `unknown`, or that cannot be read from the artifact, counts
  as not isolated.
- Terraform workloads record no isolation state and are not checked.

```yaml
rules:
  - type: require_network_isolation
    directions: ["ingress"]
    namespaces: ["prod"]
```

A relationship that a network rule declares carries `network_rule`, see
[Risk scoring](#risk-scoring). The field is left out of every other
relationship. It is not part of what identifies a relationship, so a
snapshot written before the field existed still compares equal to one
written now. Such a snapshot scores its rules one point lower, and a
`diff.json` that records the scores of an earlier version is rejected by
`policy`, so regenerate both sides and the diff.

Emitted ingress relationships can carry optional `exposure` with a `state` of
`public`, `private` or `unknown` and a `basis` describing the declaration.
For example, a world-CIDR ingress rule is public and an explicit internal scheme
under a recognized AWS ALB Ingress class is private (see
[Ingresses of the AWS Load Balancer Controller](#ingresses-of-the-aws-load-balancer-controller)).
A hostname or unrecognized
controller leaves Ingress exposure unknown. The exposure of a Gateway API route
is that of its Gateway (see
[Where a Gateway is reached from](#where-a-gateway-is-reached-from)). A
Terraform load balancer that is not internal is related to `endpoint:public`
with public exposure, and an internal one to `endpoint:private` with private exposure. In source mode an
unset `internal` argument is internet-facing, which is the provider default,
and a value that is not a literal boolean is unknown exposure and a coverage
gap. A load balancer of type `gateway` is never internet-facing and is
treated as internal.

A Kubernetes Service of type `LoadBalancer` is public exposure unless a
recognized AWS, Azure, or GKE annotation declares it internal. An internal
load balancer is private exposure from `endpoint:private`, the network around
the cluster, so a Service that becomes one is a visible change: a new endpoint
is a medium finding and the relationship a low one, which the example policy
allows. `loadBalancerSourceRanges` replace the source with the listed CIDRs.
Without them, the ranges of the annotation
`service.beta.kubernetes.io/load-balancer-source-ranges`, separated by commas,
do the same.
On an internal load balancer every range is private exposure, because the
balancer has no public address, and a range of every address is
`endpoint:private`. Exposure is unknown, with a coverage gap, when the scheme
annotations are unrecognized or contradictory, when the annotation of the
ranges cannot be read, when a `loadBalancerClass` or
an external AWS controller chooses the default, and for `type: NodePort` and
`externalIPs`, whose reachability depends on node networking.

A Service that is only narrowed, by a port that it no longer has, by source
ranges within those that it had, or by becoming internal, scores 1 with
`access_not_widened`, and `no_new_public_ingress` passes it.

Whoever reaches a Service reaches what it sends its traffic to. A `calls`
relationship with the reason `Service sends its traffic here` leads from the
Service to each of these:

- Every workload of its namespace whose pod labels match `spec.selector`. A
  workload with the name of the Service is one node with it and gets none.
- Without a selector, the addresses of the `Endpoints` with its name. A
  cluster replaces the `Endpoints` of any other Service, so they are not read.
- The addresses or host names of each `EndpointSlice` whose
  `kubernetes.io/service-name` label names the Service, with or without a
  selector.
- The host of `spec.externalName`, for a Service of type `ExternalName`.

The relationship has the widest exposure of the ways into the Service: its own
type, an Ingress, or a Gateway. A public Service whose selector is pointed at
another workload is therefore new public ingress to that workload. A Service
that nothing outside the cluster is known to reach gives a relationship
without exposure. One that reaches pods which another Service reached before
from as far away, as after a rename, scores 1 with `access_not_widened`. The
`no_new_public_ingress` rule reports it nonetheless, as it does the new
relationship to the renamed Service itself.

The node of a Service records its selector and its ports with their
`targetPort`, so a change of either is a modified node. A Service without a
selector and without addresses in the scan, one that may select pods whose
labels the manifests do not show, and addresses for a Service outside the scan
are a `k8s.service_backend_unresolved` coverage gap.

A manifest does not say which provider its cluster runs on, and a provider
ignores the annotations of the others. Without further input the scan takes an
internal annotation of any of the three providers at its word. Name the
provider with `--kubernetes-provider aws`, `azure`, or `gke`, on `scan` and on
`pr-diff`, to read only its annotations:

```bash
boundarydiff scan --path . --out out --kubernetes-provider aws --require-complete
```

An internal annotation of another provider is then unknown exposure and a
`k8s.service_exposure_unknown` coverage gap, since the cluster ignores it and
creates the balancer that its default calls for. Scan both sides of a
comparison with the same provider.

The provider also decides whether the class of a Gateway establishes
exposure, see [Where a Gateway is reached from](#where-a-gateway-is-reached-from).
Unlike an annotation, a class is not taken at its word without the provider.

The `no_new_public_ingress` rule
blocks unknown exposure by default. Set `unknown_exposure: warn` to report it without
blocking or `unknown_exposure: allow` to permit it. `restricted_access` does the
same for a public relationship whose access policy does not let everyone in
(see [Datastores](#datastores)). A relationship without
structured exposure evidence is public ingress only when it starts at
`endpoint:public`, `endpoint:cidr:0.0.0.0/0`, or `endpoint:cidr:::/0`, or when
its source name matches one of the rule's `public_markers`, which are empty
unless the rule sets them and follow the rules under
[Name matching](#name-matching). Those are relationships
from older artifacts and the relationship kinds that carry no exposure, such as
security-group-to-security-group rules, env-inferred calls, and RBAC bindings.
Re-scan both sides with the same version when adopting these classifications.

Policy requires all four diff collections and a nonempty set of valid rules.
For changes whose risk depends on existing graph context, provide both
`--base-snapshot` and `--head-snapshot` with the corresponding `boundaries.json`
files. Policy recomputes and checks the change set and score using those snapshots.
Without snapshots it can only verify what the diff contains, and it rejects a
diff file whose recorded scores it cannot reproduce from the change alone, with
`Risk report does not match the validated diff`. Supply snapshots
from a trusted scan step in the same job or from a verified source. Keep the
scanner and policy configuration under the gate owner's control.

`explain` takes the same two options and checks the diff against the snapshots
in the same way. With them it reports the scores of `diff.md`. Without them it
scores the diff file alone: a privilege, datastore, or exposure that the change
does not touch is not counted, so a score can be lower than in `diff.md`. When
the scores it computes are not the ones recorded in the diff file, it ends
with a note that says so.

Use `--report output/policy.md` to preserve a policy decision alongside the
before and after relationships, source references, scan coverage, and the
[exceptions](#exceptions) that took part in it. When
multiple relationships share the same endpoints and type, the report shows
them as individual additions and removals unless there is one clear pair.
The JSON diff remains available for integrations. The policy report is written
for pass and block decisions, including blocks caused by incomplete coverage.

Rego policies use OPA with Rego v1 syntax and must define `data.boundarydiff.deny`
as a collection of strings. The input is the diff in the format that
[docs/formats.md](docs/formats.md) describes.
[examples/policies/no_public_db.rego](examples/policies/no_public_db.rego)
shows a rule on node types and exposure, and
[examples/policies/no_new_datastore_grant.rego](examples/policies/no_new_datastore_grant.rego)
one on the findings of the diff. Run trusted policy files only. The command exits nonzero
if OPA is unavailable, an evaluation fails, or a policy reports a violation.

## Scan coverage

The scan records the source-relative paths it evaluated for modeled resources.
The JSON and Markdown diff reports show coverage for the base and head
independently, even if the change set is empty. Known gaps include unresolved
security-group, role, and policy references, unexpanded or unmodeled Terraform
rules, unresolved load-balancer schemes, IAM policy documents that are not written out in the
scanned source, Terraform resource types that are not evaluated, resources
that share a node ID, unavailable Ingress evidence, unestablished Service
and Gateway exposure, unconfirmed Gateway API references, and incomplete
NetworkPolicy selectors. Each diagnostic has a
stable code, source path, resource name, and message.

- **Complete** means there are no known gaps in the modeled input.
- **Incomplete** means at least one modeled resource or relationship could not be evaluated.
- **Empty** means the scan found no modeled input and no known gaps.
- **Unavailable** means the artifact predates coverage reporting or lacks that data.

Paths left out with `--exclude` are listed apart from the gaps and do not
change the status. See [Excluding paths](#excluding-paths).

To block known gaps and unavailable coverage, add this rule to a YAML policy:

```yaml
rules:
  - type: require_complete_coverage
```

A repository that has gaps can block the new ones instead:

```yaml
rules:
  - type: no_new_coverage_gaps
```

A gap is told by its code, its file, and its resource. One that moves to
another file with everything behind it is not new. Without either rule, a
change that adds something the scan does not evaluate passes, and the reports
are the only place that names it.

`require_complete_coverage` checks both sides and permits explicitly empty scans. Use trusted base
and head snapshots when gating changes. A snapshot pair makes it possible to
verify both the change set and coverage, and to evaluate a legacy diff against
newly generated coverage. Coverage describes the analysis of the supplied files
and is limited to what the scan can identify in them.

The [labeled drift corpus](tests/drift_cases/README.md) specifies expected graph
changes, coverage, and policy outcomes. It runs through the CLI in the
installed-wheel validation suite.

### Changes behind a gap

Two scans with the same gap would hide a change of what the gap is about, such
as another address range in a `dynamic` block. So a Terraform gap records a
digest of what stands behind it, and a diff with a gap whose digest differs
has one finding, `scan:changed_gaps`, of the kind `coverage` and with the
score 4, which is `medium`. It names every such gap and not what changed,
which only the source shows.

- In source mode the digest covers the resource as it is written, the locals,
  variables, data sources, and modules of its directory that it names, with
  what those name in turn, and the files that `file()` and similar functions
  read from a written path inside the scan. The gap for the modules of a file
  covers the arguments of each. The scan opens no file outside `--path`, under
  an [excluded](#excluding-paths) path, or behind a link.
- In a plan it covers the planned values of the arguments that the
  configuration writes, and for one that is unknown until apply what its
  expression refers to. A sensitive value is left out, so a change of one does
  not show.
- White space, comments, `tags`, `description`, `depends_on`, `lifecycle`, and
  `timeouts` are left out.
- A digest does not say what a change does. An edit that grants nothing is a
  finding as well, and so is one of a part of the resource that is evaluated.
- Kubernetes gaps have no digest. A policy or an entry that is not evaluated
  is a node that records one (see
  [Policies of other kinds](#policies-of-other-kinds)).
- An artifact of an older version has no digests, and a diff with one has no
  such finding.

To block such a change, set `changed: block` on `no_new_coverage_gaps`.

### Kubernetes workloads

Manifests are read from `.yaml` and `.yml` files, and from `.json` files other
than those of Terraform (`.tf.json`, `.tofu.json`, `.tfvars.json`):

- A `.json` file is read for the resources at its top level, each with an
  `apiVersion` and a `kind`, or for those of a `List`. Several objects after
  one another are several resources. Any other JSON, such as `package.json`,
  is passed over: it neither ends a scan nor leaves a gap.
- A `.json` file that names both fields and cannot be read may hold a
  manifest. It is a `k8s.json_manifest_unreadable` coverage gap. That is one
  with invalid JSON, one over the 8 MiB limit, one that is not UTF-8, and a
  link.

Every kind that runs pods is a workload node with the same relationships:
`Deployment`, `StatefulSet`, `DaemonSet`, `ReplicaSet`,
`ReplicationController`, `Job`, `CronJob`, and a bare `Pod`. The scan reads
the pod template of each: `spec.template`, `spec.jobTemplate.spec.template`
of a CronJob, or the Pod itself.

- **Identity.** The workload assumes the service account its pod spec names
  in `serviceAccountName`, in the deprecated `serviceAccount` when that is
  unset, or `default`. The reason names the kind, as in
  `StatefulSet uses ServiceAccount ledger`, so a workload that becomes
  another kind under the same name shows as that relationship removed and
  added.
- **No token, no identity.** Pods that mount no service account token cannot
  act as the service account, so the workload gets no `assumes_identity`
  relationship and is not scored with what the service account is granted:
  - `automountServiceAccountToken: false` in the pod spec drops the token.
  - The same field on the ServiceAccount drops it when the pod spec does not
    set the field. A ServiceAccount that is declared more than once mounts
    the token if any declaration does.
  - Only a literal `false` drops it. Any other value mounts the token.
  - A projected volume with a `serviceAccountToken` source mounts a token
    whatever the field says, so the relationship stays.

  A change that drops the token removes the relationship, and a change that
  mounts it again adds it, which is a high finding.
- **Token in a Secret.** A Secret of type
  `kubernetes.io/service-account-token` holds the token of the ServiceAccount
  that its annotation `kubernetes.io/service-account.name` names. A pod that
  has such a Secret of its namespace in a volume, a projected volume, `env`,
  or `envFrom` gets an `assumes_identity` relationship to that ServiceAccount,
  as in `Deployment reads the token of ServiceAccount boss`, whatever account
  it runs as. The scan reads the type, the name, and that annotation. It never
  reads or writes the data of a Secret, and no other Secret is read.
- **Cloud identity.** An annotation of a ServiceAccount lets its pods act as
  an identity of the cloud. The service account gets an `assumes_identity`
  relationship to that identity, with the reason
  `ServiceAccount annotation <annotation>`, so a workload is scored with what
  the identity is granted (see
  [Privileges held through another node](#privileges-held-through-another-node)),
  and adding the annotation is a finding.

  | Annotation | Identity | Node |
  | --- | --- | --- |
  | `eks.amazonaws.com/role-arn` | An IAM role, by the last part of the ARN | `identity:iam_role:<name>` |
  | `iam.gke.io/gcp-service-account` | A Google service account, by its address | `identity:gcp_service_account:<address>` |
  | `azure.workload.identity/client-id` | An Azure identity, by its client ID in lower case | `identity:azure_identity:<client ID>` |

  - A scan of manifests and Terraform together relates the service account
    to the `aws_iam_role` whose `name` argument is that role name as a
    literal, when exactly one role of the scan carries it. With none, the
    role is a node known by name alone, which holds no grants. With several,
    it stays known by name and each service account that names it records
    the coverage gap `k8s.service_account_role_ambiguous`: the account in the
    ARN is not compared, so the scan cannot say which role is meant.
  - A declared role can have the node ID of the role known by name, when its
    resource label is that role name, while its `name` is another one or no
    literal. The two are then merged and `scan.node_id_collision` is
    recorded.
  - The account of the ARN may be a placeholder such as `${ACCOUNT_ID}`. A
    value that names no role, address, or client ID, such as a placeholder
    for the whole value, records `k8s.service_account_identity_unresolved`
    and adds no relationship.
  - The cloud does not hand out its token through the mounted service account
    token. A workload that mounts none therefore gets an `assumes_identity`
    relationship of its own to each identity, with the reason
    `<kind> uses ServiceAccount <name>, annotated with <annotation>`, and
    none to the service account.
  - Whether a declared role trusts the service account is checked, as the
    next item describes, and so are the bindings of a Google service account
    and of an Azure identity, as the item after it does.
  - With `--terraform-plan` and `--rendered-kubernetes` the role is matched
    in the same way, against the roles of the plan by the name that the plan
    holds for each.
- **Trust policy of an annotated role.** The annotation works only when the
  trust policy of the role allows `sts:AssumeRoleWithWebIdentity` for an OIDC
  provider and its condition on the subject, the key that ends in `:sub`,
  matches `system:serviceaccount:<namespace>:<name>`. The scan compares the
  two for each role that it declares:
  - A policy that lets the service account in, by name, by a `StringLike`
    pattern, or by having no condition on the subject, gives the
    relationship.
  - A policy that does not let it in gives none. The node of the service account
    records the role in `not_trusted_by`, and the scan stays complete. When a
    change makes the role trust the account, the relationship is added and
    scored like any other.
  - A policy that cannot be read, because it is not in the scan, compares the
    subject with a variable, or uses an operator other than `StringEquals`,
    `StringEqualsIgnoreCase`, and `StringLike`, keeps the relationship and
    records `k8s.service_account_trust_unresolved`.
  - A service account in the namespace `default` is compared by its name
    alone, because a manifest that sets no namespace reads the same and gets
    one when it is applied.
  - The OIDC provider is not compared with the cluster. Other conditions and
    `Deny` statements are not evaluated. Each can only let fewer in, so such
    a relationship can be reported and not work.
  - A policy that lets every service account in is the privilege flag
    `wildcard_subject` of the role.
- **Bindings of an annotated Google or Azure identity.** The identity decides
  here as well. The scan compares its bindings with each service account that
  is annotated with it:
  - A Google service account lets in the member
    `serviceAccount:<project>.svc.id.goog[<namespace>/<name>]`, or a
    `principal://` or `principalSet://` of the workload identity pool of a
    cluster, of `roles/iam.workloadIdentityUser` or
    `roles/iam.serviceAccountTokenCreator`. The member is read from
    `google_service_account_iam_member`, `google_service_account_iam_binding`,
    and `google_service_account_iam_policy`, in a source scan and with
    `--terraform-plan`. The account can be written out or be a reference to a
    `google_service_account` whose `account_id` and `project` are known.
  - An Azure identity lets in the `subject` of an
    `azurerm_federated_identity_credential`. It is read with
    `--terraform-plan` alone, and only for an
    `azurerm_user_assigned_identity` that exists, because Azure assigns the
    client ID that the annotation names when it creates the identity.
  - An identity that lets in other service accounts of a cluster, and not
    this one, gives no relationship. The node of the service account records
    it in `not_trusted_by`. For a Google service account that takes a resource
    that leaves no other member: a `google_service_account_iam_policy`, or a
    `google_service_account_iam_binding` of
    `roles/iam.workloadIdentityUser` without a condition.
  - A `google_service_account_iam_member` adds one member and leaves the
    others, which can be in another repository. When the scan has only such
    bindings and none names the service account, the relationship stays and
    `k8s.service_account_trust_unresolved` is recorded.
  - An identity without a binding for a cluster in the scan keeps the
    relationship without a gap.
  - The federated credentials of an Azure identity are taken to be in one
    place. One that another repository adds is not seen, and the service
    account that it lets in is then recorded in `not_trusted_by`.
  - A binding that may name the service account and is not written out, such
    as one with a variable or of a custom role, keeps the relationship and
    records `k8s.service_account_trust_unresolved`.
  - A Google binding of `roles/iam.workloadIdentityUser` is not a coverage gap
    when each service account that it lets in is related to the identity. One
    that lets in anyone else, that has a condition, or that is of another
    role stays a `terraform.resource_type_unmodeled` gap,
    since what it grants is not in the graph.
  - The project of the member and the issuer of the credential are not
    compared with the cluster. What the identity itself is granted in Google
    Cloud or Azure is not read.
- **Google project roles.** With workload
  identity a service account of a cluster can be a member of an IAM binding
  itself, without a Google service account and without an annotation. A
  `google_project_iam_member`, `google_project_iam_binding`, or
  `google_project_iam_policy` with the member
  `principal://.../<project>.svc.id.goog/subject/ns/<namespace>/sa/<name>` or
  `serviceAccount:<project>.svc.id.goog[<namespace>/<name>]` gives the service
  account a `crosses_boundary` relationship to
  `boundary:google_project_role:<project>:<role>`, with the reason
  `Google project IAM role`. It is read in a source scan and with
  `--terraform-plan`:
  - `roles/owner` and `roles/editor` carry the flag `google_basic_role`.
    `iam_escalation` is on `roles/resourcemanager.projectIamAdmin` and, of
    `roles/iam.`, on `securityAdmin`, `serviceAccountAdmin`,
    `serviceAccountKeyAdmin`, `serviceAccountTokenCreator`,
    `serviceAccountUser`, and `workloadIdentityUser`. `iam_secrets` is on
    `roles/secretmanager.admin` and `roles/secretmanager.secretAccessor`. No
    other role is flagged, whatever it allows.
  - The pods get their token from the metadata server of the cluster, so a
    workload that does not mount the token of the service account gets a
    relationship of its own.
  - Such a resource is no coverage gap when all that it grants shows as such
    relationships. One with any other member, such as a Google service
    account, a user, or every service account of a namespace, one with a
    condition, one of a custom role, and one whose project, role, or member is
    not written out stays a `terraform.resource_type_unmodeled` gap, beside
    the relationships that can be told. A project that is not known reads
    `(unknown)`.
  - The project of the member is not compared with the cluster. With several
    environments that have the service account, it stays known by its name and
    `terraform.service_account_ambiguous` is recorded.
  - Bindings of a folder, of an organization, and of a single resource, such
    as a bucket or a secret, are gaps.
  - On AKS the label `azure.workload.identity/use: "true"` makes a cluster
    hand a pod its token. The scan does not ask for it, because a pod can
    mount such a token without the label. A pod that does neither is
    related to the identity and cannot use it.
- **EKS Pod Identity.** An `aws_eks_pod_identity_association` gives the
  service account that it names an `assumes_identity` relationship to its
  `role_arn`, and to its `target_role_arn` when it has one, with the reason
  `EKS Pod Identity association`. It needs no annotation.
  - A workload that does not mount the token of the service account gets a
    relationship of its own to each role, because EKS mounts another token.
  - A namespace or a name that is not a literal records
    `terraform.service_account_unresolved`.
  - The cluster of the association is not compared. With
    `--kubernetes-environment` the service account is that of the one
    environment that has it. When several do, it stays known by its name and
    `terraform.service_account_ambiguous` is recorded.
  - Whether the role trusts EKS Pod Identity is not checked, and a session
    `policy` of the association is not evaluated.
- **EKS add-ons.** An `aws_eks_addon` that has a role is the workload
  `workload:eks_addon:<name>`, with an `assumes_identity` relationship to
  each role that it gives its service accounts:
  - `service_account_role_arn` has the reason `EKS add-on assumes IAM role`,
    and each `pod_identity_association` block the reason `EKS Pod Identity
    association`. An add-on with both is related to both, because which of
    them counts depends on whether the Pod Identity agent runs.
  - The add-on stands for its service accounts, because the namespace that it
    creates them in is not in Terraform for most add-ons. It is not matched
    with a ServiceAccount or a workload of the same name in the manifests.
  - A role that is not resolved is `terraform.workload_role_unresolved`, and
    so are blocks that a `dynamic` block writes in a source scan. In a plan
    the blocks are told apart by `service_account`.
  - An add-on without a role adds nothing. Its pods use the role of the node,
    which is not read.
- **IAM identities in an EKS cluster.** `mapRoles` and `mapUsers` of the
  ConfigMap `aws-auth` in `kube-system` let IAM identities into the cluster.
  Each role and user gets an `assumes_identity` relationship to each group of
  its entry, and to its user when a binding of the scan names that user. A
  role that the scan declares in Terraform is that node. The group
  `system:masters` may do anything without a binding, so joining it scores
  as a grant of `cluster-admin`. An entry that cannot be read, for example
  because it holds a template, is a `k8s.aws_auth_unresolved` coverage gap.
  `mapAccounts` gives no group and is not read, and neither are the access
  entries of EKS.
- **Calls.** An `env` value that names a Service is a call to it, in
  `containers`, `initContainers`, and `ephemeralContainers`.
- **Host network.** Pods with `hostNetwork` share the network of their node.
  Kubernetes leaves NetworkPolicy undefined for them, and most network
  plugins do not apply it. The node records `host_network: true`, and a
  direction in which a policy selects it is `unknown` in place of `isolated`.
  A Service whose selector matches the pod labels of such a workload in the
  same namespace records the same. Any value but `false` counts as set. No
  coverage gap is recorded, since a node agent on the host network is
  ordinary and nothing in the manifests could resolve it.
- **Access to the node.** What lets a pod reach past its containers is
  recorded in `host_access`, from every list of containers:

  | Recorded | Field |
  | --- | --- |
  | `privileged` | `securityContext.privileged` |
  | `hostProcess` | `securityContext.windowsOptions.hostProcess` |
  | `hostPID`, `hostIPC` | The field of the pod |
  | `hostPath <path>` | A `hostPath` volume, with `read-only` when every mount of it is |
  | `capability <name>` | An entry of `capabilities.add` that the `baseline` level of the Pod Security Standards does not allow |

  Gaining `privileged`, `hostProcess`, `hostPath /`, or the capability `ALL`,
  `SYS_ADMIN`, or `SYS_MODULE` adds 6 points, and any other entry 3, on a new
  workload and on a modified one. The finding carries `host_access_added`. A
  workload that has one of the first group already gains nothing by another,
  and dropping an entry scores 1. Any value but `false` counts as set.
- **Host ports.** A container with a `hostPort` takes a port of its node. The
  workload gets a `calls` relationship from `endpoint:public` with unknown
  exposure, as in `DaemonSet takes host ports 80/TCP`, and a
  `k8s.host_port_exposure_unknown` coverage gap, as a Service of type
  `NodePort` does. A port with a loopback `hostIP` is not an entry.
- **Pod Security.** Each `Namespace` is a node `boundary:namespace:<name>`.
  It records the label `pod-security.kubernetes.io/enforce` as
  `pod_security`. Lowering the level from `restricted` to `baseline` adds 3
  points, and lowering it to `privileged` or to none adds 6, with
  `pod_security_lowered`. A namespace without the label counts as
  `privileged`, which is what a cluster enforces by default. The scan does not
  check the pods against the level, and the `audit`, `warn`, and version
  labels are not read.
- **NetworkPolicy.** A policy selects a workload by the labels of its pod
  template. A template without labels is matched by the labels of the
  workload's selector, which the pods carry at least, so a policy that asks
  for more is `unknown` for it. A bare Pod has the labels its manifest shows
  and no others.
- **Datastores.** See [Datastores](#datastores).

The items of a `List` and of a typed list, such as a `RoleBindingList`, are
read as if each were a document of its own. An item of a typed list that
leaves out its `kind` and `apiVersion` has those of the list. `items` that is
no list, or holds something other than resources, ends the scan with an error.

A field with the value null is an absent field, as it is to the API server,
except in the patches of an `EnvoyProxy` or an `NginxProxy`, where null takes
a field out. A null label is an empty text. A resource with `generateName` and
no `name` is named by its prefix and an asterisk, as in
`workload:shop:migrate-*`, so two with one prefix are one node.

Each object is read as written. A ReplicaSet or Pod that a controller owns
is a node of its own when its manifest is part of the scan, which matters
for an export of a running cluster and not for source manifests.

A resource of a kind that grants access, exposes a Service, or runs pods and
is not evaluated is a `k8s.resource_kind_unmodeled` coverage gap, and the
scan is incomplete:

- `XListenerSet`, the `ListenerSet` of the experimental channel of the
  Gateway API. Its fields can change from one release of the Gateway API to
  the next, so it is not read as a `ListenerSet`. The kind of the standard
  channel is read.
- Kinds of other projects that publish a Service (see
  [Exposure kinds of other projects](#exposure-kinds-of-other-projects)).
- Workload kinds of other projects: an Argo `Rollout`, an OpenShift
  `DeploymentConfig`, an OpenKruise `CloneSet`, a KEDA `ScaledJob`, and the
  `Service`, `Configuration`, `Revision`, and `Route` of the
  `serving.knative.dev` API group.
- Network policies of other kinds (see
  [Policies of other kinds](#policies-of-other-kinds)).

A kind is read only in the API group that serves it, so a custom resource
that shares its kind with a built-in one is not read as that one:

| API group | Kinds |
| --- | --- |
| core (`v1`) | `Service`, `Pod`, `ServiceAccount`, `Namespace`, `ReplicationController`, and a `Secret` of type `kubernetes.io/service-account-token` |
| `apps` | `Deployment`, `StatefulSet`, `DaemonSet`, `ReplicaSet` |
| `batch` | `Job`, `CronJob` |
| `networking.k8s.io` | `Ingress`, `IngressClass`, `NetworkPolicy` |
| `elbv2.k8s.aws` | `IngressClassParams` |
| `rbac.authorization.k8s.io` | `Role`, `ClusterRole`, `RoleBinding`, `ClusterRoleBinding` |
| `gateway.networking.k8s.io` | `Gateway`, `GatewayClass`, `ListenerSet`, `HTTPRoute`, `GRPCRoute`, `TLSRoute`, `TCPRoute`, `UDPRoute`, `ReferenceGrant` |
| `gateway.k8s.aws` | `LoadBalancerConfiguration` |
| `gateway.envoyproxy.io` | `EnvoyProxy` |
| `cilium.io` | `CiliumGatewayClassConfig` |
| `gateway.nginx.org` | `NginxProxy` |

- Any version of the group is read. The legacy `extensions` group is read
  for the kinds it served: `Deployment`, `DaemonSet`, `ReplicaSet`,
  `Ingress`, and `NetworkPolicy`. An `Ingress` of a version before
  `networking.k8s.io/v1` names its backends with `serviceName` and
  `servicePort`, and its default backend in `spec.backend`.
- A resource of one of these kinds in another group is a
  `k8s.resource_kind_unmodeled` gap that names the group, as in
  `Resource kind NetworkPolicy of projectcalico.org is not modeled`. It adds
  no node or relationship: a Calico `NetworkPolicy` isolates no workload, and
  a `Role` of an operator is not an RBAC Role.
- A manifest without `apiVersion` is read as the built-in kind.
- A `LoadBalancerConfiguration`, an `EnvoyProxy`, a
  `CiliumGatewayClassConfig`, or an `NginxProxy` only configures a Gateway.
  One of another group, or without `apiVersion`, is not taken for that of
  its controller: it is not read and leaves no gap.
- A `ConfigMap` is read only when a Gateway names it in
  `spec.infrastructure.parametersRef`, or when it carries the label
  `gateway.istio.io/defaults-for-class`, which makes it the defaults of an
  Istio Gateway class. Only its `service` key is read then. The ConfigMap
  `aws-auth` of `kube-system` is read for the IAM identities that it lets in.
  Any other ConfigMap is not read, and a ConfigMap of any shape does not fail a scan.
- The kinds that are gaps by name, such as `XListenerSet` or `Rollout`, are
  gaps in any group.

A resource of any other kind is not read and leaves no gap. Every resource
that is not evaluated is counted, whether it is a gap or not: the summary
shows the count together with that of
Terraform resources (see [Scan coverage](#scan-coverage)), as in
`complete (4 inputs, 0 gaps, 12 resources not modeled)`. A `ConfigMap` or a
custom resource definition is such a resource. A document without a `kind` and
an `apiVersion` is none, and neither is one of `kustomize.config.k8s.io`.

### Ingresses of the AWS Load Balancer Controller

An Ingress whose class names the controller `ingress.k8s.aws/alb` gets an
Application Load Balancer. These decide where it is reached from:

| Decides | Read from | Which one wins |
| --- | --- | --- |
| Scheme | `scheme` of the `IngressClassParams`, annotation `alb.ingress.kubernetes.io/scheme` | The class |
| Address ranges | `inboundCIDRs` of the `IngressClassParams`, annotation `inbound-cidrs` | The class |
| Prefix lists | `prefixListsIDs` of the `IngressClassParams`, annotation `security-group-prefix-lists` | The class |
| Security groups | Annotation `security-groups` | It makes the controller ignore ranges and prefix lists |

- The `IngressClassParams` (`elbv2.k8s.aws`) are those that
  `spec.parameters` of the `IngressClass` names. When they are not in the
  scan, are declared more than once with different content, or are of another
  kind, exposure is unknown and the scan records
  `k8s.ingress_exposure_unknown`.
- An Ingress that names its class only with the annotation
  `kubernetes.io/ingress.class` gets no parameters of a class.
- Ranges and prefix lists limit exposure as
  [described below](#what-an-entry-asks-of-a-request).

### What an entry asks of a request

A public load balancer often lets in only some addresses, or only requests
that meet a condition. Both are part of the relationship from the hostname to
the workload, so that losing one is a change.

**Address ranges** are part of the exposure. A public load balancer that takes
some ranges alone has the exposure of the widest of them: `public` for a range
of every address, `private` for private ranges, and `unknown` for any other.
The basis says so, as in
`ALB ingress scheme internet-facing, limited to 198.51.100.0/24`. The manifest
says who gets in, so this is no coverage gap. `no_new_public_ingress` blocks
unknown exposure by default, also for such an entry when it is new. More than
20 ranges are written as their number and digest. The content of a prefix
list is not in a manifest, so prefix lists alone make the exposure `unknown`.
Ranges are read from:

- `spec.loadBalancerSourceRanges` of a Service, or its annotation
- the Ingress and its class parameters, for the AWS Load Balancer Controller
- `sourceRanges` and `securityGroupPrefixes` of a `LoadBalancerConfiguration`
- `loadBalancerSourceRanges` of the Service settings of an `EnvoyProxy`, a
  `CiliumGatewayClassConfig`, or an `NginxProxy`, or the annotation that a
  Gateway puts on its Service

**Conditions** are the `restrictions` of the relationship:

| Restriction | Read from |
| --- | --- |
| `TLS Terminate`, `TLS Passthrough` | A listener of protocol `HTTPS` or `TLS`, with its mode |
| `client certificate of <names>` | `spec.tls.frontend` of a Gateway, or `tls.frontendValidation` of a listener, for `HTTPS`. Not with `mode: AllowInsecureFallback`, which lets a client without one through. |
| `<path or method> with header <name> is sha256:<digest>`, and the same with `parameter <name>` or `method <name>` | The `matches` of an `HTTPRoute` or `GRPCRoute`. `like` stands for a regular expression. The value can be a shared secret, so only the start of its digest is written. |
| `filter ExternalAuth by <namespace>/<name>:<port>`, `filter ExtensionRef <group>/<kind> <name>`, or `filter <type>` | A filter of a rule or a backend that can refuse a request or answer it. Filters that only change, copy, or rewrite one are left out. |
| `weight 0` | A backend that gets no requests |
| `no ReferenceGrant` | A backend in another namespace without a grant in the scan |
| `ALB authentication oidc`, `ALB authentication cognito` | The annotation `alb.ingress.kubernetes.io/auth-type` of the Service or, without one there, of the Ingress. Not with `auth-on-unauthenticated-request: allow`. |
| `security groups <IDs>` | The annotation `security-groups` of an Ingress, or `securityGroups` of a `LoadBalancerConfiguration` |
| `refuses source ranges <ranges>` | A `CiliumGatewayClassConfig` whose `loadBalancerSourceRangesPolicy` is `Deny` |

- A relationship that **loses** a restriction, or has another in its place,
  shows as removed and added, scores as new, and is blocked as new public
  ingress. The finding carries `restrictions_removed`.
- One that only **gains** restrictions, or that is no longer public and
  otherwise the same, scores 1 with `access_not_widened`, and
  `no_new_public_ingress` passes it.
- A hostname that several listeners serve has only the restrictions that all
  of them share. Adding a plain `HTTP` listener beside an `HTTPS` one
  therefore removes `TLS Terminate`.
- A restriction is recorded as it is written and is not evaluated. The scan
  does not read what an `ExtensionRef` names, whether an authentication
  service refuses anyone, what a security group allows, or which certificates
  a certificate authority has signed. A change of the resource that a
  restriction names is not reported.
- Annotations of other Ingress controllers, such as those of ingress-nginx for
  sign-in or allowed addresses, are not read.

### Gateway API

An `HTTPRoute`, `GRPCRoute`, `TLSRoute`, `TCPRoute`, or `UDPRoute` is read
like an Ingress rule:

- **Endpoints.** Each hostname that a Gateway serves the route under is an
  `endpoint:<hostname>` node. A `TCPRoute` or a `UDPRoute` has no hostnames,
  so it is served under the hostname of its listener, or `*`.
- **Calls.** Each `backendRefs` entry that names a Service is a `calls`
  relationship from each endpoint to `workload:<namespace>:<service>`. So is
  the backend of a `RequestMirror` filter of an `HTTPRoute` or `GRPCRoute`,
  whose reason says `mirrored`.
- **Reason.** The reason names the kind, the paths or gRPC methods of the
  rule, the port, and the Gateway with its class, as in
  `HTTPRoute ingress path /api (PathPrefix) to port 80; Gateway shop/edge class nginx`
  or `TLSRoute ingress to port 443; Gateway shop/edge class nginx`.
  A route that moves to another Gateway, or a Gateway that changes its class,
  therefore shows as the relationship removed and added.
- **Restrictions.** What a rule, a backend, or a listener asks of a request
  besides is listed on the call, see
  [What an entry asks of a request](#what-an-entry-asks-of-a-request).
- **Parents.** A route is served by the Gateways and ListenerSets in its
  `parentRefs` that accept it. A route without a parent adds nothing. A
  route with several is a call through each that accepts it.
- **Default Gateways.** A route that sets `useDefaultGateways: All` is also
  served by the Gateways of the scan that set `defaultScope: All`, see
  [Default Gateways](#default-gateways).

#### Which routes a Gateway serves

A route is attached to a Gateway when at least one listener that it names
allows it, as the Gateway API defines. A route that no listener allows adds
no endpoint and no call, and leaves no gap, since the Gateway does not serve
it. Nothing in a report mentions such a route, as nothing mentions a route
without a parent.

Routes are often kept in another repository than their Gateway, so a scan can
hold the Gateway alone. Each Gateway and each ListenerSet is therefore a node,
`endpoint:gateway:<namespace>:<name>` or
`endpoint:listener_set:<namespace>:<name>`. It records its exposure, its
listeners, and from which namespaces each takes routes.

- A listener that takes routes from more namespaces than before, such as from
  `Same` to `All` or to a selector, scores 3, and 6 when the Gateway is
  public. So does a selector that differs, which may take any namespace, and
  a Gateway that is more exposed than before. The finding carries
  `gateway_namespaces_widened` or `gateway_exposure_widened`.
- A new Gateway scores 3, and 6 when it is public and takes routes from other
  namespaces than its own.
- Any other change scores 1 with `access_not_widened`. Its effect on a route
  of the scan is on the calls of that route.

| Evaluated | Rule |
| --- | --- |
| `sectionName` and `port` of the parent | Only the listeners of that name and that port are asked. Without either, every listener is. |
| `allowedRoutes.namespaces.from` | `Same`, the default, takes routes of the namespace of the Gateway. `All` takes every namespace. `Selector` takes the namespaces whose labels match `selector`, and none without a selector. |
| `allowedRoutes.kinds` | A listener that lists kinds takes those. Otherwise its protocol decides, see below. |
| Hostnames | A listener without a hostname serves every hostname of the route, or `*` for a route without one. A listener with a hostname serves the hostnames of the route that it shares, and its own for a route without one. A route with hostnames of which the listener shares none is not attached to it. |

A listener that lists no kinds takes the route kinds of its protocol:

| Protocol | Route kinds |
| --- | --- |
| `HTTP`, `HTTPS` | `HTTPRoute`, `GRPCRoute` |
| `TLS` | `TLSRoute`, `TCPRoute` |
| `TCP` | `TCPRoute` |
| `UDP` | `UDPRoute` |
| Any other | Every kind, since the protocol belongs to an implementation |

- A wildcard such as `*.example.com` takes `a.example.com` and
  `a.b.example.com` and not `example.com`. Where a wildcard meets a name it
  takes, or a narrower wildcard, the narrower one is the endpoint.
- A `Selector` is matched against the labels of the `Namespace` manifest in
  the scan. Every namespace also carries `kubernetes.io/metadata.name`. When
  the selector needs a label and the Namespace is not in the scan, the route
  is served and the scan records `k8s.route_attachment_unresolved`.
- A Gateway without listeners serves nothing.
- A `hostnames` field on a `TCPRoute` or `UDPRoute` is not part of the kind
  and is ignored, as are filters on a rule of a `TLSRoute`, `TCPRoute`, or
  `UDPRoute`.
- A `from` value other than the four, and a selector that cannot be read,
  fail the scan and name the manifest of the Gateway or ListenerSet.

#### Listeners that a ListenerSet adds

A `ListenerSet` adds listeners to the Gateway that its `parentRef` names. A
route reaches them only by naming the ListenerSet as its parent
(`group: gateway.networking.k8s.io`, `kind: ListenerSet`). A route that
names the Gateway is asked of the listeners of the Gateway alone.

- **The Gateway must take the ListenerSet.** `allowedListeners.namespaces.from`
  of the Gateway is `None` by default, which takes no ListenerSet. `Same`
  takes those of the namespace of the Gateway, `All` every namespace, and
  `Selector` the namespaces whose labels match. A route through a
  ListenerSet that its Gateway does not take adds nothing.
- **The listeners of the set decide as those of a Gateway do.** `Same` on
  one of them means the namespace of the ListenerSet.
- **Exposure is that of the Gateway.** The reason names both, as in
  `HTTPRoute ingress path / (PathPrefix) to port 80; ListenerSet team/extra of Gateway infra/edge class nginx`.
- A `parentRef` without a namespace names a Gateway in the namespace of the
  ListenerSet.
- When the Gateway selects by label and the Namespace of the ListenerSet is
  not in the scan, the route is served and the scan records
  `k8s.route_attachment_unresolved`.
- A ListenerSet that no route names adds its own node and no call.
- Two listeners that conflict, such as one port with two protocols, are both
  read: the scan does not work out which of them the controller accepts.

#### Default Gateways

A Gateway with `defaultScope: All` claims every route that sets
`useDefaultGateways: All`, without the route naming it.

- **The usual rules hold.** A default Gateway serves the route only where a
  listener allows it, by namespace, kind, and hostname. It is asked of all
  its listeners, also when the route names one of them as a parent. The
  listeners of a ListenerSet are not asked.
- **It adds to the parents.** The route is served by the parents it names
  and by every default Gateway of the scan. One that the route also names
  serves it once.
- **A scan without a default Gateway cannot reject the route.** The route
  asks to be published, and default Gateways are often kept in another
  repository. When the scan holds no Gateway with `defaultScope: All`, the
  route is an endpoint for each of its hostnames, or `*`, with `unknown`
  exposure, and the scan records `k8s.route_gateway_unresolved`.
- **A scan with a default Gateway is taken to hold all of them.** A default
  Gateway that is kept elsewhere is then not seen, as a Gateway that a
  route does not name cannot be missed.
- `useDefaultGateways: None`, or no value, asks for none. Any other value
  is a scope the API does not define: the scan records
  `k8s.route_parent_unmodeled` and reads the parents the route names.

#### Where a Gateway is reached from

Whether an endpoint can be reached from the internet depends on the load
balancer that the controller behind the class of the Gateway creates. For a
controller of a cloud provider it is established only when the scan is told
the provider of the cluster, and only in these cases:

| Provider | What decides | Exposure |
| --- | --- | --- |
| `--kubernetes-provider gke` | Class `gke-l7-rilb`, `gke-l7-rilb-mc`, or `gke-l7-cross-regional-internal-managed-mc` | `private` |
| `--kubernetes-provider gke` | Class `gke-l7-global-external-managed`, `gke-l7-regional-external-managed`, `gke-l7-gxlb`, the `-mc` class of each, or `asm-l7-gxlb` | `public` |
| `--kubernetes-provider azure` | Class `azure-alb-internal` of Application Gateway for Containers, on a Gateway without `spec.addresses` | `private` |
| `--kubernetes-provider azure` | Class `azure-alb-external` | `public` |
| `--kubernetes-provider aws` | A class of the AWS Load Balancer Controller, and no `scheme` or `scheme: internal` in its `LoadBalancerConfiguration` | `private` |
| `--kubernetes-provider aws` | A class of the AWS Load Balancer Controller, and `scheme: internet-facing` | `public` |

- The basis says what decided, as in `GKE Gateway class gke-l7-rilb`,
  `Application Gateway for Containers class azure-alb-internal`,
  `AWS Load Balancer Controller scheme internet-facing`, or
  `AWS Load Balancer Controller default scheme internal`.
- A class is taken at its word only when the scan is told the provider.
  A class name is a name, and a cluster of another provider can hold a class
  called `gke-l7-rilb`.
- `no_new_public_ingress` blocks unknown exposure by default. A Gateway that
  serves no route is a node without calls, and no gap.
- Source ranges and security groups limit who gets in, see
  [What an entry asks of a request](#what-an-entry-asks-of-a-request).
- Scan both sides of a comparison with the same provider: the exposure of a
  relationship is part of what identifies it.

**GKE and Azure.** The class fixes the load balancer.

- A `GatewayClass` of that name in the scan must name the controller of the
  provider: `networking.gke.io/gateway` on GKE,
  `alb.networking.azure.io/alb-controller` on Azure. One that names another
  controller, or none, establishes nothing. A scan without the
  `GatewayClass` relies on the provider, which installs these classes.
- On Azure, a Gateway of the internal class that names a frontend of its own
  in `spec.addresses` establishes nothing: that frontend was created outside
  the cluster, and the class does not describe it.
- The GKE class `gke-td` establishes nothing: it is the class of the
  service mesh, and the GKE documentation does not say where its Gateway is
  reached from.

**AWS.** A class of the AWS Load Balancer Controller has any name, so the
`GatewayClass` must be in the scan and name `gateway.k8s.aws/alb` or
`gateway.k8s.aws/nlb`. The scheme of the load balancer is the `scheme` of a
`LoadBalancerConfiguration` (`gateway.k8s.aws`), and `internal` when none
sets it.

- The configuration is the one that `spec.parametersRef` of the
  `GatewayClass` names, with its namespace, and the one that
  `spec.infrastructure.parametersRef` of the Gateway names, in the namespace
  of the Gateway.
- When both set a scheme, that of the class wins, unless the configuration
  of the class says `mergingMode: prefer-gateway`. A side that sets none
  leaves it to the other.
- `sourceRanges`, `securityGroups`, and `securityGroupPrefixes` are taken the
  same way, each from one side whole. `securityGroups` make the controller
  ignore the other two. An empty `sourceRanges` admits nobody. A network load
  balancer with `disableSecurityGroup` has nothing that holds the ranges, so
  they are not read.
- Nothing is established when a configuration that is referenced is not in
  the scan, when a reference names another group or kind or, on the class,
  no namespace, when the scheme or the merging mode is not one the
  controller defines, or when the `GatewayClass` or a configuration is
  declared more than once with different content.

**Istio, Envoy Gateway, Cilium, and NGINX Gateway Fabric.** These
controllers run in the cluster and create a Service for each Gateway, with
the annotations of `spec.infrastructure.annotations` on it. The Service is
of type `LoadBalancer` unless a resource of the controller says otherwise,
and the cloud provider then creates the load balancer its annotations ask
for. The exposure of the Gateway is read as that of such a Service:

| What decides | Exposure |
| --- | --- |
| The Service is of type `ClusterIP`, with or without `--kubernetes-provider` | `private` |
| The Service is a `LoadBalancer` whose annotations hold the internal annotation of the provider the scan is told, as for a [Service](#node-identity) | `private` |
| The Service is a `LoadBalancer`, the scan is told the provider, and no annotation declares an internal scheme | `public` |

- The `GatewayClass` must be in the scan and name the controller:
  `istio.io/gateway-controller`,
  `gateway.envoyproxy.io/gatewayclass-controller`,
  `io.cilium/gateway-controller`, or
  `gateway.nginx.org/nginx-gateway-controller`. A class name such as `istio`
  does not say which controller serves it.
- The basis names the controller and what decided, as in
  `Istio Gateway Service with an internal scheme`,
  `Cilium Gateway Service without an internal scheme`, or
  `NGINX Gateway Fabric Gateway Service type ClusterIP`.
- A `ClusterIP` Service has no address outside the cluster. Whatever is put
  in front of it, such as an Ingress or another Service, is read on its own
  when it is in the scan. A front that the scan does not hold, such as a
  tunnel, is not seen.

Each controller has a resource that configures the Service. The scan reads
these, and only what they say of the Service: a Deployment, a DaemonSet, or
the proxy configuration they also hold is not read.

| Controller | Resource | Named by | Read |
| --- | --- | --- | --- |
| Istio | `ConfigMap` of the core group | `spec.infrastructure.parametersRef` of the Gateway, in the namespace of the Gateway. For class defaults, the label `gateway.istio.io/defaults-for-class` with the class name, in `istio-system`. | The `service` key, a patch of the Service: `metadata.annotations`, `spec.type`, `spec.loadBalancerClass` |
| Istio | The Gateway | | The `networking.istio.io/service-type` annotation |
| Envoy Gateway | `EnvoyProxy` (`gateway.envoyproxy.io`) | `spec.parametersRef` of the `GatewayClass`, with its namespace, or `spec.infrastructure.parametersRef` of the Gateway, in the namespace of the Gateway | `spec.provider.type`, `spec.mergeGateways`, `spec.mergeType`, and under `spec.provider.kubernetes.envoyService`: `type`, `annotations`, `loadBalancerClass`, `loadBalancerSourceRanges`, and `patch`, a patch of the Service: `metadata.annotations`, `spec.loadBalancerClass` |
| Cilium | `CiliumGatewayClassConfig` (`cilium.io`) | `spec.parametersRef` of the `GatewayClass`, with its namespace | Under `spec.service`: `type`, `loadBalancerClass`, `loadBalancerSourceRanges`, `loadBalancerSourceRangesPolicy` |
| NGINX Gateway Fabric | `NginxProxy` (`gateway.nginx.org/v1alpha2`) | `spec.parametersRef` of the `GatewayClass`, with its namespace, and `spec.infrastructure.parametersRef` of the Gateway, in the namespace of the Gateway | Under `spec.kubernetes.service`: `type`, `loadBalancerClass`, `loadBalancerSourceRanges`, and `patches`, patches of the Service: `metadata.annotations`, `spec.loadBalancerClass` |

For every controller, nothing is established when:

- A `parametersRef` names a resource that is not in the scan, that is of
  another group or kind than the controller reads, that has no name, or, on
  a `GatewayClass`, no namespace. The resource decides what the Service is,
  so the Service is not known without it.
- The `GatewayClass` or the resource is declared more than once with
  different content.
- The Service is of another type, such as `NodePort`: whether it is reached
  from outside depends on the addresses of the nodes and the firewall rules
  in front of them, which are not in the manifests, as for a `NodePort`
  Service.
- The Service has a `loadBalancerClass` and no annotation declares a scheme:
  the controller of that class chooses its own default, as for a Service.
- The Gateway sets `spec.addresses`. Istio then uses a Service made by hand
  or a fixed IP, Envoy Gateway and NGINX Gateway Fabric make them external
  IPs of the Service, and Cilium asks its address management for them. None
  of that is a scheme the annotations describe.
- An annotation on the Gateway itself (`metadata.annotations`) would change
  the load balancer if it were on the Service, when
  `spec.infrastructure.annotations` holds none: a scheme annotation of the
  provider, an internal annotation of another provider, or one that hands
  the load balancer to another controller. Whether those reach the Service
  depends on the controller, its version, and a setting of its own.
- The annotation is one of another provider, or two annotations contradict
  each other.

*Patches of the Service.* Istio, Envoy Gateway, and NGINX Gateway Fabric
each let a resource patch the Service after the controller has built it.
The scan applies a patch where it can say what the Service is afterwards:

| Controller | Patch | Types that are applied |
| --- | --- | --- |
| Istio | The `service` key of the `ConfigMap`, as YAML | A strategic merge patch, the one kind Istio applies |
| Envoy Gateway | `envoyService.patch`, with a `type` and a `value` | `StrategicMerge`, which a patch without a type is, and `JSONMerge` |
| NGINX Gateway Fabric | Each entry of `service.patches`, with a `type` and a `value`, in order | `StrategicMerge`, which an entry without a type is, `Merge`, and `JSONPatch`, a list of operations. An entry without a value is passed over, as the controller does. |

- `metadata.annotations` of a patch are added to the annotations the
  Service has, and a null value removes one. The Service has those of
  `spec.infrastructure.annotations` and, for Envoy Gateway, those of
  `envoyService.annotations`, so a patch outweighs both.
- `spec.loadBalancerClass` of a patch replaces that of the Service.
- `metadata.labels` of a patch do not decide where the Service is reached
  from and are ignored.
- Any other part of a patch establishes nothing, such as
  `spec.externalIPs`, `spec.selector`, or `metadata.name`. It can decide
  where the Service is reached from, or make a Service that the API server
  refuses, and the controller then creates none or drops the patch.
- For Envoy Gateway and NGINX Gateway Fabric, `spec.type` of a patch is
  read where it names the type the Service already has, which changes
  nothing. Any other type establishes nothing, and so does `spec.ports`.
  Both controllers set fields on the Service that the API server allows
  for one type alone, such as `externalTrafficPolicy`. Whether the API
  server takes the patched Service then depends on those fields, on
  whether the Service is created or updated, and on the version of
  Kubernetes, and the controller drops a patch or creates no Service when
  it does not. Set the type in `envoyService.type` or `service.type`
  instead, which is read.
- So does a patch that the scan cannot be sure the controller applies as
  written: a key that begins with `$`, which is a directive of a strategic
  merge patch, an annotation or label value or a `spec.loadBalancerClass`
  that is not text, a null in place of a part that is read, and a value
  that is not a mapping.
- So does a patch of a type that the controller does not define.
- A patch of the annotations leaves a `ClusterIP` Service `private`.

*JSON patches.* A `JSONPatch` entry of NGINX Gateway Fabric holds a list of
operations (RFC 6902). The scan runs them in order, as the library of the
controller does:

| Path | `add` | `replace` | `remove` |
| --- | --- | --- | --- |
| `/metadata/annotations` | Sets the annotations to the value, a mapping of text | The same, and fails when the Service has no annotations | Removes them all, and fails when the Service has none |
| `/metadata/annotations/<key>` | Sets the annotation, and fails when the Service has no annotations | Sets it, and fails when the Service does not have it | Removes it, and fails when the Service does not have it |
| `/spec/loadBalancerClass` | Sets the class | Sets it, and fails when the Service has none | Removes it, and fails when the Service has none |
| `/spec/type` | Read where the value is the type the Service already has | The same | Establishes nothing |

- In a key, `~1` stands for a slash and `~0` for a tilde, so the path of
  `service.beta.kubernetes.io/aws-load-balancer-scheme` ends in
  `service.beta.kubernetes.io~1aws-load-balancer-scheme`.
- The Service has annotations before the first patch only when
  `spec.infrastructure.annotations` of the Gateway holds one. A patch that
  adds a single key to a Service without annotations fails, so add the
  whole of `/metadata/annotations` there. Annotations whose key begins
  with `app.kubernetes.io/`, `gateway.networking.k8s.io/`, or
  `gateway.nginx.org/` are not counted: later releases of the controller
  keep some of those keys for themselves and do not copy them.
- An operation that fails establishes nothing. The controller then creates
  the Service without any of its patches, the earlier ones included, so
  the Service is not the one the `NginxProxy` describes.
- So does `test`, `move`, or `copy`, an operation on any other path, an
  operation without a path, a value that is not text where text belongs,
  and a `JSONPatch` whose value is not a list. `test`, `move`, and `copy`
  read parts of the Service that the scan does not hold, and another path
  can decide where the Service is reached from, such as
  `/spec/externalIPs`.

*Istio.*

- The patch of the class defaults is applied first, then that of the
  ConfigMap the Gateway names. `spec.type` of a patch is read and outweighs
  the `networking.istio.io/service-type` annotation, and `spec.ports` is
  ignored, with or without a `$patch` directive in it. A `service` key that
  is not a YAML mapping establishes nothing.
- A ConfigMap without a `service` key leaves the Service as the Gateway
  describes it.
- Class defaults are read when one ConfigMap carries the label for the class
  and it is in `istio-system`. One in another namespace establishes nothing,
  since it can be in the root namespace of an installation that renamed it.
  So does more than one for a class: the order Istio applies them in is not
  defined.
- A `spec.parametersRef` on the `GatewayClass` establishes nothing. Istio
  reads none there.

*Envoy Gateway.*

- The annotations of `envoyService.annotations` are added to those of
  `spec.infrastructure.annotations` and outweigh them.
- Nothing is established when `spec.provider.type` is not `Kubernetes`.
- When the `GatewayClass` and the Gateway each name an `EnvoyProxy`, that of
  the Gateway replaces that of the class, whatever that of the class says
  of the Service. An `EnvoyProxy` of the Gateway without a `spec.provider`
  therefore gives the default Service, a `LoadBalancer`.
- An `EnvoyProxy` of the Gateway that sets `spec.mergeType` to
  `StrategicMerge` or `JSONMerge` is merged into that of the class by
  Envoy Gateway 1.8 and later, where that of the class sets a
  `spec.provider`. Earlier releases take that of the Gateway alone. The
  scan builds the Service both ways and establishes an exposure only
  where the two agree, so the result holds for every release. In the
  merge, a setting of the Gateway replaces that of the class, the
  annotations of `envoyService.annotations` are merged key by key, and an
  `envoyService` of the Gateway without a `type` is a `LoadBalancer`,
  which the API server writes into it. A `patch` on both, or one of the
  Gateway that holds a null, establishes nothing: the two patches are
  merged member by member, and a patch that is new to the class loses its
  nulls. Any other `spec.mergeType` but `Replace` establishes nothing. A
  `spec.mergeType` on the `EnvoyProxy` of the class says how it is laid
  over the defaults of the installation and changes nothing here.
- `spec.mergeGateways: true` on the `EnvoyProxy` of the class gives every
  Gateway of the class one Service. Its type is that of the `EnvoyProxy` of
  the class, and the parameters of a Gateway are not read. Such a Gateway
  is `private` when that type is `ClusterIP`. Behind a load balancer the
  one Service takes the annotations of `spec.infrastructure.annotations`,
  and the IP addresses of `spec.addresses` as external IPs, from whichever
  Gateway of the class the controller handles last, whatever the
  `EnvoyProxy` says of the scheme. A Gateway of the class need not be in
  the scan, so this establishes nothing unless the scan is told that it
  holds them all, see "Gateways that share one Service" below.
- `spec.mergeGateways` that is not `true` or `false`, or that is set on the
  `EnvoyProxy` of a Gateway, establishes nothing.

*Cilium.*

- `spec.service.type` is `LoadBalancer` or `NodePort`, and only the first
  establishes an exposure.
- A `spec.infrastructure.parametersRef` on the Gateway establishes nothing.
  Cilium reads its configuration from the class alone.

*NGINX Gateway Fabric.*

- The `GatewayClass` must name an `NginxProxy` of
  `gateway.nginx.org/v1alpha2` that is in the scan. That version came with
  release 2.0, the first that creates a Service for each Gateway. Before
  it, one Service made by the Helm chart served every Gateway, so a class
  without an `NginxProxy`, or with one of another version, establishes
  nothing.
- The `NginxProxy` of the Gateway is merged over that of the class. The type
  is that of the Gateway when its `NginxProxy` has a `kubernetes.service`,
  where a type that is left out is `LoadBalancer`, and that of the class
  otherwise. The `loadBalancerClass` is that of the Gateway when it sets
  one, and that of the class otherwise.
- The `patches` are those of the `NginxProxy` of the Gateway when it has
  any, and those of the class otherwise. The list of the Gateway takes the
  place of that of the class as a whole, so no patch of the class is
  applied beside one of the Gateway. One case establishes nothing: an
  entry of the Gateway without a `value` at a position where the class has
  an entry with one. The controller lays the one list over the other entry
  by entry, and such an entry would keep the value of the class under a
  type of its own.

**Assumption.** Each controller also has settings of its installation that
no manifest of a Gateway shows, such as the host network mode of Cilium,
the default `EnvoyProxy` of an Envoy Gateway installation, or replaced
templates in Istio. The scan takes the controller to run with the defaults
of its installation, in a version that reads what the scan reads: Istio
1.26, Envoy Gateway 1.1, and NGINX Gateway Fabric 2.0, or later, and NGINX
Gateway Fabric 2.1 or later where an `NginxProxy` has `patches`. An older
Istio ignores the ConfigMaps, an older Envoy Gateway the `EnvoyProxy` of a
Gateway, and NGINX Gateway Fabric 2.0 the `patches`. Among the defaults is
the `EnvoyProxyPatch` runtime flag of Envoy Gateway, which is on: an
installation that turns it off creates the Service without the patch.

*Gateways that share one Service.* Name a class with
`--complete-gateway-class`, on `scan` and on `pr-diff`, to say that the
scan holds every Gateway of that class. Repeat the option for several
classes:

```bash
boundarydiff scan --path . --out out --kubernetes-provider aws \
  --complete-gateway-class shared --require-complete
```

Merged Gateways of Envoy Gateway behind a load balancer then have an
exposure when the scan can rule out that another Gateway of the class
changes it:

- No Gateway of the class sets `spec.addresses`.
- Each Gateway of the class gives the one Service the same exposure. The
  scan builds the Service once for each of them, with its
  `spec.infrastructure.annotations`, and all of the results have to be
  `private`, or all of them `public`. A scheme in
  `envoyService.annotations` or in the patch of the `EnvoyProxy` outweighs
  the annotations of every Gateway, so it decides for all of them.
- A Gateway that two manifests declare is read from both, since either can
  be the one that is applied.

The statement is the user's, and the scan cannot check it. A Gateway of the
class that is applied from another repository, or that sits in a folder
the scan was not given, makes it false, and the scan can then call a
Service `private` that this Gateway made public. Give the option only for
a class whose Gateways all come from the scanned input, and use the same
option on both sides of a comparison. Without it these Gateways stay
`unknown`. It changes nothing for a class whose Gateways each have a
Service of their own.

With the option, every Gateway manifest of a named class is read, also one
that serves no route. One with a malformed `spec.infrastructure`,
`spec.addresses`, or `metadata.annotations` fails the scan with an error
that names its manifest. A name that no `GatewayClass` can have is refused.

Every other case is `unknown` exposure, and the Gateway is a
`k8s.gateway_exposure_unknown` coverage gap. That includes a Gateway without
a class and a class of any other controller, such as the Amazon VPC Lattice
controller (`application-networking.k8s.aws/gateway-api-controller`): its
Gateway is a service network, and what reaches that is decided by its VPC
associations and auth policies, which are AWS resources and not in the
manifests.

A reference that the scan cannot confirm is still a call, with a gap:

| Code | Recorded when |
| --- | --- |
| `k8s.gateway_exposure_unknown` | The Gateway serves a route, itself or through a ListenerSet, and its exposure is not established. Recorded once for the Gateway. |
| `k8s.route_attachment_unresolved` | A listener selects the namespaces of its routes by label, or a Gateway those of its ListenerSets, and the labels of that namespace are not in the scan input. The route is served. |
| `k8s.route_gateway_unresolved` | A parent Gateway or ListenerSet, or the Gateway of a parent ListenerSet, is absent from the scan input, or the route asks for default Gateways and the scan input holds none. |
| `k8s.route_service_unresolved` | A backend Service is absent from the scan input. |
| `k8s.route_reference_not_granted` | A backend is in another namespace, and no `ReferenceGrant` in that namespace allows routes of this kind and namespace to use the Service. |
| `k8s.route_backend_unmodeled` | A backend is not a Service of the core group, or has no name. No call is recorded. |
| `k8s.route_parent_unmodeled` | A parent is not a Gateway or a ListenerSet, such as the Service parent of a mesh route, the parent of a ListenerSet is not a Gateway, or the route asks for default Gateways of a scope the API does not define. Nothing is recorded for that parent. |

A parent that is absent from the scan cannot reject a route, so the route is
an endpoint for each of its hostnames, or `*`. A ListenerSet in the scan
whose Gateway is absent still decides by its own listeners.

### Exposure kinds of other projects

An OpenShift `Route` (`route.openshift.io`) and an Istio `VirtualService`
(`networking.istio.io`) are read. Each host is an endpoint that calls the
Services behind it, with `unknown` exposure: the router, or the gateway that
an Istio `Gateway` selects, is not in the manifests. The resource is a
`k8s.route_exposure_unknown` coverage gap.

- **Route.** The Services are those of `spec.to` and `alternateBackends`. A
  Route without a host is `*`, and one with the `wildcardPolicy` `Subdomain`
  is `*.example.com`. The allowlist of the annotation
  `haproxy.router.openshift.io/ip_allowlist` or `ip_whitelist` is a
  restriction of the relationship (see
  [What an entry asks of a request](#what-an-entry-asks-of-a-request)).
- **VirtualService.** The Services are the destinations and the mirrors of
  `http`, `tls`, and `tcp`, and those of a VirtualService that a rule
  delegates to. A condition of every match besides the path, such as a
  header, is a restriction, shown by the names of its fields and a digest.
  A destination that is no Service name is a `k8s.route_backend_unmodeled`
  gap.
- A VirtualService without `gateways`, or with `mesh` alone, is no entry. It
  is a `k8s.resource_kind_unmodeled` gap, because it can send the calls of a
  workload to another Service. So is one without a host that no other in the
  scan delegates to.

A resource of any other of these kinds publishes a Service or a workload and
is not read. It is a `k8s.resource_kind_unmodeled` gap that names its group,
as in `Resource kind HTTPProxy of projectcontour.io is not modeled`, and the
scan is incomplete. It is also an endpoint of its own,
`endpoint:unread:HTTPProxy.projectcontour.io:shop:web`, that records a digest
of its content, so a new one and a change of one are findings:

| Project | Kinds |
| --- | --- |
| Istio | `VirtualService` of any other group, and `Gateway` of any group but `gateway.networking.k8s.io` |
| Knative | `Service` and `Route` of `serving.knative.dev`, `DomainMapping` |
| Traefik | `IngressRoute`, `IngressRouteTCP`, `IngressRouteUDP` |
| Contour | `HTTPProxy` |
| NGINX Ingress Controller | `VirtualServer`, `TransportServer` |
| Emissary | `Mapping` of `getambassador.io`, `TCPMapping` |
| APISIX | `ApisixRoute` |
| Kong | `TCPIngress`, `UDPIngress` |
| Skipper | `RouteGroup` |
| AWS Load Balancer Controller | `TargetGroupBinding` |
| GKE | `MultiClusterIngress` |

A kind without a group in this table is matched by name in any group. `Route`,
`Mapping`, and the `Service` of Knative are too general for that and are
matched in their group only, so one without `apiVersion` is not recognized.

### Network policy peers outside the scan

A rule of a NetworkPolicy, or an `Allow` rule of the admin tier of a
[cluster-wide policy](#cluster-wide-network-policies), often names pods that
are deployed from another repository: a platform repository admits the
`monitoring` namespace, and the workloads of that namespace live elsewhere.
A peer that selects no workload of the scan is therefore a node of its own,
so that the relationship exists and a diff shows it:

| Peer | Node |
| --- | --- |
| Every pod of namespaces that the peer names by `kubernetes.io/metadata.name`, with `matchLabels` or with `In` | `endpoint:namespace:monitoring`, one node for each namespace |
| Any other peer | `endpoint:pods:<namespace selector>:<pod selector>`, as in `endpoint:pods:team=ops:app=scraper` |

- A selector is written in the form that kubectl takes, with its
  requirements sorted and each written once: `app=db`, `app in (cache,db)`,
  `app notin (api,web)`, `legacy` for `Exists`, and `!legacy` for
  `DoesNotExist`, joined by commas. An `In` with one value is `app=db`. The
  selector of everything is empty, so `endpoint:pods:team=ops:` stands for
  every pod of the namespaces with `team=ops`.
- A peer of a NetworkPolicy without a `namespaceSelector` selects pods of
  the namespace of the policy, which is then the namespace it names:
  `endpoint:pods:kubernetes.io/metadata.name=shop:app=db`.
- A peer that names its namespaces is read namespace by namespace. A
  namespace in which the peer selects a workload of the scan keeps the
  relationships to its workloads, and each other namespace gets its node.
  Naming one more namespace therefore shows as a new relationship.
- Any other peer gets its node only if it selects no workload of the scan at
  all. A declared Namespace whose labels it selects, and in which it selects no
  workload of the scan, gets a node either way, so that giving a namespace the
  label that a policy admits shows as a new relationship. The selector of
  every namespace is left out of this. A selector that selects one records the relationships to the
  workloads it selects, and is recorded on the workload that admits it (see
  [What the policies of a workload select](#what-the-policies-of-a-workload-select)).
- A peer that may select a workload, because the manifests do not show the
  labels that decide it, stays a `k8s.network_policy_unresolved` gap and
  gets no node for the namespace of that workload.
- The relationship has private exposure, with the basis
  `NetworkPolicy selects pods outside the scan`, and is scored as the same
  rule is for a workload of the scan. Its reason names the peer, as in
  `NetworkPolicy ingress on all ports with peer namespace monitoring`. The
  node is new with the first rule that names the peer, and is then a
  finding of its own, as any new endpoint is.
- The admin tier is read in order for these peers too. A `Pass` that may take
  some of the pods keeps the relationship of a NetworkPolicy standing after a
  `Deny`. A `Deny` or a `Pass`
  before an `Allow` leaves no relationship where it certainly takes every
  pod of the peer: it selects every pod, names the same namespace, or is
  written with the same selector. A `Deny` for all ports likewise takes away
  the relationship that a NetworkPolicy declares with such a peer, and the
  node with it where no other relationship names the peer. A rule
  that only may take the pods, for example by a namespace label that no
  Namespace manifest shows, leaves the relationship standing. Declare the
  Namespace with its labels to have it decided.
- A node for a peer is written only for a policy that selects a workload, and
  the baseline tier adds no relationship. The policy itself has a node where
  it selects none (see
  [Policies without a workload](#policies-without-a-workload)).
- A selector that the API does not accept stops the scan, as any other
  malformed NetworkPolicy does: an operator that is none of the four, a
  label or a value that is not text, or values where the operator takes
  none. Before 0.40.0 this depended on whether a workload was compared with
  the part that is wrong.
- A snapshot of a version before 0.40.0 holds none of these nodes. The first
  diff across the upgrade reports each as a new node with a new
  relationship, so regenerate both sides with one version.

#### What the policies of a workload select

The relationships of a policy show the workloads of the scan that a selector
takes, and not the pods that it takes elsewhere. Changing `team=ops` to
`team in (ops,partners)`, or to the selector of every namespace, can leave
them all as they are. Each workload that a NetworkPolicy selects in a
direction therefore records the selectors that are admitted in it, as
`network_peers`: those of its NetworkPolicies and of the `Allow` rules of the
admin tier, with their ports. Pods on the host network have no record.

- A diff reports a selector that the base is not shown to have admitted, with
  the signal `network_peers_widened` and 3 points for ingress or 1 for
  egress. A widened ingress is a medium finding. The reason is
  `Network policy peers widened: ingress admits pods that the base did not
  show as admitted`.
- A selector is no wider when one selector of the base takes everything that
  it takes, on the same ports or more: it asks for the same labels and more,
  or for fewer values. Anything else is reported, such as a selector that two
  of the base cover only together, or one that names other labels for the same
  pods. The scan does not know the pods of a cluster, so it says that the
  access is not shown to be the same, not that it is wider.
- A change that only narrows or removes a selector modifies the workload with
  a score of 1. A selector that is narrowed until it selects no workload of
  the scan gets a node, and its relationship then has a score of 1 and the
  signal `access_not_widened`.
- A peer that has a node of its own is recorded and not reported again: its
  relationship is the finding. An address range is not recorded, since it
  always has a node.
- A `Pass` of the admin tier hands its peers on to NetworkPolicy, so they
  reach no later `Allow`. The record of an `Allow` lists the `Pass` rules
  before it as `after_pass`, and removing one is reported like a wider
  selector.
- What an earlier `Deny` of the admin tier takes from a selector is not
  subtracted, except that a direction in which a `Deny` covers every pod has
  no record.
- The record of a direction is limited to 16384 characters, so that the size
  of an artifact is bounded by its number of workloads. A longer one is
  replaced by its SHA-256 digest, and any change of it is reported.
- A snapshot of a version before 0.48.0 has no record. Compared as the base it
  shows no widened selector, and the first diff across the upgrade reports
  each isolated workload as a modified node with a score of 1. Compared as the
  head it reads as wider, so regenerate both sides with one version.

#### Policies without a workload

A repository that holds the policies of a cluster often holds none of its
workloads. A NetworkPolicy or a policy of the
[cluster-wide kinds](#cluster-wide-network-policies) that selects no workload
of the scan, and may select none, is a node of its own, and a
`k8s.network_policy_unresolved` gap:

| Policy | Node |
| --- | --- |
| NetworkPolicy `deny` of the namespace `shop` | `boundary:network_policy:shop:deny` |
| AdminNetworkPolicy `gate` | `boundary:cluster_network_policy:AdminNetworkPolicy:gate` |

- The node carries what the policy alone gives the pods that it selects, in
  the records of a workload: `network_isolation` and `network_peers`, with the
  address ranges, for a NetworkPolicy, and `cluster_network_deny`,
  `cluster_network_rules` and `network_peers` for a cluster-wide one.
  `policy_subject` holds the selectors of the subject, and `policy_order` the
  tier and the priority of a cluster-wide policy.
- A change of the node starts at a score of 1 and is compared like that of a
  workload: isolation that is given up, a `Deny` that covers less, a selector
  that admits more. Three signals are its own. `subject_narrowed` says that
  the policy is not shown to select all the pods that it selected, and scores
  what those pods lose. `subject_widened` says that a policy that admits peers
  selects more pods. `policy_order_changed` says that the tier or the priority
  differs.
- Removing such a policy is a finding with the change `removed`, the only one
  for a node that the head does not have. It scores 1 and 6 points for lost
  ingress isolation, 3 for egress, and for a `Deny` those of the signals
  `cluster_network_deny_reduced` and `cluster_network_deny_removed`. The
  signal is `network_policy_removed`. A policy that isolates and denies
  nothing gives no finding.
- The score is 1, with the signal `network_policy_replaced`, where the change
  shows the policy in another place: a policy node of the same scope that
  restricts as much, or a new or changed workload of the namespace that is
  isolated in the same directions and admits everything that the policy
  admitted. For a cluster-wide policy it is a workload that a `Deny` covers in
  the same directions. The scan does not record which policy isolates a
  workload, so read such a finding: the policy may be gone while the new
  workload has one of its own.
- A policy exception for the node accepts its removal as well.
- An artifact of a version before 0.52.0 has no such node. The first diff
  across the upgrade reports each as a new node, so regenerate both sides
  with one version.

### Cluster-wide network policies

The cluster-wide policies of the Kubernetes network policy API, group
`policy.networking.k8s.io`, are evaluated in these versions:

| Kind | Versions |
| --- | --- |
| `AdminNetworkPolicy`, `BaselineAdminNetworkPolicy` | `v1alpha1`, with the peers of release 0.1.7 of the API and later |
| `ClusterNetworkPolicy` | `v1alpha2`, `v1beta1` |

A cluster decides a connection in three steps:

1. The admin tier: each `AdminNetworkPolicy`, and each `ClusterNetworkPolicy`
   whose `tier` is `Admin`. The policies are read by `priority`, lowest
   number first, and the rules of a policy in the order written. The first
   rule that names the peer decides.
2. NetworkPolicy, for traffic that the admin tier did not decide.
3. The baseline tier (`BaselineAdminNetworkPolicy`, or `tier: Baseline`),
   only for a pod that no NetworkPolicy selects.

What the scan records of the admin tier:

- An `Allow` rule (`Accept` in a `ClusterNetworkPolicy`) is a relationship
  between each subject and each peer, whatever a NetworkPolicy says. Its
  reason names the kind, as in
  `AdminNetworkPolicy ingress on TCP 443 with peer selected workload`.
- A `Deny` rule for all ports takes away the relationships that a
  NetworkPolicy declares between the same subject and peer in the same
  direction. Removing the rule shows them as new relationships.
- A `Pass` rule hands the peer on to NetworkPolicy, so no later rule of the
  tier decides for it.
- Subjects are workloads of the scan, selected by `namespaces` or by `pods`,
  as for a NetworkPolicy. So are peers, and a peer of an `Allow` rule that
  selects no workload of the scan is a node of its own (see
  [Network policy peers outside the scan](#network-policy-peers-outside-the-scan)).
  An egress rule to `networks` is a relationship to each address range.
- The `network_isolation` states stay as they are. They say whether a
  NetworkPolicy selects the workload, and a relationship of the admin tier
  over an `isolated` workload is traffic that the isolation does not stop.
- Ingress peers are pods, so no ingress rule of these policies admits an
  address outside the cluster, and none is a public ingress relationship.

The result is an upper bound of what the cluster admits:

- Ports are named in the reason and are not compared. A rule that is limited
  to ports (`ports`, or `protocols` in a `ClusterNetworkPolicy`) decides for
  those ports only, so it hides no later rule, and a `Deny` with ports takes
  no relationship away.
- A rule for `networks` decides for no workload, since the addresses of the
  pods are not in the manifests. After an `Allow` or `Pass` rule for
  `networks`, a `Deny` takes no relationship away.
- Two policies of one priority can be applied in either order. Each is read
  as if it came first, and a relationship is taken away only where every one
  of them that decides for the peer denies it.
- Two policies that declare the same relationship give one relationship,
  with the evidence of one of them, as two NetworkPolicies do.
- Pods on the host network are neither subjects nor peers.

The baseline tier adds no relationship. It applies only to a pod that no
NetworkPolicy selects, and such a workload is `unrestricted`. A `Deny` there
is not isolation, and neither is a `Deny` of the admin tier over such a
workload, which has no relationship to take away.

#### What a cluster-wide Deny covers

A cluster can rely on a default deny of these policies in place of a
NetworkPolicy in each namespace. So that weakening it shows in a diff, each
workload that a `Deny` of either tier applies to records
`cluster_network_deny`, with one state for `ingress` and one for `egress`:

| State | Meaning |
| --- | --- |
| `all_pods` | A `Deny` for every pod on all ports is read before any rule that may admit a pod. |
| `some` | A `Deny` applies that covers less: it is limited to ports, names some pods or an address range, or comes after an `Allow` or a `Pass`. |
| `unknown` | A `Deny` may apply. Its policy may select the pods, or a NetworkPolicy may, which would end the baseline tier for them. |
| `none` | No `Deny` applies in this direction. A workload with `none` in both directions does not carry the record. |

- Every pod is a `namespaces` peer with an empty selector, or a `pods` peer
  whose two selectors are empty. A rule that names every namespace of the
  scan one by one is `some`, since a cluster holds pods that the manifests
  do not.
- The state is a lower bound. Any `Allow` before the `Deny` of every pod
  gives `some`, whatever its peers and ports are, and so does one in another
  policy of the same priority, since each is read as if it came first. A rule
  after that `Deny` changes nothing.
- A `Pass` of the admin tier leads to the baseline tier where no NetworkPolicy
  selects the workload. The state is then `all_pods` only if the baseline
  tier denies every pod as well. Before 0.48.0 it was `some`.
- The admin tier is read first, by priority, then the baseline tier. A
  baseline `Deny` is not read for a direction in which a NetworkPolicy
  selects the workload. A `Deny` of the admin tier is recorded whatever a
  NetworkPolicy selects.
- A policy that may select the workload counts for what it could do: with a
  `Deny` it gives `unknown` where nothing else is established, and with an
  `Allow` it keeps a later `Deny` of every pod at `some`. A
  baseline policy with a `Deny` whose subject depends on labels the
  manifests do not show is a `k8s.network_policy_unresolved` gap, as it is
  for the admin tier.
- While the scan holds a policy that is not evaluated, every workload off
  the host network records `unknown` in both directions.
- A diff reports a state that covers less than before as a finding on the
  workload, with the reason
  `Cluster-wide network deny reduced: ingress was all_pods and is now none`.
  `cluster_network_deny_reduced` says that a `Deny` of every pod no longer
  covers every pod, and `cluster_network_deny_removed` that no `Deny` is
  established any more. Each adds 3 points for ingress and 1 for egress, so
  removing a default deny of ingress is a high finding that
  `block_severity_at_or_above` blocks. A head state of `unknown`, or one
  that cannot be read, counts as lost. A base state of `unknown` establishes
  nothing that could be lost.
- The record is not NetworkPolicy isolation. The peers of these rules are
  pods, so a `Deny` of every pod drops no traffic from outside the pod
  network, and the baseline tier stops applying once a NetworkPolicy selects
  the pod. `network_isolation` stays `unrestricted`, and
  `require_network_isolation` does not accept such a workload.
- A snapshot of a version before 0.39.0 has no record. Compared as the base,
  it loses nothing, so the first diff across the upgrade reports each
  workload under a `Deny` as a modified node with a score of 1. Compared as
  the head, it reads as `none`.
- Where the state is `some`, the workload also records the rules up to the
  last `Deny` as `cluster_network_rules`, in the order in which they are read.
  A diff reports a change after which they are not shown to deny everything
  that they denied before: a `Deny` that names fewer peers or ports, or an
  `Allow` that is put or widened in front of one. The signal is
  `cluster_network_deny_narrowed`, with 3 points for ingress and 1 for egress,
  so a narrowed deny of ingress is a medium finding. Everything that a `Deny`
  of the base denied has to be taken by one `Deny` of the head. Selectors,
  ports, the limit of the record, and snapshots of earlier versions are
  handled as for
  [the selectors of a workload](#what-the-policies-of-a-workload-select).
- An `Allow` of the baseline tier is in that record and is not a
  relationship. It applies only until a NetworkPolicy selects the pod, and
  the workload is `unrestricted`, so a relationship to the few peers that are
  named would read as less access than there is.
- The rules are not recorded for a direction in which a policy only may select
  the workload. The scan has a gap for that policy.

Each of these makes the scan incomplete:

- A policy with a part that is not read is a `k8s.network_policy_unresolved`
  gap that names the part, as in
  `AdminNetworkPolicy is not evaluated: egress rule 1 has a peer with nodes`.
  That is any field the versions above do not have, the peers of releases
  before 0.1.7 (`namespaceSelector`, `sameLabels`, or `notSameLabels` under
  `namespaces`), a `nodes` or `domainNames` peer, a `priority` outside 0 to
  1000, an action the kind does not have, a `BaselineAdminNetworkPolicy`
  that is not named `default`, and a value of the wrong type.
- A policy of another version is a `k8s.resource_kind_unmodeled` gap that
  names the version.
- A policy that two manifests declare is not evaluated. Neither are the
  policies of a scan that holds an `AdminNetworkPolicy` or a
  `BaselineAdminNetworkPolicy` next to a `ClusterNetworkPolicy`: nothing
  orders the two against each other.
- While the scan holds one policy that is not evaluated, no relationship is
  read from any of them and none is taken away, since its rules may come
  first. A workload that a NetworkPolicy selects is then `unknown` in place
  of `isolated`.
- A subject or a peer whose selection depends on labels the manifests do not
  show is a `k8s.network_policy_unresolved` gap. A rule that may name a peer
  establishes nothing for it, and neither does any rule after it. A policy
  that may select a workload establishes nothing for that workload, and
  neither does any policy of the same or a later priority.
- A subject that selects no workload of the scan is a gap as well, and the
  policy is a node of its own (see
  [Policies without a workload](#policies-without-a-workload)). A baseline
  policy that may select one and has no `Deny` is no gap.

### Policies of other kinds

Kubernetes `NetworkPolicy` is not the only resource that decides which
traffic a pod accepts. The policies of Cilium, Calico, and Antrea can allow
traffic that a NetworkPolicy would drop. The scan does not evaluate them:

| Kind | Reach |
| --- | --- |
| `CiliumClusterwideNetworkPolicy`, `GlobalNetworkPolicy`, and an `AdminNetworkPolicy`, `BaselineAdminNetworkPolicy`, or `ClusterNetworkPolicy` of any group but `policy.networking.k8s.io` (such as the `ClusterNetworkPolicy` of Antrea) | every workload |
| `CiliumNetworkPolicy`, and a `NetworkPolicy` of any group but `networking.k8s.io` and `extensions` | the workloads of its namespace |

- Each such resource is a `k8s.resource_kind_unmodeled` gap that names its
  group, as in
  `Resource kind CiliumNetworkPolicy of cilium.io is not modeled`, and the
  scan is incomplete. The kinds are matched by name in any group.
- A workload in its reach that a NetworkPolicy selects is `unknown` in that
  direction in place of `isolated`, since the other policy may allow what the
  NetworkPolicy drops. A change that adds such a policy over an isolated
  workload is therefore a finding (`network_isolation_removed`), and
  `require_network_isolation` does not accept the workload as isolated.
  Removing the NetworkPolicy while the other policy stays is one too, and so
  is a wider selector in it.
- A direction that no NetworkPolicy selects stays `unrestricted`, whatever
  the other policy would do to it. The scan never reports isolation that it
  did not evaluate.
- A namespaced policy without a namespace is in `default`. One whose
  namespace cannot be read reaches every workload.
- No relationship is read from such a policy, so a rule in one that admits
  the internet is not a public ingress relationship. The coverage gap is what
  shows that the scan cannot rule it out.

A policy that is not evaluated is still recorded, as a node such as
`boundary:unevaluated_policy:CiliumNetworkPolicy.cilium.io:shop:web` with a
digest of its content. These are recorded as well and are no coverage gap,
because they can only restrict what the scan reports:

| Project | Kinds |
| --- | --- |
| Istio | `AuthorizationPolicy`, `PeerAuthentication`, and `RequestAuthentication` of `security.istio.io` |
| OpenShift | `EgressFirewall` of `k8s.ovn.org`, `EgressNetworkPolicy` of `network.openshift.io` |
| Envoy Gateway | `SecurityPolicy` of `gateway.envoyproxy.io` |

- Removing one is a high finding (6, `unevaluated_policy_removed`), because
  what it restricted is unknown. One with the same content under another name
  in the same namespace is a rename and scores 1.
- Changing one is a medium finding (4, `unevaluated_policy_changed`). A new
  `apiVersion`, label, annotation, or status is no change.
- Adding one is no finding by itself.
- A `MultiNetworkPolicy` is recorded and is a coverage gap. It is about the
  other networks of a pod, so it does not change the isolation that a
  NetworkPolicy gives.

### Terraform and OpenTofu files

A source scan reads four kinds of configuration file. The files of one
directory are one module, whichever of them they are:

| Ending | Holds |
| --- | --- |
| `.tf` | The Terraform language. |
| `.tofu` | The same language, in a file that only OpenTofu loads. |
| `.tf.json` | The same blocks in the JSON syntax. |
| `.tofu.json` | The JSON syntax, in a file that only OpenTofu loads. |

In the JSON syntax a block type is a property and each label of a block is
one more level of object:
`{"resource": {"aws_security_group": {"web": {"name": "web"}}}}`. Any level
can be an array of such objects, a nested block can be one object or an array
of them, and a reference is a template string, as in
`"${aws_iam_role.app.arn}"`. A `"//"` property at the top level of the file
or in the body of a block is a comment and is ignored. Between the labels of
a block it is a label like any other.

A `.tf` or `.tofu` file can start with a UTF-8 byte order mark, which
editors and shells on Windows often write. Terraform and OpenTofu skip one
mark at the start of such a file, and so does a scan. They refuse a file in
the JSON syntax that starts with one, and a scan stops at it and says so.

A `.tf.json` or `.tofu.json` file that is not JSON stops the scan, as a `.tf`
file that cannot be parsed does. A file that is JSON and not a configuration
is not read and is a coverage gap, `terraform.file_format_unsupported`: its
top level or one of its blocks is not an object (`null` included), or one of
its objects gives a property twice. Terraform reads both values of such a
property and a JSON reader keeps only the last, so reading on could hide a
resource.

When a directory holds both `main.tf` and `main.tofu`, OpenTofu loads
`main.tofu` and ignores `main.tf`, and Terraform loads `main.tf` and no
`.tofu` file at all. The same goes for `main.tf.json` beside
`main.tofu.json`. A scan cannot tell which tool applies the directory. It
evaluates the file that OpenTofu loads, does not open the other, and records
the other as a coverage gap, `terraform.file_shadowed`. Without the gap, a
change could add `main.tofu` beside a `main.tf` that Terraform applies, and
the scan would no longer see what `main.tf` declares. Settle it by removing
one file of the pair or by naming it with `--exclude`:

```bash
# A directory that OpenTofu applies
boundarydiff scan --path . --out out --exclude main.tf
# A repository that Terraform applies
boundarydiff scan --path . --out out --exclude '**/*.tofu' --exclude '**/*.tofu.json'
```

A `.tofu` file without such a pair is read in any case.

### Terraform `count` and `for_each`

In source mode one node stands for every instance of a resource. How many
there are is worked out from literals, locals, and the defaults of variables,
through comparisons, `&&`, `||`, `!`, conditionals, and the functions
`length`, `toset`, `tolist`, `tomap`, `keys`, and `values`:

| `count` or `for_each` | In the graph |
| --- | --- |
| At least one instance, such as `count = 1` | The resource, as if it were written without. |
| None, whatever the variables are, such as `count = 0` | Nothing. |
| None with the default of a variable, such as `count = var.public ? 1 : 0` with the default `false` | The resource, because another value can be given. Its relationships say so, as in `Load balancer is internet-facing (off by default: aws_lb.site)`, and its node has `off by default` in `instances`. |
| Anything else, such as a variable without a default or an attribute of a data source | The resource, with the text of the expression in `instances` of its node. |

A default that switches a resource on is therefore a change of its
relationships, with their full score. A change of an expression that is not
known is a change of the node. A resource without a node of its own, such as
an attachment, shows its expression on the role, the security group, or the
datastore that it is about. A `terraform.tfvars` file is not read.

`each.key`, `each.value`, and `count.index` are replaced with their values
where the source writes the collection out, in the resource or in a local:

```hcl
resource "aws_iam_role_policy_attachment" "app" {
  for_each   = toset(["ReadOnlyAccess", "AdministratorAccess"])
  role       = aws_iam_role.app.name
  policy_arn = "arn:aws:iam::aws:policy/${each.value}"
}
```

gives a relationship to each of the two policies.

| Resource | What is read |
| --- | --- |
| `aws_iam_role_policy_attachment`, `aws_security_group_rule`, `aws_vpc_security_group_ingress_rule`, `aws_vpc_security_group_egress_rule`, `aws_eks_pod_identity_association`, and the IAM resources of a Google project or service account | Each instance. |
| Any other, which has one node for all of its instances | The values of the instance when there is one only. |

- A part such as `each.value.port` or `each.value["port"]` is read, and so is
  an argument that is a comparison, a conditional, or an element of a local,
  such as `local.arns[count.index]`.
- A reference stays as it is written, and what it decides stays a coverage
  gap, when the collection hangs on a variable, with a default or without, or
  on a `for` expression or a function that is not listed above, when the value
  itself is not known, and when the value holds a quote, a backslash, or a line
  break and stands within other text.
- A block with more than 100 instances is not written out, and neither are
  further ones once the instances of a directory hold 8 MiB of text.
- Bucket policies, ACLs, and public access blocks are among the other
  resources, because one can be for some of the instances of a bucket alone.
- `each.value` in a data source is not replaced.

The ports and the protocol of a security group rule are worked out in the same
way. One that is not known keeps its text in the relationship and is a
`terraform.security_group_ports_unresolved` gap.

### Terraform security groups

Each rule of a security group is a relationship between the group and its
peer, with the ports and the protocol. In source mode and in a plan the rules
are the `ingress` and `egress` blocks of `aws_security_group`, and the
resources `aws_security_group_rule`, `aws_vpc_security_group_ingress_rule`,
and `aws_vpc_security_group_egress_rule`.

The address ranges of a rule are joined first, for IPv4 and IPv6 apart, so
`["0.0.0.0/1", "128.0.0.0/1"]` is `0.0.0.0/0`:

| Range | Peer | Exposure of an ingress rule |
| --- | --- | --- |
| `0.0.0.0/0` or `::/0` | `endpoint:public` | public |
| Within `10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`, or `fc00::/7` | `endpoint:cidr:<range>` | private |
| Any other | `endpoint:cidr:<range>` | unknown |

- **A rule that is narrowed** scores 1 with `access_not_widened`, and
  `no_new_public_ingress` passes it: every port and every range that it lets
  through is within one that a rule of the same group and direction let
  through before, and that the change removes. Going from ports 0 to 65535 to
  443, dropping the IPv6 half of a rule, going from the internet to
  `203.0.113.0/24`, and splitting a rule in parts are examples. A change that
  narrows the ports and widens the ranges, or the other way around, keeps its
  score. So does one with a value that the source does not say for certain,
  such as the default of a variable, and a rule whose own group does not
  resolve. Rules of a peer group are compared in the same way with those of
  that group.
- In source mode a range can stand behind a local. The default of a variable
  is related as well, and the rule stays a
  `terraform.security_group_cidr_unmodeled` coverage gap, because another
  value can be given. So does a rule with a range that is not known.
- Rules that an expression gives, such as `ingress = var.rules`, or a
  `dynamic` block, are a `terraform.security_group_dynamic_rule` gap. The rest
  of the file is read.
- A rule whose own group does not resolve is a
  `terraform.security_group_target_unresolved` gap. When it lets in every
  address it is public ingress all the same, to a node such as
  `boundary:unresolved_security_group:aws_security_group_rule.ssh`.

An `aws_instance`, an `aws_lb` or `aws_alb`, and the `vpc_config` of an
`aws_lambda_function` list security groups. A relationship with the reason
`Resource is in security group` leads from each group to the resource. A group
that the scan does not hold is a
`terraform.workload_security_group_unresolved` gap.

An instance in a group that lets in every address is reached from the internet
when it has a public address, and neither the rule nor the instance shows that
alone. So such an instance is related to `endpoint:public`:

| `associate_public_ip_address` | Exposure |
| --- | --- |
| `true` | public |
| Not set, so that the subnet decides, or not known | unknown |
| `false` | No relationship |

A load balancer has its exposure from its scheme, and a function has no
address, so neither is related to the internet by its groups.

Of three more types only what is open to the internet is read, and each stays a
`terraform.resource_type_unmodeled` gap:

- An `aws_default_security_group` has its rules related like those of any
  other group, to a node such as `boundary:default_security_group:main`.
- An `aws_eks_cluster` is public when its endpoint is and its
  `public_access_cidrs` hold every address. Both are so when the configuration
  does not say otherwise.
- An `aws_lambda_function_url` is public when its `authorization_type` is
  `NONE`.

### Terraform references

In source mode a reference to a security group, role, policy, or instance
profile resolves in these cases:

- It names a resource that the same directory declares, such as
  `aws_iam_role.app.arn`. An index selects an instance of that resource, so
  `aws_iam_role.app[0].arn` and `aws_iam_role.app["blue"].arn` resolve to the
  same node.
- For a role or policy, it is a literal name or ARN, such as `"deploy"` or
  `"arn:aws:iam::aws:policy/ReadOnlyAccess"`. An ARN may interpolate its
  account or partition, as long as the name after `role/` or `policy/` is
  literal.
- It is a local of the same directory, such as `local.role`, whose value is
  one of the cases in this list. A local can hold another local.
- For a role, it is the `arn`, `id`, or `name` of a data source that states
  the name of the role, such as `data.aws_iam_role.deploy.arn` with
  `name = "deploy"`.
- For a policy, it is the `arn`, `id`, or `name` of a data source that states
  the ARN or the name of the policy, such as `data.aws_iam_policy.admin.arn`
  with `arn = "arn:aws:iam::aws:policy/AdministratorAccess"`. The argument of
  a data source can be a local.

```hcl
locals {
  role = aws_iam_role.app.arn
}

data "aws_iam_policy" "admin" {
  arn = "arn:aws:iam::aws:policy/AdministratorAccess"
}

resource "aws_lambda_function" "fn" {
  function_name = "fn"
  role          = local.role # identity:iam_role:app
}

resource "aws_iam_role_policy_attachment" "a" {
  role       = aws_iam_role.app.name
  policy_arn = data.aws_iam_policy.admin.arn # boundary:iam_policy:AdministratorAccess
}
```

A policy data source that gives a `name` and no `arn` finds the AWS managed
policy of that name when there is one. A name that carries a privilege flag
as an AWS managed policy, such as `AdministratorAccess`, is therefore read as
that managed policy, with its flag (see [Risk scoring](#risk-scoring)).

References to an instance are replaced first, see
[Terraform `count` and `for_each`](#terraform-count-and-for_each). Anything
else is unknown until Terraform evaluates it: a variable, a module
output, any other data source, a function call, a conditional, a name built
by interpolation, a part of a local such as `local.roles["app"]` or
`local.role.arn`, a local that holds a list or an object, a local or data
source that is declared twice with different values, and a local or data
source whose own value is one of these. A default of a variable is not
followed, because the caller of a module can override it. It counts for a
privilege flag, as described under [Risk scoring](#risk-scoring), for the ports
of a rule, and for `count` and `for_each`. No node or relationship is created for such a reference, and the scan is incomplete:

| Code | Reported when |
| --- | --- |
| `terraform.workload_role_unresolved` | The role or instance profile of an EC2 instance, Lambda function, or ECS task definition does not resolve. |
| `terraform.iam_attachment_unresolved` | The role or the policy of an `aws_iam_role_policy_attachment` does not resolve, an entry of `managed_policy_arns` on a role does not resolve, or `managed_policy_arns` is not written as a list. Each unresolved end is one gap. |
| `terraform.iam_inline_role_unresolved` | The role of an `aws_iam_role_policy` does not resolve. |
| `terraform.iam_policy_unresolved` | A policy document is not written out in the scanned source, a privilege flag hangs on a resource that is not known, or the inline policies of a role come from a `dynamic "inline_policy"` block. |

In source mode these forms of a policy document are read:

- JSON text, a heredoc of it, and `jsonencode`.
- An `aws_iam_policy_document` data source of the same directory. With
  `source_policy_documents` and `override_policy_documents` its statements are
  merged as the provider does it: those of the sources come first, and a
  statement of the data source itself, and after it one of an override,
  replaces an earlier one with the same `sid`. When one of the documents
  cannot be read, a `sid` is not literal, two sources share a `sid`, or more
  than 1000 statements come together, none of the document is read and the gap
  stays. So it does for `source_json`, `override_json`, and a `dynamic` block.
- `file("${path.module}/policy.json")`, where the path is written out and the
  file holds JSON. The file has to be inside `--path`, and is not read under an
  [excluded](#excluding-paths) path or behind a link. A path without
  `path.module` is taken from where Terraform runs, which the source does not
  say. That one, `templatefile()`, and a function around `file()` are gaps.

An `aws_iam_role` can name its policies in its own arguments. They are modeled
like the separate resources, so moving a policy between the two forms changes
nothing:

- Each entry of `managed_policy_arns` adds the relationship of an
  `aws_iam_role_policy_attachment`.
- Each `inline_policy` block is a policy node like an `aws_iam_role_policy`.
  Its ID is the role and the name of the block, as in
  `boundary:iam_policy_inline:app:uploads`. A block whose name Terraform
  fills in is identified by its position among the blocks of the role, as in
  `boundary:iam_policy_inline:app:#2`, so reordering such blocks is reported
  as a change to each.
- `permissions_boundary` is recorded on the role as written. A boundary
  limits what the policies of a role can allow and grants nothing, so it adds
  no relationship, and the policies of the role are scored as if it were not
  there. The node ID of the policy is recorded as
  `permissions_boundary_policy` when the scan holds it. Removing the boundary,
  and an edit of its policy that may allow more, are scored, see
  [Changes to a role that holds a privilege](#changes-to-a-role-that-holds-a-privilege).

A trust policy that lets another role of the scan assume the role gives an
`assumes_identity` relationship from that role to this one, so that what the
one can do counts for the other:

- In source the principal is a reference such as `aws_iam_role.ci.arn`, itself
  or through a local, to a role of the same directory. In a plan it is that
  reference or the ARN of a role that the plan holds.
- The statement has to allow `sts:AssumeRole`. Its conditions and a `Deny` are
  not evaluated and take no relationship away.
- An account, a role that is written as an ARN in source, and any other
  principal is no node. A reference that does not resolve stays a
  `terraform.iam_policy_unresolved` gap.

Security-group references that do not resolve are reported with the
`terraform.security_group_*_unresolved` codes, and those of a datastore with
`terraform.datastore_security_group_unresolved`; see [Datastores](#datastores).

### Terraform resource types

Source mode evaluates exactly the resource types listed under
[Current Scope](#current-scope). It reads `aws_iam_policy_document` data
sources, and what `aws_iam_role`, `aws_iam_policy`, `aws_s3_bucket`,
`aws_dynamodb_table`, `google_service_account`, and `google_iam_policy` data
sources state where a resource refers to one. With `--terraform-plan` the same
types are evaluated, and those that Current Scope names for a plan alone. A
managed resource of any other type adds nothing to the graph. What it does to coverage
depends on the type:

- A type that can grant access or expose an endpoint is a coverage gap,
  `terraform.resource_type_unmodeled`, and the scan is incomplete.
  - For AWS this is a maintained list: other IAM resources, network ACLs,
    default security groups, Network Firewall, classic load balancers, API
    Gateway, Lambda function URLs and permissions, CloudFront distributions,
    EKS clusters, node groups, and access entries, launch templates and
    configurations, KMS grants, load balancer listeners and their rules,
    security groups attached to a network interface, IAM Identity Center
    assignments and permission sets, policy attachments of an organization,
    the roles of a Cognito identity pool, Lake Formation permissions, shares
    of Resource Access Manager, S3 access points, and the resource policies of
    KMS, SQS, SNS, ECR, Secrets Manager, EFS, Glue, Backup, EventBridge, and
    Lambda layers.
  - Of the other providers only the bindings of a Google service account or
    project and the federated credentials of an Azure identity are read, and
    only for the ServiceAccounts that are annotated with the identity or named
    by the project (see [Kubernetes workloads](#kubernetes-workloads)). Every type of the
    `kubernetes`, `kubectl`, and `helm` providers is a gap, and so is any
    other type whose name contains a word for an access rule, a grant, or an
    endpoint, such as `firewall`, `iam`, `security_group`, `role_assignment`, `load_balancer`, or
    `public_ip`. `azurerm_role_definition`, `google_bigquery_dataset_access`,
    and `google_service_account_key` are gaps too.
- A resource of any other type is the same gap when it writes a `policy` or an
  `access_policy`, as `aws_kms_key`, `aws_sqs_queue`, and `aws_vpc_endpoint`
  can. In a plan the configuration decides, because AWS gives some resources a
  policy that nobody wrote. The lifecycle policy of an ECR repository grants
  nothing and is no gap.
- Any other type does not change the status. Every resource of a type that
  is not evaluated is counted, whether it is a gap or not, and so is every
  Kubernetes resource of a kind that is not. The summary shows the count, as in `complete (4 inputs, 0 gaps, 37 resources not modeled)`, and
  `boundaries.json` records it as `coverage.unmodeled_resources`.

The lists are in `boundarydiff/parsers/terraform_types.py`. They are a judgment
about which types matter: a relevant type that is missing from them is counted
without a gap, so complete coverage means that no listed type was skipped, not
that every resource was evaluated.

## CI Snippet

Pass the base and head commit SHAs explicitly. Stop if either SHA is
unavailable, and publish diagnostic artifacts even when the policy rejects the change.

Compare a branch with the commit that it starts from (`git merge-base`), or
compare its merge result with the base branch. The tip of the base branch and the
tip of an older branch differ by the work of others as well: what the base
branch has removed since shows as added by the change.

Read the policy from the current base branch, or from a location the change author
cannot edit, so that a change cannot weaken the gate that reviews it. The merge
base is not enough: whoever starts a branch chooses that commit, and with it an
older policy.

```bash
MERGE_BASE="$(git merge-base "$BASE_SHA" "$HEAD_SHA")"
boundarydiff pr-diff --repo . --base-ref "$MERGE_BASE" --head-ref "$HEAD_SHA" \
  --keep-scan-outputs --out diff
git show "$BASE_SHA:boundary-policy.yaml" > "$TRUSTED_DIR/boundary-policy.yaml"
boundarydiff policy --diff diff/diff.json --policy "$TRUSTED_DIR/boundary-policy.yaml" \
  --base-snapshot diff/base/boundaries.json --head-snapshot diff/head/boundaries.json \
  --report diff/policy.md
```

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md) for guidelines on how to get started.

## CI/CD Integration

Templates for your CI pipelines are available in `examples/ci/`:
- [GitHub Actions](examples/ci/github-action.yml)
- [GitLab CI](examples/ci/gitlab-ci.yml)

Both templates install BoundaryDiff from this repository at a release tag and
read `boundary-policy.yaml` from the base branch, or for a push from the commit
before it. Start from
[examples/policy.yaml](examples/policy.yaml) and commit your policy under that
name before enabling the job. Until then the job fails and says so, as it does
for the first push of a branch, which has no commit to compare with.

A pull or merge request runs the job as its own branch defines it, so a change
can edit or remove the job. Have the owners of the gate review changes to the
job, for example with a code owners rule.

On GitLab, a merge request from a fork reads the policy from the project that it
targets, without credentials. If that project is private, the job of the fork
cannot read it and fails.

The GitHub template names each action by a full commit SHA, with the release as
a comment, so a moved tag cannot change what your job runs. To be offered newer
releases, configure Dependabot for the `github-actions` ecosystem in your
repository, as [.github/dependabot.yml](.github/dependabot.yml) does here. The
pinned releases run on Node 24, so a self-hosted runner needs version 2.327.1 or
later.

## Known limitations

BoundaryDiff reports what it can establish from the supplied files. The gaps
below are known. Several of them let a change that widens access pass the
example policy, so treat a passing result as "no modeled regression",
not as proof that nothing was exposed.

Detection:

- Only a Role, a ClusterRole, and an IAM role or policy, a rule of a security
  group, and a Service are scored by whether a change widens or narrows what
  they let through. Narrowing anything else is scored like widening it.
- A rule that lets through no more than several rules did together keeps its
  score where no single one of them covers a port or a range of it, and so
  does one whose values are not all known, or whose base side is an artifact
  of version 0.52.0 or older.
- An IAM change is scored as a narrowing only when the statements that it
  touches have literal values and the comparison under
  [Risk scoring](#risk-scoring) proves it. A statement with a reference, with
  `NotAction` or `NotResource`, and most rewritten conditions keep the head
  score, even when the change narrows access.
- An aggregated ClusterRole takes no flag from a ClusterRole that exists only
  in the cluster.
- A policy that is attached by ARN without being declared in the scan is
  known by its name only. Of the AWS managed policies, those named under
  [Risk scoring](#risk-scoring) carry a flag. Any other, and every customer
  managed policy that is attached this way, carries none, whatever it grants,
  and the signal `policy_not_in_scan` when the scan does not know what it is.
- Network policies of other projects, such as `CiliumNetworkPolicy`, Calico
  `GlobalNetworkPolicy`, and the `ClusterNetworkPolicy` of Antrea, are
  coverage gaps and are not evaluated. The scan reads neither what they
  isolate nor what they allow, and only the kinds listed under
  [Policies of other kinds](#policies-of-other-kinds) are recognized.
- A peer of a `NetworkPolicy`, or of a cluster-wide policy, that selects a
  workload of the scan has relationships to the workloads it selects and not
  to the pods it takes outside the scan. The selector is recorded on the
  workload, and a diff compares it by its labels alone (see
  [What the policies of a workload select](#what-the-policies-of-a-workload-select)).
- A resource of another project that only restricts traffic, such as an
  Istio `AuthorizationPolicy` or an OpenShift `EgressFirewall`, is not
  evaluated and is no coverage gap. What it drops still shows as a
  relationship. A change of one is reported without saying what it does, and
  only for the kinds listed under
  [Policies of other kinds](#policies-of-other-kinds).
- Of the cluster-wide policies of `policy.networking.k8s.io`, `nodes` and
  `domainNames` peers are not evaluated, and what the baseline tier admits in
  front of a `Deny` is recorded on the workload and is not a relationship (see
  [Cluster-wide network policies](#cluster-wide-network-policies)).
- A service account token that reaches a pod in a Secret is seen only when the
  manifest of the Secret is in the scan. One that exists in the cluster alone,
  or that a controller fills in from elsewhere, is not.
- What a Google service account or an Azure identity is granted is not read,
  so a workload that acts as an owner of a project by way of one shows the
  identity and not the role. The binding itself is a coverage gap.
- An annotated Google service account or Azure identity that has no binding
  in the scan is related to the service account, so such a relationship can
  be reported and not work. A new Azure identity is always such a one. The
  cluster is not compared for any cloud, so an identity that trusts the same
  service account of another cluster is related too.
- The service accounts of an `aws_eks_addon` are not matched with those of the
  manifests. The add-on itself is related to its roles (see
  [Kubernetes workloads](#kubernetes-workloads)).
- The exposure of a Gateway API route is established only for GKE classes,
  Azure Application Gateway for Containers classes, the AWS Load Balancer
  Controller, and a Gateway of Istio, Envoy Gateway, Cilium, or NGINX
  Gateway Fabric. For those four, a patch of the Service is applied to its
  annotations and its load balancer class alone. A patch of another part,
  a patch that gives the Service of Envoy Gateway or NGINX Gateway Fabric
  another type, and a JSON patch with an operation that fails or is not
  run give unknown exposure. So do merged Gateways of Envoy Gateway on
  anything but a `ClusterIP` Service, unless the scan is told with
  `--complete-gateway-class` that it holds every Gateway of the class.
- A `NodePort` Service, a Gateway whose Service is one, and a Gateway with
  `spec.addresses` have unknown exposure: what reaches them is decided by
  node addresses, firewall rules, and address pools that the manifests do
  not hold. So has a Gateway of the Amazon VPC Lattice controller, whose
  reach is decided by AWS resources, and of the GKE class `gke-td`.
  `XListenerSet` is a coverage gap. The reason for each is given in
  [Where a Gateway is reached from](#where-a-gateway-is-reached-from).
- A Gateway whose Service is of type `ClusterIP` is `private`. A front for
  it that the scan does not hold, such as a tunnel, is not seen.
- For a Gateway of Istio, Envoy Gateway, Cilium, or NGINX Gateway Fabric,
  the scan takes the controller to run with the defaults of its
  installation, in a version that reads the resources the scan reads. A
  setting that no manifest of the Gateway shows, such as the host network
  mode of Cilium, is not seen.
- A route that its Gateway does not serve is not mentioned in a report.
- An OpenShift `Route` and an Istio `VirtualService` always have unknown
  exposure, and other exposure kinds of other projects are coverage gaps and
  are not evaluated. Only the kinds listed under
  [Exposure kinds of other projects](#exposure-kinds-of-other-projects) are
  recognized.
- A sensitive destination is still read from a name when the node is not a
  datastore, so a workload named `orders-db` is one whatever it runs. The
  name of a role or policy that was read does not count. See
  [Name matching](#name-matching).
- Kubernetes datastores are recognized only as workloads that run a known
  image or declare it with the `boundarydiff/datastore` annotation, and the
  Services in front of them. A datastore that an operator runs from a custom
  resource is not typed.
- Terraform datastores are typed only for the types listed under
  [Datastores](#datastores) and [Buckets and tables](#buckets-and-tables).
  QLDB ledgers are counted as not modeled.
- An instance that lists no security group is in the default group of its VPC,
  which is not related to it. A public address that an instance gets from
  `aws_eip` or from its subnet is not followed, and neither are the network
  interfaces and launch templates that give it groups.
- A VPC endpoint of OpenSearch, OpenSearch Serverless, or MSK, and a private
  graph endpoint of Neptune Analytics, is typed as a datastore without a
  relationship to the datastore behind it.
- Whether a database takes an IAM login or has the Data API on is not
  evaluated for a policy that allows either. The IAM logins of Neptune,
  DocumentDB, ElastiCache, MemoryDB, MSK, and Redshift are not related to a
  datastore.
- The relationship of a principal to an OpenSearch Serverless collection says
  what the data access policies allow. The `aoss:APIAccessAll` that the
  principal needs in an IAM policy as well is not evaluated. See
  [Datastores](#datastores).
- A relationship from an IAM policy to a bucket or a table says what the
  document allows. A `Deny`, a `Condition`, a permissions boundary, and a
  service control policy are not evaluated and remove no relationship, and
  whether an action reads or writes is decided by its name. See
  [Buckets and tables](#buckets-and-tables).
- A condition of a bucket policy is evaluated for source addresses and for
  the keys that [Bucket policies and ACLs](#bucket-policies-and-acls) lists,
  with values that are written out. With any other, a statement that names
  everyone gives unknown exposure. A bucket without a public access block in
  the scan is taken to have none. See
  [Bucket policies and ACLs](#bucket-policies-and-acls).
- An AWS managed policy is related to buckets and tables by its name, for the
  policies that [Buckets and tables](#buckets-and-tables) lists. Any other is
  related to none, without a coverage gap.
- In source mode a wildcard in a grant does not reach a bucket or table that
  another directory declares, and the literal ARN of such a table gives a
  second node by name unless the scan path itself declares it under that
  name. Two directories can be two accounts, and the scan does not know.
- The access policy of an OpenSearch or Elasticsearch domain outside a VPC
  is read for whom it lets in, and not further: a `Deny`, a condition other
  than source addresses, and the roles of fine-grained access control are not
  evaluated.

Coverage and identity:

- A Terraform role or policy reference through a variable or a module output
  is not resolved in source mode, where it is a coverage gap. A plan scan
  resolves it (see [IAM in a plan](#iam-in-a-plan)). While the value is
  unknown until apply, it is resolved where the plan shows one reference and
  nothing else.
- In a plan scan without `--terraform-configuration`, a function or text around
  a reference that is unknown until apply does not show. The value is read as the resource, without a coverage
  gap (see
  [Values that are unknown until apply](#values-that-are-unknown-until-apply)).
- In a plan scan without `--terraform-configuration`, a
  `dynamic "inline_policy"` block of a new role whose `for_each` is unknown
  until apply is read as no inline policy, without a coverage gap (see
  [IAM in a plan](#iam-in-a-plan)).
- In a plan scan with `--terraform-configuration`, functions, conditions, and
  `for` expressions in a policy document that is unknown until apply are not
  evaluated (see
  [Policy documents that are unknown until apply](#policy-documents-that-are-unknown-until-apply)).
- In a plan scan without `--terraform-configuration`, an inline policy or a
  security group rule whose resource the plan destroys is left out although a
  `dynamic` block of the role or the group may write the same now. A
  `terraform.plan_removal_unconfirmed` coverage gap says so.
- Several Kubernetes environments in one scan have to be named with
  `--kubernetes-environment`, each as a directory of complete manifests. The
  scan does not find them itself and does not apply overlays to a base. See
  [Kubernetes environments](#kubernetes-environments).

Usability:

- A source scan stops at the first YAML or Terraform file it cannot parse
  unless the path is named with `--exclude`. An excluded path is not
  evaluated. A diff reports a file that appears under one by its name and
  cannot tell what the file declares; see
  [Files that appear under an excluded path](#files-that-appear-under-an-excluded-path). Helm
  templates are evaluated only after rendering, with `--rendered-kubernetes`.

## Security

See [SECURITY.md](SECURITY.md) for how to report a vulnerability and for the
trust assumptions BoundaryDiff makes about its inputs.

## License

BoundaryDiff is released under the [MIT License](LICENSE).
