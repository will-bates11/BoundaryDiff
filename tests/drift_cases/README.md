# Labeled drift corpus

Each directory contains a local base and head input pair. `expected.json` labels
the observable graph changes, detected coverage gaps and policy exit status for
each pair. These are declared configuration changes, with no cloud or cluster
access. The example policy for this corpus rejects incomplete coverage, new
public ingress and any added medium-or-higher risk finding.

- `rbac-expanded` adds one verb to the same namespaced Kubernetes Role.
- `rbac-narrowed` removes that verb again. No grant is added, so the finding
  is low and the change passes.
- `cluster-role-narrowed` removes a verb from a ClusterRole while its chart
  label changes. The label does not decide aggregation, so the finding is low
  and the change passes.
- `cluster-role-aggregated` removes the same verb and adds the
  `aggregate-to-admin` label. The rules shrink, but the label adds them to the
  built-in `admin` role, so the finding stays medium and blocks.
- `iam-policy-narrowed` removes `s3:PutObject` from an IAM policy. No grant
  is added, so the finding is low and the change passes. The relationship
  that allowed writing the bucket is removed with the action.
- `iam-policy-deny-removed` removes the same action and a `Deny` statement.
  Fewer actions are allowed, but what the `Deny` held back is allowed again,
  on a bucket that the policy still reads. The finding is high and blocks.
- `role-managed-admin` gives a role the AWS managed administrator policy
  through its own `managed_policy_arns` argument. The role itself is
  unchanged, and the new attachment is a high finding.
- `role-managed-full-access` attaches the AWS managed `AmazonS3FullAccess`
  policy to a role. Its document is not in the scan, and the attachment is
  a high finding, as it is for a policy that writes `s3:*` out.
- `workload-privileged-role` adds a Lambda function that runs as a role
  which already has the AWS managed administrator policy. Nothing about
  the role changes, and the new assumption is a critical finding.
- `aggregated-role-binding` binds a service account to a ClusterRole that
  has no rules of its own and aggregates a role that reads secrets. The
  binding is a high finding.
- `terraform-public` adds a world CIDR to an existing security group.
- `terraform-directories` opens a security group in `prod` to the world while
  a security group with the same name in `dev` is already open.
- `load-balancer-public` changes an internal load balancer to internet-facing.
- `network-policy-removed` deletes the only NetworkPolicy that isolates a
  workload. Only a relationship is removed, and the lost isolation still blocks.
- `service-load-balancer` changes a ClusterIP Service to type LoadBalancer.
- `service-internal-load-balancer` changes a ClusterIP Service to an internal
  load balancer. Nothing public is added, and the new private exposure is a
  medium finding.
- `rbac-anonymous-admin` binds the built-in `cluster-admin` role to
  unauthenticated users.
- `harmless-move` renames the manifest containing a Deployment and Service.
  Relative evidence changes, while the graph's semantic diff stays empty.
- `unmodeled-resource` makes a Classic Load Balancer internet-facing. The
  resource type is not evaluated, so no relationship is inferred and the
  coverage gap blocks.
- `datastore-public` makes a database publicly accessible. The database is a
  datastore node, the change adds a public relationship to it, and the change
  blocks.
- `datastore-rule` adds a rule from the `app` security group into the group
  that a database is in. The rule is a path to a datastore, a high finding,
  and blocks.
- `custom-resource-kind` opens a Calico `NetworkPolicy` to every address. The
  kind has the name of the built-in one and belongs to another API group, so
  it is not read as a Kubernetes NetworkPolicy, and no relationship or
  isolation is inferred. The change of its content is a medium finding, and
  the coverage gap blocks.
- `gateway-route` adds an `HTTPRoute` that publishes the `admin` Service
  under a new hostname through a Gateway. The route is an endpoint that calls
  the Service. Its exposure is unknown, because the class of the Gateway does
  not establish it, so the public ingress rule blocks it. Both sides are
  incomplete for the same reason.
- `gateway-tls-route` adds a `TLSRoute` that publishes the `ledger` Service
  through the TLS passthrough listener of a Gateway. The route is an
  endpoint that calls the Service, with unknown exposure, so the public
  ingress rule blocks it as it blocks an `HTTPRoute`.
- `gateway-default-claim` adds an `HTTPRoute` that names no parent and asks
  for default Gateways. The Gateway of the scan is one, so it serves the
  route: the route is an endpoint that calls the `admin` Service, and the
  public ingress rule blocks it.
- `gateway-cluster-ip` adds an `HTTPRoute` to a Gateway of Envoy Gateway
  whose `EnvoyProxy` makes its Service a `ClusterIP`. The Service has no
  address outside the cluster, so the route is an endpoint with private
  exposure: both scans are complete, the public ingress rule does not
  object, and the new private exposure is a medium finding.
- `gateway-route-not-allowed` adds an `HTTPRoute` in the namespace `team`
  that names a Gateway in `prod`. The listener of the Gateway takes routes of
  its own namespace only, so the Gateway does not serve the route: nothing
  is published, the scan stays complete, and the change passes.
- `unevaluated-policy` adds a `CiliumNetworkPolicy` that admits the internet
  to a namespace under a default-deny NetworkPolicy. Both sides already hold
  a Cilium policy for another namespace, so both are incomplete. The scan
  does not evaluate the new policy, so the workload it can reach is no longer
  known to be isolated, a high finding, and the coverage gap blocks.
- `host-network` sets `hostNetwork: true` on a DaemonSet that a default-deny
  NetworkPolicy selects. The policy does not establish isolation for pods on
  the host network, so the workload loses its isolated state, a high finding,
  and blocks.
- `token-mounted` removes `automountServiceAccountToken: false` from a
  Deployment. Its pods can act as the `reports` service account again, so the
  identity relationship is added, a high finding, and blocks.
- `token-dropped` is the reverse change. The relationship is removed and the
  change passes.
- `statefulset-call` adds a call from `web` to `ledger`, a StatefulSet that
  runs the `postgres` image behind a headless Service of the same name. The
  StatefulSet and its Service are one datastore node, so the call is a medium
  finding and blocks.
- `cronjob-identity` adds a CronJob that runs as the `reports` service
  account. The CronJob is a workload that assumes that identity, a high
  finding, and blocks.
- `unmodeled-workload` changes the service account of an Argo `Rollout`. The
  kind is not evaluated, so no relationship is inferred and the coverage gap
  blocks.
- `unresolved-reference` keeps the same unresolved Terraform rule on both
  sides. No relationship is inferred, and missing coverage still blocks the gate.
- `unresolved-role` attaches the AWS managed administrator policy to a role
  that is passed in as a variable. The role is unknown, so no grant is
  inferred, and missing coverage blocks the gate.
- `ordinary-names` adds calls from `republic-api` to `feedback` and
  `keyboards`. The names contain `public`, `db`, and `rds` inside longer words,
  and the calls stay low risk.
- `rule-words-in-names` adds a call from `web` to `ingress-nginx-controller`
  through an environment variable named `EGRESS_PROXY`. The words `ingress`
  and `egress` in a name are not a network rule, and the call stays low risk.
- `datastore-call` adds a call from `web` to `ledger`, a Deployment that runs
  the `postgres` image. The destination is a datastore, so the call is a
  medium finding and blocks.
- `datastore-declared` adds a call from `web` to `ledger`, a Deployment that
  runs an image the scan does not know and is annotated
  `boundarydiff/datastore: "true"`. The declaration makes it a datastore, so
  the call is a medium finding and blocks.
- `datastore-retyped` annotates `ledger`, which runs the `postgres` image,
  `boundarydiff/datastore: "false"` and adds a call to it from `web`. The
  retyped node and the call are both medium findings, and the change blocks.
- `public-name-call` adds a call from `public-holidays-api` to `web`. The word
  `public` in a name is not exposure, and the call stays low risk.
- `workload-renamed` renames an isolated Deployment and drops the
  NetworkPolicy that selected it. No node keeps its ID, and the new workload
  is still reported as replacing an isolated one.
- `domain-policy-opened` replaces the one role in the access policy of an
  OpenSearch domain outside a VPC with every principal. The endpoint was
  public before, and now lets everyone in: a critical finding, and the
  change blocks.
- `bucket-grant` adds `s3:PutObject` to a policy that could only read a
  bucket of the scan. The policy is newly related to the bucket as one that
  writes it, a high finding, and the change blocks.
- `bucket-named` replaces `s3:*` on every resource with `s3:GetObject` on
  one bucket that the scan does not declare. The bucket is a new node and
  the policy is newly related to it, but the base already allowed that
  access, so the findings are low and the change passes.

To add a case, record what changed and what should stay stable in the label.
Keep evaluation local and use only synthetic or sanitized inputs.
