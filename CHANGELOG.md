# Changelog

Notable changes to BoundaryDiff are recorded here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/). BoundaryDiff is
pre-1.0: the CLI, artifact formats, and policy rules can change in any release,
and such changes are called out below.

## Unreleased

## 0.53.0 - 2026-12-31

### Added

- An edit of an IAM policy that serves as the permissions boundary of a role
  with a privilege flag scores at least 7, with the signal
  `permissions_boundary_widened`, unless it is shown to allow nothing more. It
  scored 3. A role records the policy in the new metadata key
  `permissions_boundary_policy`, and a boundary that a plan leaves unknown and
  that refers to one planned policy is no longer a coverage gap. **Existing
  diffs change:** the first diff between a base artifact of an older version
  and a new scan reports every role with such a boundary once, with a score of
  4.
- A Service is related to the workloads that its selector takes, with the
  widest exposure of the ways into the Service. Pointing a public Service at
  another workload was no finding. The addresses of an `Endpoints` or an
  `EndpointSlice` and an `externalName` are related the same way. The node of a
  Service records its selector and its ports. **Existing diffs change:** a
  Service that becomes public now shows on each workload behind it as well, and
  the first diff between a base artifact of an older version and a new scan
  reports every Service once.
- What an entry asks of a request is part of its relationship, in the new
  optional field `restrictions`: TLS and client certificates of a listener,
  header, parameter, and method matches, filters that can refuse a request, a
  weight of 0, a missing `ReferenceGrant`, sign-in and security groups of an
  ALB. Losing one is scored and blocked as new public ingress, and was no
  finding. Gaining one scores 1 with `access_not_widened`, and
  `no_new_public_ingress` passes it, as it passes a relationship that is no
  longer public and otherwise the same.
- Source ranges are read for an ALB Ingress, for a Gateway of the AWS Load
  Balancer Controller, Envoy Gateway, Cilium, and NGINX Gateway Fabric, and
  from the annotation of a Service. A public load balancer that takes some
  ranges alone was reported as open to everyone, and removing them was no
  finding.
- The `IngressClassParams` of an ALB Ingress class are read, and outweigh the
  annotations as they do in the controller. **An Ingress whose class names
  parameters that the scan does not hold is now a coverage gap** with unknown
  exposure.
- Each Gateway and ListenerSet is a node that records its exposure and the
  namespaces it takes routes from, so opening a Gateway to every namespace is a
  finding in the repository that holds the Gateway alone. **Existing diffs
  change:** the first diff between a base artifact of an older version and a
  new scan reports every Gateway as new, and every route of a listener with TLS
  as modified with a score of 1.
- Access of a pod to its node is recorded and scored: `privileged`,
  `hostProcess`, `hostPID`, `hostIPC`, `hostPath` volumes, and added
  capabilities. A `hostPort` is an entry with unknown exposure and a
  `k8s.host_port_exposure_unknown` coverage gap. Each Namespace is a node that
  records its enforced Pod Security level, and lowering the level is a
  finding. **Existing diffs change:** the first diff between a base artifact
  of an older version and a new scan reports every such workload and every
  Namespace once.
- A policy of another project that is not evaluated, such as a
  `CiliumNetworkPolicy`, a Calico policy, an Istio `AuthorizationPolicy` or
  `PeerAuthentication`, or an OpenShift `EgressFirewall`, is recorded by a
  digest of its content. Removing one is a high finding and changing one a
  medium one.
- An OpenShift `Route` and an Istio `VirtualService` are read: each host is an
  endpoint that calls its Services with unknown exposure, which
  `no_new_public_ingress` blocks by default. Any other exposure kind that is
  not read is an endpoint of its own. `DomainMapping`, `TCPIngress`,
  `UDPIngress`, `RouteGroup`, and `MultiNetworkPolicy` are coverage gaps.
- An EC2 instance, a load balancer, and a Lambda function are related to their
  security groups, and an instance with a public address in a group that is open
  to the internet to `endpoint:public`. Moving an instance into such a group was
  no finding. A group that the scan does not hold is a
  `terraform.workload_security_group_unresolved` coverage gap, which
  `require_complete_coverage` blocks. **Existing diffs change:** the first diff
  between a base artifact of an older version and a new scan reports these
  relationships once.
- Every literal address range of a security group rule is a relationship, and
  ranges that touch are joined, so `0.0.0.0/1` with `128.0.0.0/1` is public
  ingress. Ranges behind a local are read.
- A source scan reads `aws_vpc_security_group_ingress_rule` and
  `aws_vpc_security_group_egress_rule`, which were coverage gaps. The code
  `terraform.security_group_rule_unmodeled` is gone.
- A rule that lets in every address is public ingress even when its security
  group does not resolve. So are the open rules of an
  `aws_default_security_group`, an `aws_eks_cluster` with an open endpoint, and
  an `aws_lambda_function_url` without authorization, which stay coverage gaps.
- More Terraform types that grant access are coverage gaps, among them IAM
  Identity Center assignments, load balancer listeners, S3 access points, and
  Lake Formation permissions. So is a resource of a type that is not evaluated
  when it writes a `policy` or an `access_policy`, such as an `aws_kms_key`.
  `require_complete_coverage` blocks them.
- A Terraform coverage gap records a digest of what stands behind it, in the new
  optional field `content`. A change behind a gap that both scans have is the
  new finding `scan:changed_gaps`, of the kind `coverage`, with a score of 4.
  It was no finding, so a `dynamic` rule or a module input could go to
  `0.0.0.0/0` unseen.
- The policy rule `no_new_coverage_gaps` blocks a gap that the base does not
  have, and with `changed: block` a change behind one that it has. An exception
  can name a reviewed gap by `gap`, `file`, and `resource`. The example policy
  names the rules about coverage and what passes without them.
- `coverage.unmodeled_resources` counts Kubernetes resources of kinds that are
  not evaluated as well.
- Kubernetes manifests in `.json` files are read. Other JSON files are passed
  over, and one that looks like a manifest and cannot be read is a
  `k8s.json_manifest_unreadable` coverage gap. An excluded `.json` file is
  listed among the excluded inputs.
- A null field in a manifest is read as an absent one, a resource with
  `generateName` is named by its prefix, and an integer of thousands of digits
  no longer ends a scan. The error for a malformed resource names the resource
  and, for a `NetworkPolicy`, the field.
- The backends of an `Ingress` of `extensions/v1beta1` and
  `networking.k8s.io/v1beta1` are read.
- A binding to a role that the scan does not hold is a `k8s.role_unresolved`
  coverage gap, except for built-in roles whose rules are known.
  `require_complete_coverage` blocks it.
- A pod that reads a Secret with the token of a ServiceAccount is related to
  that ServiceAccount when the Secret is in the scan. The data of a Secret is
  never read.
- The `aws-auth` ConfigMap of EKS is read. An IAM role that joins
  `system:masters` is scored as an administrator of the cluster.
- A Service without a selector for which the scan holds no addresses is a
  `k8s.service_backend_unresolved` coverage gap, which
  `require_complete_coverage` blocks.
- The items of a `List` and of typed lists such as `ClusterRoleBindingList` are
  read. A `List` was a coverage gap, and a typed list was passed over without
  one.
- A Terraform resource that gets another address is compared with what it was
  before. A `moved` block and the `previous_address` of a plan are read, and
  recorded in the new optional field `moved` of `boundaries.json`. A pure rename
  of a public security group was reported as new public ingress and blocked. A
  move counts only where the base has the former address and the head does not.
  `diff.json` lists the moves that were followed in `moved`, and `diff.md` under
  "Renamed Resources".
- A role whose trust policy names another role of the same directory, as in
  `aws_iam_role.ci.arn`, is related to it with `assumes_identity`, and the
  reference is no longer a `terraform.iam_policy_unresolved` gap. In a plan the
  ARN of a role that the plan holds is related as well. **Existing diffs
  change:** the first diff between a base artifact of an older version and a
  new scan reports every such relationship as new, which scores 6 or more.
- The privilege flags `iam_secrets`, for reading every secret, and `iam_exec`,
  for running commands or code on every instance, task, or function.
- Findings have the change `removed` for a relationship: an IAM policy with a
  `Deny` that is detached from a role.
- The privilege flags `rbac_token`, `rbac_nodes`, and `rbac_webhooks`, for a
  role that can create tokens of service accounts, reach the kubelet through
  `nodes/proxy`, or change admission webhooks. Adding such a rule scored 3 and
  passed the example policy. **A role that has one scores 3 more than before.**
  A role that can create pods carries the signal `starts_workloads`, which adds
  nothing.
- A policy that is attached by ARN and that the scan does not know records
  `policy_not_in_scan` and carries a signal of that name. **Existing diffs
  change:** the first diff between a base artifact of an older version and a
  new scan reports every such policy once.
- The comparison of two IAM documents reads conditions and denials. Adding a
  condition, taking a value from one, and adding a `Deny` score as a narrowing,
  and they kept the head score before.
- A database proxy is related to the database that its `aws_db_proxy_target`
  names, and an endpoint of a proxy or of Redshift to what is behind it.
  **A proxy or an endpoint for which that is not known is now a coverage gap**,
  `terraform.datastore_behind_unresolved`.
- An IAM policy that allows `rds-db:connect` or statements of the RDS Data API
  is related to the databases that it names. It was related to none. **A
  `Resource` of such a statement that names a database outside the scan, or by
  an ID that the scan does not know, is now a coverage gap.**
- A `google_project_iam_member`, `google_project_iam_binding`, or
  `google_project_iam_policy` that names a Kubernetes service account gives it
  a relationship to the role, a node
  `boundary:google_project_role:<project>:<role>`. `roles/owner` and
  `roles/editor` carry the new flag `google_basic_role`, and roles that lead
  to more rights or to secrets carry `iam_escalation` and `iam_secrets`. A
  workload that became owner of a project was a coverage gap and no finding.
- `policy` with `--base-snapshot` and `--head-snapshot` says when the policy
  names something that neither snapshot holds: a namespace of
  `require_network_isolation` without a workload, and an exception whose node,
  relationship, file, or coverage gap is in neither. A mistyped name switched
  the rule or the exception off without a sign. The decision and the exit code
  are unchanged.
- A security group rule and a Service record their ports and address ranges in
  the new optional field `traffic`. One that lets through less than it did,
  such as a public rule that goes from every port to 443, scores 1 with
  `access_not_widened` and passes `no_new_public_ingress`. It was reported as
  new public ingress. A base artifact of an older version has no such field,
  so the first diff against one keeps the score.

### Fixed

- A change to who can assume an IAM role, or to its permissions boundary, is
  scored by what the role can do. An administrator role that trusts another
  account, loses its `sts:ExternalId` condition, or loses its permissions
  boundary scored 4 and passed the example policy. It scores 7 now.
- A change to an IAM policy that may allow more on a bucket or a table that the
  policy reached before scores 6. Taking away its `aws:SourceVpce` condition, or
  widening `ledger/public/*` to `ledger/*`, scored 3 and passed the example
  policy.
- `DataScientist`, `DatabaseAdministrator`, and
  `AmazonElasticMapReduceforEC2Role` carry `service_wildcard`, for the access to
  DynamoDB and S3 that the scan already recorded for them.
- An IAM policy with a `Deny` that is deleted or detached was no finding. It is
  one now, and a `high` one where the role holds a privilege flag.
- `iam_escalation` stood for `iam:*` and `iam:PassRole` alone. It covers the
  other actions that let a principal raise its own privileges, such as
  `iam:CreatePolicyVersion` and `iam:AttachRolePolicy`. **A policy that allows
  one of them on every resource scores 3 more than before, and one whose
  resource is not known is now a coverage gap.**
- A plan scan leaves out a security group rule whose resource the plan destroys,
  replaces, or edits. The provider still lists it on the group, so removing or
  narrowing a public rule was no finding. An inline policy whose resource the
  plan destroys is left out without `--terraform-configuration` too. It was
  reported as a new policy and blocked. Without the option, a
  `terraform.plan_removal_unconfirmed` coverage gap says that a `dynamic` block
  may write the same.
- The plan of a configuration without resources is an empty graph. It was
  refused, so the first change of a new stack had no base to compare with.
- With `--terraform-configuration`, a function or text around a reference that
  is unknown until apply is a coverage gap. `replace(aws_iam_role.app.arn, ...)`
  was read as the role `app`.
- In source mode a literal `iam_instance_profile` is the `name` of a profile.
  The label of another profile took precedence, which related an instance to
  the wrong role.
- `scan --ref` and `pr-diff` of a directory below the top of a repository read
  that directory of the commit. They read the whole commit, so a comparison
  with a scan of the working tree showed everything outside the directory as a
  change.
- A security group whose rules come from an expression, such as
  `ingress = var.rules`, no longer ends a source scan. It is a
  `terraform.security_group_dynamic_rule` coverage gap.
- A `google_service_account_iam_member` no longer states that the service
  accounts it does not name are not trusted, because another repository can
  add more members. The relationship of such an account stays, with the
  coverage gap `k8s.service_account_trust_unresolved`, where it was left out
  and recorded in `not_trusted_by`. A policy, and a binding of
  `roles/iam.workloadIdentityUser`, still decide.
- The name of an IAM policy, an IAM role, or an RBAC role that was read no
  longer makes it a sensitive destination. An inline policy named
  `s3_metrics` that only writes metrics scored 7 and was blocked, where the
  same policy named `app_metrics` scored 4 and passed.
- Source mode reads three constructs whose values the scanned files write out.
  `each.key`, `each.value`, and `count.index` are replaced with their values
  where the `for_each` or `count` is a literal or a local that is one, so an
  attachment for each of a list of policies is a relationship to each. An
  `aws_iam_policy_document` is merged with its `source_policy_documents` and
  `override_policy_documents`, and a policy in a `file()` below the scanned
  path is read. All of these were coverage gaps, and a change that attached
  `AdministratorAccess` through one of them had the score of an ordinary edit.
  **Existing diffs change:** the first diff between a base artifact of an older
  version and a new scan reports these relationships and policies once.
- A public access block for one instance of a bucket with a `count` or a
  `for_each` no longer counts for the other instances, which share its node in
  source mode. A public policy of another instance was no relationship and no
  gap. It is now of unknown exposure, with a coverage gap, unless the source
  shows that there is one instance.

## 0.52.0 - 2026-12-31

### Security

- Both CI templates install BoundaryDiff with `python -I -m pip`. Without `-I`,
  Python loads a `pip.py` from the checkout, so a change could run its own code
  in the job before the gate and replace the tool that decides. Copy the
  template again, or add `-I` to the install line of your job.
- The namespace of a RoleBinding is part of its relationship. A second binding
  of the same subject and ClusterRole in another namespace was no change at
  all. The first diff between a base artifact of an older version and a new
  scan reports every RBAC binding once.
- A policy exception for an RBAC binding names the `scope` it accepts,
  `namespace:<name>` or `cluster`. An entry that was reviewed for one namespace
  also accepted a binding for the whole cluster. **An entry without a scope no
  longer accepts a binding**, and `policy` prints which scopes the change
  grants. Exceptions for other relationships are unchanged.
- `*/exec` and `*/attach` carry `rbac_exec`, as `pods/exec` does.
- A change to a role that is granted to everyone, such as
  `system:unauthenticated`, scores 3 more unless it adds no grant.
- Names from the scanned input are printed as one line, with control
  characters written out. A line break in a name could write a line of its own
  into a CI log, which a runner can take for a command.
- Removing the NetworkPolicy of a workload is reported although a policy of
  Cilium, Calico or Antrea reaches the workload. Its state was `unknown`
  before, and the removal scored 1. `require_network_isolation` blocks it too.
- A Service no longer hides that the workload of its name lost its isolation.
  A Service takes its state from the pods it selects, so a policy that selects
  by a label its selector does not name is no gap any more.
- An empty `policyTypes` is read like an absent one, as the API server does. It
  was read as a policy for no direction, which hid what the policy admits.
- A network policy that selects no workload of the scan is a node, and
  weakening or removing it is a finding. A repository that holds policies and
  no workloads could lose its default deny with a score of 0. A baseline policy
  without a subject is a coverage gap now, as the README said.
- A declared namespace that gains a label that a policy admits is a new
  relationship.
- A `Pass` in front of another cluster-wide rule counts where it takes part of
  a peer, and one that is removed in front of an `Allow` is reported.
- `wildcard_subject` is carried by every pattern that names neither a namespace
  nor an organization, such as `repo:*`, `repo:*/*` and
  `system:serviceaccount:*:?*`, and by a trust policy for Amazon Cognito,
  Google, Facebook or Login with Amazon without a condition on the audience.
- `iam_escalation` is carried by patterns that cover `iam:PassRole`, such as
  `iam:Pass*`, and by statements on `NotResource`, `arn:aws:iam::*:*`, or every
  role of an account. `service_wildcard` is carried with `NotResource` as well.
- **A flagged action on a resource that is not known is a coverage gap**,
  `terraform.iam_policy_unresolved`. `iam:*` on a variable had complete
  coverage. Locals, and defaults that are a wildcard, are followed.
- An AWS managed policy no longer shares the node of a policy of the account
  with the same name or label, which could hide its flag. That other policy is
  `boundary:iam_policy:customer:<name>` now.
- Naming another account in a bucket policy in place of everyone is a new grant
  where the policy for everyone was not in effect. It scored 1.
- `data.aws_caller_identity` with another `provider` than the bucket policy is
  a principal that is not known. It was read as the own account.
- `count` and `for_each` are evaluated in Terraform source. A resource with
  `count = 0` was in the graph, so switching on a public load balancer or an
  administrator attachment was no change. A resource that the default of a
  variable leaves out stays and says so in its relationships, and a change of
  that default is reported with their full score.
- The ports of a security group rule are compared by what a local or a default
  holds. A port that is not known is the new gap
  `terraform.security_group_ports_unresolved`, and a prefix list or `self`
  beside another peer is a gap too. Both were dropped without a word.
- A short input can no longer make a scan that fills the disk or hangs. YAML
  aliases may repeat 4 MiB in a file, and a network policy or a Gateway API
  route may give a limited number of relationships. Above a limit the scan
  fails.
- `scan` and `diff` do not write an artifact above 64 MiB. They did, and the
  next command refused it.
- Renaming many isolated workloads names five of the removed ones in each
  finding and counts the rest. It wrote hundreds of megabytes. Long runs of
  `*` in an IAM pattern no longer take quadratic time.

### Added

- Findings have the change `removed` for a network policy without a workload.
- Relationships of RBAC bindings record `to_boundary`, and so do their
  findings. The field was reserved before.

## 0.51.2 - 2026-12-31

### Fixed

- The GitHub template compares a pull request by its merge into the base
  branch. It compared the tip of the base branch with the head of the request,
  so a request was blamed for what the base branch had removed after the
  request was started. Copy the template again to get this and the next change.
- The GitLab template reads the policy from the target branch as it is now. It
  read it from the commit that the source branch starts from, so a request
  could be started from a commit with a weaker policy.
- Both templates say so when the base commit is not in the checkout or when the
  base branch has no policy.
- The README says that the GitLab job of a fork fails if the project that it
  targets is private.
- The documentation again matches the tool. The README named the exposure of a
  Gateway API route as always unknown, and said that S3 bucket policies and
  every type of a provider other than AWS are not evaluated. It did not
  describe `scan --format`. The format reference lacked the node IDs of
  what a condition of a resource policy names.

## 0.51.1 - 2026-12-31

### Fixed

- A policy with an escaped template start, such as the policy variable
  `$${aws:username}`, is recorded as the file has it whichever version of
  python-hcl2 is installed. From version 8.4 on the escape was left out in
  some places, so a base scan with one version and a head scan with the other
  reported a change of every such policy. The first diff across this upgrade
  reports it once more for scans that were made with 8.4.
- Escaped text in the form of a reference, such as
  `$${aws_s3_bucket.logs.arn}`, no longer relates a policy to that bucket.

## 0.51.0 - 2026-12-31

### Added

- The IAM bindings of a Google service account, and in a plan the federated
  credentials of an Azure identity, are compared with the ServiceAccounts that
  are annotated with it. One that they do not let in is not related to the
  identity, which its node records in `not_trusted_by`. A binding that cannot
  be read keeps the relationship and records
  `k8s.service_account_trust_unresolved`. An identity without a binding in the
  scan is related as before. The first diff across this upgrade reports the
  relationships that do not work as removed. See
  [Kubernetes workloads](README.md#kubernetes-workloads).
- `aws_eks_addon` is evaluated in a source scan and with `--terraform-plan`:
  an add-on that has a `service_account_role_arn` or a
  `pod_identity_association` block is the workload `workload:eks_addon:<name>`
  and is related to each role. It was counted. The first diff across this
  upgrade reports these add-ons and their relationships as new. See
  [Kubernetes workloads](README.md#kubernetes-workloads).
- With `--terraform-configuration`, a policy document that is unknown until
  apply is read from the files that the plan was made from, with the values of
  the plan. A policy for a bucket or table that the same plan creates is then
  related to it. It was a `terraform.plan_value_unavailable` coverage gap, and
  stays one without the option, for a sensitive document, and for each part
  that is not resolved. See
  [Policy documents that are unknown until apply](README.md#policy-documents-that-are-unknown-until-apply).
- In a plan, a security group that is the one unknown entry of a list is
  followed where the plan holds the entries apart, as for
  `aws_opensearchserverless_vpc_endpoint`. It was a
  `terraform.plan_value_unavailable` coverage gap.
- The IAM principals and SAML identities of a data access policy of OpenSearch
  Serverless are related to the collections that it names, as reading, writing,
  or both, and the security groups of a VPC endpoint that a network policy
  lists are related to the collection behind it. The node of the collection
  recorded a hash of each policy alone. The first diff across this upgrade
  reports these relationships as new. See [Datastores](README.md#datastores).
- A bucket policy that lets every principal in under a `Condition` on a fixed
  organization, account, principal, VPC, VPC endpoint, resource, or access
  point gives no public exposure, and what the value names is related to the
  bucket. The exposure was unknown, with a
  `terraform.datastore_public_access_unresolved` coverage gap. The same
  `Condition` in the access policy of an OpenSearch domain outside a VPC
  counts as `"admits": "principals"`. See
  [Bucket policies and ACLs](README.md#bucket-policies-and-acls).
- `aws_s3_directory_bucket` is a datastore, and the IAM policies that allow
  reading or writing one are related to it, in a source scan and with
  `--terraform-plan`. It was counted. An `aws_s3_bucket_policy` on one is
  read, which was a `terraform.resource_policy_unresolved` coverage gap or
  gave a node of the type `aws_s3_bucket`. The first diff across this upgrade
  reports each directory bucket as new, with the grants on it. See
  [Buckets and tables](README.md#buckets-and-tables).
- `aws_dsql_cluster_policy`, `aws_s3tables_table_bucket_policy`,
  `aws_s3tables_table_policy`, and `aws_s3vectors_vector_bucket_policy` are
  read like the policy of a DynamoDB table, in a source scan and with
  `--terraform-plan`: the accounts, roles, and other principals that one
  names are related to the datastore. They were
  `terraform.resource_type_unmodeled` coverage gaps. See
  [Bucket policies and ACLs](README.md#bucket-policies-and-acls).

### Fixed

- A security group that a plan creates and that writes no `ingress` or no
  `egress` block no longer has a `terraform.plan_value_unavailable` gap for
  that direction. The plan of a new stack with such a group could not be
  scanned with `--require-complete`.
- The `resource_arn` of an `aws_dynamodb_resource_policy` written as the same
  text as the `name` of a table is a
  `terraform.resource_policy_unresolved` coverage gap. It was taken to name
  that table, although a name is no ARN.

## 0.50.0 - 2026-12-30

### Added

- `aws_dsql_cluster`, `aws_keyspaces_table`, `aws_timestreamwrite_table`,
  `aws_s3tables_table_bucket`, and `aws_s3vectors_vector_bucket` are
  datastores, and the IAM policies that allow reading or writing one are
  related to it, in a source scan and with `--terraform-plan`. They were
  counted. A `Resource` that cannot be matched is a
  `terraform.datastore_grant_unresolved` coverage gap for the actions of
  these services too. See [Buckets and tables](README.md#buckets-and-tables).
- AWS file systems are datastores, in a source scan and with
  `--terraform-plan`: `aws_efs_mount_target`, `aws_s3files_mount_target`,
  `aws_fsx_lustre_file_system`, `aws_fsx_ontap_file_system`,
  `aws_fsx_openzfs_file_system`, `aws_fsx_windows_file_system`, and
  `aws_fsx_file_cache`, and so is the kdb cluster `aws_finspace_kx_cluster`.
  They were counted. A rule into a security group of one scores 3 higher, and
  one that names no security group is a
  `terraform.datastore_security_group_default` coverage gap. See
  [Datastores](README.md#datastores).

### Changed

- `aws_dsql_cluster_policy`, `aws_s3tables_table_bucket_policy`,
  `aws_s3tables_table_policy`, and `aws_s3vectors_vector_bucket_policy` are
  `terraform.resource_type_unmodeled` coverage gaps. They were counted
  without one, and `--require-complete` now fails for a scan that holds one.
- The first diff across this upgrade reports every AWS file system and every
  datastore of the types above as new, with the grants on it.
- A Kubernetes workload that runs a message broker (Kafka, RabbitMQ, Redpanda,
  Pulsar, or ActiveMQ) is a datastore, as the brokers of AWS are, and so is a
  Service in front of it. A new path to one scores 3 higher. The first diff
  across this upgrade reports each as modified, a low finding, and a path to
  one that the change adds or modifies as a path to a datastore. Annotate a
  workload that runs such an image without being a broker with
  `boundarydiff/datastore: "false"`. See [Datastores](README.md#datastores).

## 0.49.0 - 2026-12-30

### Added

- The policy and the ACL of an S3 bucket, its public access block, and that of
  the account decide whether the bucket is public, in a source scan and with
  `--terraform-plan`. A new public bucket is a critical finding. The accounts,
  roles, and other principals that the policy names are related to the bucket,
  and `aws_dynamodb_resource_policy` is read in the same way for a table. The
  resources were coverage gaps. The new gap
  `terraform.resource_policy_unresolved` stands for what is not written out.
  See [Bucket policies and ACLs](README.md#bucket-policies-and-acls).
- A bucket or table whose own policy is new or changed scores 3 with the
  signal `resource_policy`, and 1 when the change adds no grant.
- `aws_opensearchserverless_collection` is a datastore, and its network
  policies decide whether it is on the internet, in a source scan and with
  `--terraform-plan`. It and its policies were coverage gaps. The new gap
  `terraform.collection_policy_unresolved` stands for a policy that names no
  declared collection. See [Datastores](README.md#datastores).
- The common AWS managed policies, such as `AmazonS3FullAccess`,
  `ReadOnlyAccess`, and `AdministratorAccess`, are related to the buckets and
  tables that they reach. Attaching one scores as high as attaching a policy
  of the scan with the same statements. See
  [Buckets and tables](README.md#buckets-and-tables).
- A grant that names an S3 bucket which another directory of the scan declares
  is related to that bucket. It gave a second node by name. See
  [Buckets and tables](README.md#buckets-and-tables).
- The data sources `aws_s3_bucket` and `aws_dynamodb_table` that state a name
  stand for the bucket or table of that name in a grant. They were
  `terraform.datastore_grant_unresolved` coverage gaps.

### Changed

- The first diff across this upgrade reports every bucket that has a policy,
  an ACL, or a public access block as modified, and the public exposure and
  the principals that it already had as new.
- The first diff across this upgrade reports the relationships of the managed
  policies that a role already has as new. Regenerate both sides with one
  version.
- An OpenSearch or Elasticsearch domain outside a VPC with fine-grained access
  control (`advanced_security_options`) and without anonymous authentication
  admits `principals`, whatever its access policy says. An open policy made it
  `anyone`, a critical finding that `restricted_access` did not pass. The
  first diff across this upgrade reports the relationship as new. A setting
  that cannot be read is unknown exposure with a coverage gap where the policy
  is open. See [Datastores](README.md#datastores).

## 0.48.0 - 2026-12-30

### Added

- `aws_eks_pod_identity_association` relates the service account that it names
  to its role, in a source scan and with `--terraform-plan`. It was a coverage
  gap. See [Kubernetes workloads](README.md#kubernetes-workloads).
- The privilege flag `wildcard_subject`, for a role whose trust policy lets
  every service account of a cluster assume it. A role that gains it scores
  higher.
- Workloads that a NetworkPolicy isolates record the selectors that are
  admitted as `network_peers`. A diff reports a selector that is widened to
  pods outside the scan (`network_peers_widened`), also where the
  relationships stay the same. See
  [What the policies of a workload select](README.md#what-the-policies-of-a-workload-select).
- Workloads that a cluster-wide `Deny` covers in part record its rules as
  `cluster_network_rules`. A diff reports a `Deny` that is narrowed, or that an
  `Allow` is put in front of (`cluster_network_deny_narrowed`).
- With `--terraform-plan`, a role, a managed policy, an instance profile, or a
  security group that is unknown until apply is followed to the resource of
  the plan that it refers to, also through modules. It was a coverage gap, so
  the first plan of a stack was not related. A list that is unknown stays a
  gap unless `--terraform-configuration` shows that it has one entry. See
  [Values that are unknown until apply](README.md#values-that-are-unknown-until-apply).
- A policy exception can accept a reviewed file under an excluded path with
  `excluded_input`. `no_new_excluded_inputs` and the finding
  `scan:excluded_inputs` then do not count it. See
  [Exceptions](README.md#exceptions).

### Changed

- The first diff across this upgrade reports the relationships that a plan
  scan now finds by reference as new. Regenerate both sides with one version.
- `scan --ref` and `pr-diff` refuse a commit with a path that holds one of the
  characters `" * < > ? |` or a control character, on every system, with
  `Git snapshot contains an unsupported path`. Such a commit was scanned on
  Linux and macOS and failed on Windows with an error of the system. Take the
  file out with `--exclude` to scan the rest.
- The first diff across this upgrade reports each isolated workload, and each
  workload that a cluster-wide `Deny` covers in part, as a modified node with a
  score of 1. Regenerate both sides with one version.
- A `Pass` of the admin tier in front of a `Deny` of every pod gives
  `cluster_network_deny` the state `all_pods` where the baseline tier denies
  every pod too. It was `some`.
- A new relationship with pods outside the scan that the policies of the
  workload admitted before, because a selector was narrowed, has a score of 1
  and the signal `access_not_widened`.
- The trust policy of a declared role is compared with the service accounts
  that are annotated with the role. A service account that the policy does not
  let in has no `assumes_identity` relationship to the role any more. Its node
  records the role in the new key `not_trusted_by`. A trust policy that cannot
  be read keeps the relationship and records the new coverage gap
  `k8s.service_account_trust_unresolved`, which `--require-complete` blocks.

### Fixed

- A planned resource of which Terraform knows no value before apply, such as
  the attachment of a new policy to a new role, was reported as
  `terraform.plan_values_unavailable` and not read.

## 0.47.0 - 2026-12-30

### Added

- `scan --terraform-plan` takes `--terraform-configuration`, the directory
  that the plan was made from. The inline policies of a new role that a
  `dynamic` block generates from a value unknown until apply are then a
  coverage gap. The plan alone does not show that the role has any. See
  [Resolved inputs](README.md#resolved-inputs).

### Fixed

- A plan scan no longer relates a role to a managed policy whose attachment
  the plan destroys, or, with `--terraform-configuration`, to an inline policy
  whose resource the plan destroys. The role lists both until the next plan.
- Inline policies of an existing role that a plan leaves unknown are a
  coverage gap. They were read as no inline policy when a `dynamic` block
  generates them.

## 0.46.0 - 2026-12-27

### Added

- More Terraform types are datastore nodes, in a source scan and with
  `--terraform-plan`: `aws_rds_shard_group`, `aws_lightsail_database`, and
  `aws_neptunegraph_graph`, with their public access.
- Proxies and VPC endpoints in front of a datastore are datastore nodes:
  `aws_db_proxy`, `aws_db_proxy_endpoint`, `aws_redshift_endpoint_access`,
  `aws_redshiftserverless_endpoint_access`,
  `aws_neptunegraph_private_graph_endpoint`, `aws_opensearch_vpc_endpoint`,
  `aws_elasticsearch_vpc_endpoint`, `aws_opensearchserverless_vpc_endpoint`,
  and `aws_msk_vpc_connection`. A rule into the security group of one carries
  `sensitive_destination`. See [Datastores](README.md#datastores).

### Changed

- A proxy or a VPC endpoint that names no security group is a
  `terraform.datastore_security_group_default` coverage gap, and an
  `aws_rds_shard_group` without `publicly_accessible` is unknown exposure
  with a gap, so a scan that was complete can become incomplete. The first
  diff against a base that an earlier version scanned lists the new nodes and
  relationships as added.

## 0.45.0 - 2026-12-27

### Added

- More Terraform types are datastore nodes, in a source scan and with
  `--terraform-plan`: `aws_elasticache_serverless_cache`,
  `aws_docdbelastic_cluster`, `aws_dax_cluster`,
  `aws_redshiftserverless_workgroup`, `aws_timestreaminfluxdb_db_instance`,
  `aws_timestreaminfluxdb_db_cluster`, `aws_msk_cluster`,
  `aws_msk_serverless_cluster`, and `aws_mq_broker`. A rule into the security
  group of one carries `sensitive_destination`. See
  [Datastores](README.md#datastores).
- Public access of an `aws_elasticache_serverless_cache` with
  `connection_type = "public"` and of an `aws_msk_cluster` with the
  `public_access` type `SERVICE_PROVIDED_EIPS`.

### Changed

- A resource of one of the new types that names no security group is a
  `terraform.datastore_security_group_default` coverage gap, so a scan that
  was complete can become incomplete. The first diff against a base that an
  earlier version scanned lists the new nodes and relationships as added.
- `aws_opensearchserverless_collection`,
  `aws_opensearchserverless_security_policy`, and
  `aws_opensearchserverless_access_policy` are
  `terraform.resource_type_unmodeled` coverage gaps. They were counted as not
  modeled without one.

### Fixed

- With a plan, an `aws_rds_cluster_instance` or `aws_db_instance` whose
  `engine` starts with `aurora` and whose `publicly_accessible` is unknown,
  sensitive, or absent was read as private without a coverage gap. It is now
  unknown exposure with a `terraform.plan_value_unavailable` gap, which
  `no_new_public_ingress` blocks by default. An instance that the plan
  creates and whose configuration does not write the argument is private,
  whatever its engine.

## 0.44.0 - 2026-12-27

### Added

- The access policy of an `aws_opensearch_domain` or
  `aws_elasticsearch_domain` outside a VPC is evaluated, in a source scan
  and with `--terraform-plan`. The relationship from `endpoint:public` keeps
  its public exposure and records who the policy lets in as `admits`:
  `anyone`, `addresses`, or `principals`. The `access_policies` argument and
  the `aws_opensearch_domain_policy` and `aws_elasticsearch_domain_policy`
  resources are read. See [Datastores](README.md#datastores).
- `restricted_access` on the `no_new_public_ingress` rule: `block` (the
  default), `warn`, or `allow` for a public relationship that admits
  addresses or principals alone.
- The risk signal `admits=<state>`, the node metadata key
  `access_policy_sha256` on a domain, and the coverage gap
  `terraform.domain_policy_unresolved` for a policy resource whose domain
  the scan does not find.

### Changed

- A new domain outside a VPC whose access policy does not let everyone in
  is a high finding (7) where it was critical (10), and its relationship has
  a reason of its own. A domain without an access policy counts as
  admitting IAM principals alone. A snapshot of an older version shows such
  a relationship as replaced in the first diff against a new one. Scan both
  sides with one version; `require_same_version` enforces it.
- An access policy that cannot be decided gives unknown exposure with a
  `terraform.datastore_public_access_unresolved` gap, so a scan that was
  complete can now be incomplete.
- `aws_opensearch_domain_policy` and `aws_elasticsearch_domain_policy` are
  no longer counted in `unmodeled_resources`.
- Not evaluated: `Deny` statements, conditions other than source addresses,
  and fine-grained access control
  ([#82](https://github.com/will-bates11/BoundaryDiff/issues/82)).

## 0.43.0 - 2026-12-26

### Added

- `aws_s3_bucket` and `aws_dynamodb_table` are `datastore` nodes, in a
  source scan and with `--terraform-plan`. An IAM policy whose `Allow`
  statement names one is related to it as `reads`, `writes`, or both, by the
  actions of the statement. The statement can name it by a reference, by a
  literal ARN, or by a wildcard, which is matched against the declared
  buckets and tables. A literal ARN of a bucket or table outside the scan
  gives a node by its name. See
  [Buckets and tables](README.md#buckets-and-tables).
- The coverage gap `terraform.datastore_grant_unresolved` for a `Resource`
  of such a statement that the scan cannot match.
- `examples/policies/no_new_datastore_grant.rego`, a Rego rule that refuses a
  policy that is newly allowed to write a datastore.

### Changed

- An existing configuration with a bucket, a table, or a policy that names
  one by ARN gains nodes and relationships, so the first diff between a
  snapshot of an older version and a new one shows them as added. Scan both
  sides with one version; `require_same_version` enforces it.
- A new `reads` or `writes` relationship is a high finding (6). An
  attachment of a policy that has one carries `sensitive_destination` and
  scores 7 where it scored 4.
- A new relationship from a policy whose change is known to add no grant
  scores 1 and carries `access_not_widened`, unless the change itself
  declares the datastore.
- `aws_s3_bucket` and `aws_dynamodb_table` are no longer counted in
  `unmodeled_resources`.
- Not related yet: bucket policies, public access blocks, and ACLs
  ([#79](https://github.com/will-bates11/BoundaryDiff/issues/79)), AWS
  managed policies
  ([#80](https://github.com/will-bates11/BoundaryDiff/issues/80)), and
  datastores of another directory or of a data source
  ([#81](https://github.com/will-bates11/BoundaryDiff/issues/81)).

## 0.42.0 - 2026-12-26

### Added

- `scan --terraform-plan` evaluates IAM: `aws_iam_role`, `aws_iam_policy`,
  `aws_iam_role_policy`, `aws_iam_role_policy_attachment`,
  `aws_iam_instance_profile`, and the roles of `aws_instance`,
  `aws_lambda_function`, and `aws_ecs_task_definition`, with the
  relationships, statements, and privilege flags of a source scan. A role or
  policy that reaches a resource through a variable or a module output is a
  name or an ARN in a plan and resolves there, which a source scan cannot
  do. See [IAM in a plan](README.md#iam-in-a-plan).
- A value that is unknown until apply, such as the ARN of a role that the
  same plan creates, is the coverage gap `terraform.plan_value_unavailable`,
  and nothing is related through it. The plan of a stack that exists has
  those values.
- With `--terraform-plan` and `--rendered-kubernetes` together, the role that
  an `eks.amazonaws.com/role-arn` annotation of a ServiceAccount names is
  the role of the plan that carries the name.

### Changed

- A plan with one of the resource types above no longer records
  `terraform.plan_resource_unmodeled` for it or counts it in
  `coverage.unmodeled_resources`, and its scan holds the new nodes and
  relationships. A diff against a plan scan of an earlier version reports
  them as added. Other `aws_iam_` types keep the gap, whose message is now
  `This resource type is not evaluated in a plan`.
- A plan scan with rendered manifests relates an annotated ServiceAccount to
  the node of the planned role, where it was `identity:iam_role:<name>`.

## 0.41.3 - 2026-12-26

### Fixed

- A `.tf` or `.tofu` file that starts with a UTF-8 byte order mark is read.
  It stopped the scan with `cannot parse Terraform input`, while Terraform
  and OpenTofu skip one mark at the start of such a file. Windows PowerShell
  writes the mark with `Out-File -Encoding utf8` and with `>`.
- A `.tf.json` or `.tofu.json` file that starts with a byte order mark still
  stops the scan, as Terraform and OpenTofu refuse it, and the error now says
  why: `main.tf.json: starts with a byte order mark, which Terraform and OpenTofu refuse in the JSON syntax`.

## 0.41.2 - 2026-12-26

### Changed

- On Windows, the command no longer expands a leading `~` or a reference to
  an environment variable (`$NAME`, `%NAME%`) in an argument. It did so
  together with the expansion of patterns that the fix below turns off, and
  on no other system. `cmd.exe` and PowerShell still expand their own forms
  before the command starts, such as `%USERPROFILE%` and `$HOME`.

### Fixed

- On Windows, an `--exclude` pattern reaches the scan as written. The command
  launcher expanded every argument against the working directory first,
  whatever the quoting. A pattern that matched files there failed with
  `Got unexpected extra argument(s)` or
  `expected a path or glob below the scan root`. Where the working directory
  was not the scan root and one file in it matched, the pattern was replaced
  by that file name without a message, and the files that the pattern named
  were read. See [Excluding paths](README.md#excluding-paths) for how to
  quote a pattern in `cmd.exe`.

## 0.41.1 - 2026-12-26

### Changed

- On Python 3.13 and 3.14, `scan --ref` and `pr-diff` no longer reject a
  commit path with one of the characters `" * < > ? |` or a control character.
  The function of Python that the path check called rejected such a path from
  Python 3.13 on and did not on Python 3.12, so one commit gave two results.
  Every version now does what Python 3.12 did: the commit is scanned where
  the system can hold the file, and on Windows the command fails with an
  error of the operating system
  ([#75](https://github.com/will-bates11/BoundaryDiff/issues/75)).

### Fixed

- `scan --ref` and `pr-diff` work on Python 3.15. They failed there with
  `'PureWindowsPath' object has no attribute 'is_reserved'`, because the
  check that refuses a path with a name reserved on Windows used a function
  that Python 3.15 removed. On Python 3.13 and 3.14 the same call gave a
  deprecation warning for every part of every path. The names are now listed
  in BoundaryDiff, and the device names that are rejected are the same on
  every version. The README now says
  [which paths of a commit are rejected](README.md#scan-and-diff-behavior).

## 0.41.0 - 2026-12-26

### Added

- A scan with `--exclude` records the files under the excluded paths that it
  would otherwise have read, as `coverage.excluded_inputs` in
  `boundaries.json` and `diff.json`. They are found by name, and nothing
  under an excluded path is opened.
- A diff raises a finding when the head no longer reads an input file of the
  base while a file is new under an excluded path, which is what moving a
  manifest into the templates of a chart looks like. The finding has the ID
  `scan:excluded_inputs`, the new kind `inputs`, and the score 5, and it
  names the files. `diff.md` lists the files that are new under an excluded
  path. See
  [Files that appear under an excluded path](README.md#files-that-appear-under-an-excluded-path).
- The policy rule `no_new_excluded_inputs` blocks a diff whose head lists a
  file under an excluded path that the base does not.

### Changed

- **Findings.** `risk.findings` of `diff.json` can hold a finding of the kind
  `inputs`, which has no node and no relationship. A Rego policy or another
  reader that expects `node` and `edge` alone has to pass over it. The finding
  counts in the total score and under the severity rules.
- **A scan can stop where it went through.** An excluded directory is now
  listed for the names of its files, so one that cannot be listed ends the
  scan.

## 0.40.1 - 2026-12-26

### Fixed

- A peer outside the scan is no longer left in the graph without a
  relationship where a `Deny` of the admin tier takes away the relationship
  that a `NetworkPolicy` declares with it. In 0.40.0 the node stayed, and a
  diff that added such a rule under the `Deny` reported it as a new
  endpoint.

## 0.40.0 - 2026-12-26

### Added

- A network policy peer that selects no workload of the scan is a node of
  its own, so that a rule which admits pods of another repository is a
  relationship and adding it is a finding. Every pod of a namespace that the
  peer names is `endpoint:namespace:<namespace>`, and any other peer is
  `endpoint:pods:<namespace selector>:<pod selector>`, with the selectors in
  the form that kubectl takes. This holds for a `NetworkPolicy` and for an
  `Allow` rule of the admin tier of a cluster-wide policy, for ingress and
  for egress. See
  [Network policy peers outside the scan](README.md#network-policy-peers-outside-the-scan).

### Changed

- **Graph change:** a scan with such a peer gains a node and a relationship
  for it. The first diff against a snapshot of an earlier version reports
  them as new, so regenerate both sides. A peer that selects a workload of
  the scan keeps the relationships it had, and a peer that names several
  namespaces now also records those in which it selects no workload.
- **A scan can stop where it went through:** a `NetworkPolicy` peer selector
  that the API does not accept (an unknown operator, a label or a value that
  is not text, values where the operator takes none) is always an invalid
  NetworkPolicy. Before, it was one only where a workload was compared with
  the part that is wrong.

## 0.39.0 - 2026-12-26

### Added

- A Kubernetes workload records what a `Deny` of a cluster-wide network
  policy covers on it, as `cluster_network_deny` with a state for `ingress`
  and for `egress`: `all_pods`, `some`, `unknown`, or `none`. This covers the
  baseline tier (`BaselineAdminNetworkPolicy`, or `tier: Baseline`), which
  recorded nothing before, and a `Deny` of the admin tier over a workload
  that no NetworkPolicy selects. See
  [What a cluster-wide Deny covers](README.md#what-a-cluster-wide-deny-covers).
- A diff reports a state that covers less than before as a finding on the
  workload, with the new signals `cluster_network_deny_reduced` and
  `cluster_network_deny_removed`, each worth 3 points for ingress and 1 for
  egress. Removing a default deny of ingress for every pod is a high
  finding.

### Changed

- **Graph change:** a workload under such a `Deny` gains the
  `cluster_network_deny` record, so the first diff against a snapshot of an
  earlier version reports it as a modified node with a score of 1. A scan
  without cluster-wide policies is unchanged. `network_isolation` and
  `require_network_isolation` keep their meaning.
- **A complete scan can become incomplete:** a baseline policy with a `Deny`
  whose subject depends on labels that the manifests do not show is now a
  `k8s.network_policy_unresolved` gap, as it already was for the admin tier.
  It was no gap while the baseline tier recorded nothing.
- While a scan holds a cluster-wide policy that is not evaluated, each
  workload off the host network records `unknown` in both directions.

## 0.38.0 - 2026-12-26

### Added

- A Kubernetes ServiceAccount is related to the cloud identity that its
  annotation names, as an `assumes_identity` relationship:
  `eks.amazonaws.com/role-arn` (an IAM role, `identity:iam_role:<name>`),
  `iam.gke.io/gcp-service-account` (a Google service account, the new node
  form `identity:gcp_service_account:<address>`), and
  `azure.workload.identity/client-id` (an Azure identity, the new node form
  `identity:azure_identity:<client ID>`). A workload is scored with what the
  identity is granted, and adding the annotation is a finding. See
  [Kubernetes workloads](README.md#kubernetes-workloads).
- A scan of manifests and Terraform together relates such a service account
  to the declared `aws_iam_role` whose literal `name` is the role name of the
  ARN, when exactly one role carries it. Otherwise the role is a node known
  by name. Several roles of one name record the new coverage gap
  `k8s.service_account_role_ambiguous`, and an annotation that names no
  identity records `k8s.service_account_identity_unresolved`.
- A declared `aws_iam_role` node records the literal `name` argument as
  `role_name`.

### Changed

- **Graph change:** a snapshot written by an earlier version has none of
  these relationships, so a diff against one reports every annotated service
  account as a new relationship. An annotation that names no identity, or a
  role name that several declared roles carry, makes a scan incomplete that
  was complete before.
- **Graph change:** a workload that mounts no service account token and uses
  an annotated service account now has an `assumes_identity` relationship to
  the cloud identity, since the cloud token does not depend on the mounted
  one. It still has none to the service account.
- **Graph change:** the node of a declared `aws_iam_role` with a literal
  `name` changes once, because it now records `role_name`.

## 0.37.0 - 2026-12-26

### Added

- More Terraform resource types are `datastore` nodes, in source mode and
  with `--terraform-plan`: `aws_docdb_cluster`, `aws_docdb_cluster_instance`,
  `aws_neptune_cluster`, `aws_neptune_cluster_instance`,
  `aws_memorydb_cluster`, `aws_opensearch_domain`, and
  `aws_elasticsearch_domain`. Each is related to the security groups it is
  in, so a rule into one of those groups carries `sensitive_destination`. See
  [Datastores](README.md#datastores).
- An OpenSearch or Elasticsearch domain takes its security groups from its
  `vpc_options` block. A domain without that block has an endpoint on the
  internet and is reported with public exposure, which
  `no_new_public_ingress` blocks. Its access policy is not evaluated.
- New coverage gap `terraform.datastore_security_group_default`, for a
  datastore that names no security group. It is in the default security group
  of its VPC, whose rules are outside the scan.

### Changed

- A scan of a datastore that names no security group is now incomplete, where
  it was complete without any relationship for the datastore. This applies to
  every datastore type with a security groups argument, in source mode and
  with a plan. `--require-complete` and the `require_complete_coverage` policy
  rule refuse such a scan until the datastore names its groups.
- `aws_opensearch_domain` and `aws_elasticsearch_domain` are no longer
  `terraform.resource_type_unmodeled` coverage gaps. The first diff against a
  snapshot of an earlier version reports their nodes and relationships as
  added, including public exposure for a domain outside a VPC.

## 0.36.0 - 2026-12-26

### Added

- A Terraform reference through a local resolves when the local holds one
  reference or a literal, through any number of locals of the same
  directory. This applies to every reference that a source scan resolves:
  roles, policies, security groups, and instance profiles
  ([#25](https://github.com/will-bates11/BoundaryDiff/issues/25)).
- A role or policy reference through an `aws_iam_role` or `aws_iam_policy`
  data source resolves when the data source states the name or ARN
  literally. A policy that is looked up by the name of a flagged AWS managed
  policy, such as `AdministratorAccess`, carries that flag. See
  [Terraform references](README.md#terraform-references).

### Changed

- Scans of code that passes roles, policies, or security groups through
  locals or these data sources gain the relationships that were coverage
  gaps before. The first diff against a snapshot of an earlier version
  reports them as added.

## 0.35.0 - 2026-12-26

### Added

- A source scan reads OpenTofu files (`.tofu`) and the JSON configuration
  syntax (`.tf.json`, `.tofu.json`) as it reads `.tf` files. The files of one
  directory are one module in any mix of the four. See
  [Terraform and OpenTofu files](README.md#terraform-and-opentofu-files)
  ([#24](https://github.com/will-bates11/BoundaryDiff/issues/24)).
- The coverage gap `terraform.file_shadowed`. OpenTofu loads `main.tofu` in
  place of `main.tf`, and Terraform loads no `.tofu` file, so a scan evaluates
  `main.tofu`, leaves `main.tf` unopened, and records it as a gap until one of
  the pair is removed or excluded.

### Changed

- `terraform.file_format_unsupported` now means a `.tf.json` or `.tofu.json`
  file that is JSON and not a configuration, or that gives one property
  twice. It no longer marks every file of these formats.
- A `.tofu`, `.tf.json`, or `.tofu.json` file that cannot be read or parsed
  now stops the scan, as a `.tf` file does. Such a file used to be listed
  without being opened. Leave it out with `--exclude`.

## 0.34.0 - 2026-12-26

### Added

- `--kubernetes-environment`, on `scan` and on `pr-diff`, names a directory
  whose Kubernetes manifests are one environment. Each is scanned as a
  cluster of its own, and the IDs of its nodes carry the directory in front
  of the namespace or the name, as in `workload:overlays/prod/shop:web`, so
  overlays or rendered outputs of several environments no longer merge into
  one node and a change to one environment is reported for it. The reserved
  endpoints and CIDR blocks stay shared. Without the option a scan is
  unchanged. See [Kubernetes environments](README.md#kubernetes-environments)
  ([#23](https://github.com/will-bates11/BoundaryDiff/issues/23)).

### Changed

- A namespace, or the name of a ServiceAccount, Role, ClusterRole, user, or
  group, that holds a slash is read as a name in an environment, with or
  without the option. No cluster accepts such a namespace, ServiceAccount, or
  role. A user or group whose name ends in a slash and a name such as
  `system:authenticated` is now scored as a broad subject, and the
  `namespaces` of `require_network_isolation` match the part of a namespace
  after its last slash.

## 0.33.0 - 2026-12-26

### Added

- The CI workflow runs the validation gate on Linux, macOS, and Windows, and
  on Linux with Python 3.14 as well as 3.12
  ([#19](https://github.com/will-bates11/BoundaryDiff/issues/19)).

### Changed

- The validation gate is two Python scripts, `scripts/install_opa.py` and
  `scripts/verify_wheel.py`, in place of two shell scripts, so it runs
  natively on Windows and macOS and needs no shell and no `make`.
  `install_opa.py` installs the pinned OPA binary for Linux and macOS on
  x86-64 and arm64 and for Windows on x86-64, each checked against the
  checksum its publisher lists. The `make` targets run the same scripts, and
  the container image is built with `install_opa.py` and holds the same OPA
  release as before. See [CONTRIBUTING.md](CONTRIBUTING.md).

## 0.32.0 - 2026-12-26

### Added

- A YAML policy can hold reviewed exceptions, in an `exceptions` list beside
  `rules`. An entry names one relationship by `from_node`, `to_node`, and
  `type`, or one node by `node`, with a required `reason` and an optional
  `expires` date. While it applies, `no_new_public_ingress` and
  `require_network_isolation` do not evaluate what it names, and its finding
  is not counted by `max_total_risk_score`, `block_severity_at_or_above`, and
  `max_findings_at_or_above`. After the `expires` day the rules evaluate it
  again. `boundarydiff policy` prints each exception that names something in
  the diff, applied or expired, and the report lists them. Exceptions are
  read from the policy file alone
  ([#18](https://github.com/will-bates11/BoundaryDiff/issues/18)).

### Changed

- A YAML policy reads a date as the text that was written. A rule setting
  that is written as a date, such as `description: 2027-01-01`, is now text
  where it was rejected before.

## 0.31.0 - 2026-12-26

### Added

- A reference for the `boundaries.json` and `diff.json` formats,
  [docs/formats.md](docs/formats.md): an annotated example of each file, every
  field, the forms of node IDs, the coverage gap codes, and the risk signals
  with their points. Each format has a JSON Schema under `docs/schemas`. The
  test suite validates the output of real scans and diffs against the
  schemas, and fails when a field, a gap code, or a risk signal is written
  and not described. The artifacts themselves are unchanged
  ([#16](https://github.com/will-bates11/BoundaryDiff/issues/16)).
- The example Rego policy has a second rule, which reads the type of an added
  node and the exposure state of an added relationship in place of names.

### Changed

- `fastjsonschema` joins the development dependencies, for the schema tests.
  Nothing that BoundaryDiff needs at run time changes.

## 0.30.0 - 2026-12-26

### Added

- Artifacts record the BoundaryDiff version that wrote them. `boundaries.json`
  and `diff.json` gain `generator`, and `diff.json` gains
  `snapshot_generators` for its two scans. `diff` warns when the scans were
  written by different versions or when one has no record, and `diff.md`
  names what wrote each side. `diff --require-same-version` and the policy
  rule `require_same_version` fail on it. Artifacts of earlier releases are
  still read, and count as having no record
  ([#15](https://github.com/will-bates11/BoundaryDiff/issues/15)).

## 0.29.0 - 2026-12-26

### Added

- `--exclude`, on `scan` and on `pr-diff`, leaves a path or a glob out of a
  source scan, so a repository with Helm templates, vendored trees, or links
  can be scanned. `*` and `?` match within one part of a path and `**` matches
  any number of parts. An excluded path is not read, and the scan lists it:
  `coverage.excluded` in `boundaries.json` and `diff.json`, a count in the
  summary, and the names in `diff.md`. An exclusion is not a coverage gap.
  Without the option a scan fails as before
  ([#12](https://github.com/will-bates11/BoundaryDiff/issues/12)).
- A code of conduct (Contributor Covenant 2.1), a bug report template, and a
  pull request template
  ([#4](https://github.com/will-bates11/BoundaryDiff/issues/4)).

### Removed

- `examples/ci/release.yml`, a workflow for publishing to PyPI. BoundaryDiff is
  not published there, and the directory now holds only the templates for
  running BoundaryDiff in your own pipeline.

## 0.28.1 - 2026-12-26

### Changed

- Every action in the workflow of this repository and in the GitHub templates
  under `examples/ci/` is named by a full commit SHA, with the release as a
  comment, in place of a tag that can be moved
  ([#3](https://github.com/will-bates11/BoundaryDiff/issues/3)).
- The pinned actions are the current releases: `actions/checkout` 7.0.1,
  `actions/setup-python` 7.1.0, and `actions/upload-artifact` 7.0.2, up from
  4.4.0, 5.6.0, and 4.6.2, and `pypa/gh-action-pypi-publish` 1.14.3 as before.
  The first three now run on Node 24. Compatibility: a self-hosted runner needs
  version 2.327.1 or later for the GitHub templates. GitHub-hosted runners are
  not affected.
- `.github/dependabot.yml` has Dependabot propose newer releases of those
  actions, for the workflow and for the templates in one change.

## 0.28.0 - 2026-12-26

### Added

- The Docker image runs the whole CLI. It now has `git`, so `scan --ref` and
  `pr-diff` work in it, and OPA 1.23.3, checked against its published checksum,
  so Rego policies do
  ([#2](https://github.com/will-bates11/BoundaryDiff/issues/2)). The README has
  a "Docker" section with the supported invocation.
- `.dockerignore` limits the build context to the package source. The image
  holds the installed package only, without the Git history, local
  environments, or caches of the directory it was built from.
- `make verify-image` builds the image and checks it against a mounted
  checkout, and the hosted workflow has a job for it.
- `scripts/install-opa.sh` installs the pinned OPA on Linux arm64 as well as
  x86-64.

### Changed

- The Docker image runs as an unprivileged user (UID 10001) in place of root,
  and no longer contains the source tree under `/app`. Compatibility with
  0.27.0: a container that wrote its output as root now needs
  `--user "$(id -u):$(id -g)"` or an output directory that UID 10001 can write.
- `scan --ref` and `pr-diff` say why Git is unusable. A missing executable is
  reported as "Git executable 'git' not found in PATH" in place of an
  operating system error. A repository that Git refuses because another user
  owns it, which is what a checkout mounted into a container can look like, is
  reported as that, with the `safe.directory` setting named, in place of "not a
  Git repository".

## 0.27.0 - 2026-12-26

### Added

- `AdminNetworkPolicy` and `BaselineAdminNetworkPolicy` (`v1alpha1`) and
  `ClusterNetworkPolicy` (`v1alpha2`, `v1beta1`) of
  `policy.networking.k8s.io` are evaluated
  ([#46](https://github.com/will-bates11/BoundaryDiff/issues/46)):
  - An `Allow` or `Accept` rule of the admin tier is a relationship between
    each subject and each peer, whatever a NetworkPolicy says. An egress
    rule to `networks` is a relationship to each address range.
  - A `Deny` rule for all ports takes away the relationships that a
    NetworkPolicy declares for the same subject and peer. Rules are read in
    the order of the API: by priority, then as written, and `Pass` hands a
    peer on to NetworkPolicy.
  - The baseline tier is read and checked, and records nothing
    ([#55](https://github.com/will-bates11/BoundaryDiff/issues/55)).
  - A policy with a field, a peer, or a value that is not read is a
    `k8s.network_policy_unresolved` gap that names the part, and a policy of
    another version is a `k8s.resource_kind_unmodeled` gap that names the
    version. No relationship is then read from any cluster-wide policy.

### Changed

- Compatibility with 0.26.0:
  - A scan that holds one of these policies in an evaluated version no
    longer has a `k8s.resource_kind_unmodeled` gap for it, and a workload
    that a NetworkPolicy selects is `isolated` again in place of `unknown`.
    A scan that was incomplete only for such policies can now be complete.
  - Such a scan can hold new relationships, and can lack NetworkPolicy
    relationships that a `Deny` of the admin tier drops. Regenerate both
    sides of a comparison with the same version.
  - The gap for one of these kinds in another version of
    `policy.networking.k8s.io` now names the version. In any other group
    the kinds are gaps as before.

## 0.26.0 - 2026-12-26

### Added

- `--complete-gateway-class NAME`, on `scan` and on `pr-diff`, says that
  the scan holds every Gateway of a class
  ([#54](https://github.com/will-bates11/BoundaryDiff/issues/54)). Merged
  Gateways of Envoy Gateway behind a load balancer then have an exposure
  when no Gateway of the class sets `spec.addresses` and each of them gives
  the one Service the same exposure. Repeat the option for several classes.
  The scan cannot check the statement: a Gateway of the class outside the
  scanned input makes it false.

### Changed

- Compatibility with 0.25.0:
  - Without the option nothing changes.
  - With it, every Gateway manifest of a named class is read, also one that
    serves no route. One with a malformed `spec.infrastructure`,
    `spec.addresses`, or `metadata.annotations` fails the scan with an
    error that names its manifest.
  - Use the same option on both sides of a comparison. The exposure is part
    of what identifies a relationship.

## 0.25.0 - 2026-12-26

### Added

- More of what configures the Service of a Gateway is evaluated
  ([#53](https://github.com/will-bates11/BoundaryDiff/issues/53)):
  - NGINX Gateway Fabric: a `JSONPatch` entry of `service.patches` is run.
    `add`, `replace`, and `remove` are read on `/metadata/annotations`, on
    one of its keys, and on `/spec/loadBalancerClass`, and fail where the
    library of the controller fails them. An operation that fails, `test`,
    `move`, `copy`, and any other path keep the exposure `unknown`: the
    controller creates the Service without any patch when one fails.
  - NGINX Gateway Fabric: `patches` on the `NginxProxy` of the class and on
    that of the Gateway. The list of the Gateway takes the place of that
    of the class.
  - Envoy Gateway and NGINX Gateway Fabric: `spec.type` of a patch that
    names the type the Service already has. Any other type keeps the
    exposure `unknown`.
  - Envoy Gateway: an `EnvoyProxy` of the Gateway with `spec.mergeType`
    `StrategicMerge` or `JSONMerge` over one of the class that sets a
    `spec.provider`. Releases before 1.8 take that of the Gateway alone
    and later ones merge the two, so an exposure is established where both
    give the same one.

### Changed

- Compatibility with 0.24.0:
  - A Gateway in one of the cases above moves from `unknown` to `public`
    or `private`. The exposure is part of what identifies a relationship,
    so compare snapshots written by one version.
  - Merged Gateways of Envoy Gateway behind a load balancer stay `unknown`.
    The README now gives the second reason: the one Service takes the
    addresses of the Gateways of the class as external IPs. Telling the
    scan that it holds every Gateway of a class is tracked in
    [#54](https://github.com/will-bates11/BoundaryDiff/issues/54).
  - A `JSONPatch` on a Service of NGINX Gateway Fabric does not count on
    an annotation of `spec.infrastructure.annotations` whose key begins
    with `app.kubernetes.io/`, `gateway.networking.k8s.io/`, or
    `gateway.nginx.org/`. Later releases of the controller do not copy
    some of those keys to the Service.

## 0.24.0 - 2026-12-25

### Added

- A patch of the Service of a Gateway is applied
  ([#52](https://github.com/will-bates11/BoundaryDiff/issues/52)), so a
  Gateway whose internal scheme annotation comes from a patch is `private`:
  - Envoy Gateway: `envoyService.patch` of an `EnvoyProxy`, of type
    `StrategicMerge` or `JSONMerge`.
  - NGINX Gateway Fabric: `service.patches` of an `NginxProxy`, of type
    `StrategicMerge` or `Merge`, in order.
  - Read in a patch: `metadata.annotations` and `spec.loadBalancerClass`.
    `metadata.labels` are ignored. Any other part, a `$` directive, a value
    that is not text, a `JSONPatch`, and `patches` on both the class and the
    Gateway keep the exposure `unknown`
    ([#53](https://github.com/will-bates11/BoundaryDiff/issues/53)).
- Merged Gateways of Envoy Gateway (`spec.mergeGateways: true` on the
  `EnvoyProxy` of the class) are `private` when that `EnvoyProxy` makes the
  one Service a `ClusterIP`. On any other type the exposure stays `unknown`:
  the Service takes its annotations from a Gateway that need not be in the
  scan.
- The README gives the reason for each Gateway exposure that is not
  evaluated: a `NodePort` Service, `spec.addresses`, Istio class defaults
  outside `istio-system`, the Amazon VPC Lattice controller, the GKE class
  `gke-td`, `XListenerSet`, and NGINX Gateway Fabric before 2.0.

### Changed

- Compatibility with 0.23.0:
  - A Gateway whose `EnvoyProxy` or `NginxProxy` patches the Service moves
    from `unknown` to `public` or `private` when the rules cover the patch.
    The exposure is part of what identifies a relationship, so compare
    snapshots written by one version.
  - When the `GatewayClass` and the Gateway each name an `EnvoyProxy` and
    that of the class sets a `spec.provider`, that of the Gateway now
    decides, as it does in every release of Envoy Gateway unless it sets a
    `spec.mergeType`. Such a Gateway moves from `unknown` to `public` or
    `private`. With a `spec.mergeType` other than `Replace` it stays
    `unknown`.
  - An Istio patch whose `metadata.labels` are not a mapping of text, or
    whose `spec.loadBalancerClass` is not text, now gives `unknown`
    exposure. The API server refuses such a Service, and 0.23.0 ignored the
    labels and took the class as one that is set.
  - `envoyService.patch` that is not a mapping, and an entry of
    `service.patches` that is not one, fail the scan with an error that
    names the manifest.
  - The scan takes NGINX Gateway Fabric 2.1 or later where an `NginxProxy`
    has `patches`, and the `EnvoyProxyPatch` runtime flag of Envoy Gateway
    to be on, which is its default.

## 0.23.0 - 2026-12-25

### Added

- The resources that configure the Service of a Gateway are read
  ([#51](https://github.com/will-bates11/BoundaryDiff/issues/51)), so a
  Gateway that uses one no longer has `unknown` exposure for that reason:
  - Envoy Gateway: the `EnvoyProxy` that the `GatewayClass` or the Gateway
    names, for the type, annotations, and load balancer class of
    `envoyService`.
  - Cilium: the `CiliumGatewayClassConfig` that the `GatewayClass` names,
    for the type and load balancer class of `service`.
  - Istio: the `service` patch of the `ConfigMap` that the Gateway names,
    and of the class defaults in `istio-system`, for the type, annotations,
    and load balancer class.
  - NGINX Gateway Fabric is a controller the scan knows. Its `GatewayClass`
    must name an `NginxProxy` of `gateway.nginx.org/v1alpha2`, which shows
    a release that creates a Service for each Gateway.
- A Gateway whose Service is of type `ClusterIP` is `private`, with or
  without `--kubernetes-provider`. That is said by an `EnvoyProxy`, an
  `NginxProxy`, an Istio patch, or the Istio
  `networking.istio.io/service-type` annotation.
- What is still not evaluated keeps the exposure `unknown`: a patch of the
  Service beyond those fields, merged Gateways, a `NodePort` Service,
  `spec.addresses`, and a resource that is absent from the scan or declared
  differently
  ([#52](https://github.com/will-bates11/BoundaryDiff/issues/52)).

### Changed

- Compatibility with 0.22.0:
  - A Gateway of Istio, Envoy Gateway, or Cilium with parameters, with Istio
    class defaults, or with the Istio service type `ClusterIP` moves from
    `unknown` to `public` or `private` when the rules cover it, and so does
    a Gateway of NGINX Gateway Fabric. The exposure is part of what
    identifies a relationship, so compare snapshots written by one version.
  - An `EnvoyProxy`, a `CiliumGatewayClassConfig`, and an `NginxProxy` of
    their own API groups are scan inputs. One whose fields have the wrong
    shape fails the scan with an error that names its manifest, and one
    declared more than once is a `k8s.node_id_collision` gap.
  - A `ConfigMap` that a Gateway names in
    `spec.infrastructure.parametersRef` is a scan input.
  - The scan takes Istio 1.26, Envoy Gateway 1.1, and NGINX Gateway Fabric
    2.0, or later, where it reads these resources.

## 0.22.0 - 2026-12-25

### Added

- The exposure of a Gateway of Istio, Envoy Gateway, or Cilium is
  established ([#50](https://github.com/will-bates11/BoundaryDiff/issues/50)).
  These controllers create a Service of type `LoadBalancer` for a Gateway
  and copy `spec.infrastructure.annotations` onto it, so the Gateway is read
  as that Service is: `private` with the internal annotation of the provider
  the scan is told, `public` without one.
  - The `GatewayClass` must be in the scan and name the controller.
  - Whatever changes the Service and is not read keeps the exposure
    `unknown`: parameters of the class or the Gateway, an Istio `ConfigMap`
    of class defaults, an Istio `networking.istio.io/service-type`
    annotation, `spec.addresses`, and a scheme annotation on the Gateway
    itself
    ([#51](https://github.com/will-bates11/BoundaryDiff/issues/51)).
  - The scan takes the controller to run with the defaults of its
    installation.
- A route that sets `useDefaultGateways: All` is served by the Gateways of
  the scan that set `defaultScope: All`, under the usual listener rules.
  When the scan holds no default Gateway, the route is an endpoint with
  `unknown` exposure and a `k8s.route_gateway_unresolved` gap, since a
  Gateway outside the scan cannot reject it.

### Changed

- Compatibility with 0.21.0:
  - A Gateway of Istio, Envoy Gateway, or Cilium that the rules cover moves
    from `unknown` to `public` or `private` when the scan is told the
    provider. The exposure is part of what identifies a relationship, so
    compare snapshots written by one version.
  - A route that asks for default Gateways recorded
    `k8s.route_parent_unmodeled`. It no longer does, and it can gain an
    endpoint and calls through a default Gateway, or through none in the
    scan with `k8s.route_gateway_unresolved`.
  - A `ConfigMap` with the label `gateway.istio.io/defaults-for-class` is a
    scan input.

## 0.21.0 - 2026-12-25

### Added

- `TLSRoute`, `TCPRoute`, and `UDPRoute` are read like an `HTTPRoute`
  ([#49](https://github.com/will-bates11/BoundaryDiff/issues/49)). Each is
  an endpoint that calls its backend Services where a listener of its parent
  allows it, under the same rules for namespace, kind, section, port, and
  hostname.
  - A listener that lists no kinds takes those of its protocol: `TLS` takes
    `TLSRoute` and `TCPRoute`, `TCP` takes `TCPRoute`, and `UDP` takes
    `UDPRoute`.
  - A `TCPRoute` or `UDPRoute` has no hostnames and is served under that of
    its listener, or `*`.
- `ListenerSet` is read. A route that names one as its parent is served by
  the listeners of the set, if the Gateway of the set takes it through
  `allowedListeners`, and has the exposure of that Gateway.
- The exposure of a Gateway is established on two more providers:
  - With `--kubernetes-provider azure`, the Application Gateway for
    Containers class `azure-alb-external` is `public` and
    `azure-alb-internal` is `private`.
  - With `--kubernetes-provider aws`, a Gateway of an AWS Load Balancer
    Controller class has the scheme of its `LoadBalancerConfiguration`:
    `internet-facing` is `public`, and `internal`, the default, is
    `private`. The `GatewayClass` must be in the scan, and so must each
    configuration that it or the Gateway refers to.
  - With `--kubernetes-provider gke`, the class `asm-l7-gxlb` is `public`.
- A route that sets `useDefaultGateways` records
  `k8s.route_parent_unmodeled`, since the Gateways that claim it are not
  evaluated
  ([#50](https://github.com/will-bates11/BoundaryDiff/issues/50)).

### Changed

- Compatibility with 0.20.0:
  - A `TLSRoute`, `TCPRoute`, `UDPRoute`, or `ListenerSet` was a
    `k8s.resource_kind_unmodeled` gap. A scan that holds one no longer has
    that gap, and a route that a listener allows is now an endpoint and a
    call. Until its Gateway establishes exposure, that call is `unknown`
    with `k8s.gateway_exposure_unknown`, and `no_new_public_ingress` blocks
    it by default.
  - A route whose parent is a `ListenerSet` recorded
    `k8s.route_parent_unmodeled`. It is now evaluated.
  - On Azure and AWS, a Gateway that the rules above cover moves from
    `unknown` to `public` or `private`. The exposure is part of what
    identifies a relationship, so compare snapshots written by one version.
  - A `LoadBalancerConfiguration` of `gateway.k8s.aws` is a scan input, and
    one declared more than once is a `k8s.node_id_collision` gap.

## 0.20.0 - 2026-12-25

### Added

- A GKE Gateway class establishes the exposure of the routes of its Gateway
  when the scan is told `--kubernetes-provider gke`
  ([#48](https://github.com/will-bates11/BoundaryDiff/issues/48)).
  `gke-l7-rilb`, `gke-l7-rilb-mc`, and
  `gke-l7-cross-regional-internal-managed-mc` are `private`, and the global
  external, regional external, and classic classes with their `-mc` variants
  are `public`. Such a Gateway is no longer a coverage gap, so a GKE
  repository on the Gateway API can reach a complete scan.
  - `GatewayClass` is read. One of a GKE name in the scan must name the
    controller `networking.gke.io/gateway`, or it establishes nothing.
  - Without the provider, and for every other class, exposure stays
    `unknown` with the `k8s.gateway_exposure_unknown` gap.

### Changed

- A route is an endpoint and a call only where a listener of its Gateway
  allows it. A route was taken as accepted by each Gateway it named, so one
  that its Gateway rejects was reported as a way in.
  - Evaluated: `sectionName` and `port` of the parent, the namespaces a
    listener allows (`Same` by default, `All`, `Selector`), the kinds it
    allows, by list or by protocol, and its hostname against those of the
    route.
  - A hostname of a route that no listener shares is no longer an endpoint,
    and a wildcard is narrowed to what both sides serve.
  - A Gateway without listeners serves nothing. A route in another
    namespace than its Gateway needs a listener that allows that namespace.
  - A listener that selects namespaces by a label of a Namespace that is
    not in the scan serves the route, with the new gap
    `k8s.route_attachment_unresolved`.
  - A scan that holds Gateway API routes can lose endpoints and calls
    against 0.19.1, so regenerate both sides of a comparison.
- `ListenerSet` and `XListenerSet` are `k8s.resource_kind_unmodeled`
  coverage gaps. They add listeners to a Gateway, which the scan does not
  read.

## 0.19.1 - 2026-12-25

### Fixed

- A name can no longer add a point to a relationship
  ([#47](https://github.com/will-bates11/BoundaryDiff/issues/47)).
  The `network_exposure_rule` signal was given to any relationship whose
  reason held the word `ingress` or `egress`, and a reason holds names from
  the scanned input. A call to a Service named `ingress-nginx-controller`,
  a call through an environment variable named `EGRESS_PROXY`, and a
  workload that runs as a service account named `ingress-nginx` each scored
  one point higher, which made the call a medium finding instead of a low
  one. These now score like any other name.

### Changed

- A relationship that an Ingress rule, a Gateway API route, a NetworkPolicy
  rule, or a security group rule declares carries `network_rule`, `ingress`
  or `egress`, in `boundaries.json` and `diff.json`, and the signal is
  decided by that field alone. The scores of these rules are unchanged.
  - A snapshot written by 0.19.0 or earlier has no such field, so its rules
    score one point lower, and `policy` rejects a `diff.json` that records
    the scores of an earlier version. Regenerate both sides and the diff.
  - The field is not part of what identifies a relationship, so an earlier
    snapshot still compares equal to a new one.
  - A value other than `ingress` or `egress` is rejected when an artifact is
    read.

## 0.19.0 - 2026-12-25

### Added

- Gateway API routes are read like Ingress rules
  ([#42](https://github.com/will-bates11/BoundaryDiff/issues/42)).
  Each hostname of an `HTTPRoute` or `GRPCRoute` is an endpoint, and each
  Service backend, including the backend of a `RequestMirror` filter, is a
  `calls` relationship. `Gateway`, `HTTPRoute`, and `GRPCRoute` were coverage
  gaps and added nothing to the graph.
  - The exposure of a route is `unknown`, and each Gateway that a route
    attaches to is a `k8s.gateway_exposure_unknown` gap, so
    `no_new_public_ingress` blocks a new route by default.
  - A parent Gateway or backend Service that the scan does not hold, and a
    backend in another namespace without a `ReferenceGrant`, are gaps:
    `k8s.route_gateway_unresolved`, `k8s.route_service_unresolved`,
    `k8s.route_reference_not_granted`. A backend that is not a Service and a
    parent that is not a Gateway are `k8s.route_backend_unmodeled` and
    `k8s.route_parent_unmodeled`.
  - A scan that holds Gateway API resources gains nodes and relationships
    and has other gap codes, so regenerate both sides of a comparison.

### Changed

- Kinds of other projects that publish a Service are
  `k8s.resource_kind_unmodeled` coverage gaps that name their group: an
  OpenShift or Knative `Route`, an Istio `VirtualService`, a Traefik
  `IngressRoute`, `IngressRouteTCP`, and `IngressRouteUDP`, a Contour
  `HTTPProxy`, an NGINX `VirtualServer` and `TransportServer`, an Emissary
  `Mapping` and `TCPMapping`, an `ApisixRoute`, a `TargetGroupBinding`, and
  a `MultiClusterIngress`. Such a resource left no gap, so a scan that held
  one was complete while a Service was published through it.
- A `Gateway` of another API group, such as the Istio one, is a gap that
  names its group instead of one by name.

## 0.18.0 - 2026-12-25

### Changed

- A network policy of a kind the scan does not evaluate is a
  `k8s.resource_kind_unmodeled` coverage gap that names its group
  ([#45](https://github.com/will-bates11/BoundaryDiff/issues/45)):
  `AdminNetworkPolicy`, `BaselineAdminNetworkPolicy`, `ClusterNetworkPolicy`,
  `CiliumNetworkPolicy`, `CiliumClusterwideNetworkPolicy`, and
  `GlobalNetworkPolicy`. Such a resource left no gap, so a scan was complete
  and a workload was `isolated` while another policy allowed traffic to it.
- A workload in the reach of such a policy, or of a `NetworkPolicy` of another
  API group, is `unknown` instead of `isolated` in each direction a
  Kubernetes NetworkPolicy selects it. A cluster-scoped kind reaches every
  workload, a namespaced one the workloads of its namespace.
  - Adding such a policy over an isolated workload is a finding
    (`network_isolation_removed`), and `require_network_isolation` does not
    accept the workload as isolated.
  - A scan that holds one of these kinds becomes incomplete, and its isolated
    workloads become `unknown`, so regenerate both sides of a comparison.

## 0.17.1 - 2026-12-25

### Fixed

- A Kubernetes kind is read only in the API group that serves it
  ([#41](https://github.com/will-bates11/BoundaryDiff/issues/41)).
  A custom resource that shares its kind with a built-in one, such as a
  `projectcalico.org` `NetworkPolicy`, an `authorization.openshift.io`
  `RoleBinding`, or a `Role` of an operator, was read as the built-in kind
  and added nodes, relationships, or isolation states that the cluster does
  not have. It is now a `k8s.resource_kind_unmodeled` coverage gap that names
  the group, and adds nothing to the graph.
  - Every version of the built-in groups is read, and the legacy
    `extensions` group for the kinds it served. A manifest without
    `apiVersion` is read as before.
  - A manifest that gives a built-in kind the wrong group, such as a
    `Deployment` with `apiVersion: v1`, is a gap as well. The cluster rejects
    such a manifest.
  - A scan that held such a resource loses what it added and becomes
    incomplete, so regenerate both sides of a comparison.

## 0.17.0 - 2026-12-25

### Changed

- A Kubernetes workload whose pods mount no service account token has no
  `assumes_identity` relationship and is not scored with what the service
  account is granted
  ([#43](https://github.com/will-bates11/BoundaryDiff/issues/43)).
  The token is dropped by `automountServiceAccountToken: false` in the pod
  spec, or on the ServiceAccount when the pod spec does not set the field.
  A projected `serviceAccountToken` volume keeps the relationship. A scan of
  such a workload loses a relationship, and a change that mounts the token
  again is a high finding.
- A workload whose pods are on the host network (`hostNetwork`) records
  `host_network: true`, and a direction in which a NetworkPolicy selects it
  is `unknown` instead of `isolated`. A Service in front of such pods records
  the same. A change that moves an isolated workload to the host network is
  a finding (`network_isolation_removed`), and `require_network_isolation`
  does not accept the workload as isolated. The policy report shows the host
  network on the node.

### Fixed

- The deprecated pod spec field `serviceAccount` is read when
  `serviceAccountName` is unset. The workload was related to the `default`
  service account.
- `env` values of `initContainers` and `ephemeralContainers` that name a
  Service are calls, like those of `containers`.

## 0.16.0 - 2026-12-25

### Added

- `StatefulSet`, `DaemonSet`, `ReplicaSet`, `ReplicationController`, `Job`,
  `CronJob`, and bare `Pod` resources are workload nodes like a `Deployment`
  ([#17](https://github.com/will-bates11/BoundaryDiff/issues/17)).
  Each assumes its service account, calls the Services that its environment
  names, and is selected by NetworkPolicy through the labels of its pod
  template. `StatefulSet`, `DaemonSet`, `Job`, `CronJob`, and `Pod` were
  `k8s.resource_kind_unmodeled` coverage gaps, and the other two were not
  read.
  - A workload of any of these kinds that runs a known datastore image is a
    `datastore` node, except a `Job` or `CronJob`, which commonly runs the
    client of a datastore from its image. The `boundarydiff/datastore`
    annotation works on every kind.
  - Two workloads of different kinds with one namespace and name are merged
    into one node and recorded as a `k8s.node_id_collision` coverage gap.
  - A scan path with one of these resources gains nodes and relationships
    and can lose coverage gaps, so regenerate both sides of a comparison.
    Rules that count findings or require NetworkPolicy isolation now see
    these workloads.
- Workload kinds of other projects are `k8s.resource_kind_unmodeled` coverage
  gaps: `Rollout`, `DeploymentConfig`, `CloneSet`, `ScaledJob`, and the
  `Service`, `Configuration`, and `Revision` of the `serving.knative.dev` API
  group. They were not read and left no gap.

### Fixed

- A Knative `Service` is no longer read as a core `Service`. It added a
  workload node that no relationship described.
- A `Deployment` whose `template` is null is read as one without a template
  instead of ending the scan.

## 0.15.0 - 2026-12-25

### Added

- Terraform datastores are `datastore` nodes, in source mode and with
  `--terraform-plan`
  ([#27](https://github.com/will-bates11/BoundaryDiff/issues/27)):
  `aws_db_instance`, `aws_rds_cluster`, `aws_rds_cluster_instance`,
  `aws_redshift_cluster`, `aws_elasticache_cluster`, and
  `aws_elasticache_replication_group`. They were not part of the graph, and
  the first, second, and fourth were `terraform.resource_type_unmodeled`
  coverage gaps.
  - A datastore is related to each security group it is in, and a
    relationship into such a group carries `sensitive_destination`. A rule
    from another group into it scores 8 (high) where it scored 5 (medium),
    and a datastore that joins a group is a high finding (score 7).
  - `publicly_accessible = true` is a relationship from `endpoint:public`
    with public exposure, a critical finding that `no_new_public_ingress`
    blocks. A value that cannot be read, and an unset value on an
    `aws_redshift_cluster`, is unknown exposure, which the rule blocks by
    default.
  - New coverage gaps: `terraform.datastore_security_group_unresolved` and
    `terraform.datastore_public_access_unresolved`.
  - A scan path with one of these resources gains nodes and relationships,
    and can lose or gain coverage gaps, so regenerate both sides of a
    comparison.

## 0.14.0 - 2026-12-25

### Added

- A Kubernetes Deployment or Service declares itself a datastore, or not one,
  with the annotation `boundarydiff/datastore: "true"` or `"false"`
  ([#26](https://github.com/will-bates11/BoundaryDiff/issues/26)). A
  call to a declared datastore carries `sensitive_destination` whatever the
  workload is named and whatever image it runs, and `"false"` overrides the
  image list. Any other value is a `k8s.datastore_annotation_invalid`
  coverage gap. Adding the annotation changes the node's type, which a diff
  shows as a modified node.

### Changed

- A change that retypes a datastore cannot lower its own score
  ([#39](https://github.com/will-bates11/BoundaryDiff/issues/39)). A
  node that was a datastore in the base and is not one in the head, because
  its image changed or it is annotated `boundarydiff/datastore: "false"`,
  gains 3 and the signal `datastore_retyped`, so it is a medium finding
  (score 4) where it was low (score 1). A relationship that the same change
  adds to it keeps `sensitive_destination`, and so scores 3 higher than in
  0.13.0. Policies that block medium findings now block such a change;
  `examples/policy.yaml` does not.
- A name no longer makes a source public
  ([#26](https://github.com/will-bates11/BoundaryDiff/issues/26)). A
  relationship without exposure evidence has a public source only when it
  starts at `endpoint:public`, `endpoint:cidr:0.0.0.0/0`, or
  `endpoint:cidr:::/0`, and an endpoint without exposure evidence is public
  by those IDs only. A call from a workload named `public-holidays-api`
  scores 2 (low) where it scored 6 (high), and `no_new_public_ingress` no
  longer blocks it. Scores of such relationships and endpoints drop by 4 and
  3, so a total that passed still passes.
- `public_markers` of the `no_new_public_ingress` rule has no default; it was
  `public`, `internet`, `0.0.0.0/0`, `::/0`. A rule that sets it keeps
  matching names as before, and the three node IDs above are public ingress
  whatever it is set to. `examples/policy.yaml` no longer sets it. To keep
  the 0.13.0 behavior of the rule, set
  `public_markers: ["public", "internet", "0.0.0.0/0", "::/0"]`. Risk scoring
  has no such setting.
- An internal Terraform load balancer is related to `endpoint:private` with
  private exposure, in source mode and in plan mode, like an internal
  Kubernetes Service load balancer
  ([#38](https://github.com/will-bates11/BoundaryDiff/issues/38)). It was a
  node with no relationship. A load balancer of type `gateway` is treated the
  same way. The relationship is a medium finding (score 4), and so is
  `endpoint:private` (score 3) when a change adds the first internal load
  balancer, so a new internal load balancer totals 10 where it totaled 3. The
  example policy still allows it. A load balancer that changes from internal
  to internet-facing now also shows the private relationship as removed. A
  snapshot from 0.13.0 lacks the node and the relationship, so regenerate
  both sides before comparing.

## 0.13.0 - 2026-12-25

### Added

- `scan` and `pr-diff` accept `--kubernetes-provider` (`aws`, `azure`, or
  `gke`), the provider of the target cluster
  ([#22](https://github.com/will-bates11/BoundaryDiff/issues/22)). Only that
  provider's annotations then decide whether a Service load balancer is
  internal. An internal annotation of another provider, which the cluster
  ignores, is unknown exposure and a `k8s.service_exposure_unknown` coverage
  gap. Without the option an internal annotation of any provider is accepted,
  as before.

### Changed

- An internal Kubernetes Service load balancer is private exposure from the
  new node `endpoint:private`, which stands for the network around the cluster
  ([#22](https://github.com/will-bates11/BoundaryDiff/issues/22)). It added
  nothing to the graph, so a Service that changed from `ClusterIP` to an
  internal `LoadBalancer` produced an empty diff. The endpoint is a medium
  finding (score 3) when a change adds the first internal load balancer, and
  each relationship is a low finding (score 2, more for a sensitive
  destination).
  The example policy still allows the change. Source ranges on an internal
  load balancer are private exposure from their CIDR nodes. A snapshot from
  0.12.0 lacks these nodes and relationships, so regenerate both sides before
  comparing. An Ingress host named `private` is now a
  `k8s.node_id_collision` coverage gap, like one named `public`.

- Unquoted values in a manifest are read by the rules Kubernetes uses to
  convert YAML to JSON
  ([#35](https://github.com/will-bates11/BoundaryDiff/issues/35)). They were
  read by YAML 1.1 rules with dates and base 60 numbers turned off, which
  left some values as text that Kubernetes reads as another type:
  - `y`, `Y`, `n`, and `N` are booleans.
  - `0o10`, `08`, `1e3`, `1.5e3`, `-.5`, and `0X1F` are numbers. A port
    written `1e3` is the port `1000`.
  - A decimal without a fraction is an integer, so `80.0` is recorded as
    `80`.
  - A mapping key is text: a label key written `y` or `on` is the key `true`
    and matches a selector that names `"true"`.
  - A hexadecimal number beyond 64 bits and `<<` as a value are text.
  - A value that does not fit its explicit tag, such as `!!int abc`, is
    reported as invalid YAML with its line.

  A resource whose name or namespace is one of these values, such as a
  ServiceAccount named `y`, is now rejected as an invalid resource shape, as
  the API server rejects it. Quote the name to keep it text. A snapshot from
  0.12.0 records such a value as text or as a decimal, so regenerate both
  sides before comparing. Scoring is unchanged.

## 0.12.0 - 2026-12-25

### Added

- `explain` accepts `--base-snapshot` and `--head-snapshot`, like `policy`,
  and then reports the scores of `diff.md`
  ([#36](https://github.com/will-bates11/BoundaryDiff/issues/36)). It scored
  the diff file alone, so a finding whose score depends on a node or a
  relationship outside the change, such as a workload that assumes a
  privileged role, was reported lower than in `diff.md`. The diff is checked
  against the snapshots as in `policy`.

### Changed

- An AWS managed policy that allows every action of a sensitive service on
  every resource carries `service_wildcard`
  ([#37](https://github.com/will-bates11/BoundaryDiff/issues/37)):
  `AmazonS3FullAccess`, `AmazonEC2FullAccess`, `AmazonDynamoDBFullAccess`,
  `AmazonDynamoDBFullAccess_v2`, `AmazonRDSFullAccess`,
  `AWSLambda_FullAccess`, `AWSLambdaFullAccess`, `SecretsManagerReadWrite`,
  `AmazonSSMFullAccess`, `AmazonECS_FullAccess`,
  `AWSCloudFormationFullAccess`, and `AWSOrganizationsFullAccess`. Attaching
  one was scored like attaching a read-only policy. A new attachment moves
  from 4 to 7, the new policy node from 3 to 6, and a new workload that
  assumes the role from 6 to 9.
- Artifact compatibility: compared with an artifact from 0.11.0, such a
  policy is reported once as modified with
  `privilege_added=service_wildcard`. Write both sides of a comparison with
  the same version.
- `explain` on a diff file alone ends with a note when the scores it computes
  are not the ones recorded in the file. Its error message now starts with
  `Error explaining diff:`, where it started with `Error reading diff file:`.
- `policy` without snapshots, on a diff file whose recorded scores it cannot
  reproduce, names the snapshot options in its error message. It rejected
  such a file before, with `Risk report does not match the validated diff`
  alone.

## 0.11.0 - 2026-12-25

### Added

- A workload that runs as a privileged identity is reported as one
  ([#21](https://github.com/will-bates11/BoundaryDiff/issues/21)). A
  relationship in which a workload or an identity assumes an identity gains 3
  when that identity is granted a role or policy with a privilege flag, and
  carries `privileged_identity` and `identity_privilege=<flag>`. A new Lambda
  function with an administrator role, or a new Deployment whose service
  account can read secrets, was `high` at 6 and is now `critical` at 9. The
  privilege is followed through identities that assume each other, and a
  Kubernetes service account holds what its groups are granted.
- The privilege flag `service_wildcard`, for an IAM Allow statement with every
  action of a sensitive service, such as `s3:*`, on resource `*`. A policy
  with one was `medium` at 3 and is now `high` at 6.
- A ClusterRole with an `aggregationRule` has the privilege flags of the
  ClusterRoles in the scan that its selectors match. It was scored as a role
  without privileges. Its finding, and a binding to it, carry
  `aggregated_privilege`.

### Changed

- Privileges that a node holds through another node are read from the head
  graph. `policy` needs `--base-snapshot` and `--head-snapshot` to score them
  when the grant itself is not part of the change, and `explain` does not see
  them in that case.
- Artifact compatibility: compared with an artifact from 0.10.0, a policy
  with a service wildcard is reported once as modified with
  `privilege_added=service_wildcard`. Write both sides of a comparison with
  the same version.

### Fixed

- A manifest value that Kubernetes reads as text is read as the same text
  ([#33](https://github.com/will-bates11/BoundaryDiff/issues/33)). An
  unquoted date or timestamp, and a number in base 60 such as `12:30`, were
  read as a date or a number. A resource whose name or namespace was one was
  rejected as an invalid resource, a timestamp in recorded Role rules was
  written in another spelling than the manifest has, and a NetworkPolicy
  selector did not match a label that was written with quotes on one side
  only. An unquoted `=` ended the scan of its file as invalid YAML. Compared
  with an artifact from 0.10.0, a Role or ClusterRole whose rules hold an
  unquoted timestamp is reported once as modified.

## 0.10.0 - 2026-12-25

### Added

- The policies that an `aws_iam_role` names in its own arguments are modeled
  like the separate resources
  ([#34](https://github.com/will-bates11/BoundaryDiff/issues/34)). Each
  entry of `managed_policy_arns` adds the relationship of an
  `aws_iam_role_policy_attachment`, and each `inline_policy` block is a
  policy node like an `aws_iam_role_policy`, with an ID such as
  `boundary:iam_policy_inline:app:uploads`. A role that is given
  `AdministratorAccess`, or an inline policy that allows every action, in
  this way is now a high finding. It was a medium finding on the role in
  0.9.0 and no finding before that. An inline policy block is scored by the
  direction of a change like every other IAM policy.
- The `permissions_boundary` of a role is recorded on its node as written.
  Adding, removing, or replacing it is a modification of the role, with its
  head score.

### Changed

- `unmodeled_policies_sha256` is recorded on a role only for what cannot be
  read: an entry of `managed_policy_arns` that does not resolve, a
  `managed_policy_arns` value that is not written as a list, and a
  `dynamic "inline_policy"` block. Each of them is also a coverage gap,
  `terraform.iam_attachment_unresolved` or `terraform.iam_policy_unresolved`,
  so a scan that was complete in 0.9.0 can be incomplete now.
- Artifact compatibility: compared with an artifact from 0.9.0, a role with
  any of the three arguments is reported once as modified, and its managed
  and inline policies as added. Write both sides of a comparison with the
  same version.

## 0.9.0 - 2026-12-25

### Added

- `scan` and `pr-diff` take `--aggregation-label-key`, which names a label
  key that decides ClusterRole aggregation in the target cluster and that no
  selector in the scanned files names. It can be repeated, and a key that
  ends in `*` names a prefix. A label with a named key is recorded in
  `aggregation_labels`, so adding it is a modified node and stops a
  ClusterRole from being scored as narrowed. The named keys are recorded on
  each ClusterRole node as `aggregation_label_keys`, and two scans that were
  given different keys report every declared ClusterRole as modified. Without
  the option, artifacts and scores are unchanged.
- A scan records the statements of an IAM policy document on its node as
  `policy_statements`, as written: for `aws_iam_policy`, for
  `aws_iam_role_policy`, and for the trust policy of `aws_iam_role`. Account
  IDs and ARNs that are written in the Terraform source therefore appear in
  `boundaries.json`, `diff.json`, and `diff.md`. `diff.md` prints each
  statement before and after a change.
- An `aws_iam_role` with `inline_policy` blocks, `managed_policy_arns`, or a
  `permissions_boundary` records a hash of them as
  `unmodeled_policies_sha256`. Those arguments are still not modeled
  ([#34](https://github.com/will-bates11/BoundaryDiff/issues/34)), and a
  change to them is now reported as a modified role. It was not reported
  before.

### Changed

- A modified IAM policy, inline role policy, or IAM role is scored by the
  direction of the change, like a Role. Each plain `Allow` statement is read
  as its grants, with `*` and `?` matched in the name of an action and in
  each part of an ARN. When no grant is added, no privilege flag is gained,
  and nothing but the document differs, the node scores 1 and carries
  `access_not_widened`, so removing an action from a policy no longer blocks
  a gate on medium findings. The head score is kept when a grant is added,
  when a `Deny` or a statement with a `Condition`, `NotAction`,
  `NotResource`, or `NotPrincipal` differs, when a value in the statements is
  a reference, and when an IAM resource is declared more than once
  ([#30](https://github.com/will-bates11/BoundaryDiff/issues/30)).
- Artifact compatibility: every IAM node whose document is read gains
  `policy_statements`. Compared with an artifact from 0.8.1 or earlier, each
  such node is reported once as modified with its head score, and none is
  scored by direction. Write both sides of a comparison with the same
  version.

### Fixed

- A statement of an `aws_iam_policy_document` data source keeps its
  `not_resources`, `not_principals`, and `sid`, and the type of each
  principal. They were dropped when the document was read, so a change to
  only one of them left `policy_sha256` as it was and was not reported. The
  `policy_sha256` of a document with a `sid`, `principals`, `not_principals`,
  or `not_resources`, or with a statement that has no `actions` or no
  `resources`, changes once.

## 0.8.1 - 2026-12-25

### Fixed

- A scan no longer fails on a value in the rules of a Role or ClusterRole
  that JSON cannot hold. An unquoted date such as `2001-01-01`, a `!!set`, or
  a binary value ended the scan with `Error rendering output`, which did not
  name the manifest. A number that is not finite was written as `NaN`, which
  `diff` refused as invalid JSON. Each is now recorded as text or, for a set,
  as a mapping of its members. Rules that contain themselves through a YAML
  alias are rejected with the file name.
- An Ingress host, a service account name, a binding subject, or a role
  reference that YAML reads as a number, a boolean, or a date is recorded as
  text. A date ended the scan in the same way, and a number produced a
  `boundaries.json` that `diff` refused with
  `name must be a nonempty string`. One that is a list or a mapping is
  rejected with the file name.
- A command that fails while writing no longer leaves a truncated file.
  `boundaries.json`, `boundaries.dot`, `boundaries.md`, `boundaries.html`,
  `diff.json`, `diff.md`, and the policy report are each written under a
  temporary name and moved into place when complete, so a failure leaves the
  file absent or as an earlier run wrote it.
- A manifest nested too deeply for the YAML loader is reported with its file
  name in place of `maximum recursion depth exceeded`.

### Changed

- A symbolic link at the path of an output file is replaced by the file. The
  output was written through the link before.

## 0.8.0 - 2026-12-25

### Added

- A ClusterRole node records what decides aggregation. `aggregation_rule`
  holds its `aggregationRule` as written, and `aggregation_labels` holds its
  labels whose key starts with `rbac.authorization.k8s.io/aggregate-to-` or
  is named by a selector of an `aggregationRule` in the same scan. A change to
  either is a modified node, so adding a ClusterRole to an aggregated role
  through a label, or changing what an aggregating role selects, is a medium
  finding where it was not reported. Other labels, such as a chart version,
  are not recorded.
- The diff review shows the aggregation labels and the aggregation rule of a
  ClusterRole on each side.

### Changed

- A modified ClusterRole is scored by the direction of the change, like a
  namespaced Role. One whose change adds no grant scores 1 with the signal
  `access_not_widened`, where it scored at least 3. The head score is kept
  when either side has an `aggregationRule`, when the aggregation labels
  change together with the rules, and when a scan found the ClusterRole
  declared more than once.
- Every declared ClusterRole node gains `aggregation_labels`. Compared with an
  artifact of an earlier version, each one is reported once as
  `node modified: aggregation_labels changed`, and none is scored by
  direction. Regenerate both sides of a comparison with the same version.

## 0.7.0 - 2026-12-25

### Changed

- A modified namespaced Role is scored by the direction of the change. Its
  rules are compared grant by grant, the finding carries
  `grants_added=<count>` and `grants_removed=<count>`, and its reason ends
  with the counts, as in `node modified: rules changed, 1 grant removed`. A
  Role whose change adds no grant and gains no privilege flag scores 1 with
  the signal `access_not_widened`, where it scored at least 3, so removing a
  permission no longer blocks a policy that tolerates no medium finding. A
  change that adds any grant keeps the head score. A Rego policy that matches
  the whole reason of a modified Role needs review.
- The head score is kept when the direction is not established: a rule that
  Kubernetes would reject or that holds a key that is not read, more than
  10,000 grants on one side, a Role that a scan found declared more than once,
  a ClusterRole, and an IAM role or policy.

## 0.6.0 - 2026-12-25

### Added

- The `require_network_isolation` policy rule blocks a Kubernetes workload
  that a change adds without NetworkPolicy isolation, and an existing workload
  that loses isolation. `directions` selects `ingress`, `egress`, or both, and
  `namespaces` limits the rule to the listed namespaces. The rule is opt-in.

### Changed

- The risk finding of a node that exists on both sides has `"change":
  "modified"` and a reason such as `node modified: rules changed`, in place of
  `"added"` and `new node introduced`. Its signals carry `modified_endpoint`,
  `modified_identity`, or `modified_boundary` in place of the `new_` signal,
  `changed=<part>` for each part that differs, and `privilege_added=<flag>`
  for a privilege flag the base did not have. Scores are unchanged. A Rego
  policy that reads the `change`, `reason`, or `signals` of a finding needs
  review.
- The finding of a relationship has `"change": "modified"` when exactly one
  relationship of its type between the same two nodes is on each side.

### Fixed

- Renaming an isolated workload away from its NetworkPolicy is reported. The
  new workload was scored 1 as an ordinary new node, because isolation is
  compared by node ID. A new workload that is not isolated now gains 6 for
  ingress and 3 for egress when the change removes a workload from its
  namespace that was isolated in that direction, with the signal
  `network_isolation_not_replaced=<direction>`.

## 0.5.0 - 2026-12-25

### Changed

- A Terraform role or policy reference that is an expression is a coverage gap
  instead of a node named after the expression. A scan that was complete can
  become incomplete, and nodes such as `identity:iam_role:var.role_arn` are no
  longer produced. This applies to a variable, a local, a module output, a
  data source, a function call, a conditional, and a name built by
  interpolation. A literal name or ARN resolves as before.
- `terraform.iam_attachment_unresolved` is recorded once for each unresolved
  end of an attachment, with the message `IAM policy attachment role is
  unresolved` or `IAM policy attachment policy is unresolved`. An attachment
  with an unresolved end adds no node for its other end.
- Name markers match whole words of a resource's own name instead of
  substrings of the node ID. The Kubernetes namespace and the Terraform
  directory are not matched, and a marker that is not made of letters and
  digits, such as a CIDR, has to be the whole name. The `public_markers` of
  `no_new_public_ingress` follow the same rules, so a policy that relied on a
  partial word needs the whole word. The sensitive markers gain `postgresql`,
  `mongodb`, and `secrets`.
- A Kubernetes Deployment that runs a known datastore image, and a Service
  that selects it, has the node type `datastore` and is a sensitive
  destination whatever its name. Compared with an artifact of an earlier
  version such a node is reported as removed and added, so regenerate both
  sides of a comparison with the same version.

### Fixed

- Ordinary names no longer change scores. `feedback` and `keyboards` were
  sensitive destinations and `republic-api` was a public source, because the
  markers `db`, `rds`, and `public` matched inside the words. A Terraform
  directory named `public-zone` raised a rule between two security groups from
  5 to 9.
- A Terraform reference to an instance of a declared resource, such as
  `aws_iam_role.app[0].arn` or `aws_security_group.app["a"].id`, resolves to
  that resource. It was a coverage gap for security groups and a node named
  after the expression for roles and policies.
- An expression that only mentions a resource, such as a conditional, no
  longer resolves to the first resource it names, and a quoted string that
  reads like a reference is no longer treated as one.
- An AWS managed administrator policy whose ARN interpolates the partition
  carries the `aws_managed_admin` flag.

## 0.4.0 - 2026-12-25

### Changed

- Terraform node IDs changed, so regenerate both sides of a comparison with
  the same version and update policies that match IDs.
  - A resource in a subdirectory of the scan path carries the directory:
    `aws_security_group.web` in `envs/prod` is `boundary:envs/prod/web`. IDs of
    resources in the scan path itself are unchanged. References resolve within
    one directory only.
  - A load balancer is `endpoint:aws_lb:<label>` or `endpoint:aws_alb:<label>`
    instead of `endpoint:<label>`.
  - An inline role policy is identified by its resource label instead of its
    `name` argument.
- New coverage gaps can make a scan incomplete that was complete before:
  `terraform.resource_type_unmodeled`, `terraform.file_format_unsupported`,
  `terraform.node_id_collision`, `k8s.node_id_collision`, and
  `scan.node_id_collision`.
- Coverage records the number of Terraform resources whose type is not
  evaluated as `unmodeled_resources`, and the coverage summary shows it.

### Fixed

- Resources that share a name no longer merge into one node. Opening a
  security group in one directory was invisible when a security group with the
  same name in another directory was already open. Terraform IDs are now
  scoped by directory, a load balancer named `public` no longer merges with
  the internet node, and two inline policies with one `name` are separate. A
  merge that remains, such as the same Kubernetes resource declared by two
  overlays, is a coverage gap.
- Terraform resources that are not evaluated no longer report complete
  coverage. A scan of a publicly accessible database or of another provider's
  firewall rule reported `complete` with an empty graph. Unevaluated types that
  can grant access or expose an endpoint are now a coverage gap, other
  unevaluated resources are counted, and `.tf.json` and `.tofu` files are a
  coverage gap instead of being ignored.

## 0.3.0 - 2026-12-25

### Changed

- Artifacts differ from 0.2.0 for the same input, so regenerate both sides of a
  comparison with the same version. An exposed Kubernetes Service adds a
  relationship, IAM role and policy nodes can carry `privileges`, and a policy
  that references an `aws_iam_policy_document` data source is hashed from the
  document instead of from the reference, so editing the document is a change.
- Two new coverage gaps can make a scan incomplete that was complete before:
  `k8s.service_exposure_unknown` and `terraform.iam_policy_unresolved`.
- The Markdown reports list the signals of each risk finding.

### Fixed

- Kubernetes Service exposure is modeled. Changing a Service from `ClusterIP`
  to `LoadBalancer` produced an empty diff; it is now public exposure that
  `no_new_public_ingress` blocks, unless a recognized annotation declares the
  load balancer internal. `NodePort` and `externalIPs` are unknown exposure.
- Risk scores reflect what a role or policy grants and who receives it.
  Binding `cluster-admin` to unauthenticated users scored `medium` and passed
  the example policy; it is now `critical`. Wildcard and secret-reading RBAC
  rules, IAM policies that allow every action or privilege escalation, trust
  policies open to any principal, and AWS managed administrator policies raise
  the score of the role or policy and of the grants that lead to it.

## 0.2.0 - 2026-12-25

### Changed

- Artifacts differ from 0.1.0 for the same input, so regenerate both sides of a
  comparison with the same version. Kubernetes workload nodes carry
  `network_isolation` metadata, a load balancer that is not internal adds a
  relationship from `endpoint:public`, and a Terraform source load balancer
  without an `internal` argument is recorded as `internet-facing` instead of
  `unknown`.
- `diff.md`, the policy report, and `explain` show the reason of each risk
  finding.

### Fixed

- An internet-facing `aws_lb` is public exposure. A load balancer that became
  internet-facing, or a new one, scored `medium` and passed the example
  policy; `no_new_public_ingress` now blocks it. A scheme that cannot be
  resolved is unknown exposure and a coverage gap
  (`terraform.load_balancer_scheme_unresolved`). `aws_alb` is modeled as the
  alias of `aws_lb` that it is.
- Removing the NetworkPolicy that isolates a workload is a risk finding.
  The change previously removed relationships only, scored zero, and passed
  every policy. Adding or removing a default-deny policy now changes the graph.

## 0.1.0 - 2026-12-25

First tagged release.

### Added

- `scan` builds a boundary graph from Kubernetes manifests and Terraform source,
  from a working tree or a Git ref, and writes JSON, DOT, Markdown, and HTML.
- `scan --terraform-plan` and `scan --rendered-kubernetes` evaluate a
  `terraform show -json` plan and Helm or Kustomize output.
- `diff` and `pr-diff` compare two graphs and score the additions.
- `policy` checks a diff against YAML rules or a Rego policy, can verify the
  diff against trusted snapshots, and writes a Markdown decision report.
- `explain` lists the highest-risk findings of a diff.
- Scan coverage reporting with stable gap codes, the `require_complete_coverage`
  rule, and `scan --require-complete`.
- `boundarydiff --version`.
- A labeled drift corpus under `tests/drift_cases`.

### Security

- `scan --ref` and `pr-diff` read committed files directly from the Git object
  database. Snapshots were previously produced with `git archive`, which honors
  the `.gitattributes` of the commit being exported, so a change could mark the
  file it edited as `export-ignore` and keep it out of the head scan. The policy
  gate then passed a change it should have blocked.
- `boundaries.md` escapes names taken from scanned input. A crafted resource
  name could previously add headings and links to the report.
- The example CI templates read the policy from the base revision, so a change
  cannot edit the policy that reviews it.

### Fixed

- A Deployment environment variable whose value is not a URL, for example a
  JSON array, no longer makes the scan fail.
- An environment variable that names a Service in another namespace
  (`<service>.<namespace>.svc.cluster.local`) resolves to that namespace. An
  external host that begins with a Service name is no longer treated as a call
  to that Service.
- Kubernetes lists written as `null` (`rules:`, `subjects:`, `containers:`,
  `env:`, `paths:`) are read as empty, as the Kubernetes API does.
- A malformed Ingress, binding, or Deployment reports the manifest path
  instead of a Python error message.
- `boundaries.md` is written as UTF-8 on every platform.
- `explain` prints `No risk findings.` for a diff without findings.
- The example CI templates install BoundaryDiff from a release tag. They
  previously ran `pip install .` in the repository being scanned.

### Known limitations

See [Known limitations](README.md#known-limitations) in the README. Several
detection gaps let a change that widens access pass the example policy.
