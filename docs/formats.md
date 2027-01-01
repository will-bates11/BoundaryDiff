# Artifact formats

`boundarydiff scan` writes `boundaries.json`, the trust-boundary graph of one
scan. `boundarydiff diff` and `boundarydiff pr-diff` write `diff.json`, the
difference between two scans with its risk. This page describes every field
that the current version writes to those two files, and the values that a
policy or a script can rely on.

Both files are UTF-8 JSON with sorted keys. Each has a JSON Schema (draft 07):

- [schemas/boundaries.schema.json](schemas/boundaries.schema.json)
- [schemas/diff.schema.json](schemas/diff.schema.json)

The schemas are closed: an object holds the listed fields and no other. The
test suite validates the output of real scans and diffs against them, and
checks that this page names every field, gap code, and risk signal, so a
field cannot be added to an artifact without being described here.

The other output files (`boundaries.md`, `boundaries.dot`, `boundaries.html`,
`diff.md`, `policy.md`) are reports for people. Their layout is not a format
to parse.

## Compatibility

BoundaryDiff is pre-1.0. The artifact formats can change in any release, and
[CHANGELOG.md](../CHANGELOG.md) calls out each such change. What holds today:

- The schemas describe what this version writes. A release that adds,
  removes, or renames a field changes the schema in the same commit.
- An artifact records the version that wrote it in `generator`. Compare two
  scans only when the same version wrote both: a change in what a version
  models appears as a change in the diff. `diff --require-same-version` and
  the `require_same_version` policy rule enforce it. See
  [Artifact versions](../README.md#artifact-versions).
- `version` in `boundaries.json` is the version of the graph format, `1.0`.
  It has not changed so far, also across releases that added fields, so it
  does not tell two releases apart. Use `generator` for that.
- The commands read artifacts of older versions, which lack some of these
  fields. The schemas do not describe those older artifacts.
- Gap codes, type values, and the names of risk signals are identifiers:
  a policy can match on them. The texts in `message`, `reason`, and `basis`
  are written for people, hold names from the scanned input, and can be
  reworded in any release. Do not match on them.

## boundaries.json

The scan of one Service of type `LoadBalancer` in namespace `shop`:

```json
{
  "coverage": {
    "gaps": [],
    "inputs": [
      "svc.yaml"
    ],
    "origins": [
      "kubernetes-source"
    ],
    "status": "complete"
  },
  "edges": [
    {
      "evidence": [
        {
          "file": "svc.yaml",
          "line_range": null,
          "resource_name": "web"
        }
      ],
      "exposure": {
        "basis": "Service type LoadBalancer without an internal scheme",
        "state": "public"
      },
      "from_boundary": null,
      "from_node": "endpoint:public",
      "reason": "Service type LoadBalancer exposes ports 443/TCP",
      "to_boundary": null,
      "to_node": "workload:shop:web",
      "type": "calls"
    }
  ],
  "generator": {
    "name": "boundarydiff",
    "version": "0.31.0"
  },
  "nodes": [
    {
      "evidence": [
        {
          "file": "svc.yaml",
          "line_range": null,
          "resource_name": "web"
        }
      ],
      "id": "workload:shop:web",
      "metadata": {},
      "name": "web",
      "type": "workload"
    },
    {
      "id": "endpoint:public",
      "metadata": {},
      "name": "public",
      "type": "endpoint"
    }
  ],
  "version": "1.0"
}
```

### Top level

| Field | Type | Present | Meaning |
| --- | --- | --- | --- |
| `nodes` | array of nodes | always | The resources, identities, grants, and endpoints of the scan. |
| `edges` | array of relationships | always | The relationships between them. |
| `version` | string | always | Version of the graph format, `1.0`. |
| `coverage` | object | always from a scan command | What the scan evaluated and what it could not. See [Coverage](#coverage). |
| `generator` | object | when BoundaryDiff is installed | The build that wrote the file: `name` is `boundarydiff` and `version` is its version. A checkout that runs without being installed writes none. |
| `moved` | array of moves | when a Terraform resource has another former address | What the scanned input says of former addresses. See [Moves](#moves). |

### Moves

A `moved` block, or the `previous_address` of a resource in a plan, says that a
resource had another address before. Each entry is about one node of the
resource. The diff decides whether a move applies, by rules that the README
gives under [Renamed Terraform resources](../README.md#renamed-terraform-resources).
Artifacts of version 0.52.0 and older have no such field.

| Field | Type | Present | Meaning |
| --- | --- | --- | --- |
| `from_node` | string | always | The ID that the node had under the former address. |
| `to_node` | string | always | The ID of the node in the scan. |
| `from_address` | string | always | The former address of the resource, such as `aws_security_group.web`. |
| `to_address` | string | always | The address of the resource. A source scan leaves out instance keys. |

### Nodes

| Field | Type | Present | Meaning |
| --- | --- | --- | --- |
| `id` | string | always | Identifier, unique in the graph. The diff compares nodes by it. See [Node IDs](#node-ids). |
| `type` | string | always | One of the [node types](#node-types). |
| `name` | string | always | Name of the resource. |
| `metadata` | object | always | Facts about the resource that the diff compares. See [Node metadata](#node-metadata). Empty for most nodes. |
| `evidence` | array of evidence | when there is any | Where the scanned input declares the node. A node that stands for something outside the input, such as `endpoint:public`, has none. |

### Node types

| Value | Stands for |
| --- | --- |
| `workload` | Something that runs: a Kubernetes workload or Service, an EC2 instance, a Lambda function, an ECS task definition, an EKS add-on. |
| `datastore` | Something that holds data, or a way into it: a database, cache, warehouse, message broker, file system, bucket, or table, a proxy or VPC endpoint in front of one, or a Kubernetes workload or Service that is one by its image or by the `boundarydiff/datastore` annotation. |
| `identity` | Something that acts: a ServiceAccount, an RBAC user or group, an IAM role or instance profile, a Google service account, an Azure identity, or an AWS account, organization, VPC, or other principal that a resource policy lets in. |
| `boundary` | Something that grants or limits access: a Role or ClusterRole, an IAM policy, a security group. |
| `endpoint` | Somewhere traffic comes from or goes to: the internet, a private network, a hostname, a CIDR block, a load balancer. |

### Relationships

A relationship is an entry of `edges`.

| Field | Type | Present | Meaning |
| --- | --- | --- | --- |
| `from_node` | string | always | ID of the source node. |
| `to_node` | string | always | ID of the target node. |
| `type` | string | always | One of the [relationship types](#relationship-types). |
| `evidence` | array of evidence | always | Where the scanned input declares the relationship. It can be empty. |
| `reason` | string or null | always | What declares the relationship, as text for a report. |
| `exposure` | object | on network relationships | Where the source is reached from. `state` is `public`, `private`, or `unknown`, and `basis` is the declaration that decides it, as text. `unknown` means the input does not establish it, which is not the same as private. A Service exposure, a route, a network policy rule, a security group rule, a load balancer, and the public access of a datastore carry it. A grant and an identity assumption do not. |
| `network_rule` | string | when a network rule declares the relationship | `ingress` or `egress`. A network rule is an Ingress rule, a Gateway API route, a NetworkPolicy rule, or a security group rule. |
| `admits` | string | on a relationship with public exposure whose target has an access policy that the scan evaluated | Who that policy lets in: `anyone`, `addresses` (requests from the source addresses that the policy lists), or `principals` (requests that an IAM principal signed, or that log in to a domain with fine-grained access control). Set for an OpenSearch or Elasticsearch domain outside a VPC, and for a public OpenSearch Serverless collection, which always admits `principals`, and for an S3 bucket whose policy or ACL is public, which admits `anyone` or `addresses`. The `restricted_access` setting of `no_new_public_ingress` decides what the rule does with `addresses` and `principals`. |
| `restrictions` | array of strings | on an Ingress rule or a Gateway API route that asks something of a request | What a request has to meet to get through besides the exposure, as text, such as `TLS Terminate` or `filter ExtensionRef traefik.io/Middleware basic`. The README lists the forms under [What an entry asks of a request](../README.md#what-an-entry-asks-of-a-request). Artifacts of version 0.52.0 and older have no such field. |
| `traffic` | object | on a relationship of a security group rule or a Service whose values are all known | What it lets through, as `ports` and `ranges`, both arrays of strings. A port is a protocol with a port or a range of ports, such as `TCP 443` or `TCP 0-1023`, an ICMP type, such as `ICMP type 8 code 0`, a protocol alone for all of it, or `ALL`. `ports` is never empty. `ranges` holds the CIDR blocks at the end that is outside, and is empty where that end is not addresses or, as for a node port, is not known. Artifacts of version 0.52.0 and older have no such field. |
| `from_boundary` | null | always | Reserved. No version has written a value. |
| `to_boundary` | string or null | always | Where an RBAC binding grants its role: `namespace:<name>` for a RoleBinding, `cluster` for a ClusterRoleBinding. Null for any other relationship, and in artifacts of version 0.51.2 and older. |

Two relationships are the same when their nodes, type, reason, exposure,
`restrictions`, and `to_boundary` are the same. Evidence is not part of that,
so moving a manifest to another file is no change. Neither is `traffic`, which
the reason and the exposure say in words.

### Relationship types

| Value | Stands for |
| --- | --- |
| `calls` | Traffic that can reach the target: a Service exposure, an Ingress or Gateway API route, an environment variable that names a Service. |
| `reads` | A policy allows actions that read a datastore: an IAM policy, the policy of a bucket or a table, or a data access policy of OpenSearch Serverless. |
| `writes` | Such a policy allows actions that change the datastore: any action that does not only read. |
| `assumes_identity` | The source runs as the target identity, or may: a workload and its ServiceAccount, a function and its IAM role, an IAM role and another one whose trust policy names it. |
| `crosses_boundary` | A grant or a network permission: a RoleBinding, an IAM policy attachment, a rule of a NetworkPolicy or of a cluster-wide policy, a security group rule, a security group that a datastore is in, a load balancer scheme, the public access of a datastore. |

### Evidence

| Field | Type | Meaning |
| --- | --- | --- |
| `file` | string | Path of the input file, relative to the scan path. |
| `resource_name` | string | Name or address of the resource in that file. |
| `line_range` | null | Reserved. No version has written a value. |

### Coverage

| Field | Type | Present | Meaning |
| --- | --- | --- | --- |
| `status` | string | always | `incomplete` when there is any gap, `complete` when there are inputs and no gap, `empty` when the scan found no modeled input. |
| `inputs` | array of strings | always | The input files that hold a modeled resource, sorted. |
| `gaps` | array of gaps | always | What the scan read and could not evaluate. |
| `origins` | array of strings | when not empty | The [kinds of input](#input-origins) that were read. |
| `unmodeled_resources` | integer | when above zero | Count of the Terraform and Kubernetes resources that are not evaluated. One of a type that can grant access or expose an endpoint is also a gap. The others are counted and nothing more. |
| `excluded` | array of strings | when not empty | The paths left out with `--exclude`. A directory ends with `/`. See [Excluding paths](../README.md#excluding-paths). |
| `excluded_inputs` | array of strings | with `excluded`, from 0.41.0 | The files under the excluded paths that the scan would otherwise have read, by name, sorted. Empty when there are none. A scan of an earlier version has no such field. See [Files that appear under an excluded path](../README.md#files-that-appear-under-an-excluded-path). |

A gap has these fields, all strings. All but `content` are always present:

| Field | Meaning |
| --- | --- |
| `code` | One of the [coverage gap codes](#coverage-gap-codes). |
| `file` | Input file of the resource, relative to the scan path. |
| `resource` | Name, address, or node ID of the resource. |
| `message` | What could not be evaluated, as text. |
| `content` | SHA-256 of what stands behind the gap, as `sha256:` and 64 hexadecimal digits. Absent where the scan has nothing to compare, as for Kubernetes input. See [Changes behind a gap](../README.md#changes-behind-a-gap). |

### Input origins

| Value | Read from |
| --- | --- |
| `kubernetes-source` | Kubernetes manifests under a source path. |
| `kubernetes-rendered:helm` | Manifests that `helm template` rendered. |
| `kubernetes-rendered:kustomize` | Manifests that `kustomize build` rendered. |
| `terraform-source` | Terraform configuration under a source path. |
| `terraform-plan` | The JSON of a Terraform plan. |

See [Resolved inputs](../README.md#resolved-inputs) for the rendered and
planned kinds.

### Size

An artifact holds at most 64 MiB. A command that would write a larger
`boundaries.json` or `diff.json` ends with an error and writes none, and a
command that is given a larger one refuses it.

## Node IDs

An ID is a kind, then what tells the resource apart within that kind, joined
by colons. A part in angle brackets stands for a value of the scanned input.
A name can itself contain a colon, as in `identity:group:system:authenticated`,
so read an ID from its prefix and do not split it on colons.

| Form | Type | Stands for |
| --- | --- | --- |
| `workload:<namespace>:<name>` | `workload` or `datastore` | A Kubernetes workload of any kind, and the Service of the same name. |
| `identity:sa:<namespace>:<name>` | `identity` | A ServiceAccount, or one that an `aws_eks_pod_identity_association` names without the scan declaring it, without evidence. |
| `identity:user:<name>` | `identity` | A User subject of a RoleBinding or ClusterRoleBinding. |
| `identity:group:<name>` | `identity` | A Group subject of a RoleBinding or ClusterRoleBinding. |
| `identity:gcp_service_account:<address>` | `identity` | The Google service account that an `iam.gke.io/gcp-service-account` annotation of a ServiceAccount names, by its address. |
| `identity:azure_identity:<client ID>` | `identity` | The Azure identity that an `azure.workload.identity/client-id` annotation of a ServiceAccount names, by its client ID in lower case. |
| `boundary:rbac_role:<namespace>:<name>` | `boundary` | A Role. |
| `boundary:rbac_cluster_role:<name>` | `boundary` | A ClusterRole. |
| `boundary:namespace:<namespace>` | `boundary` | A Namespace. |
| `boundary:network_policy:<namespace>:<name>` | `boundary` | A NetworkPolicy that selects no workload of the scan. |
| `boundary:cluster_network_policy:<kind>:<name>` | `boundary` | An evaluated AdminNetworkPolicy, BaselineAdminNetworkPolicy, or ClusterNetworkPolicy that selects no workload of the scan. |
| `endpoint:public` | `endpoint` | The internet. |
| `endpoint:private` | `endpoint` | The private network around a cluster or a load balancer. |
| `endpoint:network:any` | `endpoint` | The peers of a network policy rule that names none, which is every peer. |
| `endpoint:cidr:<block>` | `endpoint` | A CIDR block that a network policy rule or the source ranges of a Service name, or an address that an Endpoints or an EndpointSlice gives a Service. |
| `endpoint:namespace:<namespace>` | `endpoint` | Every pod of a namespace that a network policy rule names, or takes by the labels of its Namespace, and in which it selects no workload of the scan. |
| `endpoint:pods:<namespace selector>:<pod selector>` | `endpoint` | The pods of any other network policy peer that selects no workload of the scan, by its two selectors in the form that kubectl takes, as in `endpoint:pods:team=ops:app=scraper`. An empty selector selects everything. |
| `endpoint:gateway:<namespace>:<name>` | `endpoint` | A Gateway of the Gateway API. |
| `endpoint:listener_set:<namespace>:<name>` | `endpoint` | A ListenerSet of the Gateway API. |
| `boundary:unevaluated_policy:<kind>.<group>:<namespace>:<name>` | `boundary` | A policy of another project that is not evaluated. A cluster-wide one has no namespace. |
| `endpoint:unread:<kind>.<group>:<namespace>:<name>` | `endpoint` | A resource of another project that publishes a Service and is not read. |
| `endpoint:<host>` | `endpoint` | A hostname of an Ingress rule or of a Gateway API route, or one that a Service stands for as its `externalName` or in an EndpointSlice. `*` for an Ingress rule that names none. |
| `workload:ec2:<name>` | `workload` | An `aws_instance`. |
| `workload:lambda:<name>` | `workload` | An `aws_lambda_function`. |
| `workload:ecs_task:<name>` | `workload` | An `aws_ecs_task_definition`. |
| `workload:eks_addon:<name>` | `workload` | An `aws_eks_addon` that gives its service accounts a role. |
| `identity:iam_role:<name>` | `identity` | An `aws_iam_role` by its resource label, or a role that the input names without declaring it, by its name: in a role ARN of the Terraform source, or in an `eks.amazonaws.com/role-arn` annotation of a ServiceAccount. |
| `identity:aws_account:<id>` | `identity` | An AWS account that the policy of a bucket or table lets in. |
| `identity:aws_principal:<arn>` | `identity` | Any other AWS principal that such a policy names, such as a user. |
| `identity:aws_organization:<id>` | `identity` | An AWS organization that a condition of such a policy limits every principal to. |
| `identity:aws_vpc:<id>` | `identity` | A VPC that such a condition names. |
| `identity:iam_user:<name>` | `identity` | An IAM user that the `aws-auth` ConfigMap names. |
| `identity:aws_vpc_endpoint:<id>` | `identity` | A VPC endpoint that such a condition names. |
| `identity:aws_resource:<arn>` | `identity` | An AWS resource that such a condition names as the source of a request. |
| `identity:iam_profile:<name>` | `identity` | An `aws_iam_instance_profile`. |
| `boundary:iam_policy:<name>` | `boundary` | An `aws_iam_policy`, or a managed policy that the input names by ARN. |
| `boundary:google_project_role:<project>:<role>` | `boundary` | A role of a Google project that a binding gives to a ServiceAccount, such as `roles/owner`. The project is `(unknown)` where the input does not say it. |
| `boundary:iam_policy:customer:<name>` | `boundary` | The same, for a policy that is not one of AWS and has the name or label of an AWS managed policy that the scan knows, such as `AdministratorAccess`. |
| `boundary:iam_policy_inline:<label>` | `boundary` | An `aws_iam_role_policy`, by its resource label. |
| `boundary:iam_policy_inline:<label>:<policy>` | `boundary` | An `inline_policy` block of the role with that label, by the name of the policy, or by `#` and its position when the name is not a literal. |
| `boundary:<name>` | `boundary` | An `aws_security_group`. |
| `endpoint:<type>:<name>` | `endpoint` | A load balancer, with its resource type, as in `endpoint:aws_lb:web`. |
| `datastore:<type>:<name>` | `datastore` | A datastore resource, with its resource type, as in `datastore:aws_db_instance:ledger`. |
| `datastore:aws_s3_bucket:<name>` | `datastore` | An `aws_s3_bucket` by its resource label, or a bucket that a policy statement names without the scan declaring it, by its bucket name and without evidence. |
| `datastore:aws_dynamodb_table:<name>` | `datastore` | An `aws_dynamodb_table` by its resource label, or a table that a policy statement names without the scan declaring it, by its table name and without evidence. |

The `<name>` of a Terraform resource is its label in the scan path itself and
the directory in front of the label elsewhere, as in `boundary:envs/prod/web`.
In a plan it is the label for a resource of the root module and the full
address for a resource of a child module and for one instance of a resource
with `count` or `for_each`. [Node identity](../README.md#node-identity)
says what follows from this, and what happens when two resources produce one
ID.

A scan with `--kubernetes-environment` writes the Kubernetes forms of the
resources of an environment with its directory in front of `<namespace>`, or
in front of `<name>` and `<host>` where the form has no namespace:
`workload:overlays/prod/shop:web`, `identity:sa:overlays/prod/shop:app`,
`boundary:rbac_cluster_role:overlays/prod/admin`,
`identity:group:overlays/prod/system:authenticated`,
`endpoint:overlays/prod/www.example.com`,
`endpoint:namespace:overlays/prod/monitoring`,
`endpoint:pods:overlays/prod/team=ops:app=scraper`. The directory holds no colon.
`endpoint:public`, `endpoint:private`, `endpoint:network:any`,
`endpoint:cidr:<block>`, and the cloud identity that an annotation of a
ServiceAccount names (`identity:iam_role:<name>`,
`identity:gcp_service_account:<address>`,
`identity:azure_identity:<client ID>`) never carry one. A namespace and the name of a
ServiceAccount, a Role, or a ClusterRole hold no slash in a cluster, so the
directory of such an ID ends at the last slash before them. The name of a
user or of a group can hold a slash, and its ID alone does not say where the
directory ends. See
[Kubernetes environments](../README.md#kubernetes-environments).

## Node metadata

`metadata` holds what the diff compares besides the type and the name: a
node whose metadata differs between two scans is a modified node. The keys
depend on what the node stands for. A key is absent when it does not apply.

| Key | On | Value |
| --- | --- | --- |
| `rules` | Role, ClusterRole | The `rules` of the role as written. |
| `aggregation_rule` | ClusterRole | The `aggregationRule` as written, when there is one. |
| `aggregation_labels` | ClusterRole | The labels of the role that can decide aggregation, as an object. |
| `aggregation_label_keys` | ClusterRole | The label keys named with `--aggregation-label-key`, when any are. |
| `policy_subject` | Network policy | The selectors of the pods that the policy selects, as a list of objects with `namespaces` and `pods` as in `network_peers`. |
| `policy_order` | Cluster-wide network policy | An object with the `tier`, `admin` or `baseline`, and the `priority`. |
| `network_isolation` | Kubernetes workload, NetworkPolicy without one | An object with `ingress` and `egress`, each `isolated`, `unrestricted`, or `unknown`: whether a NetworkPolicy selects the workload in that direction. |
| `cluster_network_deny` | Kubernetes workload, cluster-wide network policy | An object with `ingress` and `egress`, each `all_pods`, `some`, `unknown`, or `none`: what a `Deny` of a cluster-wide network policy covers on the workload. Absent where no `Deny` applies or may apply. |
| `network_peers` | Kubernetes workload, network policy | An object with a key for each direction in which a NetworkPolicy selects the workload: the list of the label selectors that a NetworkPolicy, or an `Allow` of the admin tier of a cluster-wide policy, admits. An entry has `namespaces` and `pods`, each a list of `[key, operator, values]`, `ports` as text (empty for all), and `in_scan`, which is `false` where a node of its own stands for the peer. An `Allow` that a `Pass` stands in front of has `after_pass`, the peers of the `Pass` rules with their ports, or a digest of more than 50 of them. On the node of a policy there is no `in_scan`, and an address range is an entry with `network` and, when it has exceptions, `except`. A direction that a cluster-wide `Deny` of every pod closes is left out. A list of more than 16384 characters is its digest, as in `sha256:<hex>`. |
| `cluster_network_rules` | Kubernetes workload, cluster-wide network policy | An object with a key for each direction whose `cluster_network_deny` is `some`: the rules up to the last `Deny`, in order. A rule has `action` (`allow`, `deny`, or `pass`), `tier` (`admin` or `baseline`), `order` (the position of its priority, and of its policy among those of that priority), `peers` (each `namespaces` and `pods` as above, or `network`), and `ports`. A direction in which a policy only may select the workload is left out. A long list is a digest, as above. |
| `host_network` | Kubernetes workload | `true` when the pods share the network of their node. Absent otherwise. |
| `digests` | policy or entry of another project that is not read | The SHA-256 digest of the content of each manifest of the resource, without its version, metadata, and status, sorted. |
| `host_access` | Kubernetes workload | How the pods reach into their node, as a sorted array of text: `privileged`, `hostProcess`, `hostPID`, `hostIPC`, `hostPath <path>`, `hostPath <path> read-only`, or `capability <name>`. Absent when they do not. |
| `pod_security` | Namespace | The value of the label `pod-security.kubernetes.io/enforce`. Absent without the label. |
| `service` | Kubernetes Service | An object with the `selector` as written and `ports`, a sorted array of text such as `443/TCP to 8443`. |
| `exposure` | Gateway, ListenerSet | `public`, `private`, or `unknown`: where the Gateway is reached from. |
| `listeners` | Gateway, ListenerSet | The listeners as a sorted array of objects with `hostname`, `port`, `protocol`, and `routes_from`, all text. `routes_from` says where the routes that the listener takes can be: `same`, `all`, `none`, or `selector` and the label selector. |
| `listener_sets_from` | Gateway | Where the ListenerSets that the Gateway takes can be, in the same form. Absent when it takes none. |
| `policy_sha256` | IAM role, IAM policy, bucket or table with a policy | SHA-256 of the policy document, or of the trust policy for a role, so that any edit is a change. For a bucket with several policies, of all of them. |
| `policy_statements` | IAM role, IAM policy, bucket or table with a policy | The statements of that document as written, or as a plan holds them, when the scan can read them. An escaped template start such as `$${aws:username}` keeps its escape in a source scan, which tells it from a reference. Absent for a bucket with several policies. |
| `privileges` | IAM role, IAM policy | The privilege flags read from the document, as a sorted array of strings. Absent when there are none. |
| `policy_not_in_scan` | IAM policy | `true` for a policy that the input only names and that the scan does not know. Absent otherwise. |
| `permissions_boundary` | IAM role | The `permissions_boundary` argument as written. Absent in a plan scan while it is unknown until apply. |
| `permissions_boundary_policy` | IAM role | The node ID of the policy that is that boundary, when the scan holds it. Absent otherwise, and in artifacts of version 0.52.0 and older. |
| `not_trusted_by` | ServiceAccount | The node IDs of the identities that its annotations name and that do not let it in, by the trust policy of a declared role or by the bindings of a Google or an Azure identity, as a sorted array. Absent when there are none. |
| `role_name` | IAM role | The `name` argument of a declared role, when it is a literal, or the name that a plan holds for the role. An annotation of a ServiceAccount is matched to the role by it. |
| `unmodeled_policies_sha256` | IAM role | SHA-256 of the managed and generated inline policies of the role that add no relationship. In a plan scan, of the entries of `managed_policy_arns` that do not resolve. |
| `instances` | Node of a Terraform resource in source mode | An object from the address of a resource to what decides whether it is there: `off by default`, or its `count` or `for_each` as text when that is not known. Absent otherwise. |
| `public_address` | Node of an `aws_instance` | `public` when the instance asks for a public address, `unknown` when the scan cannot tell what it asks for. Left out when it asks for none or leaves it to the subnet. |
| `declared_scheme` | Load balancer | `internet-facing`, `internal`, or `unknown`. |
| `access_policy_sha256` | OpenSearch or Elasticsearch domain, OpenSearch Serverless collection | SHA-256 of the access policy documents that apply to the domain, or of the data access policies that name the collection or may, so that any edit is a change. Absent without a policy. |
| `network_policy_sha256` | OpenSearch Serverless collection | SHA-256 of the network policies that name the collection or may, so that any edit is a change. Absent without one. |
| `acl_sha256` | S3 bucket | SHA-256 of the ACLs of the bucket, so that any edit is a change. Absent without one. |
| `public_access_block` | S3 bucket | The four arguments of the public access block of the bucket that are set, as an object: a boolean, or the text of an expression. Absent without a block. |

[Risk scoring](../README.md#risk-scoring) describes the privilege flags and
how a change of each key is scored.

## Coverage gap codes

A gap says that the scan read something and could not evaluate it, so the
graph may lack a node or a relationship. The `require_complete_coverage`
policy rule and `scan --require-complete` block any gap. The prefix says
where the gap comes from: `k8s` for Kubernetes input, `terraform` for
Terraform input, `scan` for the two together.

| Code | Recorded when |
| --- | --- |
| `k8s.aws_auth_unresolved` | An entry of the `aws-auth` ConfigMap cannot be read, so the groups that it gives an IAM identity are not known. |
| `k8s.datastore_annotation_invalid` | The `boundarydiff/datastore` annotation of a resource is not `true` or `false`. |
| `k8s.gateway_exposure_unknown` | The class or the address of a Gateway does not establish where it is reached from. |
| `k8s.host_port_exposure_unknown` | A pod takes a port of its node, and where the node is reached from is not established. |
| `k8s.ingress_backend_unmodeled` | An Ingress backend does not reference a Service. |
| `k8s.ingress_exposure_unknown` | The controller or the scheme of an Ingress is not established. |
| `k8s.ingress_service_unresolved` | The Service that an Ingress backend names is not in the scan input. |
| `k8s.json_manifest_unreadable` | A JSON file names the fields `apiVersion` and `kind` and cannot be read: it is no valid JSON, larger than the limit, not UTF-8, or a link. |
| `k8s.network_policy_unresolved` | A network policy selects by labels that the input does not show, or has a part that is not evaluated. |
| `k8s.node_id_collision` | Two Kubernetes resources produce one node ID and are merged, or a hostname would produce the ID of a reserved endpoint. |
| `k8s.resource_kind_unmodeled` | A resource of a kind that can grant access or expose a workload is not evaluated. |
| `k8s.role_unresolved` | The role that a binding names is not in the scan input and is no built-in role whose rules are known. |
| `k8s.route_attachment_unresolved` | Whether a Gateway listener accepts a route depends on something the input does not show. |
| `k8s.route_backend_unmodeled` | A route backend does not reference a Service. |
| `k8s.route_exposure_unknown` | Where the router of an OpenShift Route, or the gateway of an Istio VirtualService, is reached from is not established. |
| `k8s.route_gateway_unresolved` | The Gateway or ListenerSet that a route names, or a default Gateway that it asks for, is not in the scan input. |
| `k8s.route_parent_unmodeled` | The parent of a route or of a ListenerSet is of a kind or a scope that is not evaluated. |
| `k8s.route_reference_not_granted` | A route backend in another namespace has no ReferenceGrant in the scan input. |
| `k8s.route_service_unresolved` | The Service that a route backend names is not in the scan input. |
| `k8s.service_account_identity_unresolved` | An annotation of a ServiceAccount that gives it a cloud identity does not name one. |
| `k8s.service_account_role_ambiguous` | Several declared IAM roles carry the name that an `eks.amazonaws.com/role-arn` annotation of a ServiceAccount names. |
| `k8s.service_account_trust_unresolved` | The trust policy of a declared role, or a binding of a Google or an Azure identity, that an annotation of a ServiceAccount names cannot be read, or the bindings of a Google identity name others and can have more members elsewhere, so it is not known whether the identity lets the ServiceAccount in. |
| `k8s.service_backend_unresolved` | A Service has no selector and the input holds no addresses for it, or it may select pods whose labels the input does not show, or the Service that an Endpoints or an EndpointSlice belongs to is not in the scan input. |
| `k8s.service_exposure_unknown` | The scheme of a Service load balancer is not established for the provider of the scan. |
| `scan.node_id_collision` | A Kubernetes and a Terraform resource produce one node ID. |
| `terraform.collection_policy_unresolved` | A network or data access policy of OpenSearch Serverless names no collection that is declared in its directory, or with a plan none that is in the plan. Also recorded for a data access policy that is not written out, may name a collection of the scan, or has a principal, a permission, or a rule that cannot be read, and for a VPC endpoint of a network policy that cannot be resolved. |
| `terraform.datastore_behind_unresolved` | The datastore behind a proxy or an endpoint is not known: an `aws_db_proxy_target`, `aws_db_proxy_endpoint`, `aws_redshift_endpoint_access`, or `aws_redshiftserverless_endpoint_access` names one that is not in the scan, or a proxy has no target. |
| `terraform.datastore_grant_unresolved` | A `Resource` or `NotResource` of an IAM statement with actions of S3, DynamoDB, or another service whose datastores IAM alone reaches, or that connect to a database of RDS, cannot be matched against the datastores of the scan: it is not written out, refers to one that is not declared, is a wildcard that is not an ARN, or is a wildcard beside a datastore of that service whose name is not written out. Also recorded when the wildcards of a directory or a plan cost more to match than the scan allows, 20 million characters. |
| `terraform.datastore_public_access_unresolved` | The public access argument of a datastore is not a literal boolean, the `connection_type` of a serverless cache or the `public_access` type of an MSK cluster is not a literal that is known, the `publicly_accessible` of a shard group is not set, the `vpc_options` block of a domain is generated, or the access policy of a domain outside a VPC cannot be decided: it is not written out, has no `Statement`, has a principal that is not written out, has a `Condition` that is not evaluated, or has a statement that cannot be read. Also the `advanced_security_options` of such a domain cannot be read and its access policy lets everyone in. Or the network policies do not say whether an OpenSearch Serverless collection is public: none names it, or one is not written out, may name it, or has an `AllowFromPublic` that is not a literal boolean. Or a bucket policy lets everyone in under a condition that is not evaluated, a bucket ACL is not written out, or it is not known whether a public access block applies. |
| `terraform.datastore_security_group_default` | A datastore names no security group, so it is in the default security group of its VPC, whose rules are outside the scan. |
| `terraform.datastore_security_group_unresolved` | A security group of a datastore is not declared in the scanned source, is not in the plan, or is in a block of an MSK cluster or a VPC endpoint that is generated. |
| `terraform.domain_policy_unresolved` | The domain of an `aws_opensearch_domain_policy` or `aws_elasticsearch_domain_policy` is not declared in its directory, or with a plan is not in the plan. |
| `terraform.file_format_unsupported` | A `.tf.json` or `.tofu.json` file is JSON and not a configuration in the JSON syntax, or gives one property twice. It is not read. |
| `terraform.file_shadowed` | A `.tf` or `.tf.json` file stands beside the `.tofu` or `.tofu.json` file of the same name, which OpenTofu loads in its place. It is not read. |
| `terraform.iam_attachment_unresolved` | The role or the policy of an IAM attachment does not resolve. |
| `terraform.iam_inline_role_unresolved` | The role of an inline policy does not resolve. |
| `terraform.iam_policy_unresolved` | An IAM policy document cannot be evaluated from the source or from the plan. |
| `terraform.load_balancer_scheme_unresolved` | The `internal` argument of a load balancer is not a literal boolean. |
| `terraform.module_unresolved` | A module call is present. What a child module declares is outside a source scan. |
| `terraform.node_id_collision` | Two Terraform declarations produce one node ID and are merged. |
| `terraform.plan_incomplete` | Terraform reports that the plan is incomplete or holds deferred changes. |
| `terraform.plan_peer_unmodeled` | A planned security group rule has a self reference or a prefix list as its peer. |
| `terraform.plan_removal_unconfirmed` | The plan destroys the resource of an inline policy or of a security group rule, and it is not known whether a `dynamic` block of the role or the group writes the same now. |
| `terraform.plan_resource_unmodeled` | A planned resource is of a type that is not evaluated. |
| `terraform.plan_value_unavailable` | A planned field that the scan needs is absent or sensitive, or is unknown until apply and does not lead to one resource of the plan. A list that is unknown and leads to one resource is reported too while it may hold more, and so is a policy document that the directory of `--terraform-configuration` shows in part. |
| `terraform.plan_value_unmodeled` | A planned field has a value of a type that the scan does not read. |
| `terraform.plan_values_unavailable` | A planned resource has no values, and the plan does not list them as unknown until apply. |
| `terraform.resource_policy_unresolved` | The policy of a bucket, a table, or another datastore that IAM alone reaches, or a principal in it, is not written out, or the datastore of a policy, an ACL, or a public access block is not known. |
| `terraform.resource_type_unmodeled` | A resource of a type that can grant access or expose an endpoint is not evaluated, or a resource of another type that is not evaluated writes an access policy. |
| `terraform.security_group_cidr_unmodeled` | A CIDR block of a security group rule is not known from the scanned input, or only from the default of a variable. |
| `terraform.security_group_direction_unresolved` | The direction of a security group rule does not resolve. |
| `terraform.security_group_dynamic_rule` | A security group has rules that a `dynamic` block or an expression gives, which a source scan cannot expand. |
| `terraform.security_group_peer_unmodeled` | A security group rule has neither a modeled CIDR block nor a security group as its peer, or has a prefix list or itself as a peer beside one. |
| `terraform.security_group_peer_unresolved` | The peer security group of a rule is absent or does not resolve. |
| `terraform.security_group_ports_unresolved` | The ports or the protocol of a security group rule are not known from the source. |
| `terraform.security_group_target_unresolved` | The security group that a rule belongs to is absent or does not resolve. |
| `terraform.service_account_ambiguous` | Several environments of the scan have the service account that an `aws_eks_pod_identity_association` or a binding of a Google project names. |
| `terraform.service_account_unresolved` | The namespace or the service account of an `aws_eks_pod_identity_association` is not a literal, or is not a name that a cluster accepts. |
| `terraform.workload_role_unresolved` | The IAM role or instance profile of a workload, or a role of an `aws_eks_pod_identity_association` or an `aws_eks_addon`, does not resolve. |
| `terraform.workload_security_group_unresolved` | A security group of an EC2 instance, a load balancer, or a Lambda function is not declared in the scanned input. |

[Scan coverage](../README.md#scan-coverage) and the sections after it describe
when each part of the input is evaluated.

## diff.json

The diff of two scans of that Service, the first with type `ClusterIP` and the
second with type `LoadBalancer`:

```json
{
  "added_edges": [
    {
      "evidence": [
        {
          "file": "svc.yaml",
          "line_range": null,
          "resource_name": "web"
        }
      ],
      "exposure": {
        "basis": "Service type LoadBalancer without an internal scheme",
        "state": "public"
      },
      "from_boundary": null,
      "from_node": "endpoint:public",
      "reason": "Service type LoadBalancer exposes ports 443/TCP",
      "risk_score": 6,
      "severity": "high",
      "signals": [
        "edge_type=calls",
        "exposure=public",
        "public_source"
      ],
      "to_boundary": null,
      "to_node": "workload:shop:web",
      "type": "calls"
    }
  ],
  "added_nodes": [
    {
      "id": "endpoint:public",
      "metadata": {},
      "name": "public",
      "risk_score": 6,
      "severity": "high",
      "signals": [
        "node_type=endpoint",
        "new_endpoint",
        "public_endpoint"
      ],
      "type": "endpoint"
    }
  ],
  "coverage": {
    "base": {
      "gaps": [],
      "inputs": [
        "svc.yaml"
      ],
      "origins": [
        "kubernetes-source"
      ],
      "status": "complete"
    },
    "head": {
      "gaps": [],
      "inputs": [
        "svc.yaml"
      ],
      "origins": [
        "kubernetes-source"
      ],
      "status": "complete"
    }
  },
  "generator": {
    "name": "boundarydiff",
    "version": "0.31.0"
  },
  "removed_edges": [],
  "removed_nodes": [],
  "risk": {
    "findings": [
      {
        "change": "added",
        "edge_type": "calls",
        "exposure": {
          "basis": "Service type LoadBalancer without an internal scheme",
          "state": "public"
        },
        "from_node": "endpoint:public",
        "id": "endpoint:public->workload:shop:web:calls",
        "kind": "edge",
        "reason": "Service type LoadBalancer exposes ports 443/TCP",
        "score": 6,
        "severity": "high",
        "signals": [
          "edge_type=calls",
          "exposure=public",
          "public_source"
        ],
        "to_node": "workload:shop:web"
      },
      {
        "change": "added",
        "id": "endpoint:public",
        "kind": "node",
        "node_type": "endpoint",
        "reason": "new node introduced",
        "score": 6,
        "severity": "high",
        "signals": [
          "node_type=endpoint",
          "new_endpoint",
          "public_endpoint"
        ]
      }
    ],
    "summary": {
      "added_findings": 2,
      "counts": {
        "critical": 0,
        "high": 2,
        "low": 0,
        "medium": 0
      },
      "max_severity": "high",
      "total_score": 12
    }
  },
  "snapshot_generators": {
    "base": {
      "name": "boundarydiff",
      "version": "0.31.0"
    },
    "head": {
      "name": "boundarydiff",
      "version": "0.31.0"
    }
  }
}
```

### Top level

| Field | Type | Present | Meaning |
| --- | --- | --- | --- |
| `added_nodes` | array of nodes | always | Nodes of the head that the base lacks, and the head state of each node that differs. |
| `removed_nodes` | array of nodes | always | Nodes of the base that the head lacks, and the base state of each node that differs. |
| `added_edges` | array of relationships | always | Relationships of the head that the base lacks. |
| `removed_edges` | array of relationships | always | Relationships of the base that the head lacks. |
| `risk` | object | always | The findings and their totals. See [Risk](#risk). |
| `snapshot_generators` | object | always | `base` and `head`: the `generator` of each scan, or null for a scan that records none. |
| `coverage` | object | when either scan has coverage | `base` and `head`: the [coverage](#coverage) of each scan, or null for a scan that has none. |
| `generator` | object | when BoundaryDiff is installed | The build that wrote the diff. |
| `moved` | array of [moves](#moves) | when the diff follows any | The resources that are compared under their new address. The entries of `removed_nodes` and `removed_edges` have the new IDs and addresses too. |

The nodes and relationships have the fields they have in `boundaries.json`.
A modified node or relationship has no entry of its own: it is in the removed
list with its base state and in the added list with its head state. A node is
modified when its ID is on both sides and its type, name, or metadata
differs.

An entry of `added_nodes` or `added_edges` that has a finding carries three
more fields, copied from the finding so that a policy can read one record:

| Field | Type | Meaning |
| --- | --- | --- |
| `risk_score` | integer | The `score` of the finding. |
| `severity` | string | The `severity` of the finding. |
| `signals` | array of strings | The `signals` of the finding. |

Removed entries carry none of the three.

### Risk

`risk` has two fields. `findings` holds one finding for each entry of
`added_nodes` and `added_edges`, and one for inputs that left the scan while
files appeared under an excluded path, highest score first. `summary` holds
the totals:

| Field | Type | Meaning |
| --- | --- | --- |
| `total_score` | integer | Sum of the scores of all findings. |
| `max_severity` | string | The highest severity among the findings, `low` when there are none. |
| `counts` | object | The number of findings of each severity: `critical`, `high`, `medium`, `low`. |
| `added_findings` | integer | The number of findings. |

A finding:

| Field | Type | Present | Meaning |
| --- | --- | --- | --- |
| `kind` | string | always | `node`, `edge`, `inputs`, or `coverage`. |
| `change` | string | always | `added`, or `modified` for a node or relationship that is on both sides and differs. `removed` for a network policy without a workload that the head does not have. `excluded` on an inputs finding, and `modified` on a coverage finding. |
| `id` | string | always | The node ID, `<from_node>-><to_node>:<type>` for a relationship, `scan:excluded_inputs` for an inputs finding, or `scan:changed_gaps` for a coverage finding. |
| `score` | integer | always | At most 10. |
| `severity` | string | always | `low` below 3, `medium` from 3, `high` from 6, `critical` from 9. |
| `signals` | array of strings | always | What the score is made of. See [Risk signals](#risk-signals). |
| `reason` | string or null | always | For a relationship its `reason`. For a node a text that says what changed. For an inputs finding a text that names up to five files of each of its lists, and for a coverage finding one that names up to five gaps. |
| `node_type` | string | on a node finding | The `type` of the node. |
| `from_node` | string | on a relationship finding | ID of the source node. |
| `to_node` | string | on a relationship finding | ID of the target node. |
| `edge_type` | string | on a relationship finding | The `type` of the relationship. |
| `exposure` | object | on a relationship finding with exposure | The `exposure` of the relationship. |
| `to_boundary` | string | on a finding of an RBAC binding | The `to_boundary` of the relationship. |
| `removed_inputs` | array of strings | on an inputs finding | The `inputs` of the base coverage that the head coverage lacks, sorted. |
| `excluded_inputs` | array of strings | on an inputs finding | The `excluded_inputs` of the head coverage that the base coverage lacks, sorted. |
| `gaps` | array of objects | on a coverage finding | The `code`, `file`, and `resource` of each gap behind which something changed, sorted. |

There is at most one inputs finding in a diff, and only when both of its
lists hold a file and both scans record `excluded_inputs`. See
[Files that appear under an excluded path](../README.md#files-that-appear-under-an-excluded-path).
There is at most one coverage finding too. See
[Changes behind a gap](../README.md#changes-behind-a-gap).

## Risk signals

A signal is a name, or a name and a value joined by `=`. A score is the
[base score](#base-scores) of the node or relationship plus the points of its
signals, and at most 10. An inputs or a coverage finding has no base score. The table gives
the points each signal stands for.
Where a signal carries a value, the first column is the name in front of the
`=`. The test suite computes the score of real findings from these tables and
compares it with the score that was written.

| Signal | On | Points | Meaning |
| --- | --- | --- | --- |
| `edge_type` | relationship | base | Carries the relationship type, which decides the base score. |
| `exposure` | relationship | 0 | Carries the exposure state, when the relationship has exposure. |
| `admits` | relationship | 0 | Carries `admits` of the relationship, when it has the field, as `admits=<state>`. |
| `public_source` | relationship | 4 | The exposure state is `public`, or without exposure the source is `endpoint:public` or a CIDR block of the whole internet. Not given where `admits` is `addresses` or `principals`. |
| `identity_assumption` | relationship | 2 | The type is `assumes_identity`. |
| `privileged_identity` | both | 3 | The identity that is assumed holds a privilege flag. For a modified IAM role, the role itself holds one while its trust policy or permissions boundary may let more through. For an IAM policy with a `Deny` that is gone, a role that had the policy holds one, and for one with `permissions_boundary_widened`, a role that it limits. |
| `permissions_boundary_widened` | node | at least 7 in all | An IAM policy that is the permissions boundary of a role with a privilege flag is not shown to allow nothing more than it did. |
| `identity_privilege` | both | 0 | Carries one privilege flag of that identity. |
| `denial_removed` | both | 0 | An IAM policy that is deleted, detached from a role that stays, or changed, no longer denies a role what it denied, and no other policy of the role does. Also given for a policy that is deleted or detached and could not be read. |
| `sensitive_destination` | relationship | 3 | The target is a datastore, the security group of one, or an IAM policy that allows reading or writing one, or its name holds a marker of one. The name of a role or policy that was read, and that allows nothing on a service that holds data, does not count. |
| `privilege` | both | 3 | Carries one privilege flag of the role, policy, or identity. The points are added once, however many flags there are. |
| `policy_not_in_scan` | both | 0 | The IAM policy is known by its name alone, so what it allows is not known. |
| `starts_workloads` | node | 0 | A Role or ClusterRole can create or change pods, or what makes them, and through them act as the service accounts of the namespace. |
| `datastore_access_widened` | node | 3 | An IAM policy that was related to a datastore before may allow more on its service than it did. |
| `aggregated_privilege` | both | 0 | A privilege flag of a ClusterRole comes from a role aggregated into it. |
| `broad_subject` | both | 3 | A grant to every authenticated user, every ServiceAccount, or every unauthenticated caller, or a modified role that is granted to one of them, itself or through a role that aggregates it. |
| `cluster_scope` | relationship | 1 | A grant made by a ClusterRoleBinding. |
| `network_exposure_rule` | relationship | 1 | The relationship has `network_rule`. |
| `node_type` | node | base | Carries the node type, which decides the base score. |
| `new_endpoint` | node | 0 | An added endpoint. |
| `new_identity` | node | 0 | An added identity. |
| `new_boundary` | node | 0 | An added boundary. |
| `modified_endpoint` | node | 0 | An endpoint that differs from the base. |
| `modified_identity` | node | 0 | An identity that differs from the base. |
| `modified_boundary` | node | 0 | A boundary that differs from the base. |
| `public_endpoint` | node | 3 | An endpoint that a relationship of the head reaches with public exposure, or `endpoint:public` when none has exposure. For a Gateway or a ListenerSet, a public one that is widened. |
| `privilege_added` | node | 0 | Carries one privilege flag that the head has and the base lacks. |
| `network_isolation_removed` | node | 6 for `ingress`, 3 for `egress` | Carries the direction in which a workload was isolated and no longer is. |
| `network_isolation_not_replaced` | node | 6 for `ingress`, 3 for `egress` | Carries the direction in which an added workload is open, when the change removes a workload of the same namespace that was isolated in it. |
| `cluster_network_deny_reduced` | node | 3 for `ingress`, 1 for `egress` | Carries the direction in which a cluster-wide `Deny` covered every pod and no longer does. |
| `cluster_network_deny_removed` | node | 3 for `ingress`, 1 for `egress` | Carries the direction in which a cluster-wide `Deny` applied and none is established any more. |
| `cluster_network_deny_narrowed` | node | 3 for `ingress`, 1 for `egress` | Carries the direction in which a cluster-wide `Deny` covers some pods on both sides, and `cluster_network_rules` does not show that all of those it covered are still denied. |
| `network_peers_widened` | node | 3 for `ingress`, 1 for `egress` | Carries the direction in which `network_peers` does not show that the head admits only pods that the base admitted. |
| `network_policy_removed` | node | see below | Carries the direction that a removed network policy without a workload restricted. |
| `network_policy_replaced` | node | sets 1 | The head shows such a policy in another node. |
| `subject_narrowed` | node | see below | A network policy without a workload is not shown to select all the pods that it selected. |
| `subject_widened` | node | 3 for `ingress` and 1 for `egress`, where it admits peers | Such a policy may select more pods. |
| `policy_order_changed` | node | 3 for `ingress` and 1 for `egress`, where it admits peers or denied some | The tier or the priority of such a policy differs. |
| `changed` | node | 0 | Carries one part of a modified node that differs: `type`, `name`, or a metadata key. |
| `grants_added` | node | 0 | Carries the number of grants that a modified role or policy gains. |
| `grants_removed` | node | 0 | Carries the number of grants that a modified role or policy loses. |
| `gateway_exposure_widened` | node | 0 | A Gateway or ListenerSet that is more exposed than in the base. |
| `gateway_namespaces_widened` | node | 0 | A Gateway or ListenerSet that takes routes or ListenerSets from namespaces that it did not take them from in the base, its own left out. |
| `restrictions_added` | relationship | 0 | Carries the number of `restrictions` that a modified relationship gains. |
| `restrictions_removed` | relationship | 0 | Carries the number of `restrictions` that a modified relationship loses. |
| `access_not_widened` | node, relationship | sets 1 | A modified role or policy whose change adds no grant, or a `reads` or `writes` relationship from such a policy to a datastore that the change does not declare, or a relationship with pods outside the scan that the network policies of the workload admitted before, or a relationship from a Service to pods or an address that a Service reached before with the same or a wider exposure, or a relationship that only gains `restrictions` or is no longer public, or one whose `traffic` is within that of relationships that the change removes, or a modified Gateway or ListenerSet that is not widened. The score is 1 in place of the sum so far, and a relationship carries no other signal but its type and the number of its restrictions that changed. |
| `host_access_added` | node | 6 when one of them gives the whole node, else 3 | Carries one entry of `host_access` that the base does not have. The points are added once, however many there are. |
| `unevaluated_policy_removed` | node | 6 | A policy that the scan does not evaluate is gone. |
| `unevaluated_policy_replaced` | node | 1 | A policy that is gone has the content of a new or modified one of the same kind and namespace. |
| `unevaluated_policy_changed` | node | 4 | The content of a policy that the scan does not evaluate differs. |
| `pod_security_lowered` | node | 3 to `baseline`, else 6 | A namespace enforces a lower Pod Security level than in the base. |
| `resource_policy` | node | 2 | A bucket or table whose own policy is new, changed, or removed. |
| `datastore_retyped` | node | 3 | A node that was a datastore in the base and is not one in the head. |
| `inputs_removed` | inputs | 5 | Carries the number of input files of the base that the head does not read. It is on a finding only when a file is also new under an excluded path. |
| `changed_gaps` | coverage | 4 | Carries the number of coverage gaps behind which something changed. |
| `excluded_inputs_added` | inputs | 0 | Carries the number of files under an excluded path of the head that the base does not list. |

`network_policy_removed` and `subject_narrowed` score what the pods lose: 6
points for ingress and 3 for egress in which the policy isolated them, and 3
and 1 for a `Deny` that covered some pods, twice that for one of every pod. A
modified node of such a policy has a base score of 1.

### Base scores

| Type | Base score |
| --- | --- |
| `calls` | 2 |
| `reads` | 3 |
| `writes` | 3 |
| `assumes_identity` | 4 |
| `crosses_boundary` | 4 |
| `endpoint` | 3 |
| `identity` | 4 |
| `boundary` | 3 |
| `workload` | 1 |
| `datastore` | 1 |

### Severities

A severity is read from a score:

| Severity | From score |
| --- | --- |
| `low` | 0 |
| `medium` | 3 |
| `high` | 6 |
| `critical` | 9 |

[Risk scoring](../README.md#risk-scoring) gives the reasoning behind each
signal and the conditions in full.

## Reading the formats from a policy

A Rego policy receives the diff as `input`, in the format of this page.
`boundarydiff policy` does not hand over the file as it is: it reads
`diff.json`, checks its risk report against the one it computes, and hands
the policy the diff as this version writes it. With `--base-snapshot` and
`--head-snapshot` the diff and its risk come from the two scans.

Match on the structured fields: a node `type`, an `exposure.state`, a signal,
a gap code. They say what the scan established. A name says what someone
called a resource. [examples/policies/no_public_db.rego](../examples/policies/no_public_db.rego)
shows both: one rule that matches on names, and one that matches on
`added_nodes` types and `exposure.state`.
[examples/policies/no_new_datastore_grant.rego](../examples/policies/no_new_datastore_grant.rego)
matches on the findings in `risk.findings` and their signals.

```rego
deny contains msg if {
    node := input.added_nodes[_]
    node.type == "datastore"
    edge := input.added_edges[_]
    edge.to_node == node.id
    edge.exposure.state != "private"
    msg := sprintf("Datastore '%s' is reachable from '%s' (%s)", [node.id, edge.from_node, edge.exposure.state])
}
```

A relationship with public exposure can carry `admits`. To pass a domain
whose access policy admits IAM principals alone, add
`not edge.admits == "principals"` to the rule: a relationship without the
field does not satisfy the comparison, so it stays denied.

A relationship without `exposure` does not match, because the comparison
has nothing to read. `added_nodes` holds the nodes that are new or differ,
so this rule reads the type of a datastore that the change adds or modifies.
A relationship to a datastore that the change leaves as it is has no entry
there. To cover it,
match the relationship alone, on `exposure.state` and on the
`sensitive_destination` signal, or use the `no_new_public_ingress` rule of a
YAML policy.
