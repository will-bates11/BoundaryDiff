package boundarydiff

import rego.v1

# Deny an IAM policy that is newly allowed to write a datastore.
#
# A scan relates a policy to each S3 bucket and DynamoDB table that one of
# its Allow statements names: as "reads" for actions that only read, and as
# "writes" for every other action. A finding of the diff says which of those
# relationships the change adds.
#
# A finding with access_not_widened is a relationship that is new to the
# graph while the access is not: the base document already allowed it, for
# example with "s3:*" on every resource, and the head names the bucket. It
# is not a new grant, so this rule lets it pass.
#
# Change "writes" to cover "reads" as well, or match to_node against the
# datastores that need a review. docs/formats.md describes every field.
deny contains msg if {
    finding := input.risk.findings[_]
    finding.kind == "edge"
    finding.change == "added"
    finding.edge_type == "writes"
    startswith(finding.to_node, "datastore:")
    not "access_not_widened" in finding.signals
    msg := sprintf("Policy '%s' is newly allowed to write '%s'", [finding.from_node, finding.to_node])
}
