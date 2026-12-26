package boundarydiff

import rego.v1

# Deny a new relationship from a public endpoint to a datastore.
#
# This rule matches on naming conventions: "public" in the source ID and "db"
# in the target ID. Adapt both checks to the identifiers used in your own
# graph. A name is what someone called a resource, so prefer the recorded
# fields that the rule below reads.
deny contains msg if {
    edge := input.added_edges[_]
    contains(edge.from_node, "public")
    contains(edge.to_node, "db")
    msg := sprintf("Violation: Public endpoint '%s' connects to database '%s'", [edge.from_node, edge.to_node])
}

# Deny a new or changed datastore that a new relationship reaches from a
# source the scan did not establish as private.
#
# This rule matches on what the scan recorded: the type of the node, and the
# exposure of the relationship, whose state is public, private, or unknown.
# A relationship without exposure does not match. added_nodes holds the nodes
# that are new or differ, so a datastore that the change leaves as it is has
# no entry there. docs/formats.md describes every field of the input.
deny contains msg if {
    node := input.added_nodes[_]
    node.type == "datastore"
    edge := input.added_edges[_]
    edge.to_node == node.id
    edge.exposure.state != "private"
    msg := sprintf("Datastore '%s' is reachable from '%s' (%s)", [node.id, edge.from_node, edge.exposure.state])
}
