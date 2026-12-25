package boundarydiff

import rego.v1

# Deny a new relationship from a public endpoint to a datastore.
#
# diff.json relationships carry node IDs only, so this example matches on
# naming conventions: "public" in the source ID and "db" in the target ID.
# Adapt both checks to the identifiers used in your own graph.
deny contains msg if {
    edge := input.added_edges[_]
    contains(edge.from_node, "public")
    contains(edge.to_node, "db")
    msg := sprintf("Violation: Public endpoint '%s' connects to database '%s'", [edge.from_node, edge.to_node])
}
