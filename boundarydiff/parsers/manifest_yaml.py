"""Read manifest YAML the way Kubernetes reads it.

PyYAML follows YAML 1.1, where an unquoted ``2001-01-01`` is a date and
``12:30`` is the number 750 in base 60. Kubernetes converts a manifest to JSON
first and reads both as text. A resource name, a label value, or a resource
name in a Role rule that is read as another type no longer is what the cluster
sees, so those readings are turned off here.
"""

import re

import yaml

# Read as text by Kubernetes. PyYAML has no constructor for a value, so an
# unquoted ``=`` would otherwise end the scan of its file.
TEXT_TAGS = frozenset({"tag:yaml.org,2002:timestamp", "tag:yaml.org,2002:value"})
NUMBER_TAGS = frozenset({"tag:yaml.org,2002:int", "tag:yaml.org,2002:float"})
# A colon appears in a number only where it separates base 60 digits.
NOT_BASE_60 = "(?![^:]*:)"


class ManifestLoader(yaml.SafeLoader):
    """SafeLoader without the readings that Kubernetes does not share.

    An explicit tag such as ``!!timestamp`` is still honored. Only what an
    unquoted value is taken for changes.
    """

    yaml_implicit_resolvers = {
        first: [
            (
                tag,
                (
                    re.compile(NOT_BASE_60 + pattern.pattern, pattern.flags)
                    if tag in NUMBER_TAGS
                    else pattern
                ),
            )
            for tag, pattern in resolvers
            if tag not in TEXT_TAGS
        ]
        for first, resolvers in yaml.SafeLoader.yaml_implicit_resolvers.items()
    }
