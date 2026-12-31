"""Terraform and OpenTofu configuration in the JSON syntax.

A .tf.json or .tofu.json file holds the blocks of a .tf file as JSON objects:
a block type is a property, and each label of a block is one more level of
object. Any level can be an array of such objects in place of one. A string
is a template, so a reference is written "${aws_iam_role.app.arn}", which is
also how the reader of .tf files hands on an expression.

Here such a file becomes what that reader returns for a .tf file. Only the
labelled blocks that the scan evaluates are rearranged. What a block holds is
left as written, since nothing in the syntax tells a nested block from an
argument that is an object. That includes a "//" property, which the syntax
ignores in a block body: the scan reads the arguments it knows and no others.
Between the labels of a block the syntax does not ignore it, and there it is
a label here too.
"""

import json
from typing import Any

# Number of labels of each block type that the scan reads.
LABELS = {
    "resource": 2,
    "data": 2,
    "module": 1,
    "variable": 1,
    "locals": 0,
    "moved": 0,
}


class NotConfiguration(ValueError):
    """Valid JSON that is not a configuration in the JSON syntax."""


def _object(pairs: list[tuple[str, Any]]) -> dict:
    result = dict(pairs)
    if len(result) != len(pairs):
        # Terraform reads every property of a name given twice, and a JSON
        # object keeps the last. Reading on would hide the others.
        raise NotConfiguration("a property is given twice")
    return result


def _constant(name: str) -> Any:
    raise ValueError(f"{name} is not JSON")


def _blocks(value: Any, labels: int) -> list[Any]:
    """The blocks below one level: each as its labels around its body.

    A level is an object, whose properties are the next labels, or an array
    of such objects. Below the last label a block is its body, and an array
    there is that many blocks of one name.
    """
    levels = value if isinstance(value, list) else [value]
    if not all(isinstance(level, dict) for level in levels):
        raise NotConfiguration("a block is not an object")
    if labels == 0:
        return levels
    return [
        {label: block}
        for level in levels
        for label, below in level.items()
        for block in _blocks(below, labels - 1)
    ]


def load_configuration(text: str) -> dict:
    """A file in the JSON syntax as the reader of .tf files would return it.

    Raises NotConfiguration for JSON that is no configuration, and the error
    of the JSON reader for text that is not JSON or is nested too deeply.
    """
    document = json.loads(text, object_pairs_hook=_object, parse_constant=_constant)
    if not isinstance(document, dict):
        raise NotConfiguration("the file is not an object")
    return {
        kind: _blocks(document[kind], labels)
        for kind, labels in LABELS.items()
        if kind in document
    }
