"""What an unknown value of a Terraform plan refers to.

A value that is not known before apply has no place in the planned values.
The configuration section of the plan still lists what its expression refers
to, and nothing of the text around the references: aws_iam_role.app.arn and
replace(aws_iam_role.app.arn, "a", "b") read the same. So a value is taken to
be a resource only where its expression refers to that one resource, by an
attribute that identifies it, and to nothing else.
"""

import re
from collections.abc import Callable
from dataclasses import dataclass

from boundarydiff.parsers.iam_datastores import REPEATED

NAME = r"[A-Za-z_][A-Za-z0-9_-]*"
KEY = r'(?:\[(?:[0-9]+|"(?:[^"\\]|\\.)*")\])?'
VARIABLE = re.compile(rf"var\.({NAME})")
OUTPUT = re.compile(rf"(module\.{NAME}{KEY})\.({NAME})", re.S)
ATTRIBUTE = re.compile(rf"({NAME}\.{NAME}{KEY})\.({NAME})", re.S)
EACH_KEY = "each.key"


@dataclass(frozen=True)
class Planned:
    """A resource of the plan, in place of a value that is not known yet."""

    address: str


@dataclass(frozen=True)
class Target:
    """What an argument names: one of these types, by one of the attributes."""

    resource_types: tuple[str, ...]
    attributes: frozenset[str]


IDENTIFYING = frozenset({"arn", "id", "name"})
ROLE = Target(("aws_iam_role",), IDENTIFYING)
POLICY = Target(("aws_iam_policy",), IDENTIFYING)
PROFILE = Target(("aws_iam_instance_profile",), IDENTIFYING)
# The name of a group is not its ID.
GROUP = Target(("aws_security_group",), frozenset({"id"}))


# The address of a module below its parent: the name of its call, and the
# key of the instance where the call has several.
MODULE_CALL = re.compile(rf"module\.({NAME})((?:\[.*\])?)", re.S)


def _item(value: object, *path: str) -> object:
    for name in path:
        value = value.get(name) if isinstance(value, dict) else None
    return value


@dataclass(frozen=True)
class Module:
    """One instance of a module in a plan."""

    address: str
    # What the configuration section holds for it, or None if it is not found.
    written: dict | None
    # The names of the module calls that lead to it, or None if one of them
    # is not found.
    calls: tuple[str, ...] | None = ()
    # Its key as an address writes it, such as ["a"], or "".
    key: str = ""
    parent: "Module | None" = None

    def inside(self, address: str) -> str:
        return f"{self.address}.{address}" if self.address else address

    def child(self, address: object) -> "Module":
        """The module that this one calls, from the address of the instance."""
        prefix = self.inside("")
        call = None
        if isinstance(address, str) and address.startswith(prefix):
            call = MODULE_CALL.fullmatch(address.removeprefix(prefix))
        written = None
        calls = None
        if call:
            written = _item(self.written, "module_calls", call[1], "module")
            calls = None if self.calls is None else (*self.calls, call[1])
        return Module(
            address if isinstance(address, str) else "",
            written if isinstance(written, dict) else None,
            calls,
            call[2] if call else "",
            self,
        )

    def passed(self, variable: str) -> object:
        """The expression that the call of this module gives a variable."""
        if self.parent is None or not self.calls:
            return None
        return _item(
            self.parent.written,
            "module_calls",
            self.calls[-1],
            "expressions",
            variable,
        )


def _single(expression: object) -> tuple[str, bool] | None:
    """The one reference of an expression, and whether each.key goes with it.

    Terraform lists a reference with each shorter one that it starts with:
    aws_iam_role.app[0].arn, aws_iam_role.app[0] and aws_iam_role.app.
    """
    listed = _item(expression, "references")
    if not isinstance(listed, list) or not all(
        isinstance(item, str) for item in listed
    ):
        return None
    found = set(listed)
    keyed = EACH_KEY in found
    found.discard(EACH_KEY)
    if not found:
        return None
    longest = max(found, key=len)
    if not all(
        item == longest or longest.startswith((f"{item}.", f"{item}["))
        for item in found
    ):
        return None
    return longest, keyed


class PlanReferences:
    """Follows the references of a plan from an argument to a resource."""

    def __init__(
        self,
        unknown: Callable[[str, str], bool],
        plain: Callable[..., bool] | None = None,
    ) -> None:
        # Whether an attribute of a planned resource is unknown until apply.
        self.unknown = unknown
        # Whether the files show that an expression is its reference and
        # nothing around it. None where they are not known.
        self.plain = plain
        # Address of each planned resource -> its type, its module and its
        # key as the address writes it, such as ["a"], or "".
        self.planned: dict[str, tuple[object, Module, str]] = {}

        # Address and attribute -> the expression of an argument it repeats.
        self.repeated: dict[tuple[str, str], object] = {}

    def add(
        self,
        address: str,
        resource_type: object,
        name: object,
        module: Module,
        written: Callable[[], object] = lambda: None,
    ) -> None:
        """written gives the expressions of the arguments of the resource."""
        block = module.inside(f"{resource_type}.{name}")
        self.planned[address] = (resource_type, module, address.removeprefix(block))
        argument = REPEATED.get(str(resource_type))
        if argument:
            self.repeated[address, argument] = _item(written(), argument)

    def _place(self, address: str, *path: str) -> tuple[Module, tuple[str, ...]]:
        """Where the files write an argument of a planned resource."""
        _, module, key = self.planned[address]
        block = address.removesuffix(key).removeprefix(module.inside(""))
        return module, ("resource", *block.split(".", 1), *path)

    def follow(
        self,
        address: str,
        expression: object,
        target: Target,
        path: tuple[str, ...] = (),
    ) -> Planned | None:
        """The resource that an unknown argument of a resource stands for.

        path is the argument, below the block that holds it if there is one,
        or empty for a list, which the caller looks at in the files itself.
        None where the plan does not single one out, or where the files show
        more than the reference on the way there.
        """
        # The key is what each.key stands for.
        _, module, key = self.planned[address]
        holder, place = self._place(address, *path) if path else (module, ())
        # A variable leads to the call of the module and an output into one,
        # and a plan that was tampered with can lead in a circle.
        seen = set()
        while (single := _single(expression)) is not None:
            if self.plain and place and not self.plain(holder.calls, *place):
                return None
            text, keyed = single
            if (module.address, text) in seen:
                return None
            seen.add((module.address, text))
            if keyed:
                # An index that is no literal leaves the attribute out as well.
                return self._planned(module.inside(text + key), target, None)
            if match := VARIABLE.fullmatch(text):
                expression, key = module.passed(match[1]), module.key
                if module.parent is None or not module.calls:
                    return None
                place = ("module", module.calls[-1], match[1])
                module = holder = module.parent
            elif match := OUTPUT.fullmatch(text):
                # Whether the instance exists shows once a resource is found.
                module, key = module.child(module.inside(match[1])), ""
                expression = _item(module.written, "outputs", match[2], "expression")
                holder, place = module, ("output", match[2], "value")
            elif match := ATTRIBUTE.fullmatch(text):
                found = module.inside(match[1])
                if (found, match[2]) in self.repeated:
                    expression = self.repeated[found, match[2]]
                    holder, place = self._place(found, match[2])
                    # What each.key stands for there.
                    key = self.planned[found][2]
                    continue
                return self._planned(module.inside(match[1]), target, match[2])
            else:
                return None
        return None

    def _planned(
        self, address: str, target: Target, attribute: str | None
    ) -> Planned | None:
        """The resource at an address, if a reference to it can be the value.

        attribute is None where the plan does not say which one is meant. The
        value is unknown because of the reference, so the attribute is too:
        with "${aws_iam_role.app.name}-${uuid()}" only the known name is listed.
        """
        resource_type = self.planned[address][0] if address in self.planned else None
        if resource_type not in target.resource_types:
            return None
        attributes = target.attributes if attribute is None else {attribute}
        if not attributes <= target.attributes or not any(
            self.unknown(address, name) for name in attributes
        ):
            return None
        return Planned(address)
