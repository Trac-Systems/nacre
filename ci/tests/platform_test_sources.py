"""Find explicit platform cfgs on rustfmt-formatted workspace test sources."""

from collections import defaultdict
from functools import lru_cache
import re

# Read item attributes, including multiline attributes and quoted ] characters.
ATTRIBUTE = r'\#\[(?:"(?:\\.|[^"\\])*"|[^"\]])*\]'
ITEM = re.compile(
    rf"^(?P<indent> *)(?P<attrs>(?:{ATTRIBUTE}[ \t]*\n(?P=indent))*)"
    r"(?:(?:pub(?:\([^)]*\))? |async |unsafe )*"
    r"(?P<kind>mod|fn) (?P<name>\w+)(?P<body>\s*[;{])?|(?P<close>\}))",
    re.M,
)
INNER_CFG = re.compile(r'^\#\!\[cfg\((.*?)\)\]', re.M | re.S)
PREDICATE = re.compile(r'\w+(?:\s*=\s*"[^"]*")?|[(),]')
TARGET_VALUE = re.compile(r"^(?:target_\w+|unix|windows|test|debug_assertions)(?:=|$)")


def cfg_matches(expression, cfg):
    """Return None when a condition depends on more than the target."""
    parts = iter(PREDICATE.findall(expression))

    def predicate(part):
        if part not in ("all", "any", "not"):
            value = re.sub(r"\s*=\s*", "=", part)
            return value in cfg if TARGET_VALUE.match(value) else None
        if next(parts) != "(":
            raise ValueError(f"invalid cfg: {expression}")
        values = []
        for child in parts:
            if child == ")":
                break
            if child != ",":
                values.append(predicate(child))
        if part == "not":
            value, = values
            return None if value is None else not value
        decisive = part == "any"
        if decisive in values:
            return decisive
        return None if None in values else not decisive

    value = predicate(next(parts))
    if next(parts, None) is not None:
        raise ValueError(f"invalid cfg: {expression}")
    return value


@lru_cache(maxsize=None)
def source_items(source):
    text = source.read_text(encoding="utf-8")
    # Skip block comments and multiline raw strings, which may contain examples
    # formatted as Rust items. Leave the line endings for the item matcher.
    text = re.sub(
        r'/\*.*?\*/|\b(?:br|cr|r)(?P<hash>#*)".*?"(?P=hash)',
        lambda match: "\n" * match[0].count("\n"), text, flags=re.S,
    )
    gates = tuple(INNER_CFG.findall(text))
    items = tuple(match.groupdict() for match in ITEM.finditer(text))
    return gates, items


def source_tests(source):
    """Map named tests to their explicit declarations and enclosing cfgs."""
    tests = defaultdict(list)

    def visit(path, directory, prefix=(), inherited=()):
        inner, items = source_items(path)
        root_gates = inherited + inner
        modules = []
        for item in items:
            indent = len(item["indent"])
            if item["close"]:
                if modules and indent == modules[-1][0]:
                    modules.pop()
                continue
            if indent != 4 * len(modules):
                continue
            scope = prefix + tuple(module[1] for module in modules)
            attrs = item["attrs"]
            own_gates = tuple(re.findall(r"^\s*\#\[cfg\((.*?)\)\]", attrs, re.M | re.S))
            gates = (modules[-1][2] if modules else root_gates) + own_gates
            name = item["name"]
            if item["kind"] == "mod":
                if item["body"] and item["body"].endswith("{"):
                    modules.append((indent, name, gates))
                    continue
                custom = re.search(r'\#\[path\s*=\s*"([^"]+)"\]', attrs)
                base = directory.joinpath(*scope[len(prefix):])
                candidates = [base / f"{name}.rs", base / name / "mod.rs"]
                if custom:
                    parent = base if modules else path.parent
                    candidates = [parent / custom[1]]
                child = next((candidate for candidate in candidates if candidate.is_file()), None)
                if child:
                    visit(child, child.parent if custom or child.name == "mod.rs" else base / name,
                          (*scope, name), gates)
            elif re.search(r"^\s*\#\[(?:\w+::)*test(?:\([^\]]*\))?\]", attrs, re.M):
                ignored = bool(re.search(r"^\s*\#\[ignore(?:\s*=\s*\"[^\"]*\")?\]", attrs, re.M))
                tests["::".join((*scope, name))].append((gates, ignored))

    visit(source, source.parent)
    return tests


def flags_for(declarations, cfg):
    """Return flags for definitely eligible and possibly eligible declarations."""
    definite, possible = set(), set()
    for gates, ignored in declarations:
        values = {cfg_matches(gate, cfg) for gate in gates}
        if False not in values:
            possible.add(ignored)
            if None not in values:
                definite.add(ignored)
    return definite, possible


def project_rows(native, sources, native_cfg, target_cfg):
    result = {}
    for key, ignored in native.items():
        declarations = sources.get(key)
        if declarations:
            native_flags, native_possible = flags_for(declarations, native_cfg)
            if ignored in native_possible:
                target, possible = flags_for(declarations, target_cfg)
                if not possible:
                    continue
                if native_flags == native_possible == {ignored} and target == possible and len(target) == 1:
                    ignored = next(iter(target))
        result[key] = ignored
    for key in sources.keys() - native.keys():
        declarations = sources[key]
        target, _ = flags_for(declarations, target_cfg)
        _, native_possible = flags_for(declarations, native_cfg)
        if not native_possible and len(target) == 1:
            result[key] = next(iter(target))
    return result
