"""Parsers for requirements.txt, package.json, go.mod and CycloneDX SBOM files."""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any

from .models import (
    Component,
    DependencyError,
    IncludeRef,
    Manifest,
    ReplaceDirective,
)

URL_PREFIXES = ("http://", "https://", "git+", "git://", "hg+", "svn+", "bzr+")
DIRECT_REF_RE = re.compile(
    r"^([A-Za-z0-9][A-Za-z0-9._-]*)(?:\[[^\]]*\])?\s*@\s*(\S+)(?:\s*;.*)?$"
)
EGG_RE = re.compile(r"[#&]egg=([A-Za-z0-9._-]+)")
SPEC_OPERATOR_RE = re.compile(r"^(===|==|~=|!=|>=|<=|>|<)")
HASH_OPTION_RE = re.compile(r"\s+--hash[=\s]\S+")
SEMVER_EXACT_RE = re.compile(r"^v?\d+\.\d+\.\d+(?:[-+][0-9A-Za-z.-]+)?$")
LICENSE_PLACEHOLDERS = {"", "noassertion", "none", "unknown", "n/a", "other"}


# --------------------------------------------------------------------- helpers

def _is_url_target(target: str) -> bool:
    return target.lower().startswith(URL_PREFIXES)


def _egg_name(url: str) -> str | None:
    match = EGG_RE.search(url)
    return match.group(1) if match else None


def _url_basename(url: str) -> str:
    clean = url.split("#", 1)[0].split("?", 1)[0].rstrip("/")
    segment = clean.rsplit("/", 1)[-1]
    if segment.endswith(".git"):
        segment = segment[:-4]
    return segment or "url-dependency"


def _local_name(target: str) -> str:
    clean = target.rstrip("/")
    if clean in (".", ".."):
        return clean
    return clean.rsplit("/", 1)[-1] or clean


def _normalize_name(name: str, ecosystem: str) -> str:
    lowered = name.strip().lower()
    if ecosystem == "pypi":
        return re.sub(r"[-_.]+", "-", lowered)
    return lowered


# ------------------------------------------------------------------ requirements

def _logical_lines(text: str) -> list[tuple[int, str]]:
    """Join backslash continuations and keep the first physical line number."""
    out: list[tuple[int, str]] = []
    buffer = ""
    start: int | None = None
    for number, raw in enumerate(text.splitlines(), 1):
        if start is None:
            start = number
        line = raw.rstrip()
        if line.endswith("\\"):
            buffer += line[:-1] + " "
            continue
        buffer += line
        out.append((start, buffer))
        buffer = ""
        start = None
    if buffer:
        out.append((start or 1, buffer))
    return out


def _strip_req_comment(text: str) -> str:
    if text.lstrip().startswith("#"):
        return ""
    match = re.search(r"\s#", text)
    if match:
        text = text[: match.start()]
    return text.strip()


def _parse_requirement_line(line: str, line_no: int, label: str) -> Component:
    ref = DIRECT_REF_RE.match(line)
    if ref:
        name, target = ref.group(1), ref.group(2).strip()
        if target.lower().startswith("file:"):
            return Component(
                name=name, version=None, constraint=target, ecosystem="pypi",
                scope="direct", line=line_no, raw=line,
            )
        return Component(
            name=name, version=None, constraint=target, ecosystem="pypi",
            scope="direct", line=line_no, raw=line, url=target,
        )

    if line.startswith(("./", "../", "/", "~/", "file:")) or line in (".", ".."):
        return Component(
            name=_local_name(line), version=None, constraint=line,
            ecosystem="pypi", scope="direct", line=line_no, raw=line,
        )

    if _is_url_target(line):
        name = _egg_name(line) or _url_basename(line)
        return Component(
            name=name, version=None, constraint=line, ecosystem="pypi",
            scope="direct", line=line_no, raw=line, url=line,
        )

    base = line.split(";", 1)[0].strip()
    base = HASH_OPTION_RE.sub("", base).strip()
    match = re.match(r"^([A-Za-z0-9][A-Za-z0-9._-]*)(?:\[[^\]]*\])?\s*(.*)$", base)
    if not match:
        raise DependencyError(f"{label}: line {line_no}: invalid requirement: {line}")
    name, spec = match.group(1), match.group(2).strip()
    if spec.startswith("(") and spec.endswith(")"):
        spec = spec[1:-1].strip()

    version: str | None = None
    if spec:
        if not SPEC_OPERATOR_RE.match(spec):
            raise DependencyError(
                f"{label}: line {line_no}: invalid version specifier for {name}: {spec}"
            )
        if re.fullmatch(r"(?:===|==|~=|!=|>=|<=|>|<)\s*", spec):
            raise DependencyError(
                f"{label}: line {line_no}: missing version after operator for {name}"
            )
        exact = re.match(r"^(?:===|==)\s*([^,]+)$", spec)
        if exact and "*" not in exact.group(1):
            version = exact.group(1).strip()
            if not version:
                raise DependencyError(
                    f"{label}: line {line_no}: empty pinned version for {name}"
                )
    return Component(
        name=name, version=version, constraint=spec, ecosystem="pypi",
        scope="direct", line=line_no, raw=line,
    )


def parse_requirements(text: str, label: str) -> Manifest:
    components: list[Component] = []
    includes: list[IncludeRef] = []
    for line_no, logical in _logical_lines(text):
        line = _strip_req_comment(logical)
        if not line:
            continue

        editable = None
        if line.startswith("-e ") or line.startswith("--editable "):
            editable = line.split(None, 1)[1].strip() if " " in line else ""
        elif line.startswith("--editable="):
            editable = line.split("=", 1)[1].strip()
        if editable is not None:
            target = editable.strip("\"'")
            if not target:
                raise DependencyError(f"{label}: line {line_no}: editable requirement has no target")
            if _is_url_target(target):
                name = _egg_name(target) or _url_basename(target)
                components.append(Component(
                    name=name, version=None, constraint=target, ecosystem="pypi",
                    scope="direct", line=line_no, raw=line, url=target,
                ))
            else:
                components.append(Component(
                    name=_local_name(target), version=None, constraint=target,
                    ecosystem="pypi", scope="direct", line=line_no, raw=line,
                ))
            continue

        if line.startswith((
            "-r ", "--requirement ", "--requirement=",
            "-c ", "--constraint ", "--constraint=",
        )):
            includes.append(IncludeRef(line=line_no, text=line))
            continue
        if line.startswith("-"):
            continue  # pip index and build options are out of scope for this offline audit

        components.append(_parse_requirement_line(line, line_no, label))
    return Manifest(
        file=label, format="requirements", components=tuple(components),
        includes=tuple(includes),
    )


# -------------------------------------------------------------------- package.json

def parse_package_json(data: Any, label: str) -> Manifest:
    if not isinstance(data, dict):
        raise DependencyError(f"{label}: package.json root must be a JSON object")
    components: list[Component] = []
    sections = (
        ("dependencies", "direct"),
        ("devDependencies", "dev"),
        ("optionalDependencies", "direct"),
    )
    for section, scope in sections:
        block = data.get(section)
        if block is None:
            continue
        if not isinstance(block, dict):
            raise DependencyError(f"{label}: {section} must be a JSON object")
        for raw_name, raw_value in block.items():
            if not isinstance(raw_name, str) or not raw_name.strip():
                raise DependencyError(f"{label}: {section} has an empty dependency name")
            if not isinstance(raw_value, str):
                raise DependencyError(
                    f"{label}: dependency {raw_name}: version must be a string"
                )
            name = raw_name.strip()
            value = raw_value.strip()
            url = None
            version = None
            low = value.lower()
            if value == "":
                pass  # missing version, reported by DEP-003
            elif low.startswith(("file:", "link:")):
                pass  # local path, reported by DEP-007
            elif low.startswith(("git+", "git://", "github:", "gitlab:", "bitbucket:", "http://", "https://")) or "://" in value:
                url = value
            elif SEMVER_EXACT_RE.match(value):
                version = value
            components.append(Component(
                name=name, version=version, constraint=value, ecosystem="npm",
                scope=scope, line=0, raw=f"{name}: {value}", url=url,
            ))
    return Manifest(file=label, format="npm", components=tuple(components))


# ------------------------------------------------------------------------ go.mod

def _parse_require_entry(
    code: str, line_no: int, raw_line: str, indirect: bool,
    components: list[Component], label: str,
) -> None:
    tokens = code.split()
    if len(tokens) not in (1, 2):
        raise DependencyError(f"{label}: line {line_no}: invalid require entry: {code}")
    name = tokens[0].strip('"')
    version = tokens[1].strip('"') if len(tokens) == 2 else None
    components.append(Component(
        name=name, version=version, constraint=version or "", ecosystem="go",
        scope="indirect" if indirect else "direct", line=line_no,
        raw=raw_line.strip(),
    ))


def _parse_replace_entry(
    code: str, line_no: int, replaces: list[ReplaceDirective], label: str,
) -> None:
    if "=>" not in code:
        raise DependencyError(f"{label}: line {line_no}: replace entry needs '=>': {code}")
    left, right = (part.strip() for part in code.split("=>", 1))
    left_tokens, right_tokens = left.split(), right.split()
    if len(left_tokens) not in (1, 2) or len(right_tokens) not in (1, 2):
        raise DependencyError(f"{label}: line {line_no}: invalid replace entry: {code}")
    new = right_tokens[0].strip('"')
    local = new.startswith(("./", "../", "/"))
    replaces.append(ReplaceDirective(
        old=left_tokens[0].strip('"'),
        old_version=left_tokens[1].strip('"') if len(left_tokens) == 2 else None,
        new=new,
        new_version=right_tokens[1].strip('"') if len(right_tokens) == 2 else None,
        local=local,
        line=line_no,
    ))


def parse_gomod(text: str, label: str) -> Manifest:
    components: list[Component] = []
    replaces: list[ReplaceDirective] = []
    block: str | None = None
    for line_no, raw_line in enumerate(text.splitlines(), 1):
        code = raw_line
        indirect = False
        if "//" in raw_line:
            code, comment = raw_line.split("//", 1)
            indirect = "indirect" in comment.lower()
        code = code.strip()
        if not code:
            continue

        if block is not None:
            if code == ")":
                block = None
                continue
            if block == "require":
                _parse_require_entry(code, line_no, raw_line, indirect, components, label)
            elif block == "replace":
                _parse_replace_entry(code, line_no, replaces, label)
            continue

        parts = code.split(None, 1)
        keyword = parts[0]
        rest = parts[1].strip() if len(parts) > 1 else ""
        if keyword == "require" and rest.startswith("("):
            block = "require"
        elif keyword == "replace" and rest.startswith("("):
            block = "replace"
        elif keyword in ("exclude", "retract") and rest.startswith("("):
            block = "skip"
        elif keyword == "require":
            _parse_require_entry(rest, line_no, raw_line, indirect, components, label)
        elif keyword == "replace":
            _parse_replace_entry(rest, line_no, replaces, label)
        elif keyword in ("module", "go", "toolchain", "exclude", "retract"):
            continue
        else:
            raise DependencyError(
                f"{label}: line {line_no}: unrecognized go.mod directive: {code}"
            )
    if block in ("require", "replace"):
        raise DependencyError(f"{label}: unterminated {block} block")
    return Manifest(
        file=label, format="gomod", components=tuple(components),
        replaces=tuple(replaces),
    )


# --------------------------------------------------------------------- CycloneDX

def _component_license(item: dict[str, Any]) -> tuple[str | None, str]:
    raw = item.get("licenses")
    identifiers: list[str] = []
    if isinstance(raw, list):
        for entry in raw:
            if not isinstance(entry, dict):
                continue
            expression = entry.get("expression")
            if isinstance(expression, str) and expression.strip():
                identifiers.append(expression.strip())
                continue
            lic = entry.get("license")
            if isinstance(lic, dict):
                for key in ("id", "name"):
                    value = lic.get(key)
                    if isinstance(value, str) and value.strip():
                        identifiers.append(value.strip())
                        break
    unique = list(dict.fromkeys(identifiers))
    if not unique:
        return None, "missing"
    text = ", ".join(unique)
    if all(identifier.lower() in LICENSE_PLACEHOLDERS for identifier in unique):
        return text, "unknown"
    return text, "ok"


def parse_cyclonedx(data: dict[str, Any], label: str) -> Manifest:
    raw_components = data.get("components")
    if raw_components is None:
        raw_components = []
    if not isinstance(raw_components, list):
        raise DependencyError(f"{label}: components must be a list")
    components: list[Component] = []
    for index, item in enumerate(raw_components):
        if not isinstance(item, dict):
            raise DependencyError(f"{label}: component {index} must be a JSON object")
        name = item.get("name")
        if not isinstance(name, str) or not name.strip():
            raise DependencyError(f"{label}: component {index} has no name")
        group = item.get("group")
        full_name = name.strip()
        if isinstance(group, str) and group.strip():
            full_name = f"{group.strip()}/{full_name}"
        version_raw = item.get("version")
        if version_raw is None:
            version = None
        elif isinstance(version_raw, (str, int, float)):
            version = str(version_raw).strip() or None
        else:
            raise DependencyError(
                f"{label}: component {full_name}: version must be a string"
            )
        license_text, license_status = _component_license(item)
        components.append(Component(
            name=full_name, version=version, constraint=version or "",
            ecosystem="sbom", scope="sbom", line=0,
            raw=full_name + (f"@{version}" if version else ""),
            license=license_text, license_status=license_status,
        ))
    return Manifest(file=label, format="cyclonedx", components=tuple(components))


# ------------------------------------------------------------------ auto-detect

def _looks_like_npm(data: dict[str, Any]) -> bool:
    return any(
        key in data
        for key in (
            "dependencies", "devDependencies", "optionalDependencies",
            "peerDependencies",
        )
    )


def _looks_like_cyclonedx(data: dict[str, Any]) -> bool:
    if str(data.get("bomFormat", "")).lower() == "cyclonedx":
        return True
    return "specVersion" in data and "components" in data


def parse_text(name: str, text: str) -> Manifest:
    stripped = text.strip()
    label = name
    base = name.rsplit("/", 1)[-1].lower()

    if stripped.startswith(("{", "[")):
        try:
            data = json.loads(stripped)
        except json.JSONDecodeError as exc:
            raise DependencyError(
                f"{label}: invalid JSON: {exc.msg} (line {exc.lineno}, column {exc.colno})"
            ) from exc
        if not isinstance(data, dict):
            raise DependencyError(f"{label}: JSON root must be an object")
        if _looks_like_cyclonedx(data):
            return parse_cyclonedx(data, label)
        if _looks_like_npm(data) or base == "package.json":
            return parse_package_json(data, label)
        raise DependencyError(
            f"{label}: unsupported JSON document "
            "(expected package.json or CycloneDX SBOM)"
        )

    if base == "go.mod" or re.search(r"(?m)^\s*module\s+\S+", text):
        return parse_gomod(text, label)

    if (
        stripped == ""
        or base.endswith((".txt", ".in", ".pip"))
        or base.startswith(("requirements", "reqs"))
    ):
        return parse_requirements(text, label)

    raise DependencyError(
        f"{label}: cannot detect dependency format "
        "(expected requirements.txt, package.json, go.mod or CycloneDX JSON)"
    )


def load_manifest(path: str | Path) -> Manifest:
    """Read, auto-detect and parse one dependency file."""
    file_path = Path(path)
    label = file_path.as_posix()
    if not file_path.exists():
        raise DependencyError(f"{label}: no such file or directory")
    if file_path.is_dir():
        raise DependencyError(f"{label}: is a directory, not a file")
    try:
        text = file_path.read_text(encoding="utf-8")
    except UnicodeDecodeError as exc:
        raise DependencyError(f"{label}: file is not valid UTF-8 text") from exc
    except OSError as exc:
        raise DependencyError(
            f"{label}: cannot read file: {exc.strerror or exc}"
        ) from exc
    return parse_text(label, text)
