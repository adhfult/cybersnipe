"""Decode local mapping files, including the dependency-free YAML subset."""

import json
from pathlib import Path
from typing import Any, Mapping

def _strip_yaml_comment(line: str) -> str:
    in_single = False
    in_double = False
    for idx, ch in enumerate(line):
        if ch == "'" and not in_double:
            in_single = not in_single
        elif ch == '"' and not in_single:
            in_double = not in_double
        elif ch == "#" and not in_single and not in_double:
            if idx == 0 or line[idx - 1].isspace():
                return line[:idx]
    return line


def _parse_scalar(raw: str) -> Any:
    val = raw.strip()
    if not val or val in ("null", "~", "None"):
        return None
    if val in ("true", "True"):
        return True
    if val in ("false", "False"):
        return False
    if (val.startswith('"') and val.endswith('"')) or (val.startswith("'") and val.endswith("'")):
        return val[1:-1]
    if val.startswith("[") and val.endswith("]"):
        inner = val[1:-1].strip()
        if not inner:
            return []
        return [_parse_scalar(part) for part in inner.split(",")]
    if val.startswith("{") and val.endswith("}"):
        try:
            return json.loads(val)
        except ValueError:
            return {}
    try:
        if val.startswith("0") and len(val) > 1 and val[1].isdigit():
            return val
        return int(val)
    except ValueError:
        pass
    try:
        return float(val)
    except ValueError:
        return val


def _stdlib_yaml_load(text: str) -> dict[str, Any]:
    """Minimal stdlib YAML subset parser used only when PyYAML is not installed."""
    stripped = text.strip()
    if not stripped:
        return {}
    if stripped.startswith("{"):
        parsed = json.loads(stripped)
        return parsed if isinstance(parsed, dict) else {}

    lines: list[tuple[int, str]] = []
    for raw_line in text.splitlines():
        cleaned = _strip_yaml_comment(raw_line).rstrip()
        if not cleaned.strip():
            continue
        indent = len(cleaned) - len(cleaned.lstrip(" "))
        lines.append((indent, cleaned.strip()))

    def parse_block(idx: int, min_indent: int) -> tuple[Any, int]:
        if idx >= len(lines):
            return {}, idx
        indent, content = lines[idx]
        if content.startswith("- "):
            items: list[Any] = []
            while idx < len(lines) and lines[idx][0] == indent and lines[idx][1].startswith("- "):
                item_text = lines[idx][1][2:].strip()
                idx += 1
                if ":" in item_text and not item_text.startswith(("'", '"', "http://", "https://")):
                    k, _, v = item_text.partition(":")
                    obj: dict[str, Any] = {}
                    v = v.strip()
                    if v:
                        obj[k.strip()] = _parse_scalar(v)
                    else:
                        sub, idx = parse_block(idx, indent + 2)
                        obj[k.strip()] = sub
                    while idx < len(lines) and lines[idx][0] > indent:
                        sub_ind, sub_line = lines[idx]
                        if sub_line.startswith("- "):
                            break
                        sk, _, sv = sub_line.partition(":")
                        idx += 1
                        sv = sv.strip()
                        if sv:
                            obj[sk.strip()] = _parse_scalar(sv)
                        else:
                            nested, idx = parse_block(idx, sub_ind + 1)
                            obj[sk.strip()] = nested
                    items.append(obj)
                else:
                    items.append(_parse_scalar(item_text))
            return items, idx

        mapping: dict[str, Any] = {}
        while idx < len(lines):
            cur_ind, cur_line = lines[idx]
            if cur_ind < min_indent or cur_ind != indent:
                break
            if cur_line.startswith("- "):
                break
            key, sep, val = cur_line.partition(":")
            if not sep:
                idx += 1
                continue
            key = key.strip()
            val = val.strip()
            idx += 1
            if val:
                mapping[key] = _parse_scalar(val)
            else:
                if idx < len(lines) and lines[idx][0] > cur_ind:
                    nested, idx = parse_block(idx, lines[idx][0])
                    mapping[key] = nested
                else:
                    mapping[key] = {}
        return mapping, idx

    result, _ = parse_block(0, 0)
    return result if isinstance(result, dict) else {}


def load_yaml_file(path: Path | str) -> dict[str, Any]:
    """Load a YAML or JSON mapping file, falling back to stdlib if PyYAML is absent."""
    p = Path(path)
    if p.is_symlink():
        raise ValueError(f"refusing symlink config file: {p}")
    text = p.read_text(encoding="utf-8")
    if p.suffix == ".json":
        data = json.loads(text)
    else:
        try:
            import yaml  # type: ignore[import-untyped]
        except ImportError:
            data = _stdlib_yaml_load(text)
        else:
            data = yaml.safe_load(text)
            if data is None:
                data = {}
    if not isinstance(data, Mapping):
        raise ValueError(f"config file {p} must decode to a mapping")
    return dict(data)
