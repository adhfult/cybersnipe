"""Deterministic CVSS v3.1 base scoring with capability clipping and dubious cap.

Inspired by Full-Chain-Sentinel-System's reviewer scoring: the LLM's job is to
describe evidence-backed capabilities and base metrics, while this module owns
the arithmetic, the severity label, and the caps.  It never invents impact the
evidence did not claim: clipping only lowers scores.

No network access.  Pure deterministic math.
"""

from __future__ import annotations

from dataclasses import dataclass, replace
import math
import re
from typing import Any, Mapping

DUBIOUS_MAX_SCORE = 6.9
SEVERITIES: tuple[str, ...] = ("none", "low", "medium", "high", "critical")
_SEVERITY_RANK = {name: idx for idx, name in enumerate(SEVERITIES)}

_METRIC_KEYS: tuple[str, ...] = ("av", "ac", "pr", "ui", "s", "c", "i", "a")

_AV_WEIGHT = {"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.2}
_AC_WEIGHT = {"L": 0.77, "H": 0.44}
_UI_WEIGHT = {"N": 0.85, "R": 0.62}
_IMPACT_WEIGHT = {"H": 0.56, "L": 0.22, "N": 0.0}

_ALLOWED: dict[str, tuple[str, ...]] = {
    "av": ("N", "A", "L", "P"),
    "ac": ("L", "H"),
    "pr": ("N", "L", "H"),
    "ui": ("N", "R"),
    "s": ("U", "C"),
    "c": ("H", "L", "N"),
    "i": ("H", "L", "N"),
    "a": ("H", "L", "N"),
}

_VALUE_ALIASES: dict[str, dict[str, str]] = {
    "av": {
        "network": "N",
        "adjacent": "A",
        "adjacent_network": "A",
        "local": "L",
        "physical": "P",
    },
    "ac": {"low": "L", "high": "H"},
    "pr": {"none": "N", "low": "L", "high": "H"},
    "ui": {
        "none": "N",
        "required": "R",
        "user_interaction": "R",
        "needs_interaction": "R",
    },
    "s": {"unchanged": "U", "changed": "C"},
    "c": {"high": "H", "low": "L", "none": "N"},
    "i": {"high": "H", "low": "L", "none": "N"},
    "a": {"high": "H", "low": "L", "none": "N"},
}

_KEY_ALIASES: dict[str, str] = {
    "av": "av",
    "attackvector": "av",
    "attack_vector": "av",
    "ac": "ac",
    "attackcomplexity": "ac",
    "attack_complexity": "ac",
    "pr": "pr",
    "privilegesrequired": "pr",
    "privileges_required": "pr",
    "permissionsrequired": "pr",
    "ui": "ui",
    "userinteraction": "ui",
    "user_interaction": "ui",
    "s": "s",
    "scope": "s",
    "scopechanged": "s",
    "scope_changed": "s",
    "c": "c",
    "confidentiality": "c",
    "i": "i",
    "integrity": "i",
    "a": "a",
    "availability": "a",
}

_VECTOR_PREFIX_RE = re.compile(r"^CVSS:3\.[01]/", re.I)


@dataclass(frozen=True)
class CvssMetrics:
    av: str
    ac: str
    pr: str
    ui: str
    s: str
    c: str
    i: str
    a: str

    def to_dict(self) -> dict[str, str]:
        return {key: getattr(self, key) for key in _METRIC_KEYS}

    def vector(self) -> str:
        return cvss_vector(self)


@dataclass(frozen=True)
class ReviewCapabilities:
    """What the evidence shows the attacker can actually do."""

    read: str = "none"  # none | partial | total
    write: bool = False
    down: bool = False
    cross: bool = False

    def to_dict(self) -> dict[str, Any]:
        return {
            "read": self.read,
            "write": self.write,
            "down": self.down,
            "cross": self.cross,
        }


def _roundup(value: float) -> float:
    scaled = math.floor(value * 100000 + 0.5)
    if scaled % 10000 == 0:
        return scaled / 100000
    return (math.floor(scaled / 10000) + 1) / 10


def _pr_weight(pr: str, scope_changed: bool) -> float:
    if pr == "N":
        return 0.85
    if pr == "L":
        return 0.68 if scope_changed else 0.62
    return 0.5 if scope_changed else 0.27


def cvss_vector(metrics: CvssMetrics) -> str:
    """Return the canonical CVSS:3.1 base vector string."""
    return (
        f"CVSS:3.1/AV:{metrics.av}/AC:{metrics.ac}/PR:{metrics.pr}/UI:{metrics.ui}/"
        f"S:{metrics.s}/C:{metrics.c}/I:{metrics.i}/A:{metrics.a}"
    )


def cvss_base_score(metrics: CvssMetrics) -> float:
    """Return the CVSS v3.1 base score rounded up to one decimal place."""
    scope_changed = metrics.s == "C"
    iss = 1 - (
        (1 - _IMPACT_WEIGHT[metrics.c])
        * (1 - _IMPACT_WEIGHT[metrics.i])
        * (1 - _IMPACT_WEIGHT[metrics.a])
    )
    if scope_changed:
        impact = 7.52 * (iss - 0.029) - 3.25 * (iss - 0.02) ** 15
    else:
        impact = 6.42 * iss
    if impact <= 0:
        return 0.0
    exploitability = (
        8.22
        * _AV_WEIGHT[metrics.av]
        * _AC_WEIGHT[metrics.ac]
        * _pr_weight(metrics.pr, scope_changed)
        * _UI_WEIGHT[metrics.ui]
    )
    raw = 1.08 * (impact + exploitability) if scope_changed else impact + exploitability
    return _roundup(min(raw, 10.0))


def severity_from_score(score: float) -> str:
    """Map a 0.0-10.0 CVSS score to the five-level qualitative rating."""
    if not isinstance(score, (int, float)) or isinstance(score, bool) or not math.isfinite(score):
        raise ValueError("score must be a finite number")
    if score <= 0.0:
        return "none"
    if score < 4.0:
        return "low"
    if score < 7.0:
        return "medium"
    if score < 9.0:
        return "high"
    return "critical"


def _normalize_value(metric: str, value: Any) -> str | None:
    if not isinstance(value, str):
        return None
    trimmed = value.strip()
    if trimmed in _ALLOWED[metric]:
        return trimmed
    return _VALUE_ALIASES[metric].get(trimmed.lower())


def parse_cvss_vector(vector: Any) -> CvssMetrics | None:
    """Parse a CVSS 3.0/3.1 base vector, returning None when incomplete/invalid."""
    if not isinstance(vector, str):
        return None
    trimmed = vector.strip()
    if not _VECTOR_PREFIX_RE.match(trimmed):
        return None
    found: dict[str, str] = {}
    for part in trimmed.split("/"):
        if ":" not in part:
            continue
        raw_key, raw_value = part.split(":", 1)
        key = _KEY_ALIASES.get(raw_key.strip().lower())
        if key is None:
            continue
        value = _normalize_value(key, raw_value)
        if value is None:
            return None
        if key not in found:
            found[key] = value
    if any(key not in found for key in _METRIC_KEYS):
        return None
    return CvssMetrics(**{key: found[key] for key in _METRIC_KEYS})


def parse_cvss_metrics(raw: Any) -> CvssMetrics:
    """Read the eight base metrics from a mapping or vector string.

    Values are checked against the allowed set.  A mapping may use spec keys,
    long-form aliases, words, or a vector string under any value.
    """
    if isinstance(raw, CvssMetrics):
        return raw
    if isinstance(raw, str):
        parsed = parse_cvss_vector(raw)
        if parsed is None:
            raise ValueError("invalid or incomplete CVSS 3.x base vector")
        return parsed
    if not isinstance(raw, Mapping):
        raise ValueError("cvss metrics must be an object or vector string")
    for value in raw.values():
        if isinstance(value, str):
            parsed = parse_cvss_vector(value)
            if parsed is not None:
                return parsed
    found: dict[str, str] = {}
    for raw_key, raw_value in raw.items():
        key = _KEY_ALIASES.get(str(raw_key).strip().lower())
        if key is None or key in found:
            continue
        value = _normalize_value(key, raw_value)
        if value is not None:
            found[key] = value
    missing = [key for key in _METRIC_KEYS if key not in found]
    if missing:
        raise ValueError(
            "invalid or missing CVSS metric(s): " + ", ".join(key.upper() for key in missing)
        )
    return CvssMetrics(**{key: found[key] for key in _METRIC_KEYS})


def _parse_capabilities(raw: Any) -> ReviewCapabilities:
    if isinstance(raw, ReviewCapabilities):
        return raw
    if isinstance(raw, bool) or not isinstance(raw, Mapping):
        raise ValueError("capabilities must be an object")
    read = str(raw.get("read", "none") or "none").strip().lower()
    if read not in ("none", "partial", "total"):
        raise ValueError("capabilities.read must be one of none/partial/total")
    flags: dict[str, bool] = {}
    for name in ("write", "down", "cross"):
        value = raw.get(name, False)
        if not isinstance(value, bool):
            raise ValueError(f"capabilities.{name} must be a boolean")
        flags[name] = value
    return ReviewCapabilities(read=read, **flags)


def apply_capability_limits(
    metrics: CvssMetrics,
    capabilities: ReviewCapabilities | Mapping[str, Any],
) -> CvssMetrics:
    """Clip impact axes down to what the evidence-backed capabilities allow."""
    caps = _parse_capabilities(capabilities)
    limited = metrics
    if not caps.write:
        limited = replace(limited, i="N")
    if not caps.down:
        limited = replace(limited, a="N")
    if not caps.cross:
        limited = replace(limited, s="U")
    if caps.read == "none":
        limited = replace(limited, c="N")
    elif caps.read == "partial" and limited.c == "H":
        limited = replace(limited, c="L")
    return limited


def cap_metrics_to_score(metrics: CvssMetrics, max_score: float) -> CvssMetrics:
    """Return the highest-scoring variant of *metrics* at or below *max_score*.

    Impact axes are the ones that give ground, preserving the rest of the
    reviewer's assessment as far as the cap allows.
    """
    if cvss_base_score(metrics) <= max_score:
        return metrics
    best: CvssMetrics | None = None
    best_score = -1.0
    for c in ("H", "L", "N"):
        for i in ("H", "L", "N"):
            for a in ("H", "L", "N"):
                candidate = replace(metrics, c=c, i=i, a=a)
                score = cvss_base_score(candidate)
                if score <= max_score and score > best_score:
                    best = candidate
                    best_score = score
    return best or replace(metrics, c="N", i="N", a="N")


def evaluate_cvss(
    *,
    vector: Any = None,
    metrics: Any = None,
    capabilities: Any = None,
    max_score: Any = None,
    dubious: Any = False,
) -> dict[str, Any]:
    """Compute a deterministic CVSS v3.1 rating with optional clipping/caps."""
    if vector is None and metrics is None:
        raise ValueError("cvss requires vector or metrics")
    if metrics is None:
        parsed = parse_cvss_vector(vector)
        if parsed is None:
            raise ValueError("invalid or incomplete CVSS 3.x base vector")
    else:
        parsed = parse_cvss_metrics(metrics)
    if not isinstance(dubious, bool):
        raise ValueError("dubious must be a boolean")
    ceiling: float | None = None
    if max_score is not None:
        if (
            isinstance(max_score, bool)
            or not isinstance(max_score, (int, float))
            or not math.isfinite(max_score)
            or not (0.0 <= float(max_score) <= 10.0)
        ):
            raise ValueError("max_score must be a number in 0.0..10.0")
        ceiling = float(max_score)

    base_score = cvss_base_score(parsed)
    base_severity = severity_from_score(base_score)
    effective = parsed
    capabilities_applied = False
    if capabilities is not None:
        caps = _parse_capabilities(capabilities)
        effective = apply_capability_limits(effective, caps)
        capabilities_applied = True
    capped_to = ceiling
    if dubious:
        capped_to = DUBIOUS_MAX_SCORE if capped_to is None else min(capped_to, DUBIOUS_MAX_SCORE)
    if capped_to is not None:
        effective = cap_metrics_to_score(effective, capped_to)
    score = cvss_base_score(effective)
    severity = severity_from_score(score)
    return {
        "ok": True,
        "vector": effective.vector(),
        "metrics": effective.to_dict(),
        "score": score,
        "severity": severity,
        "base_vector": parsed.vector(),
        "base_metrics": parsed.to_dict(),
        "base_score": base_score,
        "base_severity": base_severity,
        "capabilities_applied": capabilities_applied,
        "clipped": effective.vector() != parsed.vector(),
        "capped_to_score": capped_to,
        "dubious": dubious,
    }


def severity_rank(name: str) -> int:
    """Return the qualitative severity rank (unknown values raise)."""
    key = str(name or "").strip().lower()
    if key not in _SEVERITY_RANK:
        raise ValueError(f"unknown severity: {name!r}")
    return _SEVERITY_RANK[key]


__all__ = [
    "CvssMetrics",
    "DUBIOUS_MAX_SCORE",
    "ReviewCapabilities",
    "SEVERITIES",
    "apply_capability_limits",
    "cap_metrics_to_score",
    "cvss_base_score",
    "cvss_vector",
    "evaluate_cvss",
    "parse_cvss_metrics",
    "parse_cvss_vector",
    "severity_from_score",
    "severity_rank",
]
