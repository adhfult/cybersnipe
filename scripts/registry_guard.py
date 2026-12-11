"""Build-time dependency registries: a narrow, read-only allowlist.

Why this exists
---------------
A research run needs to *install* its target's dependencies to boot it. Without that, a run can
only read code, and every hypothesis gets falsified by reading rather than by running -- which is
exactly what happened on the Campfire, WordPress and Next.js cases.

The scope proxy is the wrong place to express that need. Its job is to answer "may this request
reach a *target* asset?" and the answer for `rubygems.org` is always no. Widening the target scope
to cover registries would turn one allowlist into a general egress path guarded by a regex.

So registries get their own policy, in their own module, with its own rules:

* **Hosts are exact.** No wildcards. A registry host is a literal string in ``REGISTRY_HOSTS``.
  ``*.rubygems.org`` would admit an attacker-controlled subdomain, so it is not offered.
* **GET only.** Package metadata and tarballs are reads. A registry never needs POST, PUT or
  CONNECT-as-a-tunnel-to-something-else.
* **No target traffic.** This module never consults the program scope and cannot authorize a
  host that is not in the registry list, even if the scope names it.
* **Build-time only.** The caller decides when to enable it; the research sandbox keeps its
  empty network namespace and its scope proxy for target traffic.

A registry allow is not a finding, not a scope grant, and not authorization to test anything.
"""
from __future__ import annotations

# Exact hosts, no wildcards. Each is a package registry or its CDN, and nothing else.
REGISTRY_HOSTS = frozenset({
    # Ruby
    "rubygems.org",
    "index.rubygems.org",
    "api.rubygems.org",
    # JavaScript / Node
    "registry.npmjs.org",
    # Python
    "pypi.org",
    "files.pythonhosted.org",
    # Go modules
    "proxy.golang.org",
    "sum.golang.org",
    # Rust
    "crates.io",
    "static.crates.io",
    "index.crates.io",
    # PHP / Composer
    "repo.packagist.org",
    "packagist.org",
    # JVM
    "repo1.maven.org",
    "repo.maven.apache.org",
})

# A registry read is a GET. Nothing else is a package download.
REGISTRY_METHODS = frozenset({"GET", "HEAD"})

# Only TLS and plain HTTP, matching the scope proxy's own port limit.
REGISTRY_PORTS = frozenset({443, 80})


class RegistryDenied(Exception):
    """The request is not a permitted registry read."""


def is_registry_host(host: str) -> bool:
    """True when ``host`` is exactly a known package registry.

    Exact match only: ``rubygems.org.evil.test`` and ``evil.rubygems.org`` are both refused.
    """
    if not isinstance(host, str) or not host:
        return False
    return host.lower().rstrip(".") in REGISTRY_HOSTS


def authorize_registry(host: str, method: str = "GET", port: int = 443) -> str:
    """Return the normalized host when this is a permitted registry read, else raise.

    Raises :class:`RegistryDenied` with a reason that names what was refused and why, so an
    audit line explains itself.
    """
    if not isinstance(host, str) or not host:
        raise RegistryDenied("registry request has no host")
    normalized = host.lower().rstrip(".")
    if not is_registry_host(normalized):
        raise RegistryDenied(f"not a package registry: {host!r}")
    if method.upper() not in REGISTRY_METHODS:
        raise RegistryDenied(f"registry reads must be GET or HEAD, not {method!r}")
    if port not in REGISTRY_PORTS:
        raise RegistryDenied(f"registry port must be 443 or 80, not {port}")
    return normalized
