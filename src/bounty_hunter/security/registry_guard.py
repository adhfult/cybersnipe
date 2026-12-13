"""Build-time dependency registries: a narrow, read-only, exact-host allowlist.

Exact hosts only (no wildcards), GET/HEAD only, ports 443/80 only.
Pure Python stdlib; zero external or Hermes dependencies.
"""

from __future__ import annotations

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

REGISTRY_METHODS = frozenset({"GET", "HEAD"})
REGISTRY_PORTS = frozenset({443, 80})


class RegistryDenied(Exception):
    """The request is not a permitted registry read."""


def is_registry_host(host: str) -> bool:
    """True when ``host`` is exactly a known package registry."""
    if not isinstance(host, str) or not host:
        return False
    return host.lower().rstrip(".") in REGISTRY_HOSTS


def authorize_registry(host: str, method: str = "GET", port: int = 443) -> str:
    """Return normalized host when this is a permitted registry read, else raise RegistryDenied."""
    if not isinstance(host, str) or not host:
        raise RegistryDenied("registry request has no host")
    normalized = host.lower().rstrip(".")
    if not is_registry_host(normalized):
        raise RegistryDenied(f"not a package registry: {host!r}")
    if not isinstance(method, str) or method.upper() not in REGISTRY_METHODS:
        raise RegistryDenied(f"registry reads must be GET or HEAD, not {method!r}")
    if port not in REGISTRY_PORTS:
        raise RegistryDenied(f"registry port must be 443 or 80, not {port}")
    return normalized
