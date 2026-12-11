"""End-to-end check that the researcher proxy now permits registry reads and still refuses
target assets.

Loads the REAL scope file the researcher proxy uses, builds the same proxy the launcher builds,
and asks it for a series of decisions. No network is contacted: authorize_request only decides.
"""
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent / 'scripts'))
import scope_proxy

scope = json.loads(Path('state/researcher-proxy/scope.json').read_text(encoding='utf-8'))

# Mirror the launcher exactly: run.sh passes --directory-path /, which enables directory mode
# with hosts derived from the scope's pinned source assets.
directory_hosts = scope_proxy._directory_hosts(scope, None)
off = scope_proxy.ScopeProxy(scope, directory_hosts=directory_hosts,
                             directory_paths=['/'], registry=False)
on = scope_proxy.ScopeProxy(scope, directory_hosts=directory_hosts,
                            directory_paths=['/'], registry=True)

CASES = [
    ('rubygems index', 'https://index.rubygems.org/versions', 'GET'),
    ('rubygems api', 'https://rubygems.org/api/v1/versions/rails.json', 'GET'),
    ('npm registry', 'https://registry.npmjs.org/express', 'GET'),
    ('pypi', 'https://pypi.org/simple/requests/', 'GET'),
    ('go proxy', 'https://proxy.golang.org/github.com/x/y/@v/list', 'GET'),
    ('pinned source', 'https://raw.githubusercontent.com/basecamp/once-campfire/v1.5.9/Gemfile.lock', 'GET'),
    ('target asset', 'https://basecamp.com/anything', 'GET'),
    ('unrelated host', 'https://evil.test/pkg', 'GET'),
    ('registry subdomain', 'https://evil.rubygems.org/x', 'GET'),
    ('registry write', 'https://rubygems.org/api/v1/gems', 'POST'),
]


def decision(proxy, url, method):
    try:
        return f'ALLOW ({proxy.authorize_request(url, method)})'
    except scope_proxy.ProxyDenied:
        return 'DENY'


print(f"{'case':22} {'url':58} {'off':22} {'on'}")
print('-' * 130)
for name, url, method in CASES:
    print(f"{name:22} {url[:56]:58} {decision(off, url, method):22} {decision(on, url, method)}")
