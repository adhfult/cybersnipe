#!/usr/bin/env python3
"""Fetch a URL through the scope proxy. Run this; do not hand-roll the socket protocol.

    python3 fetch.py https://www.hackerone.com/
    python3 fetch.py https://hackerone.com/directory/programs --save page.html

Prints the HTTP status, then the body. Exit codes:
    0  fetched (any 2xx/3xx/4xx that the proxy allowed)
    2  the proxy refused the request (out of scope, wrong scheme, query string, ...)
    3  the proxy could not be reached

The sandbox has no DNS and no direct internet. This script is the only way out, and every
request it makes is checked by the proxy against the allowlist.
"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import scope_client  # noqa: E402


def main(argv):
    if len(argv) < 2:
        print(__doc__, file=sys.stderr)
        return 2
    url = argv[1]
    save = None
    if '--save' in argv:
        index = argv.index('--save')
        if index + 1 < len(argv):
            save = argv[index + 1]
    try:
        status, headers, body = scope_client.get(url)
    except scope_client.Denied as exc:
        print(f'REFUSED: {exc}', file=sys.stderr)
        return 2
    except scope_client.ProxyUnavailable as exc:
        print(f'NO PROXY: {exc}', file=sys.stderr)
        return 3
    except ValueError as exc:
        print(f'BAD URL: {exc}', file=sys.stderr)
        return 2
    print(f'STATUS {status}')
    text = body.decode('utf-8', 'replace')
    if save:
        with open(save, 'w', encoding='utf-8') as handle:
            handle.write(text)
        print(f'SAVED {save} ({len(body)} bytes)')
    else:
        print(text)
    return 0


if __name__ == '__main__':
    raise SystemExit(main(sys.argv))
