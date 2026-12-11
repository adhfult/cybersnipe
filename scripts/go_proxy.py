#!/usr/bin/env python3
"""Loopback TCP relay to the scope proxy, for tools that cannot dial a unix socket.

Go's module fetcher needs an ``http://host:port`` GOPROXY and cannot use a unix socket.
Chromium's ``--proxy-server`` has the same limitation. This relay listens on 127.0.0.1 inside the
sandbox and forwards each request to the scope proxy's unix socket, so every fetch is still
authorized by the proxy -- the relay adds a hop, not a hole.

    python3 go_proxy.py            # prints {"goproxy": "http://127.0.0.1:PORT"}
    GOPROXY=$(... | jq -r .goproxy) go mod download

Exit codes: 0 on clean shutdown, 1 if the proxy socket is unreachable.
"""
import json
import os
import socket
import sys
import threading

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import scope_client  # noqa: E402

BUFFER = 65536


def _relay(src: socket.socket, dst: socket.socket) -> None:
    try:
        while True:
            data = src.recv(BUFFER)
            if not data:
                break
            dst.sendall(data)
    except OSError:
        pass
    finally:
        for sock in (src, dst):
            try:
                sock.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass


def _handle(client: socket.socket, default_host: str) -> None:
    """One client connection: read the request head, authorize via the proxy, then relay."""
    client.settimeout(120)
    try:
        head = b""
        while b"\r\n\r\n" not in head:
            chunk = client.recv(4096)
            if not chunk:
                return
            head += chunk
            if len(head) > 32768:
                client.sendall(b"HTTP/1.1 431 Request Header Fields Too Large\r\n"
                               b"Content-Length: 0\r\n\r\n")
                return
        line = head.split(b"\r\n", 1)[0].decode("iso-8859-1", "replace")
        parts = line.split(" ")
        if len(parts) != 3:
            client.sendall(b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\n\r\n")
            return
        method, target = parts[0].upper(), parts[1]
        host_header = ""
        for raw in head.split(b"\r\n")[1:]:
            name, _, value = raw.partition(b":")
            if name.strip().lower() == b"host":
                host_header = value.strip().decode("iso-8859-1", "replace")
                break
        if target.startswith("/"):
            # A plain request to the relay. The destination is the configured upstream unless the
            # client named a different one in Host (Go does; curl sends the relay's own address).
            dest = host_header or default_host
            if dest.startswith("127.0.0.1") or dest.startswith("localhost"):
                dest = default_host
            target = f"https://{dest}{target}"
        try:
            u = scope_client.urlsplit(target)
            # Directory mode authorizes absolute-URI requests, not tunnels: a CONNECT would hide
            # the path. Use the same plain-request path the rest of the sandbox uses.
            status, headers, body = scope_client.get(target)
        except scope_client.Denied:
            client.sendall(b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\n\r\n")
            return
        except (scope_client.ProxyUnavailable, OSError):
            client.sendall(b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\n\r\n")
            return
        # Rebuild a minimal response for the client from what the proxy returned.
        reason = {200: b"OK", 301: b"Moved Permanently", 302: b"Found", 404: b"Not Found",
                  410: b"Gone", 500: b"Internal Server Error"}.get(status, b"OK")
        out = [f"HTTP/1.1 {status} ".encode("iso-8859-1") + reason,
               f"Content-Length: {len(body)}".encode("iso-8859-1"),
               b"Connection: close", b""]
        content_type = headers.get("content-type")
        if content_type:
            out.insert(1, f"Content-Type: {content_type}".encode("iso-8859-1"))
        client.sendall(b"\r\n".join(out) + b"\r\n" + body)
    except OSError:
        pass
    finally:
        try:
            client.close()
        except OSError:
            pass


def main() -> int:
    import argparse
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--upstream', default='proxy.golang.org',
                        help='host a plain request is forwarded to (default: proxy.golang.org)')
    args = parser.parse_args()
    try:
        scope_client.socket_path()
    except Exception as exc:  # pragma: no cover - defensive
        print(f"no proxy: {exc}", file=sys.stderr)
        return 1
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("127.0.0.1", 0))
    srv.listen(64)
    print(json.dumps({"goproxy": f"http://127.0.0.1:{srv.getsockname()[1]}",
                      "upstream": args.upstream}), flush=True)
    try:
        while True:
            conn, _ = srv.accept()
            threading.Thread(target=_handle, args=(conn, args.upstream), daemon=True).start()
    except KeyboardInterrupt:
        return 0
    finally:
        srv.close()


if __name__ == "__main__":
    raise SystemExit(main())
