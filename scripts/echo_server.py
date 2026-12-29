#!/usr/bin/env python3
"""Simple multi-threaded HTTP/1.1 echo server for ns_server (10.10.2.2:8080).

Supports:
- Keep-Alive multiple requests on a single TCP connection
- `GET /100m.bin` streaming 20 MiB (or custom size via `?mb=N`) for TC-05 offload test
- Returns received `User-Agent` in response body as `UA=<value>\n`
"""
import http.server
import socketserver
import sys
import urllib.parse

CHUNK = b"A" * (64 * 1024)


class ReusableTCPServer(socketserver.ThreadingTCPServer):
    """Reuses the test port across namespace restarts."""

    allow_reuse_address = True
    daemon_threads = True


class EchoHandler(http.server.BaseHTTPRequestHandler):
    """Echoes the observed header or serves the streaming test fixture."""

    protocol_version = "HTTP/1.1"

    def log_message(self, fmt: str, *args: object) -> None:
        """Suppresses per-request logs in the lab."""

    def _handle_req(self) -> None:
        ua = self.headers.get("User-Agent", "")
        conn_hdr = self.headers.get("Connection", "").lower()
        close_after = "close" in conn_hdr or self.request_version == "HTTP/1.0"

        # Consume the request before either response path reuses the connection.
        lengths = self.headers.get_all("Content-Length", [])
        length = lengths[0] if lengths else "0"
        if (
            len(lengths) > 1
            or not length.isascii()
            or not length.isdigit()
            or len(length) > 19
            or "Transfer-Encoding" in self.headers
        ):
            self.send_error(400, "Unsupported body framing")
            return
        remaining = int(length)
        while remaining:
            chunk = self.rfile.read(min(remaining, len(CHUNK)))
            if not chunk:
                self.close_connection = True
                return
            remaining -= len(chunk)

        parsed = urllib.parse.urlparse(self.path)
        if parsed.path == "/100m.bin":
            qs = urllib.parse.parse_qs(parsed.query)
            value = qs.get("mb", ["20"])[0]
            if not value.isascii() or not value.isdigit() or len(value) > 9:
                self.send_error(400, "Invalid transfer size")
                return
            mb = int(value)
            total = mb * 1024 * 1024
            self.send_response(200)
            self.send_header("Content-Type", "application/octet-stream")
            self.send_header("Content-Length", str(total))
            self.send_header("X-Received-UA", ua)
            self.send_header("Connection", "close" if close_after else "keep-alive")
            self.end_headers()
            sent = 0
            while sent < total:
                n = min(len(CHUNK), total - sent)
                self.wfile.write(CHUNK[:n])
                sent += n
            self.wfile.flush()
            self.close_connection = close_after
            return

        body = f"UA={ua}\n".encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "text/plain")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Connection", "close" if close_after else "keep-alive")
        self.end_headers()
        self.wfile.write(body)
        self.wfile.flush()
        self.close_connection = close_after

    def do_GET(self) -> None:
        """Serves a GET fixture."""
        self._handle_req()

    def do_POST(self) -> None:
        """Serves a POST fixture after draining its body."""
        self._handle_req()


def main() -> None:
    """Runs the test peer on the selected port."""
    port = int(sys.argv[1]) if len(sys.argv) > 1 else 8080
    with ReusableTCPServer(("0.0.0.0", port), EchoHandler) as httpd:
        print(f"[echo_server] listening on 0.0.0.0:{port}", flush=True)
        httpd.serve_forever()


if __name__ == "__main__":
    main()
