"""Synthetic local lab for VulnRadar demos. Binds only to 127.0.0.1."""
from __future__ import annotations

import argparse
from http.server import BaseHTTPRequestHandler, HTTPServer


class LabHandler(BaseHTTPRequestHandler):
    server_version = "VulnRadarLab"
    sys_version = ""

    def do_GET(self):
        safe = self.server.safe_mode
        path = self.path.split("?", 1)[0]
        if path == "/":
            self.send_response(200)
            if safe:
                self.send_header("Content-Security-Policy", "default-src 'self'; frame-ancestors 'none'")
                self.send_header("X-Frame-Options", "DENY")
                self.send_header("X-Content-Type-Options", "nosniff")
                self.send_header("Referrer-Policy", "strict-origin-when-cross-origin")
                self.send_header("Set-Cookie", "session=synthetic-lab; Path=/; Secure; HttpOnly; SameSite=Lax")
            else:
                self.send_header("Set-Cookie", "session=synthetic-lab; Path=/")
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.end_headers()
            self.wfile.write(b"<!doctype html><title>VulnRadar synthetic lab</title><h1>Local synthetic assessment lab</h1>")
            return

        if safe:
            self.send_error(404)
            return

        samples = {
            "/.env": (200, "text/plain", b"APP_ENV=lab\nAPI_KEY=synthetic-not-a-real-secret\n"),
            "/.git/HEAD": (200, "text/plain", b"ref: refs/heads/main\n"),
            "/server-status": (200, "text/html", b"Apache Server Status scoreboard: lab only"),
            "/phpinfo.php": (200, "text/html", b"phpinfo() synthetic diagnostic output"),
            "/backup.zip": (200, "application/zip", b"PK\x03\x04synthetic lab archive"),
            "/robots.txt": (200, "text/plain", b"User-agent: *\nDisallow: /private-lab\n"),
            "/.well-known/security.txt": (200, "text/plain", b"Contact: security@example.invalid\n"),
        }
        item = samples.get(path)
        if not item:
            self.send_error(404)
            return
        status, content_type, body = item
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, fmt, *args):
        print("[synthetic-lab] " + (fmt % args))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--port", type=int, default=8765)
    parser.add_argument("--safe", action="store_true", help="Serve remediated responses for a retest")
    args = parser.parse_args()
    server = HTTPServer(("127.0.0.1", args.port), LabHandler)
    server.safe_mode = args.safe
    mode = "remediated" if args.safe else "intentionally misconfigured"
    print(f"VulnRadar synthetic lab ({mode}) listening only on http://127.0.0.1:{args.port}")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("Stopping synthetic lab")
    finally:
        server.server_close()


if __name__ == "__main__":
    main()
