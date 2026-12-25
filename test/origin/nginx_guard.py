#!/usr/bin/env python3
"""Exercise the documented Nginx origin guard with disposable loopback services."""
import http.client
import http.server
import pathlib
import secrets
import socket
import ssl
import subprocess
import tempfile
import threading
import time

ROOT = pathlib.Path(__file__).resolve().parents[2]
HEADER = "X-CF-Auth-Gateway-Secret"


def main():
    calls = []

    class Backend(http.server.BaseHTTPRequestHandler):
        def handle_request(self):
            calls.append((self.command, self.path, self.headers.get(HEADER)))
            self.send_response(200)
            self.send_header("Content-Length", "0")
            self.end_headers()

        do_GET = do_POST = do_HEAD = handle_request

        def log_message(self, *_args):
            pass

    backend = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Backend)
    thread = threading.Thread(target=backend.serve_forever, daemon=True)
    thread.start()
    try:
        with tempfile.TemporaryDirectory(prefix="gateway-nginx-") as tmp:
            directory = pathlib.Path(tmp)
            with socket.socket() as sock:
                sock.bind(("127.0.0.1", 0))
                port = sock.getsockname()[1]
            secret = secrets.token_hex(32)
            cert = directory / "cert.pem"
            key = directory / "key.pem"
            subprocess.run(
                ["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes",
                 "-days", "1", "-subj", "/CN=127.0.0.1", "-addext",
                 "subjectAltName=IP:127.0.0.1", "-keyout", str(key), "-out", str(cert)],
                check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
            )
            markdown = (ROOT / "docs/deployment/origin.md").read_text()
            block = markdown.split("\x60\x60\x60nginx\n", 1)[1].split("\x60\x60\x60", 1)[0]
            replacements = {
                "listen 443 ssl;": f"listen 127.0.0.1:{port} ssl;",
                "/etc/tls/fullchain.pem": str(cert),
                "/etc/tls/privkey.pem": str(key),
                "private-app:3080": f"127.0.0.1:{backend.server_port}",
                "REPLACE_WITH_RANDOM_SECRET": secret,
            }
            for old, new in replacements.items():
                assert block.count(old) == 1, f"Expected exactly one fixture placeholder: {old}"
                block = block.replace(old, new)
            paths = " ".join(
                f"{kind}_temp_path {directory}/{kind};"
                for kind in ("client_body", "proxy", "fastcgi", "uwsgi", "scgi")
            )
            config = directory / "nginx.conf"
            config.write_text(
                f"worker_processes 1;\npid {directory}/nginx.pid;\n"
                f"error_log {directory}/error.log warn;\nevents {{}}\n"
                f"http {{ access_log off; {paths}\n{block}\n}}\n"
            )
            config.chmod(0o600)
            command = ["nginx", "-p", str(directory), "-c", str(config)]
            subprocess.run(command + ["-t"], check=True)
            process = subprocess.Popen(command + ["-g", "daemon off;"])
            context = ssl.create_default_context(cafile=str(cert))

            def request(method, path, headers=()):
                conn = http.client.HTTPSConnection("127.0.0.1", port, context=context, timeout=3)
                try:
                    conn.putrequest(method, path, skip_host=True)
                    conn.putheader("Host", "origin-staging.example.com")
                    if method == "POST":
                        conn.putheader("Content-Length", "0")
                    for name, value in headers:
                        conn.putheader(name, value)
                    conn.endheaders()
                    response = conn.getresponse()
                    response.read()
                    return response.status
                finally:
                    conn.close()

            try:
                for _ in range(50):
                    if process.poll() is not None:
                        raise RuntimeError("Nginx exited during fixture startup")
                    try:
                        if request("GET", "/") == 403:
                            break
                    except (OSError, http.client.HTTPException):
                        time.sleep(0.1)
                else:
                    raise RuntimeError("Nginx origin guard did not become ready")
                scenarios = [
                    ("GET", "/", ()),
                    ("GET", "/static/fixture.js", ()),
                    ("POST", "/api/auth/login", ()),
                    ("GET", "/api/users/me", ()),
                    ("GET", "/api/assets/fixture/original", ()),
                    ("GET", "/socket.io/", (("Connection", "upgrade"), ("Upgrade", "websocket"))),
                ]
                for method, path, extra in scenarios:
                    for header in (
                        (),
                        ((HEADER, "not-the-secret"),),
                        ((HEADER, secret), (HEADER.lower(), "not-the-secret")),
                        ((HEADER, "not-the-secret"), (HEADER.lower(), secret)),
                        (("X-Forwarded-For", "192.0.2.1"), ("CF-Connecting-IP", "192.0.2.1")),
                    ):
                        before = len(calls)
                        status = request(method, path, extra + header)
                        assert status in (400, 403), (method, path, status)
                        assert len(calls) == before, "Rejected request reached synthetic backend"
                for method, path, extra in scenarios[:-1]:
                    before = len(calls)
                    assert request(method, path, extra + ((HEADER, secret),)) == 200
                    assert calls[before:] == [(method, path, None)], "Secret leaked to backend"
                print("PASS: 30 invalid/missing/ambiguous origin credentials blocked, "
                      "5 accepted requests reached backend without gateway secret")
            finally:
                process.terminate()
                try:
                    process.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    process.kill()
                    process.wait()
    finally:
        backend.shutdown()
        backend.server_close()
        thread.join(timeout=5)


if __name__ == "__main__":
    main()
