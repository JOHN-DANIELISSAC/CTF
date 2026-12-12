#!/usr/bin/env python3
"""
server.py — tiny local runner for the CTF Field Manual.

Serves ctf-toolkit.html and lets its "Run" buttons execute the kit's recon/triage
scripts, streaming output live into the page's terminal pane.

    ./server.py               # prints a URL with a one-time token; open it
    ./server.py --port 9000
    ./server.py --selftest    # run built-in safety checks and exit

Deliberately uses only the Python standard library so it runs at a venue with no
internet and nothing pip-installed.

SECURITY MODEL (why you can run this on your own CTF box, not on anything shared):
  * binds 127.0.0.1 only — not reachable from the network.
  * every /run needs the random token printed at startup, so a random website open
    in your browser cannot drive it.
  * rejects requests whose Host header isn't localhost (blocks DNS-rebinding).
  * only the whitelisted runners below can be launched, each as an argv list
    (never a shell string), so the target value cannot inject extra commands.
It still runs local tools as you — don't expose it beyond localhost.
"""
import argparse
import os
import re
import secrets
import subprocess
import sys
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

HERE = os.path.dirname(os.path.abspath(__file__))
TOKEN = secrets.token_urlsafe(16)
PORT = 8777

# Whitelisted runners. Browser picks a key; we build the argv. Nothing else runs.
RUNNERS = {
    "recon":  os.path.join(HERE, "recon.sh"),
    "triage": os.path.join(HERE, "triage.sh"),
}

# recon target: http(s) url, or host[:port][/path]. triage target: a path we check exists.
TARGET_RE = re.compile(r"^(https?://)?[A-Za-z0-9._:\-/]{1,255}$")


def valid_target(runner: str, target: str) -> bool:
    if not target or len(target) > 255:
        return False
    if runner == "triage":
        return os.path.exists(target)          # a real file/dir on this machine
    return bool(TARGET_RE.match(target))        # recon: safe host/url charset only


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.0"  # body delimited by close; fetch() streams it fine
    server_version = "ctfkit/1.0"

    def log_message(self, *a):  # keep the terminal clean; errors still print
        pass

    def _host_ok(self) -> bool:
        host = (self.headers.get("Host") or "").split(":")[0]
        return host in ("127.0.0.1", "localhost")

    def do_GET(self):
        parsed = urllib.parse.urlparse(self.path)
        if parsed.path in ("/", "/index.html"):
            return self._serve_html()
        if parsed.path == "/run":
            return self._run(urllib.parse.parse_qs(parsed.query))
        self.send_error(404)

    def _serve_html(self):
        path = os.path.join(HERE, "ctf-toolkit.html")
        try:
            with open(path, "rb") as f:
                body = f.read()
        except OSError:
            return self.send_error(500, "ctf-toolkit.html not found next to server.py")
        # hand the page its token so the Run buttons can authenticate
        body = body.replace(b"__CTFKIT_TOKEN__", TOKEN.encode())
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _run(self, q):
        if not self._host_ok():
            return self.send_error(403, "localhost only")
        if q.get("token", [""])[0] != TOKEN:
            return self.send_error(403, "bad or missing token")
        runner = q.get("cmd", [""])[0]
        target = q.get("target", [""])[0].strip()
        script = RUNNERS.get(runner)
        if not script:
            return self.send_error(400, "unknown runner")
        if not valid_target(runner, target):
            return self.send_error(400, "invalid target")

        argv = ["bash", script]
        if q.get("quick", [""])[0] == "1" and runner == "recon":
            argv.append("-q")
        argv.append(target)

        self.send_response(200)
        self.send_header("Content-Type", "text/plain; charset=utf-8")
        self.send_header("Connection", "close")
        self.end_headers()

        def emit(line: str):
            try:
                self.wfile.write(line.encode("utf-8", "replace"))
                self.wfile.flush()
            except (BrokenPipeError, ConnectionResetError):
                raise

        emit(f"$ {' '.join(argv[1:])}\n\n")
        try:
            # run in the kit dir so recon-*/ and triage-*/ land there
            proc = subprocess.Popen(
                argv, cwd=HERE, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                text=True, bufsize=1,
            )
            for line in proc.stdout:
                emit(line)
            proc.wait()
            emit(f"\n[exit {proc.returncode}]\n")
        except (BrokenPipeError, ConnectionResetError):
            proc.kill()  # browser closed the tab / hit stop
        except Exception as e:  # noqa: BLE001 - surface any launch error to the page
            emit(f"\n[runner error] {e}\n")


def selftest():
    assert valid_target("recon", "http://10.10.11.23")
    assert valid_target("recon", "target.htb")
    assert valid_target("recon", "scanme.nmap.org:8080/app")
    assert not valid_target("recon", "a; rm -rf ~")      # injection chars rejected
    assert not valid_target("recon", "$(id)")
    assert not valid_target("recon", "")
    assert not valid_target("recon", "x" * 300)          # length cap
    assert valid_target("triage", HERE)                  # existing path ok
    assert not valid_target("triage", "/no/such/file-xyz")
    assert set(RUNNERS) == {"recon", "triage"}           # no stray runners
    print("selftest OK")


def main():
    global PORT
    ap = argparse.ArgumentParser()
    ap.add_argument("--port", type=int, default=PORT)
    ap.add_argument("--selftest", action="store_true")
    args = ap.parse_args()
    if args.selftest:
        return selftest()
    PORT = args.port
    url = f"http://127.0.0.1:{PORT}/?token={TOKEN}"
    httpd = ThreadingHTTPServer(("127.0.0.1", PORT), Handler)
    print("CTF kit runner up. Open this in your browser:\n")
    print(f"    {url}\n")
    print("Run buttons on the page work only through this URL. Ctrl-C to stop.")
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        print("\nbye")


if __name__ == "__main__":
    main()
