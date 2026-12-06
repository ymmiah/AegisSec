"""Open an AegisSec GitHub Actions artifact in a short-lived local browser tab."""
from __future__ import annotations

import argparse
from dataclasses import dataclass
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import io
import json
import math
from pathlib import Path
import re
import secrets
import subprocess
import sys
from threading import Event, Timer
import time
from urllib.parse import urlsplit
import webbrowser
import zipfile

DOCS = Path(__file__).resolve().parents[1] / "docs"
MAX_JSON = 15 * 1024 * 1024
MAX_ZIP = 25 * 1024 * 1024
RUN_PATH = re.compile(r"/([A-Za-z0-9][A-Za-z0-9-]{0,99})/([A-Za-z0-9_.-]{1,100})/actions/runs/([1-9][0-9]{0,19})/?")
ARTIFACT = "aegissec-report"
REPORT = "aegissec-latest.json"
ASSETS = {
    "triage.html": "text/html; charset=utf-8",
    "triage.js": "text/javascript; charset=utf-8",
    "triage.css": "text/css; charset=utf-8",
    "styles.css": "text/css; charset=utf-8",
    "start.css": "text/css; charset=utf-8",
    "favicon.ico": "image/x-icon",
    "assets/brand/icon-64.png": "image/png",
    "samples/earlier-scan.json": "application/json",
    "samples/latest-scan.json": "application/json",
}


class ImportErrorDetail(ValueError):
    """An error whose text can be printed without exposing credentials or report data."""


@dataclass(frozen=True)
class Run:
    owner: str
    repository: str
    id: int

    @property
    def repo(self):
        return f"{self.owner}/{self.repository}"

    @property
    def url(self):
        return f"https://github.com/{self.repo}/actions/runs/{self.id}"


def parse_run(value):
    try:
        url = urlsplit(value)
    except ValueError:
        raise ImportErrorDetail("Use a GitHub.com Actions run URL.") from None
    match = RUN_PATH.fullmatch(url.path)
    if url.scheme != "https" or url.netloc.lower() != "github.com" or not match:
        raise ImportErrorDetail("Use an HTTPS GitHub.com Actions run URL: github.com/owner/repo/actions/runs/123.")
    owner, repository, run_id = match.groups()
    if repository in {".", ".."}:
        raise ImportErrorDetail("The Actions run URL has an invalid repository name.")
    return Run(owner, repository, int(run_id))


def gh_get(endpoint):
    limit = MAX_ZIP if endpoint.endswith("/zip") else 2 * 1024 * 1024
    try:
        process = subprocess.Popen(
            ["gh", "api", "--hostname", "github.com", "--method", "GET", endpoint],
            stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, stdin=subprocess.DEVNULL,
        )
    except FileNotFoundError:
        raise ImportErrorDetail("Install GitHub CLI (gh), then sign in with gh auth login.") from None
    timed_out = Event()

    def expire():
        timed_out.set()
        process.kill()

    timer = Timer(60, expire)
    timer.daemon = True
    timer.start()
    try:
        with process:
            try:
                data = process.stdout.read(limit + 1)
                if len(data) > limit:
                    raise ImportErrorDetail("The GitHub response exceeds the import size limit.")
                result = process.wait()
            finally:
                if process.poll() is None:
                    process.kill()
    finally:
        timer.cancel()
    if timed_out.is_set():
        raise ImportErrorDetail("GitHub did not respond in time. Retry the import.")
    if result:
        raise ImportErrorDetail(
            "GitHub could not read this run or artifact. Check gh auth status, repository access and Actions read permission."
        )
    return data


def invalid_constant(_):
    raise ValueError("Invalid JSON constant")


def finite_float(value):
    result = float(value)
    if not math.isfinite(result):
        raise ValueError("Non-finite JSON number")
    return result


def extract_report(payload):
    if len(payload) > MAX_ZIP:
        raise ImportErrorDetail("The artifact exceeds the 25 MB archive limit.")
    try:
        with zipfile.ZipFile(io.BytesIO(payload)) as archive:
            matches = [member for member in archive.infolist() if member.filename == REPORT]
            if len(matches) != 1 or matches[0].is_dir():
                raise ImportErrorDetail(f"The artifact must contain one {REPORT} at its root.")
            if matches[0].file_size > MAX_JSON:
                raise ImportErrorDetail("The report exceeds the 15 MB browser limit.")
            with archive.open(matches[0]) as member:
                raw = member.read(MAX_JSON + 1)
            if len(raw) > MAX_JSON:
                raise ImportErrorDetail("The report exceeds the 15 MB browser limit.")
        data = json.loads(raw.decode("utf-8"), parse_constant=invalid_constant, parse_float=finite_float)
        if not isinstance(data, dict) or data.get("engine") != "AegisSec Vulnerability Intelligence" \
                or data.get("schema_version") != "1.0" \
                or not isinstance(data.get("findings"), list) or not isinstance(data.get("fix_plan"), list):
            raise ImportErrorDetail("The artifact does not contain a supported AegisSec v1.0 report.")
        return data
    except ImportErrorDetail:
        raise
    except (ValueError, UnicodeError, zipfile.BadZipFile, RuntimeError, RecursionError, OSError, NotImplementedError):
        raise ImportErrorDetail("The artifact is corrupt or does not contain valid UTF-8 JSON.") from None


def get_report(run, read=gh_get):
    try:
        listing = json.loads(read(
            f"repos/{run.repo}/actions/runs/{run.id}/artifacts?name={ARTIFACT}&per_page=100"
        ))
        artifacts = listing["artifacts"]
        if not isinstance(artifacts, list):
            raise TypeError
    except (KeyError, TypeError, json.JSONDecodeError, UnicodeError):
        raise ImportErrorDetail("GitHub did not return a valid artifact list.") from None
    named = [row for row in artifacts if isinstance(row, dict) and row.get("name") == ARTIFACT]
    available = [row for row in named if row.get("expired") is False]
    if not available:
        if named:
            raise ImportErrorDetail("The AegisSec report has expired. Run the dependency workflow again.")
        raise ImportErrorDetail(f"This run has no {ARTIFACT} artifact. Use a run of the AegisSec dependency workflow.")
    if len(available) != 1:
        raise ImportErrorDetail("This run has more than one AegisSec report. Use a run with one report artifact.")
    row = available[0]
    artifact_id = row.get("id")
    size = row.get("size_in_bytes")
    if type(artifact_id) is not int or artifact_id < 1 or type(size) is not int or size < 0:
        raise ImportErrorDetail("GitHub did not return valid artifact metadata.")
    if size > MAX_ZIP:
        raise ImportErrorDetail("The artifact exceeds the 25 MB archive limit.")
    return {"source": run.url, "report": extract_report(read(f"repos/{run.repo}/actions/artifacts/{artifact_id}/zip"))}


def render_page(current, earlier=None):
    page = (DOCS / "triage.html").read_text(encoding="utf-8")
    # JSON is inert data, not executable JS. Escaping '<' prevents closing its
    # HTML element even if an advisory string came from an untrusted source.
    data = json.dumps({"current": current, "earlier": earlier}, ensure_ascii=True, allow_nan=False)
    data = data.replace("<", "\\u003c")
    return page.replace(
        "</body>", f'<script id="github-actions-import" type="application/json">{data}</script>\n</body>', 1
    ).replace('href="index.html"', 'href="https://ymmiah.github.io/AegisSec/"').replace(
        'href="start.html"', 'href="https://ymmiah.github.io/AegisSec/start.html"'
    ).encode("utf-8")


def local_session(page):
    token = secrets.token_urlsafe(32)
    prefix = f"/{token}/"

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, _format, *_args):
            pass

        def do_GET(self):
            if self.headers.get_all("Host") != [f"127.0.0.1:{self.server.server_port}"]:
                self.send_error(403)
                return
            name = self.path.removeprefix(prefix)
            if not self.path.startswith(prefix) or name not in ASSETS:
                self.send_error(404)
                return
            try:
                payload = page if name == "triage.html" else (DOCS / name).read_bytes()
            except OSError:
                self.send_error(404)
                return
            self.send_response(200)
            self.send_header("Content-Type", ASSETS[name])
            self.send_header("Content-Length", str(len(payload)))
            self.send_header("Cache-Control", "no-store")
            self.send_header("Referrer-Policy", "no-referrer")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("X-Frame-Options", "DENY")
            self.end_headers()
            self.wfile.write(payload)

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    server.timeout = 0.5
    return server, f"http://127.0.0.1:{server.server_port}{prefix}triage.html"


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("latest", help="GitHub.com Actions run URL for the current report")
    parser.add_argument("--earlier", help="optional earlier run URL from the same repository")
    parser.add_argument("--no-open", action="store_true", help="print the local URL without opening a browser")
    args = parser.parse_args(argv)
    try:
        latest = parse_run(args.latest)
        earlier = parse_run(args.earlier) if args.earlier else None
        if earlier and (earlier.repo.lower() != latest.repo.lower() or earlier.id == latest.id):
            raise ImportErrorDetail("Choose two different run URLs from the same repository.")
        page = render_page(get_report(latest), get_report(earlier) if earlier else None)
    except ImportErrorDetail as error:
        print(f"Import failed: {error}", file=sys.stderr)
        return 2
    server, url = local_session(page)
    with server:
        print(f"Open on this computer: {url}", flush=True)
        print("Do not share this URL. The session closes after five minutes or when you press Ctrl+C.", flush=True)
        if not args.no_open:
            webbrowser.open(url)
        stop = time.monotonic() + 300
        try:
            while time.monotonic() < stop:
                server.handle_request()
        except KeyboardInterrupt:
            pass
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
