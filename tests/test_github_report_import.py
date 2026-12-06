import hashlib
from http.client import HTTPConnection
import io
import json
from pathlib import Path
import sys
from threading import Thread
import unittest
from unittest.mock import patch
from urllib.parse import urlsplit
import zipfile

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
import open_github_report as importer


def sample(name="latest-scan"):
    return json.loads((importer.DOCS / "samples" / f"{name}.json").read_text(encoding="utf-8"))


def archive(report=None, name=importer.REPORT):
    output = io.BytesIO()
    with zipfile.ZipFile(output, "w", zipfile.ZIP_DEFLATED) as zipped:
        zipped.writestr(name, json.dumps(sample() if report is None else report))
    return output.getvalue()


class GitHubImportTests(unittest.TestCase):
    def test_only_run_urls_on_github(self):
        run = importer.parse_run("https://github.com/OWNER/my-repo/actions/runs/123?pr=2")
        self.assertEqual(run.repo, "OWNER/my-repo")
        self.assertEqual(run.url, "https://github.com/OWNER/my-repo/actions/runs/123")
        for url in [
            "http://github.com/x/y/actions/runs/123",
            "https://github.com.example.org/x/y/actions/runs/123",
            "https://fake@github.com/x/y/actions/runs/123",
            "https://github.com/x/../actions/runs/123",
            "https://github.com/x/y/actions/runs/123/job/42",
        ]:
            with self.subTest(url=url), self.assertRaises(importer.ImportErrorDetail):
                importer.parse_run(url)

    def test_download_is_tied_to_requested_run_and_artifact(self):
        z = archive()
        run = importer.Run("owner", "repo", 123)
        calls = []

        def read(endpoint):
            calls.append(endpoint)
            if endpoint.endswith("/zip"):
                return z
            return json.dumps({"artifacts": [{"name": importer.ARTIFACT,
                "id": 456, "size_in_bytes": len(z), "expired": False}]}).encode()

        package = importer.get_report(run, read)
        self.assertEqual(package["source"], run.url)
        self.assertEqual(package["report"], sample())
        self.assertEqual(calls, [
            "repos/owner/repo/actions/runs/123/artifacts?name=aegissec-report&per_page=100",
            "repos/owner/repo/actions/artifacts/456/zip",
        ])

    def test_expired_and_large_artifacts_do_not_download(self):
        run = importer.Run("owner", "repo", 123)
        for expired, size, message in [(True, 42, "expired"), (False, importer.MAX_ZIP + 1, "25 MB")]:
            with self.subTest(message=message):
                def read(endpoint):
                    self.assertFalse(endpoint.endswith("/zip"))
                    return json.dumps({"artifacts": [{"name": importer.ARTIFACT,
                        "id": 456, "size_in_bytes": size, "expired": expired}]}).encode()
                with self.assertRaisesRegex(importer.ImportErrorDetail, message):
                    importer.get_report(run, read)

    def test_wrong_member_and_size_and_schema_are_rejected(self):
        for z in [archive(name="other.json"), archive({"unexpected": 1}), b"not zip"]:
            with self.assertRaises(importer.ImportErrorDetail):
                importer.extract_report(z)
        with patch.object(importer, "MAX_JSON", 100):
            with self.assertRaisesRegex(importer.ImportErrorDetail, "15 MB"):
                importer.extract_report(archive())

    def test_loopback_only_fixed_paths_and_inert_data(self):
        report = sample()
        report["warnings"].append("<tag> remains ordinary report text")
        page = importer.render_page({"source": importer.Run("owner", "repo", 123).url, "report": report})
        self.assertNotIn(b"<tag>", page)
        self.assertIn(b"\\u003ctag>", page)
        server, url = importer.local_session(page)
        host = urlsplit(url)
        thread = Thread(target=server.serve_forever, daemon=True)
        thread.start()

        def get(path, supplied_host=None):
            with_safe_headers = {} if supplied_host is None else {"Host": supplied_host}
            with_request = HTTPConnection(host.hostname, host.port, timeout=3)
            try:
                with_request.request("GET", path, headers=with_safe_headers)
                response = with_request.getresponse()
                return response.status, response.headers, response.read()
            finally:
                with_request.close()

        try:
            self.assertEqual(host.hostname, "127.0.0.1")
            status, headers, content = get(host.path)
            self.assertEqual(status, 200)
            self.assertEqual(headers["Cache-Control"], "no-store")
            self.assertEqual(headers["Referrer-Policy"], "no-referrer")
            self.assertEqual(hashlib.sha256(content).digest(), hashlib.sha256(page).digest())
            self.assertEqual(get("/triage.html")[0], 404)
            self.assertEqual(get(host.path, "other.example")[0], 403)
        finally:
            server.shutdown()
            thread.join()
            server.server_close()


if __name__ == "__main__":
    unittest.main()
