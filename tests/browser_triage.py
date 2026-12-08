"""Browser checks for the dependency queue using the real Python report builder."""
import json
import sys
from pathlib import Path

from playwright.sync_api import expect

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from aegissec_vuln.actions import apply_actions
from aegissec_vuln.actions import compare_baseline


def scan(findings):
    return apply_actions({
        "engine": "AegisSec Vulnerability Intelligence",
        "schema_version": "1.0",
        "generated_at": "2026-12-05T10:00:00+00:00",
        "finding_count": len(findings),
        "warnings": ["One optional intelligence source did not respond."],
        "findings": findings,
    }, owner="Platform")


def finding(id_, package, version, path, *, fix=None, exploited=False):
    return {
        "id": id_,
        "component": {"name": package, "version": version, "path": path},
        "assessment": {
            "priority": "P1" if exploited else "P3",
            "score": 85 if exploited else 30,
            "confidence": "high",
            "reasons": ["Publicly reachable"] if exploited else ["Not internet-facing"],
        },
        "intelligence": {"cisa_kev": exploited},
        "remediation": {"recommended_version": fix},
    }


def exercise(browser, base_url):
    report = scan([
        finding("CVE-SAMPLE-01", "public-package", "1.0", "public.lock", fix="2.0", exploited=True),
        finding("CVE-SAMPLE-02", "public-package", "1.0", "public.lock"),
        finding("CVE-SAMPLE-03", "internal-library", "3.0", "internal.lock"),
    ])
    compare_baseline(report, scan([finding("CVE-SAMPLE-OLD", "old-package", "1.0", "old.lock")]))
    previous = scan([
        finding("CVE-SAMPLE-01", "public-package", "0.9", "public.lock", fix="2.0", exploited=True),
        finding("CVE-SAMPLE-02", "public-package", "1.0", "other.lock"),
        finding("CVE-SAMPLE-OLD", "old-package", "1.0", "old.lock"),
    ])
    previous.update(generated_at="2026-12-04T10:00:00+00:00", component_count=12)
    report["component_count"] = 10
    for width in (320, 1440):
        page = browser.new_page(viewport={"width": width, "height": 900}, accept_downloads=True)
        page.set_default_timeout(10000)
        page.goto(base_url.rstrip("/") + "/index.html")
        page.get_by_role("link", name="Open a scan report").click()
        expect(page.get_by_role("heading", name="Know what to patch first.")).to_be_visible()
        outbound = []
        page.on("request", lambda req: outbound.append(req.url))
        file_input = page.locator("#report-file")
        status = page.locator("#import-status")

        def select(data):
            file_input.set_input_files({
                "name": "ci-report.json", "mimeType": "application/json",
                "buffer": json.dumps(data).encode(),
            })

        page.get_by_role("button", name="Try the sample dashboard").click()
        expect(page.locator("#dash-mode")).to_have_text("Fictional demo")
        expect(page.locator("#queue-title")).to_be_focused()
        expect(page.locator("#summary-counts")).to_contain_text("7 findings")
        expect(page.locator("#dash-next-action")).to_contain_text("demo-session-core")
        expect(page.locator("#dash-coverage")).to_contain_text("No project was scanned")
        urgent = page.get_by_role("button", name="Filter P0: 1 fix action", exact=True)
        urgent.focus()
        page.keyboard.press("Enter")
        expect(urgent).to_have_attribute("aria-pressed", "true")
        expect(page.locator("#fix-queue > li")).to_have_count(1)
        expect(page.locator("#queue-list-title")).to_be_focused()
        page.get_by_role("button", name="Open this fix").click()
        expect(page.locator("#fix-queue summary").first).to_be_focused()
        expect(page.get_by_role("button", name="Draft GitHub issue").first).to_be_visible()
        with page.expect_download() as sample_download:
            page.get_by_role("button", name="Download filtered fix queue").click()
        assert "Fictional dashboard demo" in Path(sample_download.value.path()).read_text(encoding="utf-8")
        assert page.evaluate("document.documentElement.scrollWidth <= innerWidth"), width

        select({"bomFormat": "CycloneDX"})
        expect(status).to_contain_text("Choose an AegisSec")
        expect(page.locator("#report-view")).to_be_hidden()
        select(report)
        expect(status).to_have_text("Opened ci-report.json.")
        expect(page.locator("#dash-mode")).to_have_text("Local report")
        expect(page.locator("#dash-coverage")).to_contain_text("1 scan warning")
        expect(page.locator("#summary-counts")).to_contain_text("3 findings")
        expect(page.locator("#scan-warnings")).to_contain_text("optional intelligence")
        page.locator("#scan-baseline summary").click()
        expect(page.locator("#scan-baseline")).to_contain_text("CVE-SAMPLE-OLD")
        page.get_by_label("Known exploited only").check()
        expect(page.locator("#fix-queue > li")).to_have_count(1)
        page.locator("#fix-queue summary").click()
        expect(page.get_by_text("Why this was prioritised")).to_be_visible()
        expect(page.get_by_text("Publicly reachable", exact=False)).to_be_visible()
        expect(page.get_by_text("CVE-SAMPLE-02", exact=True)).to_be_visible()
        draft_button = page.get_by_role("button", name="Draft GitHub issue")
        draft_button.focus()
        page.keyboard.press("Enter")
        dialog = page.get_by_role("dialog", name="Draft GitHub issue")
        title = dialog.get_by_label("Issue title")
        body = dialog.get_by_label("Issue body (Markdown)")
        expect(title).to_be_focused()
        expect(title).to_have_value("Upgrade public-package to 2.0")
        draft = body.input_value()
        assert "Publicly reachable" in draft and "No published fix" not in draft
        assert "CVE-SAMPLE-02" in draft and "CVE-SAMPLE-03" not in draft
        assert "Verify before closing" in draft
        assert "public.lock" not in draft and "Platform" not in draft
        expect(dialog.get_by_role("button", name="Add Actions run link")).to_be_hidden()
        # Stub the clipboard so the browser matrix doesn't depend on system permissions.
        page.evaluate("""Object.defineProperty(navigator, 'clipboard', {configurable: true,
          value: {writeText: async value => { window.testClipboard = value; }}})""")
        title.fill("Team-edited title")
        body.fill(draft + "\nEdited before sharing.")
        dialog.get_by_role("button", name="Copy title").click()
        expect(dialog.get_by_role("status")).to_have_text("Copied issue title.")
        assert page.evaluate("window.testClipboard") == title.input_value()
        dialog.get_by_role("button", name="Copy body").click()
        expect(dialog.get_by_role("status")).to_have_text("Copied issue body.")
        assert page.evaluate("window.testClipboard") == body.input_value()
        page.evaluate("""Object.defineProperty(navigator, 'clipboard', {configurable: true,
          value: {writeText: async () => { throw new Error('Denied'); }}})""")
        dialog.get_by_role("button", name="Copy body").click()
        expect(dialog.get_by_role("status")).to_contain_text("Copy the selected body manually")
        expect(body).to_be_focused()
        assert body.evaluate("node => node.selectionEnd - node.selectionStart === node.value.length")
        assert dialog.evaluate("node => node.scrollWidth <= node.clientWidth")
        page.keyboard.press("Escape")
        expect(dialog).to_be_hidden()
        expect(draft_button).to_be_focused()
        expect(page.locator("#issue-body")).to_have_value("")
        page.get_by_label("Known exploited only").uncheck()
        no_fix = page.locator("#fix-queue > li").filter(has_text="internal-library")
        no_fix.locator("summary").click()
        no_fix.get_by_role("button", name="Draft GitHub issue").click()
        expect(title).to_have_value("Review internal-library (no published fix)")
        pending = body.input_value()
        assert "No published fix was identified" in pending and "approved mitigation" in pending
        assert "Suggested upgrade" not in pending and "CVE-SAMPLE-02" not in pending
        dialog.get_by_role("button", name="Close draft").click()
        expect(page.locator("#issue-title")).to_have_value("")
        page.get_by_label("Known exploited only").check()
        page.get_by_label("Priority", exact=True).select_option("P4")
        expect(page.get_by_role("button", name="Download filtered fix queue")).to_be_disabled()
        page.get_by_label("Priority", exact=True).select_option("P1")
        with page.expect_download() as download:
            page.get_by_role("button", name="Download filtered fix queue").click()
        exported = Path(download.value.path()).read_text(encoding="utf-8")
        assert "public-package" in exported
        assert "CVE-SAMPLE-02" in exported and "CVE-SAMPLE-03" not in exported
        assert "Publicly reachable" in exported
        assert page.evaluate("document.documentElement.scrollWidth <= innerWidth"), width

        page.locator("#compare-panel > summary").click()
        old_file = page.locator("#compare-file")
        compare_status = page.locator("#compare-status")
        compare_results = page.locator("#compare-results")
        scope = page.get_by_label("Both reports cover", exact=False)

        def select_earlier(data):
            old_file.set_input_files({
                "name": "earlier.json", "mimeType": "application/json",
                "buffer": json.dumps(data).encode(),
            })

        select_earlier(report)
        expect(compare_status).to_contain_text("must have an earlier")
        expect(scope).to_be_disabled()
        select_earlier(previous)
        expect(compare_status).to_contain_text("Opened earlier.json")
        expect(compare_results).to_be_hidden()
        scope.check()
        expect(page.locator("#compare-counts")).to_contain_text("2 · New in latest scan")
        expect(page.locator("#compare-counts")).to_contain_text("1 · Still present")
        expect(page.locator("#compare-counts")).to_contain_text("2 · Not seen")
        expect(page.locator("#compare-warnings")).to_contain_text("Components scanned changed: 12")
        expect(page.locator("#compare-list")).to_contain_text("public.lock")
        category = page.get_by_label("Show findings")
        category.select_option("kept")
        expect(page.locator("#compare-list")).to_contain_text("Earlier: 0.9 (P1) · Latest: 1.0 (P1)")
        category.select_option("missing")
        expect(page.locator("#compare-list")).to_contain_text("other.lock")
        with page.expect_download() as change_download:
            page.get_by_role("button", name="Download comparison").click()
        changes = Path(change_download.value.path()).read_text(encoding="utf-8")
        assert "Not seen is not proof of remediation" in changes
        assert "CVE-SAMPLE-OLD" in changes and "CVE-SAMPLE-03" in changes
        assert "Components scanned changed: 12" in changes
        assert page.evaluate("document.documentElement.scrollWidth <= innerWidth"), width
        scope.uncheck()
        expect(compare_results).to_be_hidden()
        select(report)
        expect(status).to_have_text("Opened ci-report.json.")
        expect(scope).to_be_disabled()
        expect(compare_status).to_be_empty()

        broken = {**report, "fix_plan": []}
        select(broken)
        expect(status).to_contain_text("could not be matched")
        expect(page.locator("#report-view")).to_be_hidden()
        select(scan([]))
        expect(page.locator("#queue-status")).to_contain_text("does not certify")
        page.get_by_role("button", name="Clear report").click()
        expect(status).to_have_text("Report cleared.")
        expect(page.locator("#priority-chart")).to_be_empty()
        expect(file_input).to_be_focused()
        assert not [url for url in outbound if url.startswith(("http:", "https:"))], outbound
        page.close()



def exercise_proof(browser, base_url):
    original = finding("CVE-SAMPLE-PROOF", "demo", "1.0", "app.lock", fix="2.0")
    original["component"].update(ecosystem="npm", purl="pkg:npm/demo@1.0")
    original["identifiers"] = {"ghsa": ["GHSA-SAMPLE-ALIAS"]}

    def evidence(report, version, *, path="app.lock", warnings=(), purl=None, advisories=0):
        report.update(sources={"osv": True}, component_count=1, warnings=list(warnings))
        report["inventory_evidence"] = {"method": "osv-querybatch", "version": 1, "components": [{
            "name": "demo", "ecosystem": "npm", "version": version, "path": path,
            "purl": purl or "pkg:npm/demo@" + version, "advisory_count": advisories,
        }]}
        return report

    old = evidence(scan([original]), "1.0", advisories=1)
    old["generated_at"] = "2026-12-04T10:00:00Z"
    latest = evidence(scan([]), "2.0")
    alias = finding("GHSA-SAMPLE-ALIAS", "demo", "2.0", "moved.lock", fix="3.0")
    alias["component"].update(ecosystem="npm", purl="pkg:npm/demo@2.0")
    page = browser.new_page(viewport={"width": 390, "height": 850}, accept_downloads=True)
    page.goto(base_url.rstrip("/") + "/triage.html")
    outbound = []
    page.on("request", lambda req: outbound.append(req.url))

    def choose(selector, report):
        page.locator(selector).set_input_files({
            "name": "proof-report.json", "mimeType": "application/json",
            "buffer": json.dumps(report).encode(),
        })

    def load_pair(now, before=old):
        choose("#report-file", now)
        expect(page.locator("#import-status")).to_contain_text("Opened")
        page.locator("#compare-panel > summary").first.click()
        choose("#compare-file", before)
        expect(page.locator("#compare-status")).to_contain_text("Opened")
        page.get_by_label("Both reports cover", exact=False).check()
        page.locator("#proof-panel summary").click()

    def generate(reviewed=True):
        if reviewed:
            page.locator("#proof-build").fill("build 123 / abcdef")
            page.locator("#proof-test").fill("build 123 regression suite")
            page.locator("#proof-confirm").check()
        page.get_by_role("button", name="Build proof-of-fix report").click()

    load_pair(latest)
    generate(reviewed=False)
    expect(page.locator("#proof-counts")).to_contain_text("1 · Not enough evidence")
    expect(page.locator("#proof-list")).to_contain_text("Add the build")
    generate()
    expect(page.locator("#proof-counts")).to_contain_text("1 · Verified in supplied evidence")
    assert page.evaluate("document.documentElement.scrollWidth <= innerWidth")
    with page.expect_download() as download:
        page.get_by_role("button", name="Download proof of fix").click()
    proof = Path(download.value.path()).read_text(encoding="utf-8")
    assert "build 123 / abcdef" in proof and "regression suite" in proof and "exact upgrade 2.0" in proof
    assert "not a security certification" in proof
    page.locator("#proof-build").fill("another build")
    expect(page.locator("#proof-results")).to_be_hidden()
    expect(page.locator("#proof-confirm")).not_to_be_checked()
    page.get_by_label("Both reports cover", exact=False).uncheck()
    expect(page.locator("#proof-build")).to_have_value("")

    for now, expected in [
        (scan([]), "Comparable queried-inventory evidence is missing"),
        (evidence(scan([]), "2.0", path="moved.lock"), "not confirmed at the same dependency location"),
        (evidence(scan([]), "2.1"), "not confirmed at the same dependency location"),
        (evidence(scan([]), "2.0", purl="pkg:npm/demo@1.0"), "not confirmed at the same dependency location"),
        (evidence(scan([]), "2.0", warnings=["Scan scope uncertain"]), "coverage changes or warnings"),
        (evidence(scan([]), "2.0", advisories=1), "still has advisory results"),
    ]:
        load_pair(now)
        generate()
        expect(page.locator("#proof-counts")).to_contain_text("1 · Not enough evidence")
        expect(page.locator("#proof-list")).to_contain_text(expected)
    load_pair(evidence(scan([alias]), "2.0", path="moved.lock", advisories=1))
    generate()
    expect(page.locator("#proof-counts")).to_contain_text("1 · Still open")
    expect(page.locator("#proof-list")).to_contain_text("or an alias")
    page.get_by_role("button", name="Clear report").click()
    expect(page.locator("#proof-results")).to_be_hidden()
    expect(page.locator("#proof-test")).to_have_value("")
    assert not [url for url in outbound if url.startswith(("http:", "https:"))], outbound
    page.close()

def exercise_github_import(browser, current=None, previous=None):
    from threading import Thread
    from scripts.open_github_report import DOCS, local_session, render_page

    def packaged(name, run_id):
        raw = (DOCS / "samples" / (name + ".json")).read_text(encoding="utf-8")
        return {"source": f"https://github.com/example/repo/actions/runs/{run_id}",
                "report": json.loads(raw)}

    latest = current or packaged("latest-scan", 123)
    earlier = previous if current else packaged("earlier-scan", 122)
    http, url = local_session(render_page(latest, earlier))
    server_thread = Thread(target=http.serve_forever, daemon=True)
    server_thread.start()
    page = browser.new_page(accept_downloads=True)
    requests = []
    page.on("request", lambda request: requests.append(request.url))
    try:
        page.goto(url)
        expect(page.locator("#import-status")).to_have_text("Imported the latest report from GitHub Actions.")
        expect(page.locator("#report-source")).to_contain_text(latest["source"])
        expect(page.locator("#summary-counts")).to_contain_text(str(len(latest["report"]["findings"])) + " findings")
        expect(page.locator("#github-actions-import")).to_have_count(0)
        if earlier:
            scope = page.get_by_label("Both reports cover", exact=False)
            expect(scope).to_be_enabled()
            expect(page.locator("#compare-results")).to_be_hidden()
            scope.check()
            expect(page.locator("#compare-results")).to_be_visible()
            with page.expect_download() as download:
                page.get_by_role("button", name="Download comparison").click()
            markdown = Path(download.value.path()).read_text(encoding="utf-8")
            assert latest["source"] in markdown and earlier["source"] in markdown
        if latest["report"]["fix_plan"]:
            page.locator("#fix-queue summary").first.click()
            page.get_by_role("button", name="Draft GitHub issue").first.click()
            dialog = page.get_by_role("dialog", name="Draft GitHub issue")
            body = dialog.get_by_label("Issue body (Markdown)")
            draft = body.input_value() + "\nKeep this edit."
            body.fill(draft)
            assert latest["source"] not in draft
            dialog.get_by_role("button", name="Add Actions run link").click()
            assert body.input_value() == draft + "\n\nSource: " + latest["source"]
            expect(dialog.get_by_role("button", name="Add Actions run link")).to_be_hidden()
            dialog.get_by_role("button", name="Close draft").click()
        assert not [request for request in requests if not request.startswith("http://127.0.0.1:")], requests
        page.get_by_role("button", name="Clear report").click()
        expect(page.locator("#report-source")).to_be_empty()
        expect(page.locator("#report-view")).to_be_hidden()
    finally:
        page.close()
        http.shutdown()
        server_thread.join()
        http.server_close()
