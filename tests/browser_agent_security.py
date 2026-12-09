"""Cross-browser SOC report checks against the local docs server."""
import json
import sys

from playwright.sync_api import sync_playwright, expect


def run(engine, base_url):
    with sync_playwright() as playwright:
        browser = getattr(playwright, engine).launch()
        context = browser.new_context(accept_downloads=True, viewport={"width": 390, "height": 844})
        page = context.new_page()
        errors = []
        page.on("pageerror", lambda error: errors.append(str(error)))
        page.goto(base_url + "/agent-security.html")
        page.get_by_role("button", name="Try synthetic demo").click()
        expect(page.locator("#total")).to_have_text("6")
        expect(page.locator("#agents")).to_have_text("3")
        expect(page.locator("#download")).to_be_disabled()
        page.locator("#protocol").select_option("mcp")
        expect(page.locator("#total")).to_have_text("3")
        page.locator("#code").select_option("REPLAY_RATE")
        expect(page.locator("#total")).to_have_text("1")
        # Use a separate synthetic export with enough rows to test pagination.
        rows = [{"id": f"{i:032x}", "recorded_at": 1760000000+i,
                 "protocol": "mcp", "endpoint": "endpoint-"+"a"*24,
                 "agent": "agent-"+"b"*24, "code": "REPLAY_RATE",
                 "threshold": 2, "observed": 2, "window_seconds": 60,
                 "gap_reason": ""} for i in range(26)]
        report = {"schema": "aegissec-agent-soc-v1", "generated_at": 1760000100,
                  "truncated": False, "events": rows}
        page.locator("#file").set_input_files({"name": "fixture.json", "mimeType": "application/json",
                                               "buffer": json.dumps(report).encode()})
        expect(page.locator("#total")).to_have_text("26")
        expect(page.locator("#page")).to_have_text("1-25 of 26")
        page.locator("#next").click()
        expect(page.locator("#page")).to_have_text("26-26 of 26")
        with page.expect_download() as download:
            page.locator("#download").click()
        with open(download.value.path(), encoding="utf-8") as stream:
            exported = json.load(stream)
        assert len(exported["events"]) == 26
        page.locator("#file").set_input_files({"name": "bad.json", "mimeType": "application/json",
                                               "buffer": b'{"schema":"unsupported"}'})
        expect(page.locator("#status")).to_contain_text("Import rejected")
        expect(page.locator("#total")).to_have_text("0")
        expect(page.locator("#download")).to_be_disabled()
        assert not errors, errors
        context.close()
        browser.close()


if __name__ == "__main__":
    run(sys.argv[1], sys.argv[2])
