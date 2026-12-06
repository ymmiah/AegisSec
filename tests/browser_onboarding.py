"""Run against the served docs: python tests/browser_onboarding.py ENGINE BASE_URL."""
import os
import sys
from pathlib import Path

from playwright.sync_api import expect, sync_playwright

from browser_triage import exercise_proof
from browser_triage import exercise as exercise_triage, exercise_github_import


def exercise(browser, base_url):
    for width in (320, 390, 768, 1440):
        page = browser.new_page(viewport={"width": width, "height": 900},
                                has_touch=width <= 390, accept_downloads=True)
        errors = []
        page.on("pageerror", lambda error: errors.append(str(error)))
        page.goto(base_url.rstrip("/") + "/index.html")
        page.get_by_role("link", name="Try the guided demo").click()
        expect(page.get_by_role("heading", name="Start with a security problem.")).to_be_visible()
        assert page.evaluate("document.documentElement.scrollWidth <= innerWidth"), width

        radios = page.get_by_role("radio")
        expect(radios).to_have_count(3)
        reveal = page.get_by_role("button", name="Reveal sample plan")
        for index in range(3):
            radios.nth(index).check()
            expect(reveal).to_be_disabled()
            checks = page.get_by_role("checkbox")
            expect(checks).to_have_count(3)
            for check in checks.all():
                check.check()
            reveal.press("Enter")
            expect(page.get_by_role("heading", name="3. Your sample fix plan")).to_be_focused()
            with page.expect_download() as info:
                page.get_by_role("button", name="Download sample (.md)").click()
            assert info.value.suggested_filename == "aegissec-practice-plan.md"
            assert "Fictional example" in Path(info.value.path()).read_text(encoding="utf-8")
            assert reveal.get_attribute("aria-expanded") == "true"

        radios.first.check()
        expect(page.get_by_role("heading", name="3. Your sample fix plan")).to_be_visible()
        page.get_by_role("checkbox").first.uncheck()
        expect(reveal).to_be_disabled()
        expect(page.get_by_role("heading", name="3. Your sample fix plan")).to_be_hidden()
        page.locator("#setup summary").click()
        expect(page.get_by_role("heading", name="Windows • PowerShell")).to_be_visible()
        assert page.evaluate("document.documentElement.scrollWidth <= innerWidth"), width
        assert not errors, errors
        page.close()

    page = browser.new_page(java_script_enabled=False)
    page.goto(base_url.rstrip("/") + "/start.html")
    expect(page.get_by_role("link", name="read the complete workflow guide")).to_be_visible()
    expect(page.get_by_role("button", name="Reveal sample plan")).to_have_count(0)
    page.locator("#setup summary").click()
    expect(page.get_by_role("heading", name="macOS / Linux • Terminal")).to_be_visible()
    page.close()


if __name__ == "__main__":
    engine, url = sys.argv[1:]
    with sync_playwright() as playwright:
        launch = {}
        if "BROWSER_EXECUTABLE" in os.environ:
            launch["executable_path"] = os.environ["BROWSER_EXECUTABLE"]
        with getattr(playwright, engine).launch(**launch) as browser:
            exercise(browser, url)
            exercise_triage(browser, url)
            exercise_github_import(browser)
            exercise_proof(browser, url)
    print(f"{engine}: guided walkthrough and dependency queue browser tests passed")
