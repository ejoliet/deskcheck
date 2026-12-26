"""Optional local browser regression tests. Requires Playwright and Chromium."""

import os
import sys
from pathlib import Path

from playwright.sync_api import sync_playwright


def main():
    source = Path(sys.argv[1]).resolve().as_uri()
    with sync_playwright() as api:
        browser = api.chromium.launch(executable_path=os.getenv("CHROMIUM_PATH") or None)
        page = browser.new_page(viewport={"width": 1280, "height": 900})
        errors = []
        traffic = []
        page.on("pageerror", lambda err: errors.append(str(err)))
        page.on("console", lambda msg: errors.append(msg.text) if msg.type == "error" else None)
        page.on(
            "request", lambda req: traffic.append(req.url) if not req.url.startswith("file:") else None
        )
        page.goto(source)
        assert page.locator("#sample").is_visible()
        assert page.locator(".point").count() == 8
        assert page.locator("#score b").inner_text() == "84"
        assert page.locator(".entry").count() == 8
        page.locator(".entry summary").first.click()
        assert page.locator(".entry[open] .expand").is_visible()
        page.locator("#expand").click()
        assert page.locator(".entry[open]").count() == 8
        page.locator("#expand").click()
        page.locator("#method").click()
        assert page.locator("dialog").is_visible()
        page.keyboard.press("Escape")
        page.locator("[data-tab=all]").click()
        assert page.locator(".entry").count() > 25
        page.locator("#query").fill("FILE-AWS")
        assert page.locator(".entry").count() == 1
        page.locator("#query").fill("")
        page.locator("[data-tab=open]").click()
        page.select_option("#category", "AI agents")
        page.select_option("#severity", "High")
        assert page.locator(".entry").count() == 1
        page.select_option("#category", "")
        page.select_option("#severity", "")
        page.locator("[data-tab=changes]").click()
        assert page.locator(".entry").count() == 3
        page.locator(".point").first.click()
        assert page.locator("#score b").inner_text() == "56"
        assert page.locator(".entry").count() == 0
        page.locator(".point").nth(2).focus()
        page.keyboard.press("Enter")
        assert page.locator("#run").input_value() == "2"
        page.select_option("#run", "7")
        page.locator("[data-metric=index]").click()
        assert "Lynis 78" in page.locator(".point").last.get_attribute("aria-label")
        page.locator("[data-metric=local]").click()
        assert "Local 89" in page.locator(".point").last.get_attribute("aria-label")
        page.locator("[data-tab=all]").click()
        page.locator("#expand").click()
        for width in (320, 375, 390, 540, 541, 768, 801, 1024, 1280):
            page.set_viewport_size({"width": width, "height": 920})
            page.evaluate(
                "() => new Promise(resolve => requestAnimationFrame(() => requestAnimationFrame(resolve)))"
            )
            assert page.evaluate("document.documentElement.scrollWidth<=innerWidth"), width
        assert len(page.pdf()) > 10000
        assert not errors, errors
        assert not traffic, traffic
        browser.close()
        print("Browser interactions, print, nine viewport widths and no network requests passed.")


if __name__ == "__main__":
    main()
