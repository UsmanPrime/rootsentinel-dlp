"""Attended synthetic Chromium check of the enrolled endpoint and direct-delivery refusals."""

import argparse
from pathlib import Path
from urllib.parse import urlsplit

from playwright.sync_api import sync_playwright


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--extension", type=Path, required=True)
    parser.add_argument("--profile", type=Path, required=True)
    parser.add_argument("--origin", required=True)
    args = parser.parse_args()
    origin = urlsplit(args.origin)
    if (origin.scheme != "https" or origin.hostname not in {"localhost", "127.0.0.1"}
            or origin.path or origin.query or origin.fragment or origin.username or origin.password):
        parser.error("Use the enrolled synthetic loopback TLS origin")
    if args.profile.exists() or not (args.extension / "managed.json").is_file():
        parser.error("Use a new disposable profile and the separately packaged managed extension")
    endpoint = args.origin + "/rootsentinel/managed-delivery"
    with sync_playwright() as pw:
        extension = args.extension.resolve()
        browser = pw.chromium.launch_persistent_context(
            str(args.profile), headless=True, channel="chromium",
            args=[f"--disable-extensions-except={extension}", f"--load-extension={extension}"],
        )
        try:
            page = browser.new_page()
            page.goto(args.origin)
            for method in ("GET", "POST"):
                with page.expect_event("requestfailed", predicate=lambda request: request.url == endpoint) as failed:
                    page.evaluate("(p) => fetch(p.url, {method:p.method}).catch(() => undefined)",
                                  {"url": endpoint, "method": method})
                assert failed.value.failure == "net::ERR_BLOCKED_BY_CLIENT"
            with page.expect_event("requestfailed", predicate=lambda request: request.url == endpoint) as failed:
                page.evaluate("(url) => {const frame = document.createElement('iframe'); frame.src = url; document.body.append(frame);}",
                              endpoint)
            assert failed.value.failure == "net::ERR_BLOCKED_BY_CLIENT"
            page.evaluate("(url) => {const link = document.createElement('a'); link.id = 'managed'; link.href = url; "
                          "link.textContent = 'Managed delivery'; document.body.append(link);}", endpoint)
            page.locator("#managed").click()
            page.wait_for_url("chrome-extension://*/delivery.html")
            assert page.locator("#delivery").is_visible()
        finally:
            browser.close()


if __name__ == "__main__":
    main()
