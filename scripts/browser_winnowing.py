"""Browser acceptance for verified backfill, v5 policy and gateway isolation."""
from base64 import b64encode
import json
import os
from pathlib import Path
from random import Random

from playwright.sync_api import expect, sync_playwright


def upload(data):
    return {"name": "synthetic.bin", "mimeType": "application/octet-stream", "buffer": data}


def main():
    state = Path(os.environ["ROOTSENTINEL_BROWSER_STATE"])
    origin = os.environ["ROOTSENTINEL_ORIGIN"]
    credentials = json.loads((state / "browser-session.json").read_text(encoding="utf-8"))
    evidence = Path(os.environ.get("ROOTSENTINEL_BROWSER_EVIDENCE") or state / "evidence")
    evidence.mkdir(parents=True, exist_ok=True)
    source = Random(51801).randbytes(22000)
    excerpts = b"-----".join(source[i:i + 720] for i in range(123, 21000, 1601))
    nested = b"*" + b64encode(b"*" + b64encode(excerpts) + b"*") + b"*"
    checks = []
    with sync_playwright() as p:
        browser = p.chromium.launch(channel=os.environ.get("ROOTSENTINEL_BROWSER_CHANNEL", "chrome") or None, headless=True)
        context = browser.new_context(reduced_motion="reduce")
        page = context.new_page()
        errors = []
        page.on("pageerror", lambda _: errors.append("uncaught JavaScript error"))

        def login(username):
            response = page.goto(origin + "/login")
            assert "default-src 'none'" in response.headers.get("content-security-policy", "")
            page.get_by_label("Username", exact=True).fill(username)
            page.get_by_label("Password", exact=True).fill(credentials["password"])
            page.get_by_role("button", name="Sign in", exact=True).click()
            expect(page.get_by_role("heading", name="Security overview", exact=True)).to_be_visible()

        def gateway(data, outcome):
            page.goto(origin + "/transfers")
            page.locator('input[type="file"]').set_input_files(upload(data))
            with page.expect_response(lambda r: "/api/v1/transfers?" in r.url and r.request.method == "POST") as response:
                page.get_by_role("button", name="Evaluate transfer", exact=True).click()
            assert response.value.status == 201
            result = response.value.json()
            assert result["state"] == outcome
            expect(page.locator(".verdict-banner")).to_be_visible()
            return result

        login("browser-admin")
        page.goto(origin + "/assets")
        page.get_by_role("link", name="Synthetic legacy excerpts").click()
        expect(page.get_by_text("Profile incomplete.", exact=False)).to_be_visible()
        page.get_by_role("button", name="Backfill fingerprints", exact=True).click()
        form = page.get_by_role("dialog", name="Backfill detection fingerprints")
        form.get_by_label("Original registered file").set_input_files(upload(b"wrong"))
        form.get_by_role("button", name="Backfill fingerprints").click()
        expect(form.get_by_text("The supplied file differs", exact=False)).to_be_visible()
        form.get_by_label("Original registered file").set_input_files(upload(source))
        with page.expect_response(lambda r: "/profiles?expected_version=" in r.url) as response:
            form.get_by_role("button", name="Backfill fingerprints").click()
        assert response.value.ok and response.value.json()["profiles"][-1]["fingerprinted"]
        expect(form).to_have_count(0)
        expect(page.get_by_text("Profile incomplete.", exact=False)).to_have_count(0)
        checks.append("admin sees incomplete status, mismatch refusal and confirmed backfill")

        page.goto(origin + "/policies")
        page.get_by_role("button", name="Create policy version").click()
        editor = page.get_by_role("dialog", name="Create a new policy version")
        editor.locator('select[name="rule_set"]').select_option("rs-policy-v5")
        expect(editor.locator('input[name="winnowing_threshold"]')).to_have_value("2048")
        page.get_by_role("button", name="Confirm new version").click()
        expect(page.get_by_text("WINNOWING THRESHOLD", exact=True)).to_be_visible()
        checks.append("admin activates v5 with the displayed default threshold")

        page.get_by_role("button", name="Sign out").click()
        login("browser-employee")
        for candidate, depth in ((excerpts, None), (nested, 2)):
            transfer = gateway(candidate, "BLOCKED")
            assert transfer["scan"]["decision"]["reason"] == "WINNOWING_THRESHOLD_MET"
            assert not transfer["release_eligible"]
            page.goto(origin + "/transfers/" + transfer["id"])
            expect(page.get_by_text("Winnowing threshold met.", exact=False).first).to_be_visible()
            if depth:
                expect(page.get_by_text("base64 inside base64", exact=False).first).to_be_visible()
        checks.append("employee sees raw and nested decoded winnowing blocks without release")

        page.get_by_role("button", name="Sign out").click()
        page.goto(origin + "/login")
        page.get_by_role("button", name="Explore as visitor").click()
        expect(page.get_by_role("heading", name="Security overview", exact=True)).to_be_visible()
        result = gateway(excerpts, "ALLOWED")
        assert all(not item["matches"] for item in result["scan"]["detection"]["profiles"])
        assert context.request.get(origin + "/api/v1/assets").status == 403
        checks.append("visitor cannot see or match the private registry entry")
        assert not errors, errors
        browser.close()
    (evidence / "winnowing-browser-report.json").write_text(json.dumps({"checks": checks}, indent=2), encoding="utf-8")
    for check in checks:
        print("PASS " + check)


if __name__ == "__main__":
    main()
