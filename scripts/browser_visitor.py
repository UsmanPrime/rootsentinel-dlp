"""Anonymous visitor journey in a real browser: no password, synthetic data only, real decisions.

Run against tests.browser_server started with ROOTSENTINEL_BROWSER_VISITOR=1 (visitor mode on, the synthetic seed
assets and the synthetic canary registered, rule set rs-policy-v4 active), in a NEW external state directory. Nothing here is mocked except
one clearly marked step that renders the cap page from a stubbed 429.
"""
import json
import os
import sys
from hashlib import sha256
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

from playwright.sync_api import sync_playwright, expect

from browser_phase04_faults import inject

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "backend"))
from app.synthetic import protected_sample, source_sample

CSP_HOOK = ("document.addEventListener('securitypolicyviolation', e => console.error('CSP violation: ' + e.violatedDirective + ' '"
            " + (e.blockedURI || 'inline')));")
NETWORK_STATUS = "Failed to load resource"   # Chrome's line for an HTTP error status; the expiry check causes one on purpose.
BENIGN = b"# unrelated synthetic public note\n" * 80


def main():
    state = Path(os.environ["ROOTSENTINEL_BROWSER_STATE"])
    origin = os.environ.get("ROOTSENTINEL_ORIGIN", "http://127.0.0.1:5174")
    checks = []

    def passed(name):
        checks.append(name)
        print("PASS " + name, flush=True)
    with sync_playwright() as p:
        browser = p.chromium.launch(channel=os.environ.get("ROOTSENTINEL_BROWSER_CHANNEL", "chrome") or None, headless=True)
        context = browser.new_context(viewport={"width": 1280, "height": 900}, accept_downloads=True, reduced_motion="reduce")
        context.add_init_script(CSP_HOOK)
        page = context.new_page()
        problems = []
        page.on("console", lambda m: problems.append(m.text[:300]) if m.type == "error" and not m.text.startswith(NETWORK_STATUS) else None)

        def ready():
            page.wait_for_load_state("networkidle")

        def transfer(kind, expected, *, filename=None, data=None, size_text=None):
            page.goto(origin + "/transfers"); ready()
            choice = page.get_by_role("combobox", name="Synthetic input", exact=True)
            expect(choice.locator('option[value="teaching_renamed"]')).to_have_count(0)
            choice.select_option(kind)
            details = page.locator(".file-details")
            if filename is not None:
                expect(details).to_contain_text(filename)
            if size_text is not None:
                expect(details).to_contain_text(size_text)
            if data is not None:
                # Chromium may omit Blob bodies from network-event data. Observe the Blob handed
                # to XHR and still send it over the real connection. Verify its digest at the server.
                page.evaluate("""() => {
                    const send = XMLHttpRequest.prototype.send;
                    window.gatewayUpload = new Promise(resolve => {
                        XMLHttpRequest.prototype.send = function (body) {
                            if (body instanceof Blob) {
                                XMLHttpRequest.prototype.send = send;
                                resolve(body.arrayBuffer().then(bytes => Array.from(new Uint8Array(bytes))));
                            }
                            return send.call(this, body);
                        };
                    });
                }""")
            with page.expect_response(lambda r: "/api/v1/transfers?" in r.url and r.request.method == "POST") as response:
                page.get_by_role("button", name="Evaluate transfer", exact=True).click()
            value = response.value.json()
            assert response.value.status == 201 and value["state"] == expected, value
            if filename is not None:
                assert parse_qs(urlsplit(response.value.request.url).query)["filename"] == [filename]
                assert value["filename"] == filename
            if data is not None:
                assert bytes(page.evaluate("() => window.gatewayUpload")) == data, f"{kind} sent different bytes"
                assert value["file_size"] == len(data)
                assert value["file_sha256"] == sha256(data).hexdigest()
            expect(page.locator(".verdict-banner")).to_be_visible(); ready()
            assert page.evaluate("document.documentElement.scrollWidth <= innerWidth")
            return value

        # 1. The entry is on the sign-in page; no credentials are typed anywhere in this journey.
        page.goto(origin + "/login"); ready()
        enter = page.get_by_role("button", name="Explore as visitor", exact=True)
        expect(enter).to_be_visible()
        for width, height in ((1280, 720), (1366, 768)):
            page.set_viewport_size({"width": width, "height": height})
            # Wait for dynamic viewport units to update after resizing.
            page.evaluate("() => new Promise(done => requestAnimationFrame(() => requestAnimationFrame(done)))")
            geometry = page.locator(".login-card").evaluate("""card => ({
                width: document.documentElement.scrollWidth,
                height: document.documentElement.scrollHeight,
                allControlsFit: Array.from(card.querySelectorAll("input, button, a")).every(control => {
                    const bounds = control.getBoundingClientRect();
                    return bounds.width > 0 && bounds.height > 0 && bounds.left >= 0 &&
                        bounds.right <= innerWidth && bounds.top >= 0 && bounds.bottom <= innerHeight;
                }),
            })""")
            assert geometry == {"width": width, "height": height, "allControlsFit": True}, geometry
            passed(f"complete visitor sign-in fits {width} × {height}")
        page.set_viewport_size({"width": 1280, "height": 900})
        with page.expect_response(lambda r: r.url.endswith("/api/v1/auth/visitor") and r.request.method == "POST") as entry:
            enter.click()
        assert entry.value.status == 200 and entry.value.json()["user"]["role"] == "VISITOR"
        cookie = next(c for c in context.cookies() if c["name"] == "rs_session")
        assert cookie["httpOnly"] and cookie["sameSite"] == "Strict" and cookie["path"] == "/api/v1"
        expect(page.get_by_role("heading", name="Security overview", exact=True)).to_be_visible(); ready()
        passed("visitor entry without a password and the session cookie flags")

        # 2. The persistent banner and the hidden administrator surface.
        banner = page.locator(".visitor-banner")
        expect(banner).to_contain_text("Visitor mode"); expect(banner).to_contain_text("Synthetic data only")
        expect(banner).to_contain_text("Session ends"); expect(banner).to_contain_text("3 of 3 submissions left")
        navigation = page.get_by_role("navigation", name="Main navigation")
        for hidden in ("Protected Assets", "Integrity Explorer", "Incidents", "Activity & Audit"):
            expect(navigation.get_by_text(hidden, exact=True)).to_have_count(0)
        expect(navigation.get_by_text("My audit trail", exact=True)).to_be_visible()
        page.goto(origin + "/assets"); ready()
        expect(page.get_by_role("heading", name="Access restricted")).to_be_visible()
        denied = context.request.get(origin + "/api/v1/assets")
        assert denied.status == 403 and denied.json()["error"]["code"] == "FORBIDDEN"
        passed("banner, hidden admin navigation and the server's 403 behind it")

        # 3. The real flow: a shifted copy of the synthetic source is blocked by the content-defined profile (rs-policy-v4 keeps the
        #    rs-policy-v2 rules), a benign file is allowed, and the synthetic canary, encoded in base64, is blocked. That is exactly the 3 submissions a session has.
        page.set_viewport_size({"width": 1280, "height": 720})
        blocked = transfer("source_shifted", "BLOCKED", filename="quote-engine-shifted.py",
                           data=b"!" + source_sample(), size_text="6.8 KiB")
        expect(banner).to_contain_text("2 of 3 submissions left")
        assert blocked["scan"]["decision"]["reason"] == "CDC_THRESHOLD_MET", blocked["scan"]["decision"]
        expect(page.get_by_role("button", name="Verified download", exact=True)).to_have_count(0)
        passed("shifted protected source is blocked by the content-defined profile")
        allowed = transfer("benign", "ALLOWED")
        expect(banner).to_contain_text("1 of 3 submissions left")
        expect(page.get_by_role("button", name="Verified download", exact=True)).to_be_visible()
        page.get_by_role("button", name="Verified download", exact=True).click()
        with page.expect_download() as download:
            page.get_by_role("button", name="Download once", exact=True).click()
        assert Path(download.value.path()).read_bytes() == BENIGN
        ready()
        page.goto(origin + f"/transfers/{allowed['id']}"); ready()
        expect(page.get_by_role("button", name="Verified download", exact=True)).to_have_count(0)
        again = context.request.post(origin + f"/api/v1/transfers/{allowed['id']}/release",
                                     headers={"Origin": origin, "X-CSRF-Token": context.request.get(origin + "/api/v1/auth/me").json()["csrf_token"]})
        assert again.status == 409 and again.json()["error"]["code"] == "TRANSFER_NOT_ALLOWED"
        assert BENIGN not in again.body()
        passed("benign file allowed, released once, never twice")
        # The third and last submission of this session: the synthetic canary sample (a public test token, never a real one),
        # encoded in base64. Rule set rs-policy-v4 decodes it and finds the token inside.
        canary = transfer("canary_base64", "BLOCKED")
        expect(banner).to_contain_text("0 of 3 submissions left")
        assert canary["scan"]["decision"]["reason"] == "CANARY_TOKEN_MATCHED", canary["scan"]["decision"]
        expect(page.locator(".verdict-why")).to_contain_text("Canary token found")
        expect(page.locator(".verdict-why")).to_contain_text("found inside base64")
        encoded = [e for e in canary["scan"]["detection"]["profiles"] if e.get("encoding")]
        assert encoded and encoded[0]["encoding"]["encoded_span"] and encoded[0]["profile_id"] == "rs-canary-v1", encoded
        expect(page.get_by_role("button", name="Verified download", exact=True)).to_have_count(0)
        assert "RSC1-" not in page.locator("body").inner_text(), "the interface must never show a token"
        passed("base64 encoded synthetic canary is blocked with CANARY_TOKEN_MATCHED, the span is shown and the interface shows no token")
        passed("visitor submission quota updates after each verdict without a page reload")

        # 4. The visitor's own audit trail and the signed head.
        page.goto(origin + "/sandbox-audit"); ready()
        expect(page.get_by_role("heading", name="My audit trail", exact=True)).to_be_visible()
        expect(page.get_by_role("region", name="Visitor audit events")).to_contain_text("VISITOR ENTERED")
        expect(page.get_by_text("VERIFIED", exact=True)).to_be_visible()
        page.get_by_role("button", name="Verify inclusion").first.click()
        expect(page.get_by_text("Included in the signed head", exact=False).first).to_be_visible()
        passed("own audit events, signed tree head and an inclusion proof checked in the browser")

        # 5. Sign out returns to the entry; the banner is gone.
        page.get_by_role("button", name="Sign out").click()
        expect(page.get_by_role("button", name="Explore as visitor", exact=True)).to_be_visible()
        passed("sign out")

        # 6. The marker journey uses a fresh three-submission sandbox on mobile.
        page.set_viewport_size({"width": 375, "height": 812})
        page.get_by_role("button", name="Explore as visitor", exact=True).click()
        expect(banner).to_be_visible(); ready()
        expect(banner).to_contain_text("3 of 3 submissions left")
        assert context.request.get(origin + f"/api/v1/transfers/{allowed['id']}").status == 404
        assert context.request.get(origin + "/api/v1/transfers").json()["items"] == []
        assert context.request.get(origin + "/api/v1/audit/events").status == 403
        auth = context.request.get(origin + "/api/v1/auth/me").json()
        marker = protected_sample()
        for kind, filename, remaining in (
            ("protected", "protected-marker.txt", 2),
            ("renamed", "renamed-marker-copy.txt", 1),
        ):
            match = transfer(kind, "BLOCKED", filename=filename, data=marker, size_text="2.5 KiB")
            expect(banner).to_contain_text(f"{remaining} of 3 submissions left")
            assert match["scan"]["decision"]["reason"] == "EXACT_PROTECTED_FILE"
            assert not match["release_eligible"]
            expect(page.get_by_role("button", name="Verified download", exact=True)).to_have_count(0)
            denied = context.request.post(origin + f"/api/v1/transfers/{match['id']}/release",
                                          headers={"Origin": origin, "X-CSRF-Token": auth["csrf_token"]})
            assert denied.status == 409 and denied.json()["error"]["code"] == "TRANSFER_NOT_ALLOWED"
            assert marker not in denied.body() and marker not in page.locator("body").inner_text().encode()
        passed("exact and renamed marker bytes block on mobile and neither transfer can release")
        source = source_sample()
        boundary = source.index(b"\n\n") + 1
        inserted = transfer("source_inserted", "BLOCKED", filename="quote-engine-inserted.py",
                            data=source[:boundary] + b"# inserted line\n" + source[boundary:], size_text="6.8 KiB")
        assert inserted["scan"]["decision"]["reason"] == "CDC_THRESHOLD_MET"
        expect(banner).to_contain_text("0 of 3 submissions left")
        events = context.request.get(origin + "/api/v1/visitor/audit/events").json()["events"]
        assert {item["event"]["actor_id"] for item in events} == {auth["user"]["id"]}
        passed("inserted source blocks and the fresh sandbox has only its own transfers and audit events")

        # 7. An expired sandbox shows the friendly page and a way back in.
        page.set_viewport_size({"width": 1280, "height": 900})
        page.goto(origin + "/transfers"); ready()
        inject(state, "expire-session")
        page.get_by_role("button", name="Refresh transfer history").click()
        expect(page.get_by_role("heading", name="Your visitor session has ended")).to_be_visible()
        expect(page.get_by_role("button", name="Sign in", exact=True)).to_be_visible()   # password sign-in stays available
        page.get_by_role("button", name="Start a new visitor session").click()
        expect(banner).to_be_visible(); ready()
        passed("expired visitor session shows the friendly page and a new session starts")

        # 8. The cap page, rendered from a stubbed 429 (the server side of every cap is covered by the backend tests).
        page.get_by_role("button", name="Sign out").click()
        page.route("**/api/v1/auth/visitor", lambda route: route.fulfill(
            status=429, content_type="application/json",
            body=json.dumps({"error": {"code": "VISITOR_DAILY_CAP", "outcome": "INDETERMINATE", "release_authorized": False}})))
        page.get_by_role("button", name="Explore as visitor", exact=True).click()
        expect(page.get_by_role("heading", name="Visitor access is unavailable right now")).to_be_visible()
        expect(page.get_by_text("still works", exact=False)).to_be_visible()
        expect(page.get_by_role("button", name="Sign in", exact=True)).to_be_visible()
        passed("cap hit shows the friendly page and password sign-in stays available")

        assert not problems, problems
        assert not page.evaluate("Object.keys(localStorage).length")
        passed("zero CSP violations and no console errors")
        report = {"verdict": "PASS", "checks": checks, "csp_violations": 0,
                  "transport": "Real loopback API with visitor mode on; the cap page uses one stubbed 429"}
        out = Path(os.environ.get("ROOTSENTINEL_BROWSER_EVIDENCE") or state / "evidence"); out.mkdir(parents=True, exist_ok=True)
        (out / "visitor-browser-report.json").write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
        print(json.dumps(report, indent=2)); browser.close()


if __name__ == "__main__":
    main()
