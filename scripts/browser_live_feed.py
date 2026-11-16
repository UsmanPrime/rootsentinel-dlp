"""Live feed journey in a real browser, against the real loopback API (tests.browser_server, visitor mode on).

An analyst has the Activity and audit page open. A transfer submitted in a second, separate browser context appears in
the analyst's live feed within FEED_SECONDS, without a reload. Every frame the analyst receives carries only the
allowlisted fields. Signing out closes the socket and nothing reconnects. A visitor gets no feed: the page offers none,
and a socket opened by hand is refused at the handshake with no message. Zero CSP violations throughout.
"""
import json
import os
from pathlib import Path
import time

from playwright.sync_api import expect, sync_playwright

CSP_HOOK = ("document.addEventListener('securitypolicyviolation', e => console.error('CSP violation: ' + e.violatedDirective + ' '"
            " + (e.blockedURI || 'inline')));")
FEED_SECONDS = 5
ALLOWED_KEYS = {"v", "type", "seq", "kind", "ts", "actor_kind", "resource_id", "state", "reason", "policy_id", "head",
                "heartbeat", "lifetime"}
FORBIDDEN_TEXT = ("digest", "mac", "actor_id", "details", "token", "csrf", "session", "password", "key_id")
# Chrome writes this line when a handshake is refused; the visitor probe below causes one on purpose.
REFUSED_HANDSHAKE = "WebSocket connection to"
NETWORK_STATUS = "Failed to load resource"


def main():
    state = Path(os.environ["ROOTSENTINEL_BROWSER_STATE"])
    credentials = json.loads((state / "browser-session.json").read_text())
    origin = os.environ.get("ROOTSENTINEL_ORIGIN", "http://127.0.0.1:5174")
    checks, started = [], time.monotonic()

    def passed(name):
        checks.append(name)
        print("PASS " + name, flush=True)

    with sync_playwright() as p:
        browser = p.chromium.launch(channel=os.environ.get("ROOTSENTINEL_BROWSER_CHANNEL", "chrome") or None, headless=True)
        problems = []

        def context_page():
            context = browser.new_context(viewport={"width": 1280, "height": 900}, reduced_motion="reduce")
            context.add_init_script(CSP_HOOK)
            page = context.new_page()
            page.on("console", lambda m: problems.append(m.text[:300]) if m.type == "error" and not m.text.startswith(
                (NETWORK_STATUS, REFUSED_HANDSHAKE)) else None)
            return context, page

        def login(page, username):
            page.goto(origin + "/login"); page.wait_for_load_state("networkidle")
            page.get_by_label("Username", exact=True).fill(username)
            page.get_by_label("Password", exact=True).fill(credentials["password"])
            page.get_by_role("button", name="Sign in", exact=True).click()
            expect(page.get_by_role("heading", name="Security overview", exact=True)).to_be_visible()

        # 1. The analyst opens the audit page; the feed goes live over a same-origin socket.
        analyst_context, analyst = context_page()
        sockets, frames, closed, navigations = [], [], [], []
        analyst.on("websocket", lambda ws: (sockets.append(ws), ws.on("framereceived", lambda f: frames.append(f)),
                                            ws.on("close", lambda _: closed.append(ws))))
        login(analyst, "browser-analyst")
        analyst.goto(origin + "/audit"); analyst.wait_for_load_state("networkidle")
        analyst.on("framenavigated", lambda frame: navigations.append(frame.url) if frame == analyst.main_frame else None)
        status = analyst.locator(".live-feed-state")
        expect(status).to_contain_text("Live", timeout=10_000)
        expected_url = origin.replace("http://", "ws://").replace("https://", "wss://") + "/api/v1/feed"
        assert [ws.url for ws in sockets] == [expected_url], [ws.url for ws in sockets]
        passed("analyst feed is live on the page's own origin")

        # 2. A transfer from a second, separate browser context appears in the analyst's feed, with no reload.
        employee_context, employee = context_page()
        login(employee, "browser-employee")
        employee.goto(origin + "/transfers"); employee.wait_for_load_state("networkidle")
        employee.get_by_role("combobox", name="Synthetic input", exact=True).select_option("benign")
        with employee.expect_response(lambda r: "/api/v1/transfers?" in r.url and r.request.method == "POST") as response:
            employee.get_by_role("button", name="Evaluate transfer", exact=True).click()
        submitted_at = time.monotonic()
        transfer = response.value.json()
        assert response.value.status == 201 and transfer["state"] == "ALLOWED", transfer
        item = analyst.locator(".live-feed-list li", has_text="DECISION ALLOWED").filter(has_text=transfer["id"][:8])
        expect(item).to_be_visible(timeout=FEED_SECONDS * 1000)
        latency = time.monotonic() - submitted_at
        assert navigations == [], navigations
        expect(analyst.locator(".live-feed-list")).to_contain_text("TRANSFER SUBMITTED")
        passed(f"a transfer in another browser appears in the analyst's feed in {latency:.2f} s without a reload")

        # 3. Every frame holds only allowlisted fields.
        payloads = [json.loads(f) for f in frames if isinstance(f, str)]
        assert payloads and payloads[0]["type"] == "hello", payloads[:1]
        for payload in payloads:
            assert set(payload) <= ALLOWED_KEYS, payload
        joined = json.dumps(payloads)
        assert not any(f'"{word}' in joined for word in FORBIDDEN_TEXT), joined[:300]
        passed(f"{len(payloads)} frames, each with allowlisted fields only")

        # 4. Sign out ends the feed and nothing reconnects.
        analyst.get_by_role("button", name="Sign out").click()
        expect(analyst.get_by_role("button", name="Sign in", exact=True)).to_be_visible()
        deadline = time.monotonic() + FEED_SECONDS
        while len(closed) < len(sockets) and time.monotonic() < deadline:
            analyst.wait_for_timeout(50)
        assert len(closed) == len(sockets) == 1, (len(closed), len(sockets))
        analyst.wait_for_timeout(3000)
        assert len(sockets) == 1, "the feed reconnected after sign-out"
        passed("sign out closes the feed and it does not reconnect")

        # 5. A visitor gets no feed: no panel, no socket, and a socket opened by hand is refused at the handshake.
        visitor_context, visitor = context_page()
        visitor_sockets = []
        visitor.on("websocket", lambda ws: visitor_sockets.append(ws.url))
        visitor.goto(origin + "/login"); visitor.wait_for_load_state("networkidle")
        visitor.get_by_role("button", name="Explore as visitor", exact=True).click()
        expect(visitor.get_by_role("heading", name="Security overview", exact=True)).to_be_visible()
        navigation = visitor.get_by_role("navigation", name="Main navigation")
        expect(navigation.get_by_text("Activity & Audit", exact=True)).to_have_count(0)
        visitor.goto(origin + "/sandbox-audit"); visitor.wait_for_load_state("networkidle")
        expect(visitor.locator(".live-feed-state")).to_have_count(0)
        assert visitor_sockets == [], visitor_sockets
        probe = visitor.evaluate("""url => new Promise(resolve => {
            const result = {opened: false, messages: 0, code: null};
            const socket = new WebSocket(url);
            socket.onopen = () => { result.opened = true; };
            socket.onmessage = () => { result.messages += 1; };
            socket.onclose = event => { result.code = event.code; resolve(result); };
            setTimeout(() => resolve(result), 5000);
        })""", expected_url)
        assert probe["opened"] is False and probe["messages"] == 0 and probe["code"] == 1006, probe
        passed("visitor: no feed panel, no socket, and a hand-made socket is refused at the handshake with no data")

        assert not problems, problems
        passed("zero CSP violations and no unexpected console errors")
        elapsed = time.monotonic() - started
        report = {"verdict": "PASS", "checks": checks, "csp_violations": 0, "feed_latency_seconds": round(latency, 2),
                  "elapsed_seconds": round(elapsed, 1), "transport": "Real loopback API with visitor mode on, nothing stubbed"}
        out = Path(os.environ.get("ROOTSENTINEL_BROWSER_EVIDENCE") or state / "evidence"); out.mkdir(parents=True, exist_ok=True)
        (out / "live-feed-browser-report.json").write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
        print(json.dumps(report, indent=2))
        for context in (analyst_context, employee_context, visitor_context):
            context.close()
        browser.close()


if __name__ == "__main__":
    main()
