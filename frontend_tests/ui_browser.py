"""
Real-browser UI test (Playwright + headless Chromium).

    BLINDSIG_DEV=1 BLINDSIG_KEY_BITS=2048 PORT=5058 python run.py &
    python frontend_tests/ui_browser.py http://127.0.0.1:5058 [screenshot_dir]
"""
import json
import os
import re
import sys
import urllib.request

from playwright.sync_api import sync_playwright, expect

BASE = sys.argv[1] if len(sys.argv) > 1 else "http://127.0.0.1:5058"
SHOTS = sys.argv[2] if len(sys.argv) > 2 else None
INVITE = os.environ.get("BLINDSIG_INVITE_CODE", "")
URDU = "کینٹین میں مزید سبزیاں ہونی چاہئیں ✓ <b>not html</b>"
passed = []


def ok(name):
    passed.append(name)
    print("  ok  ", name)


def new_page(browser, **kw):
    ctx = browser.new_context(**kw)
    page = ctx.new_page()
    problems = []
    page.add_init_script("window.__csp = []; document.addEventListener('securitypolicyviolation', e => window.__csp.push(e.violatedDirective + ' ' + e.blockedURI));")
    page.on("pageerror", lambda e: problems.append(f"pageerror: {e}"))
    page.on("console", lambda m: problems.append(f"console.{m.type}: {m.text}") if m.type in ("error", "warning") else None)
    return ctx, page, problems


def skip_tour(page):
    page.wait_for_selector(".tour-pop")
    page.keyboard.press("Escape")
    expect(page.locator("#tour-layer")).to_be_hidden()


def login(page, sid, pw="demo123"):
    page.fill("#student-id", sid)
    page.fill("#password", pw)
    page.click("#login-btn")


def shot(page, name):
    if SHOTS:
        page.screenshot(path=f"{SHOTS}/{name}.png", full_page=True)


def admin(path, method="GET"):
    req = urllib.request.Request(BASE + path, method=method, headers={"X-Admin-Token": "dev-admin"})
    return json.load(urllib.request.urlopen(req))


with sync_playwright() as p:
    browser = p.chromium.launch()

    # ---------------------------------------------------------------- 1. tour + happy path
    ctx, page, problems = new_page(browser, viewport={"width": 1280, "height": 900})
    page.goto(BASE)
    page.wait_for_selector(".tour-pop")
    expect(page.locator("#tour-title")).to_have_text("Welcome")
    expect(page.locator(".tour-pop")).not_to_contain_text("false")      # regression: stray "false" in popup
    shot(page, "01-tour-welcome")
    titles = ["Welcome"]
    while page.locator("#tour-next").inner_text() == "Next":
        page.click("#tour-next")
        page.wait_for_timeout(350)
        titles.append(page.locator("#tour-title").inner_text())
        if len(titles) == 3:
            shot(page, "02-tour-steps")
    assert titles[-1] == "You're ready" and len(titles) == 7, titles
    page.click("#tour-next")                                    # "Done"
    expect(page.locator("#tour-layer")).to_be_hidden()
    ok("guided tour: 7 steps, keyboard/buttons, closes")

    page.reload()
    page.wait_for_timeout(900)
    expect(page.locator("#tour-layer")).to_be_hidden()          # not shown again after first visit
    ok("tour not repeated on later visits")

    expect(page.locator("#key-fp")).to_have_text(re.compile(r"^[0-9a-f]{4}( [0-9a-f]{4}){3}$"))
    expect(page.locator("#key-bits")).to_have_text("2048-bit RSA")
    expect(page.locator("#login-form")).to_be_visible()
    expect(page.locator("#write-form")).to_be_hidden()
    shot(page, "03-login")
    ok("key card shows verified fingerprint; login form shown first")

    login(page, "student1", "wrong")
    expect(page.locator("#login-error")).to_contain_text("Wrong student ID or password")
    ok("wrong password -> friendly error")

    login(page, "student1")
    expect(page.locator("#write-form")).to_be_visible()
    expect(page.locator("#who")).to_have_text("student1")
    page.fill("#feedback", URDU)
    expect(page.locator("#counter")).to_contain_text(f"{len(URDU)} / 2000")
    page.click("#send-btn")
    expect(page.locator("#done-card")).to_be_visible(timeout=20000)
    receipt = page.locator("#receipt").inner_text()
    assert re.fullmatch(r"[0-9a-f]{64}", receipt), receipt
    states = page.eval_on_selector_all("#process .row", "els => els.map(e => e.dataset.state)")
    assert states == ["done"] * 7, states
    expect(page.locator("#dean-id")).to_have_text("student1")
    expect(page.locator("#dean-blinded")).not_to_have_text("(waiting)")
    expect(page.locator("#pub-text")).to_have_text(URDU)
    dump = page.locator("#request-dump")
    page.click("#done-card summary")
    assert "Authorization" in dump.inner_text() and '"NOT sent"' in dump.inner_text()
    shot(page, "04-done")
    ok("full flow in the browser: 7/7 steps done, receipt is 64-hex, dean sees ID+blinded, board gets text")

    page.click("#go-board")
    expect(page.locator("#board-list li")).to_have_count(1)
    li = page.locator("#board-list li").first
    expect(li.locator(".tx")).to_have_text(URDU)                  # shown as text, not parsed as HTML
    expect(li).to_have_class("mine")
    assert page.locator("#board-list b").count() == 0
    expect(page.locator("#my-receipts li").first).to_contain_text("counted")
    page.fill("#receipt-input", receipt)
    page.click("#receipt-form button")
    expect(page.locator("#receipt-result")).to_contain_text("Found")
    shot(page, "05-board")
    ok("bulletin board: text rendered safely (no HTML injection), receipt matched as 'yours'")

    page.click("#tab-submit")
    page.reload()
    expect(page.locator("#done-card")).to_be_visible()
    expect(page.locator("#banner")).to_contain_text("already submitted")
    ok("reload: done state restored from this device")

    csp = page.evaluate("window.__csp")
    assert csp == [], csp
    unexpected = [p for p in problems if "status of 401" not in p]       # the 401 is our deliberate wrong password
    assert unexpected == [], unexpected
    ok("no CSP violations, no console errors/warnings, no page errors")
    ctx.close()

    # ---------------------------------------------------------------- 2. double voting
    ctx, page, problems = new_page(browser)
    page.goto(BASE); skip_tour(page)
    login(page, "student1")
    page.fill("#feedback", "second vote attempt")
    page.click("#send-btn")
    expect(page.locator("#process-error")).to_contain_text("already received a signature", timeout=15000)
    expect(page.locator("#write-form")).to_be_visible()           # back to a usable state, nothing stuck
    assert page.evaluate("localStorage.getItem('bs:pending:campus-feedback-fall-2026')") is None
    ok("second vote refused with a clear message; no stuck pending state")
    ctx.close()

    # ---------------------------------------------------------------- 3. network drops the submit -> resume
    ctx, page, problems = new_page(browser)
    page.goto(BASE); skip_tour(page)
    page.route("**/api/submit", lambda r: r.abort())
    login(page, "student2")
    page.fill("#feedback", "Resume after submit failure")
    page.click("#send-btn")
    expect(page.locator("#process-error")).to_contain_text("Cannot reach the server", timeout=20000)
    expect(page.locator("#resume-card")).to_be_visible()
    expect(page.locator("#resume-text")).to_have_text("Resume after submit failure")
    page.unroute("**/api/submit")
    page.reload(); page.wait_for_selector("#resume-card:not([hidden])")      # survives a reload too
    page.click("#resume-btn")
    expect(page.locator("#done-card")).to_be_visible(timeout=15000)
    ok("submit failed -> unfinished card (survives reload) -> Resume finishes with NO login")
    ctx.close()

    # ---------------------------------------------------------------- 4. sign response lost -> resume with login
    ctx, page, problems = new_page(browser)
    page.goto(BASE); skip_tour(page)

    def drop_response(route):
        route.fetch()          # the server DOES process it...
        route.abort()          # ...but the browser never gets the answer

    page.route("**/api/sign", drop_response)
    login(page, "student3")
    page.fill("#feedback", "Lost sign response")
    page.click("#send-btn")
    expect(page.locator("#resume-card")).to_be_visible(timeout=20000)
    page.unroute("**/api/sign")
    page.click("#resume-btn")
    expect(page.locator("#login-form")).to_be_visible()
    login(page, "student3")
    expect(page.locator("#done-card")).to_be_visible(timeout=20000)
    ok("sign response lost -> Resume -> login -> same signature retrieved -> submitted")
    ctx.close()

    # ---------------------------------------------------------------- 5. key rotation warning (key pinning)
    ctx, page, problems = new_page(browser)
    page.goto(BASE); skip_tour(page)
    expect(page.locator("#key-note")).to_contain_text("First visit")
    old_fp = page.locator("#key-fp").inner_text()
    admin("/api/admin/surveys/campus-feedback-fall-2026/rotate", "POST")
    page.reload()
    expect(page.locator("#key-note")).to_contain_text("key changed")
    expect(page.locator("#trust-key")).to_be_visible()
    assert page.locator("#key-fp").inner_text() != old_fp
    shot(page, "06-key-changed")
    login(page, "student4")
    page.fill("#feedback", "blocked until key trusted")
    page.click("#send-btn")
    expect(page.locator("#write-error")).to_contain_text("confirm the dean's key")
    page.click("#trust-key")
    expect(page.locator("#trust-key")).to_be_hidden()
    page.click("#send-btn")
    expect(page.locator("#done-card")).to_be_visible(timeout=20000)
    ok("key rotation: warning shown, sending blocked until trusted, then works under the new key")
    ctx.close()

    # ---------------------------------------------------------------- 6. dean console
    ctx, page, problems = new_page(browser)
    page.goto(BASE); skip_tour(page)
    page.click("#tab-dean")
    page.fill("#admin-token", "wrong")
    page.click("#admin-form button")
    expect(page.locator("#admin-error")).to_contain_text("Admin token rejected")
    page.fill("#admin-token", "dev-admin")
    page.click("#admin-form button")
    expect(page.locator("#admin-out")).to_be_visible()
    assert int(page.locator("#st-issued").inner_text()) == 4
    assert int(page.locator("#st-accepted").inner_text()) == 4
    assert page.locator("#key-list li").count() == 2                  # old (revoked) + new (active)
    shot(page, "07-dean")
    ok("dean console: wrong token rejected; stats 4 issued / 4 accepted; both keys listed")
    ctx.close()

    # ---------------------------------------------------------------- 7. slow mode + mobile layout
    ctx, page, problems = new_page(browser, viewport={"width": 390, "height": 800})
    page.goto(BASE); skip_tour(page)
    login(page, "student5")
    page.check("#slow")
    page.fill("#feedback", "Mobile + slow mode")
    page.click("#send-btn")
    page.wait_for_timeout(1500)
    working = page.eval_on_selector_all("#process .row", "els => els.map(e => e.dataset.state)")
    assert "done" in working and "idle" in working, working            # genuinely paused mid-way
    shot(page, "08-mobile-slow")
    expect(page.locator("#done-card")).to_be_visible(timeout=30000)
    overflow = page.evaluate("document.documentElement.scrollWidth > document.documentElement.clientWidth")
    assert not overflow, "page scrolls sideways on mobile"
    assert page.evaluate("window.__csp") == []
    ok("slow mode pauses between steps; mobile layout has no horizontal overflow")
    ctx.close()

    # ---------------------------------------------------------------- 8. invite-code self-registration
    if INVITE:
        ctx, page, problems = new_page(browser)
        page.goto(BASE); skip_tour(page)
        expect(page.locator("#demo-hint")).to_be_visible()                  # dev server: demo accounts are advertised
        expect(page.locator("#register-hint")).to_be_visible()
        page.click("#show-register")
        expect(page.locator("#register-form")).to_be_visible()
        expect(page.locator("#login-form")).to_be_hidden()
        page.click("#back-to-login")
        expect(page.locator("#login-form")).to_be_visible()
        page.click("#show-register")
        page.fill("#reg-id", "newcomer.01")
        page.fill("#reg-pw", "longenough1")
        page.fill("#reg-invite", "wrong-code")
        page.click("#register-btn")
        expect(page.locator("#register-error")).to_contain_text("Wrong invite code")
        page.fill("#reg-invite", INVITE)
        page.click("#register-btn")
        expect(page.locator("#write-form")).to_be_visible(timeout=15000)
        expect(page.locator("#who")).to_have_text("newcomer.01")
        page.fill("#feedback", "Feedback from a self-registered student")
        page.click("#send-btn")
        expect(page.locator("#done-card")).to_be_visible(timeout=20000)
        shot(page, "09-registered")
        assert page.evaluate("window.__csp") == []
        unexpected = [p for p in problems if "status of 403" not in p]       # the 403 is our deliberate wrong invite code
        assert unexpected == [], unexpected
        ok("registration: wrong invite rejected, right invite creates the account, flow completes")
        ctx.close()
    else:
        print("  (skipped registration test: set BLINDSIG_INVITE_CODE on both the server and this script)")

    browser.close()

print(f"\n{len(passed)} browser checks passed")
