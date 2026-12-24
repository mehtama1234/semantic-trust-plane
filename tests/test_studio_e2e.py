"""Browser smoke test for the Guide governance studio served at GET /.

Skipped unless the optional `playwright` package and a Chromium build are available:
    pip install -e ".[e2e]" && playwright install chromium
Set PLAYWRIGHT_CHROMIUM_EXECUTABLE to reuse a preinstalled Chromium instead.
"""

from __future__ import annotations

import os
import socket
import threading
import time
from collections.abc import Iterator

import pytest

sync_api = pytest.importorskip("playwright.sync_api")
uvicorn = pytest.importorskip("uvicorn")

from semantic_trust_plane.api import create_app

PAGES = ["home", "how", "evidence", "app", "deck", "test", "no-such-page"]
# Chromium logs failed requests; the test aborts one on purpose to reach the error state.
NETWORK_NOTICE = "Failed to load resource"


def _free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


@pytest.fixture(scope="module")
def base_url() -> Iterator[str]:
    port = _free_port()
    server = uvicorn.Server(
        uvicorn.Config(create_app(), host="127.0.0.1", port=port, log_level="warning")
    )
    thread = threading.Thread(target=server.run, daemon=True)
    thread.start()
    deadline = time.time() + 10
    while not server.started and time.time() < deadline:
        time.sleep(0.05)
    yield f"http://127.0.0.1:{port}/guide/"
    server.should_exit = True
    thread.join(timeout=5)


@pytest.fixture(scope="module")
def browser() -> Iterator[object]:
    exe = os.getenv("PLAYWRIGHT_CHROMIUM_EXECUTABLE") or None
    with sync_api.sync_playwright() as pw:
        try:
            b = pw.chromium.launch(executable_path=exe)
        except sync_api.Error as exc:  # pragma: no cover - depends on the machine
            pytest.skip(f"Chromium not available: {exc}")
        yield b
        b.close()


def _page(browser: object, errors: list[str]) -> object:
    page = browser.new_page(viewport={"width": 1280, "height": 860})
    page.on(
        "console",
        lambda m: m.type == "error" and NETWORK_NOTICE not in m.text and errors.append(m.text),
    )
    page.on("pageerror", lambda e: errors.append(str(e)))
    return page


def test_every_page_loads_without_script_errors(browser: object, base_url: str) -> None:
    errors: list[str] = []
    page = _page(browser, errors)
    page.goto(base_url + "#home")
    page.wait_for_selector("#kpis .kv-v")
    for name in PAGES:
        page.evaluate("h => { location.hash = h }", name)
        page.wait_for_timeout(150)
        visible = page.eval_on_selector_all(
            "section.page", "els => els.filter(s => !s.hidden).map(s => s.id)"
        )
        assert visible == [f"p-{name}" if name != "no-such-page" else "p-404"]
        assert page.evaluate("document.documentElement.scrollWidth") <= 1280
    assert errors == []
    page.close()


def test_studio_states_come_from_real_requests(browser: object, base_url: str) -> None:
    errors: list[str] = []
    page = _page(browser, errors)
    page.goto(base_url + "#home")
    page.click('[data-probe="rls_attack"]')
    page.wait_for_function("document.getElementById('homeStamp').textContent === 'DENIED'")

    page.evaluate("location.hash = 'app'")
    page.wait_for_selector('#view[data-state="empty"]')

    def slow(route: object) -> None:
        time.sleep(0.6)
        route.continue_()

    page.route("**/v1/ask", slow)
    page.click("#askForm button[type=submit]")
    page.wait_for_selector('#view[data-state="loading"] .sk')
    page.wait_for_selector('#view[data-state="populated"]')
    text = page.inner_text("#view")
    assert "VERIFIED" in text and "2,500,000" in text and "1,700,000" in text
    page.unroute("**/v1/ask")

    page.click('[data-tab="gate"]')
    page.route("**/v1/eval", lambda r: r.abort())
    page.click("#gateForm button[type=submit]")
    page.wait_for_selector('#view[data-state="error"] [role=alert]')
    page.unroute("**/v1/eval")
    page.click("#retryBtn")
    page.wait_for_selector('#view[data-state="populated"]', timeout=20000)
    assert "PASS" in page.inner_text("#view .stamp")

    page.wait_for_function("document.getElementById('chainState').textContent.includes('verified')")
    assert errors == []
    page.close()
