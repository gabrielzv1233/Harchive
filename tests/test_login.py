import asyncio
import http.cookies
import json
import os
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

from harchive.cli import resolve_record_config
from harchive.login import (
    TALON_BASE,
    TalonAuthError,
    authenticate_talon,
    is_login_html,
    is_login_path,
    is_login_redirect,
    is_talon_url,
    load_env,
    normalize_username,
    resolve_talon_credentials,
)
from harchive.privacy import eligible


VALID_USER = "k1234567"
VALID_PASS = "s3cr3t-test-pass!"


class MockTalonState:
    def __init__(self):
        self.sessions = set()
        self.login_page_hits = 0
        self.login_post_hits = 0
        self.whoami_hits = 0
        self.last_posted_user = None
        self.last_origin = None
        self.last_referer = None
        self.redirect_external = False
        self.redirect_307 = False
        self.whoami_html_login = False
        self.next_session_id = 1
        self.lock = threading.Lock()

    def reset_counts(self):
        with self.lock:
            self.login_page_hits = 0
            self.login_post_hits = 0
            self.whoami_hits = 0


def make_handler(state):
    class Handler(BaseHTTPRequestHandler):
        def log_message(self, format, *args):
            pass

        def _session_cookie(self):
            raw = self.headers.get("Cookie", "")
            jar = http.cookies.SimpleCookie()
            jar.load(raw)
            m = jar.get("d2lSessionVal")
            return m.value if m else None

        def _send(self, status, body=b"", content_type="text/plain", headers=None):
            self.send_response(status)
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(len(body)))
            for k, v in (headers or []):
                self.send_header(k, v)
            self.end_headers()
            if body:
                self.wfile.write(body)

        def do_GET(self):
            path = urlsplit(self.path).path
            sess = self._session_cookie()
            with state.lock:
                authed = sess in state.sessions if sess else False
                if path == "/d2l/api/lp/1.0/users/whoami":
                    state.whoami_hits += 1
                    if state.whoami_html_login:
                        html = b'<form action="/d2l/lp/auth/login/login.d2l"><input type="password" name="password"></form>'
                        return self._send(200, html, "text/html; charset=utf-8")
                    if not authed:
                        return self._send(302, b"", headers=[("Location", "/d2l/loginh/")])
                    payload = json.dumps({"Identifier": "998877", "FirstName": "Test", "LastName": "User"}).encode()
                    return self._send(200, payload, "application/json; charset=utf-8")
                if path == "/d2l/loginh/":
                    state.login_page_hits += 1
                    if state.redirect_external:
                        return self._send(302, b"", headers=[("Location", "https://evil.example/login")])
                    html = b'<form method="post" action="/d2l/lp/auth/login/login.d2l"><input name="username"><input type="password" name="password"></form>'
                    return self._send(200, html, "text/html; charset=utf-8")
                if path == "/d2l/home":
                    if not authed:
                        return self._send(302, b"", headers=[("Location", "/d2l/loginh/")])
                    return self._send(200, b"<html><body><h1>Talon Home</h1></body></html>", "text/html; charset=utf-8")
                if path == "/api/data":
                    if not authed:
                        return self._send(401, b'{"error":"unauth"}', "application/json")
                    return self._send(200, b'{"ok":true}', "application/json")
                return self._send(404, b"not found")

        def do_POST(self):
            path = urlsplit(self.path).path
            length = int(self.headers.get("Content-Length", "0"))
            raw = self.rfile.read(length).decode("utf-8", errors="replace")
            if path != "/d2l/lp/auth/login/login.d2l":
                return self._send(404, b"not found")
            form = parse_qs(raw)
            user = (form.get("username") or [""])[0]
            password = (form.get("password") or [""])[0]
            with state.lock:
                state.login_post_hits += 1
                state.last_posted_user = user
                state.last_origin = self.headers.get("Origin")
                state.last_referer = self.headers.get("Referer")
                if state.redirect_307:
                    return self._send(307, b"", headers=[("Location", "/d2l/home")])
                if state.redirect_external:
                    return self._send(302, b"", headers=[("Location", "https://evil.example/callback")])
                if user == VALID_USER and password == VALID_PASS:
                    token = f"sess-{state.next_session_id}"
                    state.next_session_id += 1
                    state.sessions.add(token)
                    return self._send(
                        302,
                        b"",
                        headers=[
                            ("Location", "/d2l/home"),
                            ("Set-Cookie", f"d2lSessionVal={token}; Path=/; Max-Age=3600; HttpOnly"),
                        ],
                    )
                html = b'<form action="/d2l/lp/auth/login/login.d2l"><p>Invalid</p><input type="password" name="password"></form>'
                return self._send(200, html, "text/html; charset=utf-8")

    return Handler


class ConfigAndHelperTests(unittest.TestCase):
    def test_load_env_precedence_and_parsing(self):
        with tempfile.TemporaryDirectory() as tmp:
            env_path = Path(tmp) / ".env"
            env_path.write_text(
                "\ufeff# comment\n\nHARCHIVE_MODE=talon\nTALON_USERNAME='k1234567'\nTALON_PASSWORD=\"pass word\"\nEXISTING=from_file\n",
                encoding="utf-8",
            )
            saved = {k: os.environ.get(k) for k in ("HARCHIVE_MODE", "TALON_USERNAME", "TALON_PASSWORD", "EXISTING")}
            try:
                for k in ("HARCHIVE_MODE", "TALON_USERNAME", "TALON_PASSWORD"):
                    os.environ.pop(k, None)
                os.environ["EXISTING"] = "from_env"
                load_env(env_path)
                self.assertEqual(os.environ["HARCHIVE_MODE"], "talon")
                self.assertEqual(os.environ["TALON_USERNAME"], "k1234567")
                self.assertEqual(os.environ["TALON_PASSWORD"], "pass word")
                self.assertEqual(os.environ["EXISTING"], "from_env")
            finally:
                for k, v in saved.items():
                    if v is None:
                        os.environ.pop(k, None)
                    else:
                        os.environ[k] = v

    def test_normalize_username(self):
        self.assertEqual(normalize_username("1234567"), "k1234567")
        self.assertEqual(normalize_username("K1234567"), "k1234567")
        self.assertEqual(normalize_username("  k1234567 "), "k1234567")
        self.assertEqual(normalize_username("alice.smith"), "alice.smith")
        self.assertIsNone(normalize_username("   "))
        self.assertIsNone(normalize_username(None))

    def test_resolve_talon_credentials_fallback(self):
        self.assertEqual(
            resolve_talon_credentials({"TALON_USERNAME": "1234567", "TALON_PASSWORD": "pw"}),
            ("k1234567", "pw"),
        )
        self.assertEqual(
            resolve_talon_credentials({
                "TALON_USERNAME": "1111111",
                "TALON_PASSWORD": "old",
                "HARCHIVE_USERNAME": "2222222",
                "HARCHIVE_PASSWORD": "new",
            }),
            ("k2222222", "new"),
        )
        self.assertEqual(resolve_talon_credentials({"TALON_USERNAME": "1234567", "TALON_PASSWORD": ""}), ("k1234567", None))

    def test_url_and_login_detectors(self):
        self.assertTrue(is_talon_url(TALON_BASE))
        self.assertTrue(is_talon_url(f"{TALON_BASE}/d2l/home"))
        self.assertFalse(is_talon_url("https://user:pass@talon.kirkwood.edu/d2l/home"))
        self.assertFalse(is_talon_url("http://talon.kirkwood.edu/d2l/home"))
        self.assertFalse(is_talon_url("https://example.org"))
        self.assertTrue(is_login_path("/d2l/loginh/"))
        self.assertTrue(is_login_path("/d2l/lp/auth/login/login.d2l"))
        self.assertFalse(is_login_path("/d2l/home"))
        self.assertTrue(is_login_redirect(302, {"location": "/d2l/loginh/"}))
        self.assertFalse(is_login_redirect(200, {"location": "/d2l/loginh/"}))
        self.assertTrue(is_login_html({"content-type": "text/html"}, '<form action="/d2l/lp/auth/login/login.d2l"><input type="password"></form>'))
        self.assertFalse(is_login_html({"content-type": "application/json"}, '/d2l/lp/auth/login/login.d2l type="password"'))

    def test_resolve_record_config_modes(self):
        self.assertEqual(
            resolve_record_config(env={"HARCHIVE_MODE": "talon"}),
            ("talon", ["talon.kirkwood.edu"], "Talon", TALON_BASE),
        )
        self.assertEqual(
            resolve_record_config(env={}),
            ("talon", ["talon.kirkwood.edu"], "Talon", TALON_BASE),
        )
        self.assertEqual(
            resolve_record_config(
                domains="example.org, *.cdn.example.org",
                url="https://example.org",
                env={"HARCHIVE_MODE": "talon"},
                mode="generic",
            ),
            ("generic", ["example.org", "*.cdn.example.org"], "Default", "https://example.org"),
        )
        self.assertEqual(
            resolve_record_config(env={"HARCHIVE_MODE": "generic", "HARCHIVE_DOMAINS": "example.org"}),
            ("generic", ["example.org"], "Default", ""),
        )
        self.assertEqual(
            resolve_record_config(env={"HARCHIVE_DOMAINS": "example.org", "HARCHIVE_URL": "https://example.org"}),
            ("generic", ["example.org"], "Default", "https://example.org"),
        )
        with self.assertRaises(ValueError):
            resolve_record_config(env={"HARCHIVE_MODE": "invalid"})
        with self.assertRaises(ValueError):
            resolve_record_config(env={"HARCHIVE_MODE": "generic"})
        with self.assertRaises(ValueError):
            resolve_record_config(env={"HARCHIVE_MODE": "talon"}, url="https://example.org")

    def test_auth_paths_excluded(self):
        self.assertFalse(eligible(f"{TALON_BASE}/d2l/loginh/", ["talon.kirkwood.edu"]))
        self.assertFalse(eligible(f"{TALON_BASE}/d2l/lp/auth/login/login.d2l", ["talon.kirkwood.edu"]))
        self.assertTrue(eligible(f"{TALON_BASE}/d2l/home", ["talon.kirkwood.edu"]))


class PlaywrightTalonAuthTests(unittest.TestCase):
    def setUp(self):
        self.state = MockTalonState()
        self.server = ThreadingHTTPServer(("127.0.0.1", 0), make_handler(self.state))
        self.port = self.server.server_address[1]
        self.base_url = f"http://127.0.0.1:{self.port}"
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()
        self.temp = tempfile.TemporaryDirectory()

    def tearDown(self):
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(timeout=5)
        self.temp.cleanup()

    def _profile_dir(self, name="test-profile"):
        path = Path(self.temp.name) / name
        path.mkdir(parents=True, exist_ok=True)
        return str(path)

    def test_fresh_reused_expired_and_persistent_profile(self):
        async def run():
            from playwright.async_api import async_playwright

            profile = self._profile_dir()
            observed_requests = []

            async with async_playwright() as pw:
                # 1. Fresh authentication + auth traffic not emitted as browser requestfinished
                context = await pw.chromium.launch_persistent_context(profile, headless=True)
                try:
                    context.on("requestfinished", lambda req: observed_requests.append(req.url))
                    identity, reused = await authenticate_talon(
                        context,
                        username="1234567",
                        password=VALID_PASS,
                        base_url=self.base_url,
                    )
                    self.assertEqual(identity, "998877")
                    self.assertFalse(reused)
                    self.assertEqual(self.state.login_page_hits, 1)
                    self.assertEqual(self.state.login_post_hits, 1)
                    self.assertEqual(self.state.last_posted_user, VALID_USER)
                    self.assertEqual(self.state.last_origin, self.base_url)
                    self.assertEqual(self.state.last_referer, f"{self.base_url}/d2l/loginh/")
                    self.assertEqual(observed_requests, [])

                    # Verify Chromium page shares the authenticated cookies
                    page = context.pages[0] if context.pages else await context.new_page()
                    await page.goto(f"{self.base_url}/d2l/home", wait_until="domcontentloaded")
                    self.assertTrue(page.url.endswith("/d2l/home"))
                    self.assertIn("Talon Home", await page.content())

                    # 2. Existing authenticated session in same context (no re-login POST)
                    self.state.reset_counts()
                    identity2, reused2 = await authenticate_talon(
                        context,
                        username=None,
                        password=None,
                        base_url=self.base_url,
                    )
                    self.assertEqual(identity2, "998877")
                    self.assertTrue(reused2)
                    self.assertEqual(self.state.whoami_hits, 1)
                    self.assertEqual(self.state.login_post_hits, 0)
                finally:
                    await context.close()

                # 3. Persistent profile reuse across restart (valid persisted cookie)
                context = await pw.chromium.launch_persistent_context(profile, headless=True)
                try:
                    self.state.reset_counts()
                    identity3, reused3 = await authenticate_talon(
                        context,
                        username=None,
                        password=None,
                        base_url=self.base_url,
                    )
                    self.assertEqual(identity3, "998877")
                    self.assertTrue(reused3)
                    self.assertEqual(self.state.whoami_hits, 1)
                    self.assertEqual(self.state.login_post_hits, 0)

                    # 4. Expired session (stale cookie) triggers automatic reauthentication
                    await context.add_cookies([{
                        "name": "d2lSessionVal",
                        "value": "stale-expired-token",
                        "domain": "127.0.0.1",
                        "path": "/",
                    }])
                    self.state.reset_counts()
                    identity4, reused4 = await authenticate_talon(
                        context,
                        username=VALID_USER,
                        password=VALID_PASS,
                        base_url=self.base_url,
                    )
                    self.assertEqual(identity4, "998877")
                    self.assertFalse(reused4)
                    self.assertEqual(self.state.login_page_hits, 1)
                    self.assertEqual(self.state.login_post_hits, 1)
                    cookies = await context.cookies([self.base_url])
                    values = [c["value"] for c in cookies if c["name"] == "d2lSessionVal"]
                    self.assertTrue(values and values[0] != "stale-expired-token")
                finally:
                    await context.close()

        asyncio.run(run())

    def test_invalid_credentials_missing_config_and_redirect_guards(self):
        async def run():
            from playwright.async_api import async_playwright

            profile = self._profile_dir("errors")
            async with async_playwright() as pw:
                context = await pw.chromium.launch_persistent_context(profile, headless=True)
                try:
                    # Missing credentials on fresh profile
                    with self.assertRaises(TalonAuthError) as ctx:
                        await authenticate_talon(context, username="", password="", base_url=self.base_url)
                    self.assertIn("Missing Talon credentials", str(ctx.exception))
                    self.assertEqual(self.state.login_post_hits, 0)

                    # Invalid credentials
                    bad_pass = "wrong-secret-xyz"
                    with self.assertRaises(TalonAuthError) as ctx:
                        await authenticate_talon(context, username=VALID_USER, password=bad_pass, base_url=self.base_url)
                    self.assertNotIn(bad_pass, str(ctx.exception))
                    self.assertNotIn(VALID_USER, str(ctx.exception))
                    self.assertEqual(await context.cookies([self.base_url]), [])

                    # HTML login page returned by whoami triggers re-auth
                    await context.add_cookies([{
                        "name": "d2lSessionVal",
                        "value": "old",
                        "domain": "127.0.0.1",
                        "path": "/",
                    }])
                    self.state.whoami_html_login = True
                    self.state.reset_counts()
                    with self.assertRaises(TalonAuthError):
                        await authenticate_talon(context, username=VALID_USER, password=VALID_PASS, base_url=self.base_url)
                    self.assertEqual(self.state.login_post_hits, 1)
                    self.state.whoami_html_login = False

                    # External redirect rejected
                    self.state.redirect_external = True
                    with self.assertRaises(TalonAuthError) as ctx:
                        await authenticate_talon(context, username=VALID_USER, password=VALID_PASS, base_url=self.base_url)
                    self.assertIn("outside", str(ctx.exception))
                    self.state.redirect_external = False

                    # 307 redirect on POST rejected
                    self.state.redirect_307 = True
                    with self.assertRaises(TalonAuthError) as ctx:
                        await authenticate_talon(context, username=VALID_USER, password=VALID_PASS, base_url=self.base_url)
                    self.assertIn("form-preserving", str(ctx.exception))
                finally:
                    await context.close()

        asyncio.run(run())

    def test_record_talon_mode_and_generic_mode(self):
        from unittest.mock import patch
        from playwright.async_api import async_playwright
        from harchive.recorder import record
        from harchive.store import Store

        data_dir = Path(self.temp.name) / "store"
        store = Store(data_dir)
        inputs = []

        def fake_input(prompt=""):
            inputs.append(prompt)
            return ""

        real_cm = async_playwright

        class HeadlessPlaywright:
            def __init__(self):
                self._cm = real_cm()

            async def __aenter__(self):
                pw = await self._cm.__aenter__()
                orig_launch = pw.chromium.launch_persistent_context

                async def launch_headless(*args, **kwargs):
                    kwargs["headless"] = True
                    return await orig_launch(*args, **kwargs)

                pw.chromium.launch_persistent_context = launch_headless
                return pw

            async def __aexit__(self, *exc):
                return await self._cm.__aexit__(*exc)

        with patch("builtins.input", side_effect=fake_input), patch(
            "playwright.async_api.async_playwright", HeadlessPlaywright
        ):
            # Talon mode: only 1 input() call (to stop recording); no login prompt
            cid = asyncio.run(
                record(
                    store,
                    "Talon E2E",
                    ["127.0.0.1"],
                    "TalonTest",
                    f"{self.base_url}/d2l/home",
                    include_post_data=True,
                    mode="talon",
                    username=VALID_USER,
                    password=VALID_PASS,
                    talon_base=self.base_url,
                )
            )
            self.assertEqual(len(inputs), 1)
            entries = store.preview(cid, {})["items"]
            for item in entries:
                self.assertNotIn("/login", item["url"].lower())
            with store.connect() as db:
                raw_hars = [r[0] for r in db.execute("SELECT har FROM entries WHERE capture_id=?", (cid,))]
            for har in raw_hars:
                self.assertNotIn(VALID_PASS, har)

            # Generic mode: 2 input() calls (start after manual login, then stop), zero Talon login POSTs
            inputs.clear()
            self.state.reset_counts()
            cid2 = asyncio.run(
                record(
                    store,
                    "Generic E2E",
                    ["127.0.0.1"],
                    "GenericTest",
                    f"{self.base_url}/d2l/home",
                    mode="generic",
                    username=VALID_USER,
                    password=VALID_PASS,
                    talon_base=self.base_url,
                )
            )
            self.assertEqual(len(inputs), 2)
            self.assertEqual(self.state.login_post_hits, 0)
            self.assertIsNotNone(cid2)

            # Talon mode with invalid creds fails BEFORE creating any capture row
            before = len(store.captures())
            with self.assertRaises(TalonAuthError):
                asyncio.run(
                    record(
                        store,
                        "Bad Creds",
                        ["127.0.0.1"],
                        "TalonBad",
                        f"{self.base_url}/d2l/home",
                        mode="talon",
                        username=VALID_USER,
                        password="wrong-password",
                        talon_base=self.base_url,
                    )
                )
            self.assertEqual(len(store.captures()), before)

            # Generic mode with domains=example.org-style isolated check passes without Talon
            inputs.clear()
            self.state.reset_counts()
            cid3 = asyncio.run(
                record(
                    store,
                    "Manual Talon",
                    ["127.0.0.1"],
                    "TalonManual",
                    f"{self.base_url}/d2l/home",
                    mode="talon",
                    manual_login=True,
                    username=VALID_USER,
                    password=VALID_PASS,
                    talon_base=self.base_url,
                )
            )
            self.assertEqual(len(inputs), 2)
            self.assertEqual(self.state.login_post_hits, 0)
            self.assertIsNotNone(cid3)


if __name__ == "__main__":
    unittest.main()
