"""Local configuration and standalone Talon authentication via Playwright."""
import os
import re
from urllib.parse import urljoin, urlsplit, urlunsplit

TALON_BASE = "https://talon.kirkwood.edu"
WHOAMI_PATH = "/d2l/api/lp/1.0/users/whoami"
LOGIN_PAGE_PATH = "/d2l/loginh/"
LOGIN_ACTION_PATH = "/d2l/lp/auth/login/login.d2l"
DEFAULT_ACCEPT = "application/json, text/html;q=0.9, */*;q=0.8"
AUTH_TIMEOUT_MS = 30_000
MAX_LOGIN_REDIRECTS = 8
_REDIRECT_STATUSES = (301, 302, 303, 307, 308)


class TalonAuthError(RuntimeError):
    """Secret-free error raised when Talon authentication fails."""


def load_env(path):
    """Load simple KEY=VALUE pairs from a local .env file without overwriting os.environ."""
    if not path.is_file():
        return
    for line in path.read_text(encoding="utf-8-sig").splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        key, sep, value = line.partition("=")
        key = key.strip()
        if sep and key.isidentifier():
            value = value.strip()
            if len(value) >= 2 and value[0] == value[-1] and value[0] in ("'", '"'):
                value = value[1:-1]
            os.environ.setdefault(key, value)


def normalize_username(username):
    """Accept either K-number spelling; keep other login names unchanged."""
    if username is None:
        return None
    username = username.strip()
    match = re.fullmatch(r"[kK]?([0-9]+)", username)
    return "k" + match[1] if match and len(match[1]) == 7 else "K" + match[1] if match else username or None


def resolve_talon_credentials(env=None):
    """Read Talon credentials from process env with legacy HARCHIVE_* fallback."""
    source = os.environ if env is None else env
    username = source.get("HARCHIVE_USERNAME") or source.get("TALON_USERNAME")
    password = source.get("HARCHIVE_PASSWORD") or source.get("TALON_PASSWORD")
    return normalize_username(username), (password if password else None)


def origin_of(url):
    """Return normalized scheme://host[:port] or None for invalid/credentialed URLs."""
    parsed = urlsplit(url)
    if parsed.scheme not in ("http", "https") or not parsed.hostname or parsed.username or parsed.password:
        return None
    host = parsed.hostname.lower()
    if ":" in host:
        host = f"[{host}]"
    port = parsed.port
    default_port = 443 if parsed.scheme == "https" else 80
    netloc = f"{host}:{port}" if port and port != default_port else host
    return f"{parsed.scheme.lower()}://{netloc}"


def is_talon_url(url, base_url=TALON_BASE):
    origin = origin_of(url)
    expected = origin_of(base_url)
    return origin is not None and origin == expected


def is_login_path(url_or_path):
    return urlsplit(url_or_path).path.lower().startswith(("/d2l/login", "/d2l/lp/auth/login/"))


def is_login_redirect(status, headers):
    return status in _REDIRECT_STATUSES and is_login_path(headers.get("location", ""))


def is_login_html(headers, text):
    if "html" not in headers.get("content-type", "").lower():
        return False
    sample = text[:120000].lower()
    return "login/login.d2l" in sample and ('name="password"' in sample or 'type="password"' in sample)


async def _clear_talon_cookies(context, base_url):
    host = urlsplit(base_url).hostname
    if not host:
        return
    pattern = re.compile(r"^\.?" + re.escape(host.lower()) + r"$", re.I)
    await context.clear_cookies(domain=pattern)


async def _whoami(request_ctx, base_url, timeout_ms=AUTH_TIMEOUT_MS):
    response = await request_ctx.get(
        f"{base_url.rstrip('/')}{WHOAMI_PATH}",
        headers={"Accept": DEFAULT_ACCEPT},
        max_redirects=0,
        timeout=timeout_ms,
    )
    try:
        status = response.status
        headers = {k.lower(): v for k, v in response.headers.items()}
        if status in (401, 403) or is_login_redirect(status, headers):
            return None
        if "html" in headers.get("content-type", "").lower():
            if is_login_html(headers, await response.text()):
                return None
        if not 200 <= status < 300:
            raise TalonAuthError(f"Talon returned HTTP {status} during session check.")
        try:
            obj = await response.json()
        except ValueError:
            raise TalonAuthError("Talon identity endpoint returned non-JSON.") from None
        if not isinstance(obj, dict) or not obj.get("Identifier"):
            raise TalonAuthError("Talon identity response lacks Identifier.")
        return str(obj["Identifier"])
    finally:
        await response.dispose()


async def _follow_login(request_ctx, response, method, base_url, timeout_ms=AUTH_TIMEOUT_MS):
    expected_origin = origin_of(base_url)
    current = response
    current_method = method
    try:
        for _ in range(MAX_LOGIN_REDIRECTS):
            status = current.status
            headers = {k.lower(): v for k, v in current.headers.items()}
            if status not in _REDIRECT_STATUSES:
                if not 200 <= status < 300:
                    raise TalonAuthError(f"Talon returned HTTP {status} during login.")
                return
            loc = headers.get("location", "")
            if not loc or "\\" in loc:
                raise TalonAuthError("Talon login redirect lacked a valid Location header.")
            dest = urljoin(current.url or base_url, loc)
            if origin_of(dest) != expected_origin:
                raise TalonAuthError("Login redirected outside the supported Talon origin.")
            if status in (307, 308) and current_method == "POST":
                raise TalonAuthError("Unexpected form-preserving login redirect.")
            parsed = urlsplit(dest)
            dest_clean = urlunsplit((parsed.scheme, parsed.netloc, parsed.path, parsed.query, ""))
            await current.dispose()
            current = None
            current = await request_ctx.get(
                dest_clean,
                headers={"Accept": DEFAULT_ACCEPT},
                max_redirects=0,
                timeout=timeout_ms,
            )
            current_method = "GET"
        raise TalonAuthError("Too many login redirects.")
    finally:
        if current is not None:
            await current.dispose()


async def _login(context, username, password, base_url, timeout_ms=AUTH_TIMEOUT_MS):
    from playwright.async_api import Error as PlaywrightError

    normalized = normalize_username(username)
    if not normalized or not password:
        raise TalonAuthError(
            "Missing Talon credentials: set TALON_USERNAME and TALON_PASSWORD in .env or environment."
        )
    base = base_url.rstrip("/")
    await _clear_talon_cookies(context, base)
    try:
        page_resp = await context.request.get(
            f"{base}{LOGIN_PAGE_PATH}",
            headers={"Accept": DEFAULT_ACCEPT},
            max_redirects=0,
            timeout=timeout_ms,
        )
        await _follow_login(context.request, page_resp, "GET", base, timeout_ms)

        login_resp = await context.request.post(
            f"{base}{LOGIN_ACTION_PATH}",
            form={"username": normalized, "password": password},
            headers={
                "Origin": base,
                "Referer": f"{base}{LOGIN_PAGE_PATH}",
                "Accept": DEFAULT_ACCEPT,
            },
            max_redirects=0,
            max_retries=0,
            timeout=timeout_ms,
        )
        await _follow_login(context.request, login_resp, "POST", base, timeout_ms)

        identity = await _whoami(context.request, base, timeout_ms)
        if not identity:
            raise TalonAuthError("Talon rejected the login credentials.")
        return identity
    except TalonAuthError:
        await _clear_talon_cookies(context, base)
        raise
    except PlaywrightError as exc:
        await _clear_talon_cookies(context, base)
        raise TalonAuthError(f"Talon authentication request failed ({type(exc).__name__}).") from None
    except BaseException:
        await _clear_talon_cookies(context, base)
        raise


async def authenticate_talon(context, *, username=None, password=None, base_url=TALON_BASE, timeout_ms=AUTH_TIMEOUT_MS):
    """Verify existing Talon session cookies or authenticate via Talon's login form.

    Uses Playwright's browser-context APIRequestContext so cookies are shared
    directly with the persistent Chromium profile. Returns (identity_id, reused).
    """
    from playwright.async_api import Error as PlaywrightError

    expected = origin_of(base_url)
    if expected is None:
        raise TalonAuthError("Invalid Talon base URL.")
    if username is None and password is None:
        username, password = resolve_talon_credentials()
    else:
        username = normalize_username(username)
    base = expected
    cookies = await context.cookies([base])
    if cookies:
        try:
            identity = await _whoami(context.request, base, timeout_ms)
        except PlaywrightError as exc:
            raise TalonAuthError(f"Talon session check failed ({type(exc).__name__}).") from None
        if identity:
            return identity, True
    identity = await _login(context, username, password, base, timeout_ms)
    return identity, False
