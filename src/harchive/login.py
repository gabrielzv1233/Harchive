"""Local configuration and optional Talon browser sign-in."""
import os
from urllib.parse import urlsplit

def load_env(path):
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

def trusted(page):
    url = urlsplit(page.url)
    return url.scheme == "https" and url.hostname in {
        "talon.kirkwood.edu", "login.microsoftonline.com",
        "login.kirkwood.edu", "sso.kirkwood.edu"
    } and not url.username and not url.password

async def login_talon(page):
    from playwright.async_api import TimeoutError
    user = os.getenv("HARCHIVE_USERNAME") or os.getenv("TALON_USERNAME")
    password = os.getenv("HARCHIVE_PASSWORD") or os.getenv("TALON_PASSWORD")
    try:
        for _ in range(8):
            if not trusted(page):
                return False
            if urlsplit(page.url).hostname == "talon.kirkwood.edu" and "/d2l/home" in urlsplit(page.url).path:
                return True
            if not user or not password:
                return False
            field = page.locator('input[type="password"]:visible').first
            if await field.count():
                if not trusted(page):
                    return False
                await field.fill(password, timeout=3000)
                await field.press("Enter", timeout=3000)
            else:
                field = page.locator('input[type="email"]:visible, input[name="loginfmt"]:visible, input[name="username"]:visible, input[name="userName"]:visible').first
                if not await field.count():
                    await page.wait_for_timeout(1000)
                    continue
                if not trusted(page):
                    return False
                await field.fill(user, timeout=3000)
                await field.press("Enter", timeout=3000)
            await page.wait_for_timeout(1500)
    except TimeoutError:
        return False
    return False
