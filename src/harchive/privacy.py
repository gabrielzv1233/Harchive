"""Metadata sanitization. Captured response bodies remain private evidence."""
import re
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

SECRET = re.compile(r"password|passwd|secret|token|cookie|authorization|session|csrf|xsrf|api.?key|signature|credential|assertion|saml|ticket|^code$|^state$|^sig$|^key$", re.I)
AUTH_PATH = re.compile(r"(?:^|/)(?:login[^/]*|logout[^/]*|signin[^/]*|signout[^/]*|oauth[^/]*|oidc|saml[^/]*|authorize|authenticate|token|password[^/]*)(?:/|$)", re.I)
REQUEST_HEADERS = {"accept", "accept-language", "content-type", "content-length", "range", "if-none-match", "if-modified-since", "user-agent", "origin", "referer"}
RESPONSE_HEADERS = {"content-type", "content-length", "content-disposition", "cache-control", "etag", "last-modified", "location", "content-range", "accept-ranges", "content-encoding", "vary"}


def matches_domain(host, pattern):
    host, pattern = host.lower().rstrip("."), pattern.lower().rstrip(".")
    if pattern.startswith("*."):
        return host.endswith("." + pattern[2:])
    return host == pattern


def safe_url(url):
    u = urlsplit(url)
    if u.scheme not in ("http", "https") or not u.hostname:
        return "[REDACTED]"
    netloc = u.hostname
    if ":" in netloc:
        netloc = "[" + netloc + "]"
    if u.port:
        netloc += ":" + str(u.port)
    query = urlencode([(k, "[REDACTED]" if SECRET.search(k) else v)
                       for k, v in parse_qsl(u.query, keep_blank_values=True)])
    return urlunsplit((u.scheme, netloc, u.path, query, ""))


def headers(values, allowed):
    return [{"name": k.lower(), "value": safe_url(v) if k.lower() in ("referer", "location", "origin") and v.startswith(("http://", "https://")) else v}
            for k, v in values.items() if k.lower() in allowed and not SECRET.search(k)]


def eligible(url, domains):
    u = urlsplit(url)
    return (u.scheme in ("http", "https") and bool(u.hostname)
            and any(matches_domain(u.hostname, p) for p in domains)
            and not AUTH_PATH.search(u.path))
