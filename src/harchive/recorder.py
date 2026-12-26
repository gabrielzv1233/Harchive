"""Record finished browser requests while the user navigates normally."""
import asyncio
import json
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import parse_qsl, urlsplit

from .privacy import eligible, headers, safe_url, REQUEST_HEADERS, RESPONSE_HEADERS, SECRET
from .filters import profile_name


def redact_json(value):
    if isinstance(value, dict):
        return {k: "[REDACTED]" if SECRET.search(k) else redact_json(v) for k, v in value.items()}
    if isinstance(value, list):
        return [redact_json(v) for v in value]
    return value


def entry_for(request, response, error=None, include_post_data=False):
    url = safe_url(request.url)
    parsed = urlsplit(url)
    req = headers(request.headers, REQUEST_HEADERS)
    res = headers(response.headers, RESPONSE_HEADERS) if response else []
    response_headers = response.headers if response else {}
    mime = response_headers.get("content-type", "").split(";", 1)[0].strip().lower()
    timing = request.timing
    start = timing.get("startTime", -1)
    stamp = datetime.fromtimestamp(start/1000, timezone.utc).isoformat() if start > 0 else datetime.now(timezone.utc).isoformat()
    def duration(a, b):
        x, y = timing.get(a, -1), timing.get(b, -1)
        return max(0, y-x) if x >= 0 and y >= 0 else -1
    timings = {"blocked": -1, "dns": duration("domainLookupStart", "domainLookupEnd"),
               "connect": duration("connectStart", "connectEnd"),
               "ssl": duration("secureConnectionStart", "connectEnd"),
               "send": 0, "wait": duration("requestStart", "responseStart"),
               "receive": duration("responseStart", "responseEnd")}
    entry = {"startedDateTime": stamp, "time": max(0, timing.get("responseEnd", -1)),
             "request": {"method": request.method, "url": url, "httpVersion": "",
                         "cookies": [], "headers": req, "queryString": [{"name": k, "value": v} for k,v in parse_qsl(parsed.query, keep_blank_values=True)],
                         "headersSize": -1, "bodySize": -1},
             "response": {"status": response.status if response else 0,
                          "statusText": response.status_text if response else "",
                          "httpVersion": "", "cookies": [], "headers": res,
                          "content": {"size": -1, "mimeType": mime or "application/octet-stream"},
                          "redirectURL": next((h["value"] for h in res if h["name"] == "location"), ""),
                          "headersSize": -1, "bodySize": -1},
             "cache": {}, "timings": timings, "_resourceType": request.resource_type}
    if include_post_data and request.method not in ("GET", "HEAD"):
        post = request.post_data
        mime = request.headers.get("content-type", "").split(";", 1)[0].lower()
        if post and len(post.encode("utf-8")) <= 65536:
            try:
                if mime == "application/json" or mime.endswith("+json"):
                    body = json.dumps(redact_json(json.loads(post)), ensure_ascii=False, separators=(",", ":"))
                    entry["request"]["postData"] = {"mimeType": mime, "text": body}
                elif mime == "application/x-www-form-urlencoded":
                    params = [{"name": k, "value": "[REDACTED]" if SECRET.search(k) else v}
                              for k, v in parse_qsl(post, keep_blank_values=True, max_num_fields=1000)]
                    entry["request"]["postData"] = {"mimeType": mime, "params": params}
            except (ValueError, RecursionError):
                entry["_postDataState"] = "unavailable"
    if error:
        entry["_failure"] = "request_failed"
    meta = {"url": url, "domain": parsed.hostname or "", "method": request.method,
            "resource_type": request.resource_type, "status": entry["response"]["status"],
            "mime": mime, "size": None, "body_state": "unavailable"}
    return meta, entry


async def record(store, name, domains, browser_profile, start_url, max_body_mb=16, channel=None, include_post_data=False, auto_login=True):
    from playwright.async_api import async_playwright
    profile_name(browser_profile)
    if not domains or any(not d or "/" in d or ":" in d for d in domains):
        raise ValueError("Specify allowed domains, e.g. talon.kirkwood.edu or *.example.org")
    if type(max_body_mb) is not int or not 1 <= max_body_mb <= 100:
        raise ValueError("max_body_mb must be 1-100")
    maximum = max_body_mb*1024*1024
    profile_path = store.root / "profiles" / browser_profile
    profile_path.mkdir(parents=True, exist_ok=True, mode=0o700)
    async with async_playwright() as pw:
        context = await pw.chromium.launch_persistent_context(
            str(profile_path), headless=False, accept_downloads=True,
            **({"channel": channel} if channel else {}))
        cid = None
        tasks = set()
        queue = asyncio.Queue(maxsize=32)
        gate = asyncio.Semaphore(8)
        writer = None
        accepting = False
        counts = {"requests": 0, "saved": 0, "unavailable": 0, "oversized": 0, "errors": 0}
        try:
            page = context.pages[0] if context.pages else await context.new_page()
            if start_url:
                await page.goto(start_url, wait_until="domcontentloaded")
            from .login import login_talon
            logged_in = False
            if auto_login and start_url and urlsplit(start_url).hostname == "talon.kirkwood.edu":
                print("Checking Talon login...", flush=True)
                logged_in = await login_talon(page)
            if logged_in:
                print("Login successful.", flush=True)
            else:
                print("Sign in normally. Login is NOT recorded. Press Enter here to begin capture.", flush=True)
                await asyncio.to_thread(input)
            cid = await asyncio.to_thread(store.begin, name, domains)

            async def write():
                while True:
                    first = await queue.get()
                    if first is None:
                        return
                    batch = [first]
                    stopping = False
                    while len(batch) < 32:
                        try:
                            row = await asyncio.wait_for(queue.get(), timeout=0.15)
                        except asyncio.TimeoutError:
                            break
                        if row is None:
                            stopping = True
                            break
                        batch.append(row)
                    await asyncio.to_thread(store.add_batch, cid, batch)
                    counts["requests"] += len(batch)
                    for meta, _, _ in batch:
                        state = meta["body_state"]
                        counts[state if state in ("saved", "oversized") else "unavailable"] += 1
                    if stopping:
                        return

            writer = asyncio.create_task(write())

            async def save(request, failed, skip_body):
                try:
                    async with gate:
                        response = None if failed else await request.response()
                        meta, entry = entry_for(request, response, failed, include_post_data)
                        body = None
                        if response:
                            length = response.headers.get("content-length", "")
                            # Content-Length can describe compressed bytes; actual
                            # bytes are checked again after body retrieval.
                            if length.isdecimal() and int(length) > maximum:
                                meta["body_state"] = "oversized"
                                meta["size"] = int(length)
                            elif skip_body:
                                meta["body_state"] = "backlog"
                            elif 300 <= response.status < 400:
                                meta["body_state"] = "redirect"
                            else:
                                try:
                                    data = await response.body()
                                    meta["size"] = len(data)
                                    if len(data) <= maximum:
                                        body = data
                                        meta["body_state"] = "saved"
                                    else:
                                        meta["body_state"] = "oversized"
                                except Exception:
                                    meta["body_state"] = "body_unavailable"
                        if meta["size"] is not None:
                            entry["response"]["content"]["size"] = meta["size"]
                    await queue.put((meta, entry, body))
                except Exception:
                    counts["errors"] += 1

            def schedule(request, failed=False):
                if not accepting or not eligible(request.url, domains):
                    return
                if len(tasks) >= 512:
                    counts["errors"] += 1
                    return
                task = asyncio.create_task(save(request, failed, len(tasks) >= 64))
                tasks.add(task)
                task.add_done_callback(tasks.discard)

            context.on("requestfinished", schedule)
            context.on("requestfailed", lambda request: schedule(request, True))
            accepting = True
            print(f"Recording {cid}. Browse normally, then press Enter here to stop. No HAR is generated yet.", flush=True)
            stop = asyncio.create_task(asyncio.to_thread(input))
            done, _ = await asyncio.wait((stop, writer), return_when=asyncio.FIRST_COMPLETED)
            accepting = False
            if writer in done:
                await writer
                raise RuntimeError("Capture writer stopped unexpectedly")
            await stop
            # Keep the browser alive while retrieving bodies for finished requests.
            if tasks:
                pending = asyncio.gather(*list(tasks))
                done, _ = await asyncio.wait((pending, writer), return_when=asyncio.FIRST_COMPLETED)
                if writer in done:
                    await writer
                    raise RuntimeError("Capture writer stopped unexpectedly")
                await pending
            await queue.put(None)
            await writer
            await asyncio.to_thread(store.finish, cid)
            print(f"Capture saved: {cid} | {counts}", flush=True)
            return cid
        except BaseException:
            accepting = False
            for task in list(tasks):
                task.cancel()
            if writer and not writer.done():
                writer.cancel()
            if cid:
                await asyncio.to_thread(store.finish, cid, "interrupted")
            raise
        finally:
            await context.close()
