"""Generate standalone HAR files on demand, bounded by serialized size."""
import base64
import json
from pathlib import Path
from .filters import compile_filter

PREFIX = b'{"log":{"version":"1.2","creator":{"name":"Harchive","version":"0.1.0"},"entries":['
SUFFIX = b']}}'


def encode_entry(entry, body, state, include_bodies):
    content = entry["response"]["content"]
    entry["_bodyState"] = state if include_bodies else "excluded_by_profile"
    if body is not None:
        mime = content.get("mimeType", "").lower()
        if mime.startswith("text/") or any(x in mime for x in ("json", "xml", "javascript")):
            try:
                content["text"] = body.decode("utf-8")
            except UnicodeDecodeError:
                content["text"] = base64.b64encode(body).decode("ascii")
                content["encoding"] = "base64"
        else:
            content["text"] = base64.b64encode(body).decode("ascii")
            content["encoding"] = "base64"
    return json.dumps(entry, ensure_ascii=False, separators=(",", ":")).encode("utf-8")


def export_har(store, cid, settings, directory):
    compile_filter(settings)
    directory = Path(directory)
    directory.mkdir(parents=True, exist_ok=True)
    maximum = settings.get("max_part_mb", 20) * 1024 * 1024
    paths = []
    stream = None
    length = count = 0
    omitted = 0
    try:
        for entry, body, state in store.rows(cid, settings):
            data = encode_entry(entry, body, state, settings.get("include_bodies", True))
            if len(data) + len(PREFIX) + len(SUFFIX) > maximum:
                # Preserve request/response evidence even when an individual body
                # cannot fit in a single valid HAR part.
                entry["response"]["content"].pop("text", None)
                entry["response"]["content"].pop("encoding", None)
                entry["_bodyState"] = "exceeds_export_part_limit"
                data = json.dumps(entry, ensure_ascii=False, separators=(",", ":")).encode()
                omitted += 1
                if len(data) + len(PREFIX) + len(SUFFIX) > maximum:
                    raise ValueError("An individual metadata record exceeds the export part limit")
            if stream is None or length + (1 if count else 0) + len(data) + len(SUFFIX) > maximum:
                if stream is not None:
                    stream.write(SUFFIX)
                    stream.close()
                path = directory / f"capture-{cid}-part-{len(paths)+1:04d}.har"
                stream = path.open("xb")
                paths.append(path)
                stream.write(PREFIX)
                length, count = len(PREFIX), 0
            if count:
                stream.write(b",")
                length += 1
            stream.write(data)
            length += len(data)
            count += 1
        if stream is None:
            path = directory / f"capture-{cid}-part-0001.har"
            with path.open("xb") as empty:
                empty.write(PREFIX+SUFFIX)
            paths.append(path)
        else:
            stream.write(SUFFIX)
    except BaseException:
        if stream is not None:
            stream.close()
        for path in paths:
            path.unlink(missing_ok=True)
        raise
    finally:
        if stream is not None:
            stream.close()
    return paths, omitted
