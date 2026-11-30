"""JWT-protected API and local export-management UI."""
import os
import tempfile
import zipfile
from pathlib import Path
from urllib.parse import urlsplit
from datetime import datetime, timedelta, timezone

import jwt
from flask import Flask, Response, abort, jsonify, request, stream_with_context

from .export import export_har
from .filters import DEFAULT

ISSUER = "harchive"
AUDIENCE = "harchive-api"


def validate_secret(secret):
    if not isinstance(secret, str) or len(secret.encode()) < 32:
        raise ValueError("HARCHIVE_JWT_SECRET must contain at least 32 bytes")


def issue_token(secret, hours=12, subject="local"):
    validate_secret(secret)
    if type(hours) is not int or not 1 <= hours <= 168:
        raise ValueError("Token lifetime must be 1-168 hours")
    now = datetime.now(timezone.utc)
    return jwt.encode({"sub": subject, "iss": ISSUER, "aud": AUDIENCE,
                       "iat": now, "nbf": now, "exp": now+timedelta(hours=hours)},
                      secret, algorithm="HS256")


def create_app(store, secret=None, allowed_hosts=("localhost", "127.0.0.1", "::1")):
    if secret is not None:
        validate_secret(secret)
    app = Flask(__name__)
    app.config["MAX_CONTENT_LENGTH"] = 128*1024
    hosts = {h.lower() for h in allowed_hosts}

    @app.before_request
    def protect():
        try:
            host = urlsplit("//"+request.host).hostname
            if host not in hosts:
                abort(400)
            origin = request.headers.get("Origin")
            if origin:
                parts = urlsplit(origin)
                if parts.scheme not in ("http", "https") or parts.netloc.lower() != request.host.lower():
                    abort(403)
        except ValueError:
            abort(400)
        if request.path.startswith("/api/") and secret is not None:
            header = request.headers.get("Authorization", "")
            scheme, _, token = header.partition(" ")
            if scheme.lower() != "bearer" or not token or len(token) > 8192:
                return jsonify(error="Bearer token required"), 401, {"WWW-Authenticate": "Bearer"}
            try:
                jwt.decode(token, secret, algorithms=["HS256"], audience=AUDIENCE, issuer=ISSUER,
                           options={"require": ["exp", "iat", "nbf", "sub", "iss", "aud"]})
            except jwt.PyJWTError:
                return jsonify(error="Invalid or expired bearer token"), 401, {"WWW-Authenticate": "Bearer"}

    @app.after_request
    def security_headers(response):
        response.headers["Cache-Control"] = "no-store"
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["Referrer-Policy"] = "no-referrer"
        response.headers["Content-Security-Policy"] = "default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; connect-src 'self'; base-uri 'none'; frame-ancestors 'none'"
        return response

    @app.errorhandler(ValueError)
    def bad_input(exc):
        return jsonify(error=str(exc)), 400

    @app.errorhandler(KeyError)
    def missing(exc):
        return jsonify(error=str(exc.args[0])), 404

    @app.get("/")
    def index():
        return Response(Path(__file__).with_name("index.html").read_text(encoding="utf-8"), mimetype="text/html")

    @app.get("/api/captures")
    def captures():
        return jsonify(store.captures())

    @app.get("/api/profiles")
    def profiles():
        return jsonify(store.profiles())

    @app.put("/api/profiles/<name>")
    def save_profile(name):
        store.save_profile(name, request.get_json())
        return jsonify(saved=name)

    @app.delete("/api/profiles/<name>")
    def delete_profile(name):
        store.delete_profile(name)
        return jsonify(deleted=name)

    def settings(payload):
        if not isinstance(payload, dict):
            raise ValueError("Expected an object")
        if "profile" in payload and "settings" in payload:
            raise ValueError("Choose a saved profile or inline settings")
        return store.profile(payload["profile"]) if "profile" in payload else payload.get("settings", DEFAULT)

    @app.post("/api/captures/<cid>/preview")
    def preview(cid):
        payload = request.get_json()
        return jsonify(store.preview(cid, settings(payload), payload.get("limit", 100), payload.get("after", 0)))

    @app.post("/api/captures/<cid>/export")
    def export(cid):
        payload = request.get_json()
        config = settings(payload)
        temp = tempfile.TemporaryDirectory(prefix="harchive-")
        try:
            paths, omitted = export_har(store, cid, config, temp.name)
            archive = Path(temp.name)/"capture.zip"
            with zipfile.ZipFile(archive, "w", compression=zipfile.ZIP_DEFLATED, compresslevel=3) as output:
                for path in paths:
                    output.write(path, path.name)
        except BaseException:
            temp.cleanup()
            raise

        def stream():
            try:
                with archive.open("rb") as source:
                    while chunk := source.read(1024*1024):
                        yield chunk
            finally:
                temp.cleanup()
        return Response(stream_with_context(stream()), mimetype="application/zip",
                        headers={"Content-Disposition": 'attachment; filename="harchive-export.zip"',
                                 "Content-Length": str(archive.stat().st_size),
                                 "X-Harchive-Parts": str(len(paths)),
                                 "X-Harchive-Omitted-Bodies": str(omitted)})

    return app
