"""Recorder, API server, export profiles and local HAR export."""
import argparse
import asyncio
import ipaddress
import json
import os
from pathlib import Path

from .store import Store
from .export import export_har


def main():
    from .login import load_env
    load_env(Path.cwd() / ".env")
    parser = argparse.ArgumentParser(prog="harchive")
    parser.add_argument("--data", default=os.environ.get("HARCHIVE_DATA", str(Path.home()/".harchive")))
    sub = parser.add_subparsers(dest="command", required=True)
    record = sub.add_parser("record", help="Open Chromium and record scoped traffic")
    record.add_argument("--name", default=None)
    record.add_argument("--domains", default=os.environ.get("HARCHIVE_DOMAINS", "talon.kirkwood.edu"), help="Comma-separated hosts or *.example.org")
    record.add_argument("--browser-profile", default=os.environ.get("HARCHIVE_BROWSER_PROFILE", "Talon"))
    record.add_argument("--url", default=os.environ.get("HARCHIVE_URL", "https://talon.kirkwood.edu"))
    record.add_argument("--manual-login", action="store_true")
    record.add_argument("--channel", choices=["chrome", "msedge", "chromium"])
    record.add_argument("--max-body-mb", type=int, default=16)
    record.add_argument("--include-post-data", action="store_true", help="Retain redacted JSON/form request data; review before sharing")
    serve = sub.add_parser("serve", help="Start HTTP API and export UI")
    serve.add_argument("--host", default="127.0.0.1")
    serve.add_argument("--port", type=int, default=8765)
    serve.add_argument("--allowed-hosts", default="localhost,127.0.0.1,::1")
    token = sub.add_parser("token", help="Issue JWT using HARCHIVE_JWT_SECRET")
    token.add_argument("--hours", type=int, default=12)
    token.add_argument("--subject", default="local")
    sub.add_parser("captures")
    sub.add_parser("profiles")
    profile = sub.add_parser("save-profile")
    profile.add_argument("name")
    profile.add_argument("json_file", type=Path)
    export = sub.add_parser("export")
    export.add_argument("capture_id")
    export.add_argument("--profile", default="Research")
    export.add_argument("--output", required=True, type=Path)
    args = parser.parse_args()
    secret = os.environ.get("HARCHIVE_JWT_SECRET")
    if args.command == "token":
        from .api import issue_token
        if not secret:
            parser.error("Set HARCHIVE_JWT_SECRET first")
        print(issue_token(secret, args.hours, args.subject))
        return
    store = Store(args.data)
    if args.command == "record":
        from .recorder import record
        if args.name is None:
            args.name = input("Capture name: ").strip() or "Capture"
        domains = [x.strip().lower() for x in args.domains.split(",") if x.strip()]
        asyncio.run(record(store, args.name, domains, args.browser_profile,
                           args.url, args.max_body_mb, args.channel, args.include_post_data, auto_login=not args.manual_login))
    elif args.command == "serve":
        from .api import create_app
        from waitress import serve
        try:
            loopback = ipaddress.ip_address(args.host).is_loopback
        except ValueError:
            loopback = args.host == "localhost"
        if not loopback and not secret:
            parser.error("Remote binding requires HARCHIVE_JWT_SECRET and a TLS reverse proxy")
        hosts = [x.strip() for x in args.allowed_hosts.split(",") if x.strip()]
        if not loopback:
            print("Remote bind: use a TLS reverse proxy. Never expose plain HTTP bearer credentials publicly.")
        print(f"Harchive listening on {args.host}:{args.port}")
        serve(create_app(store, secret, hosts), host=args.host, port=args.port, threads=4)
    elif args.command == "captures":
        print(json.dumps(store.captures(), indent=2))
    elif args.command == "profiles":
        print(json.dumps(store.profiles(), indent=2))
    elif args.command == "save-profile":
        store.save_profile(args.name, json.loads(args.json_file.read_text(encoding="utf-8")))
    elif args.command == "export":
        paths, omitted = export_har(store, args.capture_id, store.profile(args.profile), args.output)
        print(f"Exported {len(paths)} HAR parts; {omitted} oversized bodies omitted.")


if __name__ == "__main__":
    main()
