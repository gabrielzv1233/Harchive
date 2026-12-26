"""Recorder, API server, export profiles and local HAR export."""
import argparse
import asyncio
import ipaddress
import json
import os
import sys
from pathlib import Path

from .store import Store
from .export import export_har


def resolve_record_config(mode=None, domains=None, browser_profile=None, url=None, env=None):
    """Resolve effective mode, domains, browser profile, and start URL from CLI + env."""
    from .login import TALON_BASE, is_talon_url

    source = os.environ if env is None else env
    raw_mode = mode if mode is not None else source.get("HARCHIVE_MODE")
    raw_domains = domains if domains is not None else source.get("HARCHIVE_DOMAINS")
    raw_profile = browser_profile if browser_profile is not None else source.get("HARCHIVE_BROWSER_PROFILE")
    raw_url = url if url is not None else source.get("HARCHIVE_URL")

    if raw_mode is not None and raw_mode.strip():
        resolved_mode = raw_mode.strip().lower()
        if resolved_mode not in ("talon", "generic"):
            raise ValueError("HARCHIVE_MODE/--mode must be 'talon' or 'generic'.")
    else:
        parsed_domains = [x.strip().lower() for x in (raw_domains or "").split(",") if x.strip()]
        if raw_url and not is_talon_url(raw_url, TALON_BASE):
            resolved_mode = "generic"
        elif parsed_domains and "talon.kirkwood.edu" not in parsed_domains:
            resolved_mode = "generic"
        else:
            resolved_mode = "talon"

    if resolved_mode == "talon":
        domains_str = raw_domains if raw_domains is not None and raw_domains.strip() else "talon.kirkwood.edu"
        resolved_url = raw_url if raw_url is not None and raw_url.strip() else TALON_BASE
        resolved_profile = raw_profile if raw_profile is not None and raw_profile.strip() else "Talon"
        if not is_talon_url(resolved_url, TALON_BASE):
            raise ValueError(
                f"Talon mode requires --url/HARCHIVE_URL on {TALON_BASE}; use --mode generic for other sites."
            )
    else:
        domains_str = raw_domains or ""
        if not domains_str.strip():
            raise ValueError("Generic mode requires --domains or HARCHIVE_DOMAINS.")
        resolved_url = raw_url.strip() if raw_url else ""
        resolved_profile = raw_profile if raw_profile is not None and raw_profile.strip() else "Default"

    domain_list = [x.strip().lower() for x in domains_str.split(",") if x.strip()]
    if not domain_list:
        raise ValueError("Specify at least one allowed domain.")
    return resolved_mode, domain_list, resolved_profile, resolved_url


def main():
    from .login import TalonAuthError, load_env, resolve_talon_credentials
    load_env(Path.cwd() / ".env")
    parser = argparse.ArgumentParser(prog="harchive")
    parser.add_argument("--data", default=os.environ.get("HARCHIVE_DATA", str(Path.home()/".harchive")))
    sub = parser.add_subparsers(dest="command", required=True)
    record = sub.add_parser("record", help="Open Chromium and record scoped traffic")
    record.add_argument("--name", default=None)
    record.add_argument("--mode", choices=["talon", "generic"], default=None, help="Recording mode (overrides HARCHIVE_MODE)")
    record.add_argument("--domains", default=None, help="Comma-separated hosts or *.example.org")
    record.add_argument("--browser-profile", default=None)
    record.add_argument("--url", default=None)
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
        try:
            mode, domains, browser_profile, url = resolve_record_config(
                mode=args.mode,
                domains=args.domains,
                browser_profile=args.browser_profile,
                url=args.url,
            )
            username, password = resolve_talon_credentials() if mode == "talon" else (None, None)
            if args.name is None:
                args.name = input("Capture name: ").strip() or "Capture"
            asyncio.run(record(
                store,
                args.name,
                domains,
                browser_profile,
                url,
                args.max_body_mb,
                args.channel,
                args.include_post_data,
                mode=mode,
                manual_login=args.manual_login,
                username=username,
                password=password,
            ))
        except (TalonAuthError, ValueError) as exc:
            print(f"Error: {exc}", file=sys.stderr)
            sys.exit(1)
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
