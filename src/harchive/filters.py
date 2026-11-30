"""Validated SQL filters shared by previews and exports; no arbitrary SQL."""
import re

FIELDS = {"domain", "url", "method", "resource_type", "status", "mime", "size", "body_state"}
NUMERIC = {"status", "size"}
MAX_RULES = 64
DEFAULT = {"include": [{"resource_type": {"in": ["document", "xhr", "fetch"]}},
                       {"mime": {"prefix": "image/"}},
                       {"mime": {"in": ["application/pdf", "application/zip", "application/octet-stream",
                                        "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
                                        "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
                                        "application/vnd.openxmlformats-officedocument.presentationml.presentation"]}}],
           "exclude": [], "include_bodies": True, "max_part_mb": 20}


def compile_filter(profile):
    if not isinstance(profile, dict) or set(profile) - {"include", "exclude", "include_bodies", "max_part_mb"}:
        raise ValueError("Invalid profile properties")
    if type(profile.get("include_bodies", True)) is not bool:
        raise ValueError("include_bodies must be boolean")
    mb = profile.get("max_part_mb", 20)
    if type(mb) is not int or not 1 <= mb <= 100:
        raise ValueError("max_part_mb must be 1-100")
    params = []
    count = 0

    def groups(key):
        nonlocal count
        source = profile.get(key, [])
        if not isinstance(source, list) or len(source) > MAX_RULES:
            raise ValueError("Invalid filter groups")
        result = []
        for group in source:
            if not isinstance(group, dict) or not group:
                raise ValueError("Expected nonempty filter object")
            clauses = []
            for field, rule in group.items():
                count += 1
                if count > MAX_RULES or field not in FIELDS:
                    raise ValueError("Unknown field or too many rules")
                if not isinstance(rule, dict):
                    rule = {"=": rule}
                if len(rule) != 1:
                    raise ValueError("Each field requires one operator")
                op, value = next(iter(rule.items()))
                numeric = field in NUMERIC
                col = field
                if op == "in":
                    if not isinstance(value, list) or not 1 <= len(value) <= 100:
                        raise ValueError("in requires a nonempty list")
                    values = value
                else:
                    values = [value]
                if any(type(v) is not int if numeric else not isinstance(v, str) or len(v) > 4096 for v in values):
                    raise ValueError("Invalid filter value")
                if op == "in":
                    clauses.append(f"{col} IN ({','.join('?' for _ in values)})")
                    params.extend(values)
                elif op in ("=", "==", "!=", ">", ">=", "<", "<="):
                    if not numeric and op not in ("=", "==", "!="):
                        raise ValueError("Ordering is numeric only")
                    clauses.append(f"{col} {'=' if op == '==' else op} ?")
                    params.append(value)
                elif not numeric and op in ("prefix", "contains", "glob"):
                    if op == "glob":
                        clauses.append(f"{col} GLOB ?")
                        params.append(value)
                    else:
                        escaped = value.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")
                        clauses.append(f"{col} LIKE ? ESCAPE '\\'")
                        params.append(("%" if op == "contains" else "") + escaped + "%")
                else:
                    raise ValueError("Unsupported filter operator")
            result.append("(" + " AND ".join(clauses) + ")")
        return "(" + " OR ".join(result) + ")" if result else None

    include = groups("include")
    exclude = groups("exclude")
    return " AND ".join(([include] if include else []) + (["NOT COALESCE(" + exclude + ", 0)"] if exclude else [])) or "1", params


def profile_name(name):
    if not isinstance(name, str) or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9 _.-]{0,63}", name):
        raise ValueError("Invalid profile name")
    return name
