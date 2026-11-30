"""Persistent SQLite metadata and compressed, content-addressed bodies."""
import json
import sqlite3
import zlib
from contextlib import contextmanager
from datetime import datetime, timezone
from hashlib import sha256
from pathlib import Path
from uuid import uuid4
from .filters import DEFAULT, compile_filter, profile_name

SCHEMA = """
CREATE TABLE IF NOT EXISTS captures (
 id TEXT PRIMARY KEY, name TEXT NOT NULL, started TEXT NOT NULL, ended TEXT,
 domains TEXT NOT NULL, state TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS bodies (
 digest TEXT PRIMARY KEY, size INTEGER NOT NULL, compressed BLOB NOT NULL
);
CREATE TABLE IF NOT EXISTS entries (
 id INTEGER PRIMARY KEY, capture_id TEXT NOT NULL REFERENCES captures(id),
 url TEXT NOT NULL, domain TEXT NOT NULL, method TEXT NOT NULL, resource_type TEXT NOT NULL,
 status INTEGER NOT NULL, mime TEXT NOT NULL, size INTEGER, body_state TEXT NOT NULL,
 digest TEXT REFERENCES bodies(digest), har TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS entries_capture ON entries(capture_id,id);
CREATE INDEX IF NOT EXISTS entries_type ON entries(capture_id,resource_type);
CREATE INDEX IF NOT EXISTS entries_domain ON entries(capture_id,domain);
CREATE TABLE IF NOT EXISTS profiles (
 name TEXT PRIMARY KEY, settings TEXT NOT NULL, updated TEXT NOT NULL
);
"""


def now():
    return datetime.now(timezone.utc).isoformat()


class Store:
    def __init__(self, root):
        self.root = Path(root).expanduser().resolve()
        self.root.mkdir(parents=True, exist_ok=True, mode=0o700)
        self.path = self.root / "archive.sqlite3"
        with self.connect() as db:
            db.execute("PRAGMA journal_mode=WAL")
            db.executescript(SCHEMA)
            db.execute("INSERT OR IGNORE INTO profiles VALUES(?,?,?)",
                       ("Research", json.dumps(DEFAULT), now()))
            db.execute("INSERT OR IGNORE INTO profiles VALUES(?,?,?)",
                       ("Everything", json.dumps({"max_part_mb": 20}), now()))
        if self.path.is_file():
            self.path.chmod(0o600)

    @contextmanager
    def connect(self):
        db = sqlite3.connect(self.path, timeout=30)
        db.row_factory = sqlite3.Row
        db.execute("PRAGMA foreign_keys=ON")
        db.execute("PRAGMA busy_timeout=30000")
        db.execute("PRAGMA synchronous=NORMAL")
        try:
            with db:
                yield db
        finally:
            db.close()

    def begin(self, name, domains):
        cid = uuid4().hex
        with self.connect() as db:
            db.execute("INSERT INTO captures VALUES(?,?,?,?,?,?)",
                       (cid, name, now(), None, json.dumps(domains), "recording"))
        return cid

    def finish(self, cid, state="finished"):
        with self.connect() as db:
            db.execute("UPDATE captures SET ended=?,state=? WHERE id=?", (now(), state, cid))

    def add_batch(self, cid, records):
        with self.connect() as db:
            for meta, entry, body in records:
                digest = None
                if body is not None:
                    digest = sha256(body).hexdigest()
                    if not db.execute("SELECT 1 FROM bodies WHERE digest=?", (digest,)).fetchone():
                        db.execute("INSERT INTO bodies VALUES(?,?,?)",
                                   (digest, len(body), zlib.compress(body, 3)))
                db.execute("""INSERT INTO entries(capture_id,url,domain,method,resource_type,
                           status,mime,size,body_state,digest,har) VALUES(?,?,?,?,?,?,?,?,?,?,?)""",
                           (cid, meta["url"], meta["domain"], meta["method"], meta["resource_type"],
                            meta["status"], meta["mime"], meta["size"], meta["body_state"], digest,
                            json.dumps(entry, ensure_ascii=False, separators=(",", ":"))))

    def captures(self):
        with self.connect() as db:
            return [dict(r) for r in db.execute("""
                SELECT c.*, (SELECT count(*) FROM entries e WHERE e.capture_id=c.id) AS requests,
                (SELECT count(*) FROM entries e WHERE e.capture_id=c.id AND e.body_state='saved') AS saved
                FROM captures c ORDER BY started DESC
                """)]

    def profiles(self):
        with self.connect() as db:
            return [{"name": r["name"], "settings": json.loads(r["settings"]), "updated": r["updated"]}
                    for r in db.execute("SELECT * FROM profiles ORDER BY name")]

    def profile(self, name):
        with self.connect() as db:
            row = db.execute("SELECT settings FROM profiles WHERE name=?", (name,)).fetchone()
        if row is None:
            raise KeyError("Unknown export profile")
        return json.loads(row[0])

    def save_profile(self, name, settings):
        profile_name(name)
        compile_filter(settings)
        with self.connect() as db:
            db.execute("""INSERT INTO profiles VALUES(?,?,?) ON CONFLICT(name)
                       DO UPDATE SET settings=excluded.settings,updated=excluded.updated""",
                       (name, json.dumps(settings), now()))

    def delete_profile(self, name):
        with self.connect() as db:
            if not db.execute("DELETE FROM profiles WHERE name=?", (name,)).rowcount:
                raise KeyError("Unknown export profile")

    def preview(self, cid, settings, limit=100, after=0):
        where, params = compile_filter(settings)
        if type(limit) is not int or not 1 <= limit <= 500 or type(after) is not int or after < 0:
            raise ValueError("Invalid pagination")
        with self.connect() as db:
            self.require_capture(db, cid)
            count = db.execute(f"SELECT count(*) FROM entries WHERE capture_id=? AND ({where})",
                               [cid, *params]).fetchone()[0]
            rows = db.execute(f"""SELECT id,url,domain,method,resource_type,status,mime,size,body_state
                              FROM entries WHERE capture_id=? AND ({where}) AND id>?
                              ORDER BY id LIMIT ?""", [cid, *params, after, limit+1]).fetchall()
            return {"count": count, "items": [dict(r) for r in rows[:limit]],
                    "next": rows[limit-1]["id"] if len(rows)>limit else None}

    @staticmethod
    def require_capture(db, cid):
        if not db.execute("SELECT 1 FROM captures WHERE id=?", (cid,)).fetchone():
            raise KeyError("Unknown capture")

    def rows(self, cid, settings):
        where, params = compile_filter(settings)
        with self.connect() as db:
            self.require_capture(db, cid)
            db.execute("BEGIN")
            query = f"""SELECT e.har,e.body_state,e.digest FROM entries e
                        WHERE capture_id=? AND ({where}) ORDER BY id"""
            for row in db.execute(query, [cid, *params]):
                entry = json.loads(row["har"])
                body = None
                if settings.get("include_bodies", True) and row["digest"]:
                    blob = db.execute("SELECT compressed FROM bodies WHERE digest=?", (row["digest"],)).fetchone()
                    if blob:
                        body = zlib.decompress(blob[0])
                yield entry, body, row["body_state"]
