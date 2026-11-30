import base64
import json
import os
from pathlib import Path
import tempfile
import unittest
import zipfile
import io

from harchive.api import create_app, issue_token
from harchive.export import export_har
from harchive.filters import compile_filter
from harchive.privacy import eligible, safe_url
from harchive.store import Store


class ArchiveTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.store = Store(self.temp.name)
        self.cid = self.store.begin("Fixture", ["example.org"])

    def tearDown(self):
        self.temp.cleanup()

    def add(self, path, resource_type, mime, body):
        meta = {"url": "https://example.org/"+path, "domain": "example.org", "method": "GET",
                "resource_type": resource_type, "status": 200, "mime": mime,
                "size": len(body), "body_state": "saved"}
        entry = {"request": {"url": meta["url"]}, "response": {"content": {"mimeType": mime, "size": len(body)}}}
        self.store.add_batch(self.cid, [(meta, entry, body)])

    def test_profiles_filters_and_dedup(self):
        self.add("a", "xhr", "application/json", b"{}")
        self.add("b", "xhr", "application/json", b"{}")
        self.add("c.css", "stylesheet", "text/css", b"body{}")
        settings = {"include": [{"resource_type": "xhr", "status": {">=": 200}}],
                    "exclude": [{"url": {"contains": "/b"}}]}
        self.store.save_profile("API only", settings)
        self.assertEqual(self.store.profile("API only"), settings)
        self.assertEqual(self.store.preview(self.cid, settings)["count"], 1)
        with self.store.connect() as db:
            self.assertEqual(db.execute("SELECT count(*) FROM bodies").fetchone()[0], 2)
        self.assertEqual(self.store.preview(self.cid, {"exclude": [{"resource_type": "stylesheet"}]})["count"], 2)
        with self.assertRaises(ValueError):
            compile_filter({"include": [{"status; DROP TABLE entries": 1}]})
        with self.assertRaises(ValueError):
            compile_filter({"include": [{"status": "200"}]})

    def test_export_size_and_integrity(self):
        body = os.urandom(600_000)
        self.add("a", "image", "image/png", body)
        self.add("b", "image", "image/png", body)
        self.add("big", "image", "image/png", os.urandom(900_000))
        files, omitted = export_har(self.store, self.cid, {"max_part_mb": 1}, Path(self.temp.name)/"export")
        self.assertEqual(omitted, 1)
        self.assertEqual(len(files), 2)
        entries = []
        for path in files:
            self.assertLessEqual(path.stat().st_size, 1024*1024)
            entries.extend(json.loads(path.read_text())["log"]["entries"])
        self.assertEqual(len(entries), 3)
        self.assertEqual(base64.b64decode(entries[0]["response"]["content"]["text"]), body)
        self.assertEqual(entries[-1]["_bodyState"], "exceeds_export_part_limit")
        self.assertNotIn("text", entries[-1]["response"]["content"])

    def test_metadata_only(self):
        self.add("a", "xhr", "application/json", b"{}")
        files, omitted = export_har(self.store, self.cid, {"include_bodies": False}, Path(self.temp.name)/"meta")
        item = json.loads(files[0].read_text())["log"]["entries"][0]
        self.assertNotIn("text", item["response"]["content"])
        self.assertEqual(item["_bodyState"], "excluded_by_profile")

    def test_auth_and_api(self):
        secret = "fixture-secret-" + "a"*32
        client = create_app(self.store, secret).test_client()
        self.assertEqual(client.get("/api/captures").status_code, 401)
        self.assertEqual(client.get("/api/captures", headers={"Authorization":"Bearer invalid"}).status_code, 401)
        auth = {"Authorization": "Bearer " + issue_token(secret)}
        self.assertEqual(client.get("/api/captures", headers=auth).status_code, 200)
        self.assertEqual(client.get("/api/captures", headers={**auth, "Host":"evil.example"}).status_code, 400)
        self.assertEqual(client.get("/api/captures", headers={**auth, "Origin":"https://evil.example"}).status_code, 403)
        self.assertEqual(client.put("/api/profiles/Custom", json={"include_bodies":False}, headers=auth).status_code, 200)
        self.add("a", "xhr", "application/json", b"{}")
        result = client.post(f"/api/captures/{self.cid}/export", json={"profile":"Custom"}, headers=auth)
        self.assertEqual(result.status_code, 200)
        with zipfile.ZipFile(io.BytesIO(result.data)) as z:
            self.assertEqual(len(z.namelist()), 1)
            entry = json.loads(z.read(z.namelist()[0]))["log"]["entries"][0]
            self.assertNotIn("text", entry["response"]["content"])
        result.close()

    def test_scope_and_redaction(self):
        self.assertTrue(eligible("https://a.example.org/api", ["*.example.org"]))
        self.assertFalse(eligible("https://example.org.evil/api", ["example.org"]))
        self.assertFalse(eligible("https://example.org/loginh/", ["example.org"]))
        url = safe_url("https://user:pass@example.org/api?token=secret&id=12#private")
        self.assertNotIn("secret", url)
        self.assertNotIn("user:pass", url)
        self.assertIn("id=12", url)


if __name__ == "__main__":
    unittest.main()
