"""QR Price Tags sync server (Vercel serverless function).

Stores ONLY encrypted blobs: the phone encrypts the 4 details with the shop
passcode before upload, so this server and the database never see prices.
Every request must carry the shop token (derived from the passcode on the phone).
The first token ever sent becomes the shop's token.
"""
import base64
import os
import sqlite3
import threading
from dataclasses import dataclass, field

import httpx


@dataclass
class Result:
    rows: list = field(default_factory=list)
    lastrowid: int | None = None
    rowcount: int = 0


class SqliteDB:
    def __init__(self, path: str):
        os.makedirs(os.path.dirname(os.path.abspath(path)), exist_ok=True)
        self.path = path
        self.lock = threading.Lock()

    def _connect(self):
        con = sqlite3.connect(self.path)
        con.row_factory = sqlite3.Row
        return con

    def execute(self, sql: str, params=()) -> Result:
        return self.batch([(sql, params)])[0]

    def batch(self, statements) -> list[Result]:
        """Run several statements in ONE transaction."""
        with self.lock:
            con = self._connect()
            try:
                out = []
                for sql, params in statements:
                    cur = con.execute(sql, tuple(params))
                    out.append(Result([dict(r) for r in cur.fetchall()], cur.lastrowid, cur.rowcount))
                con.commit()
                return out
            except Exception:
                con.rollback()
                raise
            finally:
                con.close()


def _arg(v):
    if v is None:
        return {"type": "null"}
    if isinstance(v, bool):
        return {"type": "integer", "value": str(int(v))}
    if isinstance(v, int):
        return {"type": "integer", "value": str(v)}
    if isinstance(v, float):
        return {"type": "float", "value": v}
    return {"type": "text", "value": str(v)}


def _val(c):
    t = c.get("type")
    if t == "null":
        return None
    if t == "integer":
        return int(c["value"])
    if t == "float":
        return float(c["value"])
    if t == "blob":
        return base64.b64decode(c.get("base64", ""))
    return c.get("value")


class TursoDB:
    def __init__(self, url: str, token: str):
        url = url.strip().replace("libsql://", "https://")
        self.endpoint = url.rstrip("/") + "/v2/pipeline"
        self.client = httpx.Client(timeout=20, headers={"Authorization": f"Bearer {token}"})

    def execute(self, sql: str, params=()) -> Result:
        return self._run([(sql, params)])[0]

    def batch(self, statements) -> list[Result]:
        stmts = [("BEGIN", ())] + list(statements) + [("COMMIT", ())]
        return self._run(stmts)[1:-1]

    def _run(self, statements) -> list[Result]:
        reqs = [{"type": "execute", "stmt": {"sql": s, "args": [_arg(p) for p in ps]}} for s, ps in statements]
        reqs.append({"type": "close"})
        r = self.client.post(self.endpoint, json={"requests": reqs})
        r.raise_for_status()
        out = []
        for res in r.json()["results"][: len(statements)]:
            if res.get("type") == "error":
                raise RuntimeError(res["error"].get("message", "Turso error"))
            result = res["response"]["result"]
            cols = [c.get("name") for c in result.get("cols", [])]
            rows = [dict(zip(cols, [_val(c) for c in row])) for row in result.get("rows", [])]
            lid = result.get("last_insert_rowid")
            out.append(Result(rows, int(lid) if lid else None, result.get("affected_row_count", 0)))
        return out



import hashlib, hmac, os, re
from datetime import datetime, timezone
from fastapi import FastAPI, Header, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel, Field


def make_db():
    url = os.getenv("TURSO_DATABASE_URL", "").strip()
    if url:
        return TursoDB(url, os.getenv("TURSO_AUTH_TOKEN", ""))
    return SqliteDB(os.getenv("DB_PATH", "/tmp/qr-price-tags.db"))


db = make_db()
app = FastAPI(docs_url=None, redoc_url=None)
app.add_middleware(CORSMiddleware, allow_origins=["*"], allow_methods=["*"], allow_headers=["*"])
ID_RE = re.compile(r"^[A-Z0-9]{6,20}$")
_ready = False


def ready():
    global _ready
    if os.getenv("VERCEL") and not (os.getenv("TURSO_DATABASE_URL") and os.getenv("TURSO_AUTH_TOKEN")):
        raise HTTPException(503, "Server database not set up yet (TURSO_AUTH_TOKEN missing)")
    if not _ready:
        db.execute("CREATE TABLE IF NOT EXISTS meta (key TEXT PRIMARY KEY, value TEXT)")
        db.execute("""CREATE TABLE IF NOT EXISTS tags (id TEXT PRIMARY KEY, data TEXT NOT NULL,
                      created_at TEXT NOT NULL, updated_at TEXT NOT NULL)""")
        _ready = True


def now():
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def h(token: str) -> str:
    return hashlib.sha256(("rtc-qr|" + token).encode()).hexdigest()


def check(token: str, claim: bool = False) -> bool:
    """True if token matches. With claim=True, an unclaimed shop takes this token."""
    ready()
    if len(token) < 20:
        raise HTTPException(401, "Missing shop token")
    rows = db.execute("SELECT value FROM meta WHERE key='token'").rows
    if not rows:
        if not claim:
            raise HTTPException(401, "Shop not set up yet")
        db.execute("INSERT OR IGNORE INTO meta(key,value) VALUES('token',?)", (h(token),))
        rows = db.execute("SELECT value FROM meta WHERE key='token'").rows
        return hmac.compare_digest(rows[0]["value"], h(token))
    if not hmac.compare_digest(rows[0]["value"], h(token)):
        raise HTTPException(401, "Wrong passcode")
    return False


class Blob(BaseModel):
    data: str = Field(min_length=10, max_length=4000)


class NewToken(BaseModel):
    token: str = Field(min_length=20, max_length=200)
    tags: list[dict] = []   # re-encrypted tags: [{id, data}]


@app.get("/api/health")
def health():
    return {"app": "qr-price-tags", "ok": True}


@app.post("/api/login")
def login(x_shop_token: str = Header(default="")):
    claimed = check(x_shop_token, claim=True)
    return {"ok": True, "new_shop": claimed}


@app.get("/api/tags")
def list_tags(x_shop_token: str = Header(default="")):
    check(x_shop_token)
    return db.execute("SELECT id,data,updated_at FROM tags ORDER BY updated_at DESC").rows


@app.get("/api/tags/{tid}")
def get_tag(tid: str, x_shop_token: str = Header(default="")):
    check(x_shop_token)
    rows = db.execute("SELECT id,data,updated_at FROM tags WHERE id=?", (tid.upper(),)).rows
    if not rows:
        raise HTTPException(404, "Tag not found (maybe deleted)")
    return rows[0]


@app.put("/api/tags/{tid}")
def put_tag(tid: str, body: Blob, x_shop_token: str = Header(default="")):
    check(x_shop_token)
    tid = tid.upper()
    if not ID_RE.match(tid):
        raise HTTPException(400, "Bad tag id")
    ts = now()
    db.execute("""INSERT INTO tags(id,data,created_at,updated_at) VALUES(?,?,?,?)
                  ON CONFLICT(id) DO UPDATE SET data=excluded.data, updated_at=excluded.updated_at""",
               (tid, body.data, ts, ts))
    return {"ok": True, "updated_at": ts}


@app.delete("/api/tags/{tid}")
def delete_tag(tid: str, x_shop_token: str = Header(default="")):
    check(x_shop_token)
    db.execute("DELETE FROM tags WHERE id=?", (tid.upper(),))
    return {"ok": True}


@app.post("/api/change-passcode")
def change_passcode(body: NewToken, x_shop_token: str = Header(default="")):
    """Swap the token and replace every tag with its re-encrypted version, in one transaction."""
    check(x_shop_token)
    ts = now()
    stmts = [("UPDATE meta SET value=? WHERE key='token'", (h(body.token),))]
    for t in body.tags:
        if ID_RE.match(str(t.get("id", ""))) and isinstance(t.get("data"), str):
            stmts.append(("UPDATE tags SET data=?, updated_at=? WHERE id=?", (t["data"], ts, t["id"])))
    db.batch(stmts)
    return {"ok": True}
