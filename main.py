import hashlib
import hmac
import io
import json
import os
import re
import secrets
import sqlite3
import urllib.error
import urllib.request
from contextlib import contextmanager
from html.parser import HTMLParser
from pathlib import Path

from fastapi import FastAPI, Header, HTTPException
from fastapi.responses import FileResponse, StreamingResponse
from openpyxl import Workbook
from openpyxl.styles import Alignment, Font
from pydantic import BaseModel

BASE = Path(__file__).parent
DB_PATH = BASE / "katha.db"
SECRET_PATH = BASE / ".secret"
TOTAL_DAYS = 10

# Persistent hosted DB (Turso = SQLite in the cloud). Needed on Vercel, where the
# disk is read-only/temporary. If these env vars are unset we use local katha.db.
TURSO_URL = os.environ.get("TURSO_DATABASE_URL", "").replace("libsql://", "https://").rstrip("/")
TURSO_TOKEN = os.environ.get("TURSO_AUTH_TOKEN", "")

app = FastAPI(title="Katha Review")


def _load_secret() -> bytes:
    env = os.environ.get("TOKEN_SECRET") or (TURSO_TOKEN if TURSO_URL else "")
    if env:
        return env.encode()
    if not SECRET_PATH.exists():
        SECRET_PATH.write_text(secrets.token_hex(32))
    return SECRET_PATH.read_text().strip().encode()


SECRET = _load_secret()


class Result:
    def __init__(self, rows=(), lastrowid=None):
        self.rows, self.lastrowid = list(rows), lastrowid

    def fetchone(self):
        return self.rows[0] if self.rows else None

    def fetchall(self):
        return self.rows

    def __iter__(self):
        return iter(self.rows)


def _arg(v):
    if v is None:
        return {"type": "null"}
    if isinstance(v, int):
        return {"type": "integer", "value": str(v)}
    return {"type": "text", "value": str(v)}


def _val(cell):
    t = cell.get("type")
    if t == "null":
        return None
    if t == "integer":
        return int(cell["value"])
    if t == "float":
        return float(cell["value"])
    return cell.get("value")


class RemoteConn:
    """Tiny Turso/libSQL client over its HTTP API (no extra dependencies)."""

    def execute(self, sql, params=()):
        payload = {
            "requests": [
                {"type": "execute", "stmt": {"sql": sql, "args": [_arg(p) for p in params]}},
                {"type": "close"},
            ]
        }
        req = urllib.request.Request(
            TURSO_URL + "/v2/pipeline",
            data=json.dumps(payload).encode(),
            headers={"Authorization": f"Bearer {TURSO_TOKEN}", "Content-Type": "application/json"},
        )
        try:
            with urllib.request.urlopen(req, timeout=20) as resp:
                out = json.load(resp)
        except urllib.error.HTTPError as e:
            raise RuntimeError(f"Turso HTTP {e.code}: {e.read()[:300]!r}")
        first = out["results"][0]
        if first["type"] == "error":
            raise RuntimeError(first["error"]["message"])
        res = first["response"]["result"]
        names = [c["name"] for c in res["cols"]]
        rows = [{n: _val(c) for n, c in zip(names, row)} for row in res["rows"]]
        last = res.get("last_insert_rowid")
        return Result(rows, int(last) if last is not None else None)


class LocalConn:
    def __init__(self, conn):
        self.conn = conn

    def execute(self, sql, params=()):
        cur = self.conn.execute(sql, params)
        return Result(cur.fetchall(), cur.lastrowid)


@contextmanager
def db():
    if TURSO_URL:
        yield RemoteConn()
        return
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON")
    try:
        yield LocalConn(conn)
        conn.commit()
    finally:
        conn.close()


SCHEMA = [
    """CREATE TABLE IF NOT EXISTS users (
        id   INTEGER PRIMARY KEY AUTOINCREMENT,
        name TEXT NOT NULL UNIQUE COLLATE NOCASE
    )""",
    """CREATE TABLE IF NOT EXISTS reviews (
        id          INTEGER PRIMARY KEY AUTOINCREMENT,
        user_id     INTEGER NOT NULL REFERENCES users(id),
        day         INTEGER NOT NULL CHECK (day BETWEEN 1 AND 10),
        review_text TEXT NOT NULL,
        created_at  TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
    )""",
]

with db() as c:
    for stmt in SCHEMA:
        c.execute(stmt)
    cols = {r["name"] for r in c.execute("PRAGMA table_info(users)").fetchall()}
    if "otp_hash" not in cols:  # migrate older DBs
        c.execute("ALTER TABLE users ADD COLUMN otp_hash TEXT")


def hash_otp(otp: str, salt: bytes) -> str:
    return salt.hex() + ":" + hashlib.scrypt(otp.encode(), salt=salt, n=2**14, r=8, p=1).hex()


def check_otp(otp: str, stored: str) -> bool:
    salt_hex, _ = stored.split(":")
    return hmac.compare_digest(hash_otp(otp, bytes.fromhex(salt_hex)), stored)


def make_token(user_id: int) -> str:
    sig = hmac.new(SECRET, str(user_id).encode(), hashlib.sha256).hexdigest()
    return f"{user_id}.{sig}"


def auth(authorization: str | None) -> int:
    try:
        uid, sig = (authorization or "").split(".")
        if hmac.compare_digest(make_token(int(uid)), f"{uid}.{sig}"):
            return int(uid)
    except ValueError:
        pass
    raise HTTPException(401, "Please log in again")


class LoginIn(BaseModel):
    name: str
    otp: str


class ReviewIn(BaseModel):
    day: int
    review_text: str


def clean_review(body: ReviewIn) -> str:
    if not 1 <= body.day <= TOTAL_DAYS:
        raise HTTPException(400, f"Day must be 1-{TOTAL_DAYS}")
    text = body.review_text.strip()
    if not text or text == "<p><br></p>":
        raise HTTPException(400, "Review is empty")
    return text


@app.post("/api/login")
def login(body: LoginIn):
    name = " ".join(body.name.split())
    otp = body.otp.strip()
    if not name:
        raise HTTPException(400, "Name is required")
    if not (otp.isdigit() and len(otp) == 4):
        raise HTTPException(400, "OTP must be 4 digits")
    with db() as c:
        row = c.execute("SELECT id, name, otp_hash FROM users WHERE name = ?", (name,)).fetchone()
        if not row:
            cur = c.execute(
                "INSERT INTO users (name, otp_hash) VALUES (?, ?)",
                (name, hash_otp(otp, secrets.token_bytes(16))),
            )
            uid, created = cur.lastrowid, True
        else:
            uid, name, created = row["id"], row["name"], False
            if row["otp_hash"] is None:  # old user without OTP: first login sets it
                c.execute(
                    "UPDATE users SET otp_hash = ? WHERE id = ?",
                    (hash_otp(otp, secrets.token_bytes(16)), uid),
                )
            elif not check_otp(otp, row["otp_hash"]):
                raise HTTPException(401, "Wrong OTP for this name")
    return {"id": uid, "name": name, "created": created, "token": make_token(uid)}


@app.post("/api/reviews")
def add_review(body: ReviewIn, authorization: str | None = Header(None)):
    uid = auth(authorization)
    text = clean_review(body)
    with db() as c:
        c.execute(
            "INSERT INTO reviews (user_id, day, review_text) VALUES (?, ?, ?)",
            (uid, body.day, text),
        )
    return {"ok": True}


def _check_review(c, review_id, user_id):
    row = c.execute("SELECT user_id FROM reviews WHERE id = ?", (review_id,)).fetchone()
    if not row:
        raise HTTPException(404, "Review not found")
    if row["user_id"] != user_id:
        raise HTTPException(403, "You can only change your own reviews")


@app.put("/api/reviews/{review_id}")
def edit_review(review_id: int, body: ReviewIn, authorization: str | None = Header(None)):
    uid = auth(authorization)
    text = clean_review(body)
    with db() as c:
        _check_review(c, review_id, uid)
        c.execute(
            "UPDATE reviews SET day = ?, review_text = ? WHERE id = ?",
            (body.day, text, review_id),
        )
    return {"ok": True}


@app.delete("/api/reviews/{review_id}")
def delete_review(review_id: int, authorization: str | None = Header(None)):
    uid = auth(authorization)
    with db() as c:
        _check_review(c, review_id, uid)
        c.execute("DELETE FROM reviews WHERE id = ?", (review_id,))
    return {"ok": True}


@app.get("/api/users")
def users_with_reviews():
    with db() as c:
        users = c.execute("SELECT id, name FROM users ORDER BY name").fetchall()
        reviews = c.execute(
            "SELECT id, user_id, day, review_text, created_at FROM reviews ORDER BY day, id"
        ).fetchall()
    by_user = {}
    for r in reviews:
        by_user.setdefault(r["user_id"], []).append(dict(r))
    return [{"id": u["id"], "name": u["name"], "reviews": by_user.get(u["id"], [])} for u in users]


class _Text(HTMLParser):
    """Rich-text HTML -> readable plain text (keeps lists and line breaks)."""

    BLOCKS = {"p", "div", "h1", "h2", "h3", "blockquote", "ol", "ul", "li"}

    def __init__(self):
        super().__init__()
        self.out, self.lists = [], []

    def handle_starttag(self, tag, attrs):
        if tag == "br":
            self.out.append("\n")
        elif tag in ("ol", "ul"):
            self.lists.append([tag, 0])
        elif tag == "li":
            self.out.append("\n")
            if self.lists and self.lists[-1][0] == "ol":
                self.lists[-1][1] += 1
                self.out.append(f"{self.lists[-1][1]}. ")
            else:
                self.out.append("• ")
        elif tag in self.BLOCKS:
            self.out.append("\n")

    def handle_endtag(self, tag):
        if tag in ("ol", "ul") and self.lists:
            self.lists.pop()
        if tag in self.BLOCKS and tag != "li":
            self.out.append("\n")

    def handle_data(self, data):
        self.out.append(data)


def html_to_text(html: str) -> str:
    p = _Text()
    p.feed(html)
    text = "".join(p.out).replace("\xa0", " ")
    return re.sub(r"\n{3,}", "\n\n", text).strip()


@app.get("/api/export")
def export_xlsx():
    users = users_with_reviews()
    wb = Workbook()
    wb.remove(wb.active)
    used = set()
    for u in users:
        base = re.sub(r"[\[\]:*?/\\]", "_", u["name"])[:31] or "User"
        title, n = base, 2
        while title.lower() in used:
            suffix = f" ({n})"
            title, n = base[: 31 - len(suffix)] + suffix, n + 1
        used.add(title.lower())
        ws = wb.create_sheet(title)
        ws.append(["Day", "Name", "Review"])
        for cell in ws[1]:
            cell.font = Font(bold=True)
        for r in u["reviews"]:
            ws.append([f"Day {r['day']}", u["name"], html_to_text(r["review_text"])])
        for row in ws.iter_rows(min_row=2):
            row[2].alignment = Alignment(wrap_text=True, vertical="top")
            row[0].alignment = row[1].alignment = Alignment(vertical="top")
        ws.column_dimensions["A"].width = 10
        ws.column_dimensions["B"].width = 22
        ws.column_dimensions["C"].width = 90
        ws.freeze_panes = "A2"
    if not wb.sheetnames:
        wb.create_sheet("No data").append(["Day", "Name", "Review"])
    buf = io.BytesIO()
    wb.save(buf)
    buf.seek(0)
    return StreamingResponse(
        buf,
        media_type="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
        headers={"Content-Disposition": 'attachment; filename="katha_reviews.xlsx"'},
    )


@app.get("/")
def index():
    return FileResponse(BASE / "static" / "index.html")
