import hashlib
import hmac
import secrets
import sqlite3
from contextlib import contextmanager
from pathlib import Path

from fastapi import FastAPI, Header, HTTPException
from fastapi.responses import FileResponse
from pydantic import BaseModel

BASE = Path(__file__).parent
DB_PATH = BASE / "katha.db"
SECRET_PATH = BASE / ".secret"
TOTAL_DAYS = 10

app = FastAPI(title="Katha Review")

if not SECRET_PATH.exists():
    SECRET_PATH.write_text(secrets.token_hex(32))
SECRET = SECRET_PATH.read_text().strip().encode()


@contextmanager
def db():
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON")
    try:
        yield conn
        conn.commit()
    finally:
        conn.close()


with db() as c:
    c.executescript(
        """
        CREATE TABLE IF NOT EXISTS users (
            id   INTEGER PRIMARY KEY AUTOINCREMENT,
            name TEXT NOT NULL UNIQUE COLLATE NOCASE
        );
        CREATE TABLE IF NOT EXISTS reviews (
            id          INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id     INTEGER NOT NULL REFERENCES users(id),
            day         INTEGER NOT NULL CHECK (day BETWEEN 1 AND 10),
            review_text TEXT NOT NULL,
            created_at  TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
        );
        """
    )
    cols = {r["name"] for r in c.execute("PRAGMA table_info(users)")}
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


@app.get("/")
def index():
    return FileResponse(BASE / "static" / "index.html")
