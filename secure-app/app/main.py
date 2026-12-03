"""
Secure Demo API - phien ban DA SUA cua vulnerable-app.
Dung de chung minh quality gate cho qua ma an toan (so sanh truoc/sau).
"""
import datetime
import hashlib
import hmac
import os
import re
import secrets
import sqlite3
import subprocess
import time
from collections import defaultdict
from contextlib import asynccontextmanager

import jwt
from fastapi import Depends, FastAPI, HTTPException, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, JSONResponse
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from pydantic import BaseModel, Field


@asynccontextmanager
async def lifespan(_app: FastAPI):
    init_db()
    yield


app = FastAPI(title="Secure Demo API", version="1.0.0", lifespan=lifespan)

# Khoa ky token doc tu bien moi truong, khong hardcode
SECRET_KEY = os.environ.get("SECRET_KEY") or secrets.token_urlsafe(32)
DB_PATH = os.environ.get("DB_PATH", "demo.db")
FILES_DIR = os.path.realpath("files")
ALLOWED_ORIGINS = os.environ.get("ALLOWED_ORIGINS", "http://localhost:3000").split(",")

app.add_middleware(
    CORSMiddleware,
    allow_origins=ALLOWED_ORIGINS,
    allow_credentials=False,
    allow_methods=["GET", "POST"],
    allow_headers=["Authorization", "Content-Type"],
)


@app.middleware("http")
async def security_headers(request: Request, call_next):
    response = await call_next(request)
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Cache-Control"] = "no-store"
    response.headers["Referrer-Policy"] = "no-referrer"
    response.headers["Content-Security-Policy"] = (
        "default-src 'none'; frame-ancestors 'none'"
        if request.url.path not in ("/docs", "/redoc") else
        "default-src 'self' https://cdn.jsdelivr.net 'unsafe-inline'; img-src 'self' data:"
    )
    return response


def get_db():
    return sqlite3.connect(DB_PATH)


def hash_password(password: str, salt: bytes) -> str:
    digest = hashlib.scrypt(password.encode(), salt=salt, n=2**14, r=8, p=1)
    return salt.hex() + "$" + digest.hex()


def verify_password(password: str, stored: str) -> bool:
    salt_hex, _ = stored.split("$")
    return hmac.compare_digest(hash_password(password, bytes.fromhex(salt_hex)), stored)


def init_db():
    conn = get_db()
    conn.execute(
        "CREATE TABLE IF NOT EXISTS users ("
        "id INTEGER PRIMARY KEY, username TEXT UNIQUE, password_hash TEXT, role TEXT, note TEXT)"
    )
    if conn.execute("SELECT COUNT(*) FROM users").fetchone()[0] == 0:
        for username, role in [("admin", "admin"), ("alice", "user"), ("bob", "user")]:
            # Mat khau demo sinh ngau nhien, khong luu plaintext
            pw = os.environ.get(f"{username.upper()}_PASSWORD") or secrets.token_urlsafe(12)
            conn.execute(
                "INSERT INTO users (username, password_hash, role, note) VALUES (?,?,?,?)",
                (username, hash_password(pw, os.urandom(16)), role, f"ghi chu cua {username}"),
            )
        conn.commit()
    conn.close()


bearer = HTTPBearer(auto_error=False)


def current_user(cred: HTTPAuthorizationCredentials = Depends(bearer)):
    if cred is None:
        raise HTTPException(status_code=401, detail="Can dang nhap")
    try:
        return jwt.decode(cred.credentials, SECRET_KEY, algorithms=["HS256"])
    except jwt.PyJWTError:
        raise HTTPException(status_code=401, detail="Token khong hop le")


_attempts = defaultdict(list)


def rate_limit(ip: str, limit: int = 10, window: int = 60):
    now = time.time()
    _attempts[ip] = [t for t in _attempts[ip] if now - t < window]
    if len(_attempts[ip]) >= limit:
        raise HTTPException(status_code=429, detail="Thu lai sau")
    _attempts[ip].append(now)


class LoginRequest(BaseModel):
    username: str = Field(max_length=64)
    password: str = Field(max_length=128)


@app.get("/")
def root():
    return {"message": "Secure Demo API", "docs": "/docs"}


@app.post("/login")
def login(req: LoginRequest, request: Request):
    rate_limit(request.client.host if request.client else "unknown")
    conn = get_db()
    row = conn.execute(
        "SELECT id, username, role, password_hash FROM users WHERE username = ?",
        (req.username,),
    ).fetchone()
    conn.close()
    if not row or not verify_password(req.password, row[3]):
        raise HTTPException(status_code=401, detail="Sai tai khoan hoac mat khau")
    exp = datetime.datetime.now(datetime.timezone.utc) + datetime.timedelta(minutes=30)
    token = jwt.encode({"sub": str(row[0]), "role": row[2], "exp": exp}, SECRET_KEY, algorithm="HS256")
    return {"token": token}


@app.get("/users/{user_id}")
def get_user(user_id: int, user=Depends(current_user)):
    # Chi chinh chu hoac admin moi xem duoc (chong BOLA/IDOR)
    if user["role"] != "admin" and user["sub"] != str(user_id):
        raise HTTPException(status_code=403, detail="Khong co quyen")
    conn = get_db()
    row = conn.execute(
        "SELECT id, username, role, note FROM users WHERE id = ?", (user_id,)
    ).fetchone()
    conn.close()
    if not row:
        raise HTTPException(status_code=404, detail="Khong tim thay")
    return {"id": row[0], "username": row[1], "role": row[2], "note": row[3]}


@app.get("/search")
def search(q: str = "", user=Depends(current_user)):
    conn = get_db()
    rows = conn.execute(
        "SELECT id, username FROM users WHERE username LIKE ?", (f"%{q[:64]}%",)
    ).fetchall()
    conn.close()
    return [{"id": r[0], "username": r[1]} for r in rows]


HOST_RE = re.compile(r"^[A-Za-z0-9.-]{1,253}$")


@app.get("/ping")
def ping(host: str, user=Depends(current_user)):
    if user["role"] != "admin":
        raise HTTPException(status_code=403, detail="Chi admin")
    if not HOST_RE.match(host) or host.startswith("-"):
        raise HTTPException(status_code=422, detail="Host khong hop le")
    out = subprocess.run(
        ["ping", "-c", "1", host], shell=False, capture_output=True, text=True, timeout=10
    )
    return {"output": out.stdout + out.stderr}


@app.get("/files")
def read_file(name: str, user=Depends(current_user)):
    path = os.path.realpath(os.path.join(FILES_DIR, name))
    if not path.startswith(FILES_DIR + os.sep) or not os.path.isfile(path):
        raise HTTPException(status_code=404, detail="Khong co file")
    return FileResponse(path)
