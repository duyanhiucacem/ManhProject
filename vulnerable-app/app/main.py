"""
Vulnerable Demo API - CO TINH chua loi bao mat de lam doi tuong kiem thu.
CANH BAO: Chi dung cho muc dich hoc tap / demo. KHONG deploy ra internet.
Danh sach loi: xem docs/VULNERABILITIES.md
"""
import os
import sqlite3
import subprocess

from fastapi import FastAPI, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse
from pydantic import BaseModel

app = FastAPI(title="Vulnerable Demo API", version="1.0.0")

# [VULN-07] CORS qua long: cho phep moi origin
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# [VULN-06] Hardcoded secrets (GIA, chi de Gitleaks/Semgrep phat hien)
SECRET_KEY = "k3Jd8Fq1Zx7Vb2Nm9Lp4Rt6Yw0Hs5Ca"
API_KEY = "x7Kp9Qm2Vw4Zr8Tn1Bc6Ys3Dh5Jf0Lg"

DB_PATH = "demo.db"
FILES_DIR = "files"


def get_db():
    return sqlite3.connect(DB_PATH)


@app.on_event("startup")
def init_db():
    conn = get_db()
    conn.execute(
        "CREATE TABLE IF NOT EXISTS users ("
        "id INTEGER PRIMARY KEY, username TEXT, password TEXT, role TEXT, note TEXT)"
    )
    if conn.execute("SELECT COUNT(*) FROM users").fetchone()[0] == 0:
        # [VULN-08] Mat khau luu plaintext
        conn.executemany(
            "INSERT INTO users (username, password, role, note) VALUES (?,?,?,?)",
            [
                ("admin", "admin123", "admin", "thong tin noi bo cua admin"),
                ("alice", "alice123", "user", "ghi chu rieng cua alice"),
                ("bob", "bob123", "user", "ghi chu rieng cua bob"),
            ],
        )
        conn.commit()
    conn.close()


class LoginRequest(BaseModel):
    username: str
    password: str


@app.get("/")
def root():
    return {"message": "Vulnerable Demo API", "docs": "/docs"}


# [VULN-01] SQL Injection (OWASP A03) - noi chuoi truc tiep vao cau SQL
@app.post("/login")
def login(req: LoginRequest):
    conn = get_db()
    query = (
        f"SELECT id, username, role FROM users "
        f"WHERE username = '{req.username}' AND password = '{req.password}'"
    )
    row = conn.execute(query).fetchone()
    conn.close()
    if not row:
        raise HTTPException(status_code=401, detail="Sai tai khoan hoac mat khau")
    return {"id": row[0], "username": row[1], "role": row[2], "token": SECRET_KEY}


# [VULN-02] BOLA/IDOR (API1) + Excessive Data Exposure (API3): khong xac thuc, tra ca password
@app.get("/users/{user_id}")
def get_user(user_id: int):
    conn = get_db()
    row = conn.execute(f"SELECT * FROM users WHERE id = {user_id}").fetchone()
    conn.close()
    if not row:
        raise HTTPException(status_code=404, detail="Khong tim thay")
    return {
        "id": row[0], "username": row[1], "password": row[2],
        "role": row[3], "note": row[4],
    }


# [VULN-01b] SQL Injection qua query string
@app.get("/search")
def search(q: str = ""):
    conn = get_db()
    rows = conn.execute(
        f"SELECT id, username FROM users WHERE username LIKE '%{q}%'"
    ).fetchall()
    conn.close()
    return [{"id": r[0], "username": r[1]} for r in rows]


# [VULN-03] OS Command Injection (A03) - shell=True voi input nguoi dung
@app.get("/ping")
def ping(host: str):
    try:
        out = subprocess.run(
            f"ping -c 1 {host}", shell=True, capture_output=True, text=True, timeout=5
        )
        return {"output": out.stdout + out.stderr}
    except subprocess.TimeoutExpired:
        return {"output": "ping timeout"}


# [VULN-04] Path Traversal (A01) - khong chuan hoa duong dan
@app.get("/files")
def read_file(name: str):
    path = os.path.join(FILES_DIR, name)
    if not os.path.exists(path):
        raise HTTPException(status_code=404, detail="Khong co file")
    return FileResponse(path)
