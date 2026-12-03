"""
Kiểm thử hồi quy bảo mật (Security Regression / PoC Tests).

Chứng minh bằng thực nghiệm:
1. Các lỗ hổng trên `vulnerable-app` (bao gồm cả lỗi logic BOLA/IDOR) khai thác được thật.
2. Các bản vá trên `secure-app` chặn được toàn bộ payload khai thác và lỗi phân quyền.
"""
import importlib.util
import os
import sys

import pytest
from fastapi.testclient import TestClient

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))


def _load_app_module(folder: str, module_alias: str):
    main_path = os.path.join(ROOT, folder, "app", "main.py")
    spec = importlib.util.spec_from_file_location(module_alias, main_path)
    mod = importlib.util.module_from_spec(spec)
    sys.modules[module_alias] = mod
    spec.loader.exec_module(mod)
    return mod


def test_vulnerable_app_exploits_succeed(tmp_path, monkeypatch):
    mod = _load_app_module("vulnerable-app", "vuln_app_main")
    monkeypatch.setattr(mod, "DB_PATH", str(tmp_path / "vuln.db"))
    monkeypatch.setattr(mod, "FILES_DIR", os.path.join(ROOT, "vulnerable-app", "files"))

    with TestClient(mod.app) as client:
        # VULN-01: SQL Injection bypass login
        r_login = client.post("/login", json={"username": "admin' --", "password": "wrong"})
        assert r_login.status_code == 200
        assert r_login.json()["username"] == "admin"

        # VULN-02 + VULN-08: BOLA/IDOR không cần token + lộ mật khẩu plaintext
        r_user = client.get("/users/1")
        assert r_user.status_code == 200
        assert r_user.json()["password"] == "admin123"

        # VULN-04: Path Traversal đọc mã nguồn ngoài thư mục files/
        r_file = client.get("/files", params={"name": "../app/main.py"})
        assert r_file.status_code == 200
        assert "Vulnerable Demo API" in r_file.text

        # VULN-10: Thiếu security headers
        r_root = client.get("/")
        assert "content-security-policy" not in {k.lower() for k in r_root.headers}


def test_secure_app_blocks_all_exploits(tmp_path, monkeypatch):
    monkeypatch.setenv("SECRET_KEY", "test-only-secret-key-32-chars-long!!")
    monkeypatch.setenv("ADMIN_PASSWORD", "AdminPass!2026")
    monkeypatch.setenv("ALICE_PASSWORD", "AlicePass!2026")
    monkeypatch.setenv("BOB_PASSWORD", "BobPass!2026")
    monkeypatch.setenv("DB_PATH", str(tmp_path / "secure.db"))

    mod = _load_app_module("secure-app", "secure_app_main")
    monkeypatch.setattr(mod, "DB_PATH", str(tmp_path / "secure.db"))
    monkeypatch.setattr(mod, "FILES_DIR", os.path.realpath(os.path.join(ROOT, "secure-app", "files")))

    with TestClient(mod.app) as client:
        # 1. SQL Injection bị vô hiệu hóa nhờ parameterized query
        r_sqli = client.post("/login", json={"username": "admin' --", "password": "wrong"})
        assert r_sqli.status_code == 401

        # 2. Thiếu JWT token bị từ chối ở mọi endpoint nhạy cảm
        assert client.get("/users/1").status_code == 401
        assert client.get("/search", params={"q": "a"}).status_code == 401
        assert client.get("/files", params={"name": "sample.txt"}).status_code == 401

        # Đăng nhập với tài khoản user thường (alice, id=2)
        r_alice = client.post("/login", json={"username": "alice", "password": "AlicePass!2026"})
        assert r_alice.status_code == 200
        alice_hdr = {"Authorization": f"Bearer {r_alice.json()['token']}"}

        # 3. Chống BOLA/IDOR: alice không thể xem dữ liệu của admin (id=1)
        assert client.get("/users/1", headers=alice_hdr).status_code == 403

        # Xem chính mình thì được phép và không lộ password/password_hash
        r_self = client.get("/users/2", headers=alice_hdr)
        assert r_self.status_code == 200
        body = r_self.json()
        assert body["username"] == "alice"
        assert "password" not in body and "password_hash" not in body

        # 4. Phân quyền theo role: user thường không được gọi /ping
        assert client.get("/ping", params={"host": "127.0.0.1"}, headers=alice_hdr).status_code == 403

        # Đăng nhập admin để kiểm tra input validation & path traversal
        r_admin = client.post("/login", json={"username": "admin", "password": "AdminPass!2026"})
        assert r_admin.status_code == 200
        admin_hdr = {"Authorization": f"Bearer {r_admin.json()['token']}"}

        # 5. Chặn Command Injection payload
        assert client.get("/ping", params={"host": "127.0.0.1;cat /etc/passwd"}, headers=admin_hdr).status_code == 422

        # 6. Chặn Path Traversal, nhưng vẫn cho đọc file hợp lệ
        assert client.get("/files", params={"name": "../app/main.py"}, headers=admin_hdr).status_code == 404
        assert client.get("/files", params={"name": "sample.txt"}, headers=admin_hdr).status_code == 200

        # 7. Đủ Security Headers bảo vệ
        r_root = client.get("/")
        hdrs = {k.lower(): v for k, v in r_root.headers.items()}
        assert hdrs.get("x-content-type-options") == "nosniff"
        assert hdrs.get("x-frame-options") == "DENY"
        assert "content-security-policy" in hdrs
