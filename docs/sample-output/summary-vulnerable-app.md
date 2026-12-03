## 🚫 Security gate FAILED — `vulnerable-app`

| Critical | High | Medium | Low | Info | Risk score |
|---|---|---|---|---|---|
| 0 | 10 | 5 | 1 | 0 | 109.5 |

**Ly do bi chan:**
- 10 loi muc high (nguong cho phep: 0)
- 2 loi thuoc nhom bi chan tuyet doi: secret

**Trang thai cong cu:** gitleaks: ok, semgrep: ok, trivy: ok, zap: ok

4 loi duoc xac nhan boi tu 2 cong cu tro len; 0 loi da chap nhan rui ro (baseline).

| Diem | Muc do | Loai | Vi tri | Cong cu |
|---|---|---|---|---|
| 9.38 | high | secret | `app/main.py:27` | gitleaks, semgrep |
| 9.38 | high | secret | `app/main.py:28` | gitleaks, semgrep |
| 9.38 | high | cmdi | `GET /ping` | semgrep, zap |
| 9.38 | high | path-traversal | `GET /files` | semgrep, zap |
| 7.5 | high | sqli | `GET /users/{user_id}` | semgrep |
| 7.5 | high | sqli | `GET /search` | semgrep |
| 7.5 | high | vulnerable-dependency | `requirements.txt` | trivy |
| 7.5 | high | vulnerable-dependency | `requirements.txt` | trivy |
| 7.5 | high | container-misconfig | `Dockerfile` | trivy |
| 7.5 | high | sqli | `POST /login` | zap |

## Danh gia khap ground truth

| Lo hong | gitleaks | semgrep | trivy | zap |
|---|---|---|---|---|
| VULN-01 SQL Injection - POST /login | – | – | – | ✔ |
| VULN-01b SQL Injection - GET /search | – | ✔ | – | – |
| VULN-01c SQL Injection - GET /users/{id} | – | ✔ | – | – |
| VULN-02 BOLA/IDOR - GET /users/{id} | – | – | – | – |
| VULN-03 Command Injection - GET /ping | – | ✔ | – | ✔ |
| VULN-04 Path Traversal - GET /files | – | ✔ | – | ✔ |
| VULN-05 Thu vien co CVE (requirements.txt) | – | – | ✔ | – |
| VULN-06 Hardcoded secrets (app/main.py) | ✔ | ✔ | – | – |
| VULN-07 CORS cho phep moi origin | – | ✔ | – | ✔ |
| VULN-08 Mat khau luu plaintext (loi logic) | – | – | – | – |
| VULN-09 Dockerfile chay bang root | – | – | ✔ | – |
| VULN-10 Thieu security headers | – | – | – | ✔ |

| Cong cu | Phat hien | Recall | Tong ket qua | Khop GT | Ngoai GT (can triage) | Thoi gian (s) |
|---|---|---|---|---|---|---|
| gitleaks | 1/12 | 8% | 2 | 2 | 0 | n/a |
| semgrep | 6/12 | 50% | 7 | 7 | 0 | n/a |
| trivy | 2/12 | 17% | 5 | 5 | 0 | n/a |
| zap | 5/12 | 42% | 6 | 6 | 0 | n/a |

**Ket hop tat ca cong cu:** 10/12 (83%).

**Khong cong cu nao phat hien (can code review / pentest thu cong):** VULN-02 (BOLA/IDOR - GET /users/{id}), VULN-08 (Mat khau luu plaintext (loi logic))