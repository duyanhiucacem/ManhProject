## 🚫 Security Gate FAILED — `vulnerable-app`

| Critical | High | Medium | Low | Info | Risk score |
|---|---|---|---|---|---|
| 0 | 10 | 4 | 1 | 0 | 105.8 |

**Lý do bị chặn:**
- 10 lỗi mức high (ngưỡng cho phép: 0)
- 2 lỗi thuộc nhóm bị chặn tuyệt đối: secret

**Trạng thái công cụ:** gitleaks: ok, semgrep: ok, trivy: ok, zap: ok

5 lỗi được xác nhận bởi từ 2 công cụ trở lên; 0 lỗi đã chấp nhận rủi ro (baseline); giảm trùng lặp 29% (21 → 15).

| Điểm | Mức độ | Loại | Vị trí | Công cụ |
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

## Đánh giá khớp Ground Truth

| Lỗ hổng | gitleaks | semgrep | trivy | zap |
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

| Công cụ | Phát hiện | Recall | Precision | F1 | Tổng kết quả | Khớp GT | Ngoài GT | Thời gian (s) |
|---|---|---|---|---|---|---|---|---|
| gitleaks | 1/12 | 8% | 100% | 15% | 2 | 2 | 0 | n/a |
| semgrep | 6/12 | 50% | 100% | 67% | 7 | 7 | 0 | n/a |
| trivy | 2/12 | 17% | 100% | 29% | 5 | 5 | 0 | n/a |
| zap | 5/12 | 42% | 100% | 59% | 6 | 6 | 0 | n/a |

**Kết hợp tất cả công cụ:** Recall 10/12 (83%), Precision 100%, F1 91% · Giảm trùng lặp: 29% (21 → 15).

**Không công cụ nào phát hiện (cần code review / test hồi quy bảo mật):** VULN-02 (BOLA/IDOR - GET /users/{id}), VULN-08 (Mat khau luu plaintext (loi logic))