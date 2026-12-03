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