## Đánh giá khớp Ground Truth

| Lỗ hổng | gitleaks | semgrep | trivy | zap |
|---|---|---|---|---|
| VULN-01 SQL Injection - POST /login | – | – | – | ✔ |
| VULN-01b SQL Injection - GET /search | – | ✔ | – | ✔ |
| VULN-01c SQL Injection - GET /users/{id} | – | ✔ | – | – |
| VULN-02 BOLA/IDOR - GET /users/{id} | – | – | – | – |
| VULN-03 Command Injection - GET /ping | – | ✔ | – | ✔ |
| VULN-04 Path Traversal - GET /files | – | ✔ | – | – |
| VULN-05 Thu vien co CVE (requirements.txt) | – | – | ✔ | – |
| VULN-06 Hardcoded secrets (app/main.py) | ✔ | ✔ | – | – |
| VULN-07 CORS cho phep moi origin | – | ✔ | – | – |
| VULN-08 Mat khau luu plaintext (loi logic) | – | ✔ | – | – |
| VULN-09 Dockerfile chay bang root | – | – | ✔ | – |
| VULN-10 Thieu security headers | – | – | – | ✔ |

| Công cụ | Phát hiện | Recall | Precision | F1 | Tổng kết quả | Khớp GT | Ngoài GT | Thời gian (s) |
|---|---|---|---|---|---|---|---|---|
| gitleaks | 1/12 | 8% | 100% | 15% | 2 | 2 | 0 | 3 |
| semgrep | 7/12 | 58% | 100% | 73% | 8 | 8 | 0 | 4 |
| trivy | 2/12 | 17% | 100% | 29% | 25 | 25 | 0 | 16 |
| zap | 4/12 | 33% | 24% | 28% | 29 | 7 | 22 | 68 |

**Kết hợp tất cả công cụ:** Recall 11/12 (92%), Precision 63%, F1 75% · Giảm trùng lặp: 20% (75 → 60).

**Không công cụ nào phát hiện (cần code review / test hồi quy bảo mật):** VULN-02 (BOLA/IDOR - GET /users/{id})