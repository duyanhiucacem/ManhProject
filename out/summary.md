## 🚫 Security Gate FAILED — `vulnerable-app`

| Critical | High | Medium | Low | Info | Risk score |
|---|---|---|---|---|---|
| 0 | 11 | 4 | 1 | 0 | 111.4 |

**Lý do bị chặn:**
- 11 lỗi mức high (ngưỡng cho phép: 0)
- 2 lỗi thuộc nhóm bị chặn tuyệt đối: secret

**Trạng thái công cụ:** gitleaks: ok, semgrep: ok, trivy: ok, zap: ok

4 lỗi được xác nhận bởi từ 2 công cụ trở lên; 0 lỗi đã chấp nhận rủi ro (baseline); giảm trùng lặp 24% (21 → 16).

| Điểm | Mức độ | Loại | Vị trí | Công cụ | Gợi ý khắc phục |
|---|---|---|---|---|---|
| 9.38 | high | secret | `app/main.py:27` | gitleaks, semgrep | Thu hồi secret đã lộ, đưa ra khỏi mã nguồn và nạp qua biến môi trường hoặc Secret Manager. |
| 9.38 | high | secret | `app/main.py:28` | gitleaks, semgrep | Thu hồi secret đã lộ, đưa ra khỏi mã nguồn và nạp qua biến môi trường hoặc Secret Manager. |
| 9.38 | high | cmdi | `GET /ping` | semgrep, zap | Thay shell=True bằng danh sách đối số (shell=False) và kiểm tra chặt định dạng đầu vào theo whitelist. |
| 7.5 | high | sqli | `GET /users/{user_id}` | semgrep | Sử dụng truy vấn tham số hóa (parameterized query / prepared statement), không nối chuỗi trực tiếp vào SQL. |
| 7.5 | high | sqli | `GET /search` | semgrep | Sử dụng truy vấn tham số hóa (parameterized query / prepared statement), không nối chuỗi trực tiếp vào SQL. |
| 7.5 | high | path-traversal | `app/main.py:121` | semgrep | Chuẩn hóa đường dẫn bằng os.path.realpath() và xác minh đường dẫn nằm trong thư mục gốc cho phép. |
| 7.5 | high | vulnerable-dependency | `requirements.txt` | trivy | Nâng cấp thư viện phụ thuộc lên phiên bản đã vá CVE (FixedVersion) và kiểm tra lại với Trivy/SBOM. |
| 7.5 | high | vulnerable-dependency | `requirements.txt` | trivy | Nâng cấp thư viện phụ thuộc lên phiên bản đã vá CVE (FixedVersion) và kiểm tra lại với Trivy/SBOM. |
| 7.5 | high | container-misconfig | `Dockerfile` | trivy | Chạy container bằng user không có quyền root (USER appuser), dùng base image tối giản và thêm HEALTHCHECK. |
| 7.5 | high | sqli | `POST /login` | zap | Sử dụng truy vấn tham số hóa (parameterized query / prepared statement), không nối chuỗi trực tiếp vào SQL. |

## Đánh giá khớp Ground Truth

| Lỗ hổng | gitleaks | semgrep | trivy | zap |
|---|---|---|---|---|
| VULN-01 SQL Injection - POST /login | – | – | – | ✔ |
| VULN-01b SQL Injection - GET /search | – | ✔ | – | – |
| VULN-01c SQL Injection - GET /users/{id} | – | ✔ | – | – |
| VULN-02 BOLA/IDOR - GET /users/{id} | – | – | – | – |
| VULN-03 Command Injection - GET /ping | – | ✔ | – | ✔ |
| VULN-04 Path Traversal - GET /files | – | – | – | ✔ |
| VULN-05 Thu vien co CVE (requirements.txt) | – | – | ✔ | – |
| VULN-06 Hardcoded secrets (app/main.py) | ✔ | ✔ | – | – |
| VULN-07 CORS cho phep moi origin | – | ✔ | – | ✔ |
| VULN-08 Mat khau luu plaintext (loi logic) | – | – | – | – |
| VULN-09 Dockerfile chay bang root | – | – | ✔ | – |
| VULN-10 Thieu security headers | – | – | – | ✔ |

| Công cụ | Phát hiện | Recall | Precision | F1 | Tổng kết quả | Khớp GT | Ngoài GT | Thời gian (s) |
|---|---|---|---|---|---|---|---|---|
| gitleaks | 1/12 | 8% | 100% | 15% | 2 | 2 | 0 | n/a |
| semgrep | 5/12 | 42% | 86% | 56% | 7 | 6 | 1 | n/a |
| trivy | 2/12 | 17% | 100% | 29% | 5 | 5 | 0 | n/a |
| zap | 5/12 | 42% | 100% | 59% | 6 | 6 | 0 | n/a |

**Kết hợp tất cả công cụ:** Recall 10/12 (83%), Precision 94%, F1 88% · Giảm trùng lặp: 24% (21 → 16).

**Không công cụ nào phát hiện (cần code review / test hồi quy bảo mật):** VULN-02 (BOLA/IDOR - GET /users/{id}), VULN-08 (Mat khau luu plaintext (loi logic))