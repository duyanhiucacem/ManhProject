# Danh sách lỗ hổng cài sẵn (ground truth)

Dùng bảng này làm "đáp án" để đo tỉ lệ phát hiện của từng công cụ trong phần đánh giá.

| ID | Lỗ hổng | Vị trí | OWASP | Công cụ kỳ vọng |
|----|---------|--------|-------|------------------|
| VULN-01 | SQL Injection | POST /login | A03 | Semgrep, ZAP |
| VULN-01b | SQL Injection | GET /search?q= | A03 | Semgrep, ZAP |
| VULN-01c | SQL Injection (f-string) | GET /users/{id} | A03 | Semgrep |
| VULN-02 | BOLA/IDOR + lộ dữ liệu thừa | GET /users/{id} | API1, API3 | Không tool nào (lỗi logic phân quyền) |
| VULN-03 | OS Command Injection | GET /ping?host= | A03 | Semgrep, ZAP |
| VULN-04 | Path Traversal | GET /files?name= | A01 | Semgrep, ZAP |
| VULN-05 | Thư viện có CVE | requirements.txt | A06 | Trivy |
| VULN-06 | Hardcoded secrets (giả) | app/main.py | A02 | Gitleaks, Semgrep |
| VULN-07 | CORS quá lỏng | app/main.py | A05 | Semgrep, ZAP |
| VULN-08 | Mật khẩu lưu plaintext | app/main.py | A02 | Semgrep (custom rule `plaintext-password-storage`) |
| VULN-09 | Dockerfile chạy root | Dockerfile | A05 | Trivy (misconfig) |
| VULN-10 | Thiếu security headers (CSP, X-Frame-Options...) | toàn bộ response | A05 | ZAP |


> `VULN-02` (BOLA/IDOR) cố ý là lỗi **logic nghiệp vụ phân quyền**: các công cụ quét tự động truyền thống không bắt được, do đó hệ thống bổ sung bộ **Security Regression Tests (PoC)** trong `security-tests/test_security_poc.py` để kiểm chứng và chặn ngay ở tầng kiểm thử tự động.
