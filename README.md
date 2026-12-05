# Hệ thống tự động kiểm thử bảo mật Web/API trong CI/CD (DevSecOps)

Pipeline GitHub Actions chạy Gitleaks, Semgrep, Trivy, OWASP ZAP → chương trình tự viết `security-aggregator`
chuẩn hóa, tương quan, chấm điểm, áp quality gate → dashboard, SARIF, Telegram, bình luận PR.

## Cấu trúc
| Thư mục | Nội dung |
|---|---|
| `.github/workflows/security.yml` | Pipeline CI/CD (SAST, Secret, SCA+SBOM, Image scan, Authenticated DAST, PoC tests) |
| `.github/workflows/scan-external.yml` | Workflow quét theo yêu cầu bất kỳ repo Web/API công khai nào qua URL |
| `vulnerable-app/` | API FastAPI có lỗ hổng cố ý (gate phải FAIL) |
| `secure-app/` | Bản đã sửa (gate phải PASS) |
| `security-aggregator/` | Chương trình tự viết (Python) + test + `policy.yml`, `baseline.yml`, `ground_truth.json` |
| `security-tests/` | Bộ kiểm thử hồi quy bảo mật (PoC SQLi, BOLA/IDOR, Path Traversal, Security Headers) |
| `rules/semgrep/` | Rule Semgrep tự viết (6 rule: SQLi, CMDi, Path Traversal, Secret, CORS, Plaintext Password) |
| `docs/` | Kiến trúc, danh sách lỗ hổng, hướng dẫn bảo vệ, dàn ý báo cáo, kết quả mẫu |

## Chạy aggregator & security tests tại máy
```bash
cd security-aggregator && pip install -r requirements.txt
PYTHONPATH=. python -m pytest tests          # unit test aggregator
cd .. && pip install -r secure-app/requirements.txt -r security-tests/requirements.txt
python -m pytest security-tests -v           # PoC kiểm chứng vulnerable-app vs secure-app
PYTHONPATH=security-aggregator python -m aggregator run \
  --raw security-aggregator/tests/fixtures --target vulnerable-app --source vulnerable-app \
  --ground-truth security-aggregator/ground_truth.json --out out
# mở out/dashboard.html
```

## Thiết lập GitHub
1. Push repo lên GitHub (nhánh `main`). Workflow tự chạy.
2. Settings → Pages → Source: branch `security-history` (sau lần chạy đầu trên main).
3. Settings → Code security → bật Code scanning (để nhận SARIF).
4. Settings → Secrets → thêm `TELEGRAM_BOT_TOKEN`, `TELEGRAM_CHAT_ID` (tùy chọn).
5. (Khuyến nghị) Branch protection: bắt buộc job `Aggregate + Quality gate - secure-app` phải pass.

## Quét mã nguồn dự án Web/API khác
1. Trên GitHub vào tab **Actions** → chọn workflow **Scan External Web/API Repo** → bấm **Run workflow**.
2. Nhập `repo_url` (ví dụ `https://github.com/erev0s/VAmPI`), chọn bộ rule Semgrep theo ngôn ngữ (`p/default`, `p/python`, `p/javascript`, `p/java`...), tùy chọn bật `run_dast` nếu repo có `Dockerfile`.
3. Mặc định `publish_to_pages: true` sẽ tự động gộp kết quả vào trang **Dashboard GitHub Pages** chính (cùng bảng với `vulnerable-app` và `secure-app`), đồng thời lưu `dashboard.html` và SBOM trong Artifacts.

## Trạng thái kiểm chứng (nói rõ để bạn biết cần tự chạy gì)
- **Đã chạy thật trong môi trường phát triển:** Semgrep (rule tự viết), Gitleaks, `secure-app` (test endpoint), aggregator + 11 unit test, dashboard/SARIF/lịch sử.
- **Chưa chạy thật:** Trivy và ZAP (parser viết theo đúng schema JSON, kiểm thử bằng file mẫu tự dựng trong `tests/fixtures`); workflow chưa chạy trên GitHub. Lần chạy đầu có thể cần chỉnh nhỏ (phiên bản image, định dạng báo cáo ZAP).
- Gate của `secure-app` phụ thuộc kết quả thật của Trivy/ZAP: nếu Trivy báo CVE mới trong thư viện, nâng phiên bản trong `secure-app/requirements.txt`.

> CẢNH BÁO: `vulnerable-app` cố ý có lỗ hổng. Chỉ chạy local/CI, không public ra internet.
