# Kiến trúc hệ thống

```mermaid
flowchart LR
  A[Push / Pull Request] --> B[GitHub Actions]
  B --> C1[Gitleaks<br/>secret scan]
  B --> C2[Semgrep<br/>SAST + rule tự viết]
  B --> C3[Trivy<br/>SCA + Dockerfile]
  B --> D[Build + chạy app<br/>container staging]
  D --> E[OWASP ZAP<br/>DAST từ OpenAPI]
  C1 & C2 & C3 & E --> F[security-aggregator<br/>chuẩn hóa → tương quan → baseline → chấm điểm]
  F --> G{Quality gate<br/>policy.yml}
  G -->|FAIL| H[Chặn merge + Telegram]
  G -->|PASS| I[Cho qua]
  F --> J[SARIF → GitHub Security]
  F --> K[Dashboard + lịch sử<br/>GitHub Pages]
  F --> L[Comment vào PR]
```

## Các tầng
| Tầng | Công cụ | Chạy khi nào | Phát hiện |
|---|---|---|---|
| Secret | Gitleaks | mỗi commit | khóa/mật khẩu bị lộ |
| SAST | Semgrep (5 rule tự viết + p/python) | mỗi commit | SQLi, command injection, path traversal, hardcoded secret, CORS |
| SCA | Trivy | mỗi commit | thư viện có CVE, Dockerfile sai cấu hình |
| DAST | OWASP ZAP (API scan) | sau khi build & chạy app | lỗi lúc chạy thật: injection, header, CORS |
| Tổng hợp | security-aggregator (tự viết) | sau tất cả | gộp, chấm điểm, quyết định pass/fail |

## Phần tự phát triển (điểm nhấn của đồ án)
1. **Chuẩn hóa**: 4 định dạng report khác nhau → một `Finding` chung (`models.py`, `parsers.py`).
2. **Tương quan SAST ↔ DAST** (`routes.py`, `engine.py`): dùng AST của Python để biết dòng code nào thuộc endpoint nào
   (hỗ trợ cả `@app.*` lẫn `APIRouter(prefix=...)`), đồng thời gộp các lỗi cấp ứng dụng như CORS. Nhờ đó lỗi Semgrep tìm trong code và lỗi ZAP tìm qua HTTP được **gộp thành một lỗi được xác nhận bởi 2 công cụ**, giảm trùng lặp và tăng độ tin cậy.
3. **Chấm điểm** (`engine.py`): điểm theo mức độ, cộng 25% cho mỗi công cụ xác nhận thêm (tối đa 10); tổng rủi ro mỗi build.
4. **Baseline có hạn & cảnh báo** (`baseline.yml`): chấp nhận rủi ro/false positive kèm lý do, người chịu trách nhiệm và ngày hết hạn; hết hạn tự quay lại gate và cảnh báo sớm khi sắp hết hạn (≤ 7 ngày).
5. **Quality gate fail-closed** (`policy.yml`): thiếu báo cáo của tool bắt buộc → không cho qua (tránh trường hợp tool lỗi mà pipeline vẫn xanh).
6. **Không rò rỉ secret**: report chỉ lưu vị trí, không lưu giá trị secret.
7. **Đánh giá khoa học** (`evaluate.py`): đối chiếu `ground_truth.json` → tính **Recall, Precision, F1-score**, **tỷ lệ giảm trùng lặp (dedupe rate)**, thời gian chạy, lỗi bị bỏ sót.
8. **Supply Chain & Kiểm thử hồi quy bảo mật**: xuất SBOM CycloneDX, quét Docker image (`trivy image`), hỗ trợ Authenticated DAST (ZAP kèm JWT) và bộ PoC `security-tests/` kiểm chứng chống SQLi, Path Traversal, BOLA/IDOR.
9. **Dashboard tĩnh hiện đại + lịch sử** (tiếng Việt có dấu, lọc/tìm kiếm phát hiện, copy fingerprint, dark/light mode), xuất SARIF cho GitHub Code Scanning.

## Hai ứng dụng đối chứng
- `vulnerable-app/`: lỗi cố ý → gate **phải FAIL**.
- `secure-app/`: bản đã sửa (tham số hóa SQL, xác thực JWT, kiểm tra quyền, không shell, chặn path traversal, header bảo mật, Dockerfile non-root) → gate **phải PASS**.
Đây là bằng chứng trước/sau: hệ thống vừa phát hiện lỗi, vừa không chặn nhầm mã an toàn.
