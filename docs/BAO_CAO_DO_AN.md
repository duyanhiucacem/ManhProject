# BÁO CÁO ĐỒ ÁN TỐT NGHIỆP

**TRƯỜNG ĐẠI HỌC THỦY LỢI**  
**KHOA CÔNG NGHỆ THÔNG TIN**  

---

**TÊN ĐỀ TÀI:**  
**XÂY DỰNG HỆ THỐNG TỰ ĐỘNG KIỂM THỬ BẢO MẬT CHO ỨNG DỤNG WEB/API TRONG MÔI TRƯỜNG CI/CD**

- **Sinh viên thực hiện:** Phan Văn Mạnh  
- **Lớp:** 64ANM2  
- **Mã sinh viên:** 2251272725  
- **Email:** phanmanh1060@gmail.com  
- **Giảng viên hướng dẫn:** Đỗ Trường Xuân  

---

## MỤC LỤC (TÓM TẮT)

- Danh mục từ viết tắt
- Chương 1. Mở đầu
- Chương 2. Cơ sở lý thuyết
- Chương 3. Khảo sát và lựa chọn công cụ
- Chương 4. Phân tích và thiết kế hệ thống
- Chương 5. Cài đặt hệ thống
- Chương 6. Thực nghiệm và đánh giá
- Chương 7. Kết luận và hướng phát triển
- Tài liệu tham khảo

---

## DANH MỤC TỪ VIẾT TẮT

| Từ viết tắt | Tiếng Anh | Nghĩa tiếng Việt |
|---|---|---|
| API | Application Programming Interface | Giao diện lập trình ứng dụng |
| AST | Abstract Syntax Tree | Cây cú pháp trừu tượng |
| BOLA | Broken Object Level Authorization | Lỗi phân quyền mức đối tượng |
| CI/CD | Continuous Integration / Continuous Delivery | Tích hợp liên tục / Triển khai liên tục |
| CMDi | OS Command Injection | Lỗi chèn lệnh hệ điều hành |
| CORS | Cross-Origin Resource Sharing | Chia sẻ tài nguyên liên nguồn |
| CVE | Common Vulnerabilities and Exposures | Danh mục lỗ hổng bảo mật đã biết |
| CWE | Common Weakness Enumeration | Danh mục điểm yếu phần mềm phổ biến |
| DAST | Dynamic Application Security Testing | Kiểm thử bảo mật ứng dụng động |
| DevSecOps | Development, Security, and Operations | Tích hợp bảo mật vào quy trình phát triển và vận hành |
| FP / FN | False Positive / False Negative | Cảnh báo giả / Bỏ sót lỗ hổng |
| IDOR | Insecure Direct Object Reference | Tham chiếu đối tượng trực tiếp không an toàn |
| JWT | JSON Web Token | Chuỗi mã thông báo xác thực định dạng JSON |
| OWASP | Open Worldwide Application Security Project | Dự án bảo mật ứng dụng web mở toàn cầu |
| PoC | Proof of Concept | Mã/kịch bản kiểm chứng khai thác thực tế |
| PR | Pull Request | Yêu cầu hợp nhất mã nguồn |
| SARIF | Static Analysis Results Interchange Format | Định dạng chuẩn trao đổi kết quả phân tích tĩnh |
| SAST | Static Application Security Testing | Kiểm thử bảo mật ứng dụng tĩnh |
| SBOM | Software Bill of Materials | Danh mục thành phần phần mềm |
| SCA | Software Composition Analysis | Phân tích thành phần phụ thuộc phần mềm |
| SQLi | SQL Injection | Lỗi chèn mã truy vấn SQL |

---

## CHƯƠNG 1. MỞ ĐẦU

### 1.1. Bối cảnh và đặt vấn đề
Trong phát triển phần mềm hiện đại, các ứng dụng Web và dịch vụ API (RESTful API) được phát hành liên tục thông qua quy trình CI/CD với tần suất nhiều bản cập nhật mỗi ngày. Tuy nhiên, nếu hoạt động kiểm thử bảo mật vẫn thực hiện thủ công ở giai đoạn cuối trước khi phát hành (pentest truyền thống), đội ngũ phát triển thường gặp ba vấn đề lớn:
1. **Phát hiện muộn và chi phí sửa cao:** Lỗ hổng chỉ được phát hiện khi mã nguồn đã hoàn thiện hoặc đã triển khai, buộc phải sửa lại kiến trúc hoặc trì hoãn phát hành.
2. **Thiếu tính nhất quán và khó kiểm soát:** Mỗi công cụ quét riêng lẻ (quét mã nguồn, quét thư viện, quét lỗ hổng khi chạy, quét lộ khóa bí mật) xuất ra định dạng báo cáo khác nhau, nhiều cảnh báo trùng lặp hoặc cảnh báo giả gây quá tải cho lập trình viên.
3. **Thiếu cơ chế chặn tự động:** Nếu không có ngưỡng kiểm soát chất lượng bảo mật (Quality Gate), mã nguồn chứa lỗ hổng nghiêm trọng vẫn có thể được hợp nhất vào nhánh chính.

Từ thực tế đó, mô hình **DevSecOps** ("Shift-Left Security") ra đời nhằm đưa hoạt động kiểm thử bảo mật vào sớm và tự động hóa ngay trong từng bước của pipeline CI/CD.

### 1.2. Mục tiêu đề tài
Đề tài *"Xây dựng hệ thống tự động kiểm thử bảo mật cho ứng dụng Web/API trong môi trường CI/CD"* hướng tới các mục tiêu cụ thể:
1. Nghiên cứu tổng quan về DevSecOps, quy trình CI/CD và các phương pháp kiểm thử bảo mật Web/API (SAST, DAST, SCA, quét secret, kiểm thử logic API) theo chuẩn OWASP Top 10 và OWASP API Security Top 10.
2. Khảo sát, lựa chọn và tích hợp các công cụ mã nguồn mở tiêu biểu (**Gitleaks, Semgrep, Trivy, OWASP ZAP**) vào pipeline **GitHub Actions**.
3. Thiết kế và tự xây dựng chương trình tổng hợp kết quả **`security-aggregator`** (Python) có khả năng chuẩn hóa báo cáo đa công cụ, tương quan liên kết SAST↔DAST qua cây cú pháp AST, chấm điểm rủi ro, quản lý ngoại lệ có thời hạn (*baseline*) và cung cấp **gợi ý khắc phục** chuẩn hóa.
4. Xây dựng cơ chế **Quality Gate** theo chính sách *fail-closed* tự động chặn build khi có lỗ hổng nghiêm trọng hoặc thiếu báo cáo công cụ, kèm phản hồi trực tiếp trên Pull Request, GitHub Code Scanning (SARIF) và Telegram.
5. Xây dựng Dashboard tĩnh trực quan kèm lịch sử biến động qua các build, bổ sung tầng kiểm thử hồi quy bảo mật (**PoC tests**) cho các lỗi logic nghiệp vụ (BOLA/IDOR).
6. Thực nghiệm đối chứng trên hai ứng dụng mẫu (`vulnerable-app` và `secure-app`) để đánh giá hiệu quả qua các chỉ số Recall, Precision, F1-score, tỷ lệ giảm trùng lặp và thời gian thực thi.

### 1.3. Đối tượng và phạm vi nghiên cứu
- **Đối tượng nghiên cứu:** Quy trình CI/CD trên GitHub Actions, các công cụ kiểm thử bảo mật tự động (Gitleaks, Semgrep, Trivy, OWASP ZAP) và ứng dụng Web/API xây dựng bằng Python/FastAPI.
- **Phạm vi thực nghiệm:** Hệ thống thử nghiệm trong môi trường cô lập (container Docker trong CI/CD) với hai ứng dụng đối chứng gồm `vulnerable-app` (cài sẵn 12 lỗ hổng đại diện thuộc OWASP Top 10:2021 và OWASP API Security Top 10:2023) và `secure-app` (phiên bản đã khắc phục toàn bộ lỗi).

### 1.4. Đóng góp chính của đồ án
1. Tích hợp thành công pipeline DevSecOps nhiều tầng hoàn chỉnh (Static Scan + SBOM + Image Scan + Authenticated DAST + Security Regression PoC Tests) trên GitHub Actions.
2. Tự phát triển bộ **`security-aggregator`** giải quyết bài toán phân mảnh của nhiều công cụ rời rạc: tương quan SAST↔DAST bằng AST (hỗ trợ cả `APIRouter`), chấm điểm độ tin cậy đa công cụ, baseline có hạn kèm cảnh báo hết hạn, Quality Gate fail-closed, xuất chuẩn SARIF 2.1.0 và Dashboard HTML tiếng Việt tương tác được.
3. Viết bộ **6 rule Semgrep tùy biến** và bộ **PoC kiểm thử hồi quy** để bổ sung cho những điểm mù mà scanner mặc định hay bỏ sót (`VULN-01`, `VULN-02`, `VULN-08`).

---

## CHƯƠNG 2. CƠ SỞ LÝ THUYẾT

### 2.1. Tổng quan về DevSecOps và nguyên lý Shift-Left Security
- **CI/CD (Continuous Integration / Continuous Delivery):** Tự động hóa quá trình tích hợp mã nguồn, chạy kiểm thử và đóng gói/triển khai mỗi khi có commit hoặc Pull Request.
- **DevSecOps:** Mở rộng mô hình DevOps bằng cách nhúng bảo mật vào mọi pha của vòng đời phát triển phần mềm (SDLC), biến bảo mật thành trách nhiệm chung thay vì chỉ dồn sang đội kiểm thử vào giai đoạn cuối.
- **Shift-Left Security:** Đẩy hoạt động kiểm thử bảo mật về phía "bên trái" (giai đoạn viết code, commit, build) để phát hiện sớm lỗ hổng khi chi phí sửa chữa còn thấp nhất.

### 2.2. Chuẩn phân loại lỗ hổng OWASP Top 10 (2021) và OWASP API Security Top 10 (2023)
Hệ thống sử dụng hai bộ chuẩn phổ biến nhất của OWASP làm khung tham chiếu và gán nhãn cho mọi phát hiện:
- **OWASP Top 10 (2021):**
  - *A01:2021 – Broken Access Control:* Vượt quyền truy cập, Path Traversal (`CWE-22`).
  - *A02:2021 – Cryptographic Failures:* Lộ khóa bí mật (`CWE-798`), lưu mật khẩu dạng rõ (`CWE-256`).
  - *A03:2021 – Injection:* SQL Injection (`CWE-89`), OS Command Injection (`CWE-78`), XSS.
  - *A05:2021 – Security Misconfiguration:* Cấu hình CORS quá lỏng (`CWE-942`), thiếu HTTP Security Headers, container chạy quyền `root`.
  - *A06:2021 – Vulnerable and Outdated Components:* Sử dụng thư viện bên thứ ba chứa CVE đã biết.
- **OWASP API Security Top 10 (2023):**
  - *API1:2023 – Broken Object Level Authorization (BOLA/IDOR):* Người dùng hợp lệ truy cập được tài nguyên của người dùng khác do thiếu kiểm tra quyền sở hữu ở mức đối tượng.
  - *API3:2023 – Broken Object Property Level Authorization:* Trả về dữ liệu nhạy cảm dư thừa trong payload JSON (như trường `password`).

### 2.3. Các phương pháp kiểm thử bảo mật tự động trong CI/CD
Mỗi kỹ thuật kiểm thử có góc nhìn và thế mạnh riêng, bổ trợ lẫn nhau:
- **Secret Scanning:** Quét mã nguồn và cấu hình để phát hiện API key, mật khẩu, private key bị hardcode.
- **SAST (Static Application Security Testing):** Phân tích tĩnh mã nguồn (không cần chạy ứng dụng) dựa trên AST và phân tích luồng dữ liệu (*taint analysis*) để chỉ ra chính xác tệp và dòng mã có lỗi. Hạn chế: khó đánh giá ngữ cảnh chạy thật và dễ có cảnh báo giả.
- **SCA (Software Composition Analysis) & Container Scanning:** Đối chiếu cây thư viện phụ thuộc (và gói hệ điều hành trong Docker image) với CSDL lỗ hổng CVE, đồng thời sinh danh mục thành phần phần mềm (**SBOM** định dạng CycloneDX) phục vụ quản trị an ninh chuỗi cung ứng.
- **DAST (Dynamic Application Security Testing):** Kiểm thử hộp đen khi ứng dụng đang chạy thực tế trong môi trường staging, chủ động gửi các payload tấn công qua HTTP/API (theo đặc tả OpenAPI) để xác nhận lỗ hổng khai thác được lúc runtime và kiểm tra các cấu hình HTTP header/CORS.

### 2.4. Chuẩn báo cáo SARIF và cơ chế Quality Gate
- **SARIF 2.1.0 (Static Analysis Results Interchange Format):** Chuẩn JSON thống nhất của OASIS dùng để biểu diễn vị trí tệp, dòng mã, mức độ và thông điệp lỗi, cho phép tích hợp trực tiếp vào **GitHub Code Scanning** (tab *Security*).
- **Quality Gate (Cổng kiểm soát chất lượng):** Tập quy tắc tự động quyết định cho phép (`PASSED`) hay chặn (`FAILED`) một bản build dựa trên số lượng lỗi theo mức độ, nhóm lỗi cấm tuyệt đối, điểm rủi ro và trạng thái hoàn thành của công cụ (*fail-closed*).

---

## CHƯƠNG 3. KHẢO SÁT VÀ LỰA CHỌN CÔNG CỤ

### 3.1. Lựa chọn nền tảng CI/CD
Đề tài lựa chọn **GitHub Actions** thay cho Jenkins hoặc GitLab CI tự vận hành vì:
- Tích hợp sẵn với kho mã nguồn Git, cơ chế trigger theo `push` và `pull_request`, hỗ trợ matrix chạy song song nhiều job.
- Hỗ trợ sẵn Docker runner (`ubuntu-latest`), lưu trữ artifact, GitHub Step Summary, bình luận PR qua `gh` CLI, nhận trực tiếp báo cáo SARIF và host Dashboard tĩnh miễn phí qua **GitHub Pages**.

### 3.2. So sánh và lựa chọn công cụ quét bảo mật

| Tầng kiểm thử | Công cụ khảo sát | Lý do lựa chọn công cụ trong đồ án |
|---|---|---|
| **Secret Scan** | **Gitleaks**, TruffleHog | Chọn **Gitleaks (`v8.21.2`)** vì tốc độ nhanh, nhẹ khi chạy container, xuất JSON gọn, ít phụ thuộc và dễ ẩn giá trị secret khi tổng hợp. |
| **SAST** | **Semgrep**, Bandit, SonarQube | Chọn **Semgrep (`1.97.0`)** vì hỗ trợ viết custom rule bằng YAML trực quan (hỗ trợ cả *taint mode*), kết hợp sẵn bộ rule cộng đồng `p/python`, chạy nhẹ không cần dựng server như SonarQube. |
| **SCA & Container** | **Trivy**, OWASP Dependency-Check | Chọn **Trivy (`0.57.1`)** vì tích hợp 3 trong 1: quét CVE thư viện (`requirements.txt`), quét cấu hình sai `Dockerfile`, quét container image và xuất SBOM CycloneDX nhanh hơn hẳn Dependency-Check. |
| **DAST (API)** | **OWASP ZAP**, Burp Suite Pro, Nuclei | Chọn **OWASP ZAP (`stable`)** vì là chuẩn mở miễn phí mạnh nhất cho web/API, có sẵn `zap-api-scan.py` đọc trực tiếp `openapi.json` của FastAPI và hỗ trợ Authenticated DAST qua header `ZAP_AUTH_HEADER_VALUE`. |

### 3.3. Hạn chế của việc chỉ dùng công cụ rời rạc
Khi chạy độc lập 4 công cụ trên, đội phát triển gặp các nhược điểm:
- 4 định dạng JSON hoàn toàn khác nhau, khó theo dõi tập trung.
- Cùng một lỗ hổng (ví dụ Command Injection ở `/ping` hoặc CORS `*`) bị cả Semgrep và ZAP báo thành 2 cảnh báo tách rời.
- Chưa có cơ chế chặn build thống nhất theo chính sách nghiệp vụ và chưa đánh giá được độ phủ so với danh sách lỗ hổng thực tế.

Đây là lý do đồ án tự thiết kế và cài đặt chương trình **`security-aggregator`** làm tầng điều phối trung tâm.

---

## CHƯƠNG 4. PHÂN TÍCH VÀ THIẾT KẾ HỆ THỐNG

### 4.1. Yêu cầu chức năng và phi chức năng
- **Yêu cầu chức năng:** Tự động kích hoạt quét khi commit/PR; chuẩn hóa báo cáo 4 công cụ; liên kết SAST↔DAST; gán OWASP và gợi ý khắc phục; quản lý baseline có thời hạn; áp dụng Quality Gate fail-closed; xuất SARIF, Markdown summary, Telegram và Dashboard HTML kèm lịch sử; chạy PoC tests kiểm chứng lỗi logic.
- **Yêu cầu phi chức năng:** Quét song song giảm thời gian chờ; cô lập ứng dụng mục tiêu trong mạng Docker nội bộ (`zapnet`); **không rò rỉ giá trị secret** trong bất kỳ báo cáo hay log đầu ra nào; mã nguồn dashboard không phụ thuộc CDN ngoài và chống XSS bằng HTML escaping.

### 4.2. Kiến trúc tổng thể và luồng pipeline CI/CD

```mermaid
flowchart LR
  A[Push / Pull Request] --> B[GitHub Actions]
  B --> T0[Tầng 0: Unit tests & PoC Security Tests]
  B --> C1[Tầng 1: Gitleaks Secret Scan]
  B --> C2[Tầng 1: Semgrep SAST + Custom Rules]
  B --> C3[Tầng 1: Trivy SCA + Dockerfile + SBOM]
  B --> D[Tầng 2: Build Image + Trivy Image + Container Staging]
  D --> E[Tầng 2: OWASP ZAP Authenticated API Scan]
  C1 & C2 & C3 & E --> F[Tầng 3: security-aggregator]
  F --> G{Quality Gate policy.yml}
  G -->|FAILED| H[Chặn merge + Cảnh báo Telegram]
  G -->|PASSED| I[Cho phép triển khai]
  F --> J[SARIF -> GitHub Code Scanning]
  F --> K[Step Summary & Comment PR]
  F --> L[Tầng 4: Dashboard + Lịch sử GitHub Pages]
```

### 4.3. Thiết kế chương trình tự phát triển `security-aggregator`

#### 4.3.1. Mô hình dữ liệu chuẩn hóa `Finding`
Mỗi phát hiện từ 4 công cụ được `parsers.py` chuẩn hóa về lớp dữ liệu `Finding` (`models.py`) gồm các trường chính: `tool`, `rule_id`, `title`, `severity` (`info | low | medium | high | critical`), `category`, `location`, `line`, `endpoint`, `key`, `description`, `cwe`, `owasp`, `remediation`, `tools` (danh sách công cụ xác nhận), `fingerprint` (mã định danh ổn định SHA-1 dài 16 ký tự), `score`, `suppressed` và `suppress_reason`.

#### 4.3.2. Thuật toán tương quan SAST ↔ DAST bằng AST (`routes.py`, `engine.py`)
1. `RouteIndex.build()` duyệt toàn bộ tệp `.py` bằng module `ast` chuẩn của Python, thu thập vị trí hàm (`start_lineno`–`end_lineno`) gắn decorator HTTP (`@app.get`, `@router.post`...) và giải quyết tiền tố `APIRouter(prefix=...)` / `include_router(..., prefix=...)`.
2. Trong bước `enrich()`, các lỗi SAST từ Semgrep có `(file, line)` (ngoại trừ các nhóm không gắn endpoint như `secret`, `vulnerable-dependency`, `container-misconfig`, `cors`) được ánh xạ thành nhãn endpoint dạng `"METHOD /path"`.
3. Ở phía DAST, `parse_zap()` ánh xạ URL động (ví dụ `http://app:8000/users/42`) về cùng mẫu route `"GET /users/{user_id}"`.
4. Hàm `correlate()` gộp các phát hiện có cùng khóa `_dedupe_key`:
   - Ưu tiên `(category, key)` cho lỗi thư viện/Dockerfile (`pkg@ver:CVE`).
   - Nhóm cấp ứng dụng (`APP_LEVEL_CATEGORIES = {"cors"}`) gộp theo `(category, "app")`.
   - Lỗi có endpoint gộp theo `(category, endpoint)`.
   - Các lỗi còn lại gộp theo `(category, location, line)`.
   Khi gộp, hệ thống giữ mức nghiêm trọng cao nhất, hợp nhất danh sách `tools`, ưu tiên hiển thị vị trí tệp mã nguồn để lập trình viên dễ sửa, và tính tỷ lệ giảm trùng lặp `dedupe_rate = (raw_total - unique_total) / raw_total`.

#### 4.3.3. Công thức chấm điểm rủi ro, Baseline và Quality Gate
- **Điểm từng lỗi (`score`):**
  $$\text{score} = \min\Big(10.0,\; \text{base}(\text{severity}) \times \big(1 + 0.25 \times (|\text{tools}| - 1)\big)\Big)$$
  trong đó điểm cơ sở CVSS tham chiếu: `info=0.5`, `low=2.0`, `medium=5.0`, `high=7.5`, `critical=9.5`. Lỗi được từ 2 công cụ độc lập xác nhận tăng thêm 25% độ tin cậy mỗi công cụ cộng thêm (tối đa 10.0).
- **Quản trị Baseline có thời hạn (`baseline.yml`):** Cho phép chấp nhận rủi ro hoặc đánh dấu *false positive* theo `fingerprint`, bắt buộc ghi rõ `reason`, `owner` và `expires`. Quá hạn tự động bỏ đánh dấu và tính lại vào gate; hàm `check_baseline_expiring()` cảnh báo sớm các ngoại lệ sắp hết hạn trong vòng 7 ngày.
- **Quality Gate fail-closed (`policy.yml`):** Pipeline bị đánh dấu `FAILED` nếu vi phạm bất kỳ điều kiện nào: vượt ngưỡng `max_findings` (`critical: 0`, `high: 0`), xuất hiện nhóm cấm tuyệt đối (`block_categories: [secret]`), vượt `max_risk_score`, hoặc **thiếu báo cáo hợp lệ của bất kỳ công cụ bắt buộc nào (`require_tools`)**.

---

## CHƯƠNG 5. CÀI ĐẶT HỆ THỐNG

### 5.1. Tổ chức mã nguồn dự án
Cấu trúc thư mục chính của hệ thống gồm:
- `.github/workflows/security.yml`: Định nghĩa 5 tầng pipeline CI/CD trên GitHub Actions.
- `security-aggregator/aggregator/`: Mã nguồn Python tự phát triển (`cli.py`, `models.py`, `parsers.py`, `classify.py`, `routes.py`, `engine.py`, `evaluate.py`, `sarif.py`, `dashboard.py`, `notify.py`, `history.py`).
- `security-aggregator/policy.yml`, `baseline.yml`, `ground_truth.json`: Tệp cấu hình chính sách gate, ngoại lệ và bộ đáp án chuẩn.
- `rules/semgrep/python-web.yml`: 6 rule Semgrep tự viết (`sqli`, `cmdi`, `path-traversal` chế độ taint, `hardcoded-secret`, `cors`, `plaintext-password-storage`).
- `security-tests/test_security_poc.py`: Bộ kiểm thử hồi quy bảo mật tự động (PoC).
- `vulnerable-app/` và `secure-app/`: Hai ứng dụng FastAPI đối chứng.

### 5.2. Xây dựng hai ứng dụng đối chứng (`vulnerable-app` vs `secure-app`)
Hai ứng dụng có cùng các chức năng nghiệp vụ (`/login`, `/users/{user_id}`, `/search`, `/ping`, `/files`) nhưng đối lập hoàn toàn về mức độ an toàn:

| ID | Lỗ hổng cài sẵn (`vulnerable-app`) | Vị trí | Biện pháp khắc phục (`secure-app`) |
|---|---|---|---|
| VULN-01, 01b, 01c | SQL Injection (nối chuỗi f-string) | `/login`, `/search`, `/users/{id}` | Dùng truy vấn tham số hóa (`WHERE username = ?`) |
| VULN-02 | BOLA/IDOR + lộ dữ liệu nhạy cảm (`password`) | `GET /users/{user_id}` | Xác thực JWT (`HS256`), kiểm tra `role == admin` hoặc chính chủ `sub == user_id`, bỏ trường mật khẩu |
| VULN-03 | OS Command Injection (`shell=True`) | `GET /ping` | Kiểm tra quyền `admin`, validate hostname theo regex `HOST_RE`, gọi `subprocess.run(["ping", ...], shell=False, timeout=10)` |
| VULN-04 | Path Traversal (`os.path.join` trực tiếp) | `GET /files` | Chuẩn hóa `os.path.realpath()` và kiểm tra tiền tố thư mục `FILES_DIR` |
| VULN-05 | Thư viện cũ chứa CVE (`requests 2.25.1`, `urllib3 1.26.4`, `jinja2 2.11.2`) | `requirements.txt` | Nâng cấp bản mới nhất (`fastapi 0.165.0`, `uvicorn 0.55.0`, `pyjwt 2.15.1`) |
| VULN-06 | Hardcode `SECRET_KEY`, `API_KEY` | `app/main.py` | Đọc khóa từ biến môi trường (`os.environ.get`) |
| VULN-07 | CORS cho phép mọi nguồn (`allow_origins=["*"]`) | `app/main.py` | Giới hạn danh sách nguồn tin cậy qua `ALLOWED_ORIGINS` |
| VULN-08 | Lưu & so sánh mật khẩu plaintext | `app/main.py` | Băm mật khẩu kèm salt ngẫu nhiên bằng `hashlib.scrypt` và so sánh an toàn với `hmac.compare_digest` |
| VULN-09 | Container chạy quyền `root`, thiếu `HEALTHCHECK` | `Dockerfile` | Tạo user không đặc quyền (`USER appuser`) và khai báo `HEALTHCHECK` |
| VULN-10 | Thiếu HTTP Security Headers | Toàn bộ response | Middleware bổ sung `CSP`, `X-Frame-Options: DENY`, `X-Content-Type-Options: nosniff`, `Cache-Control: no-store`, `Referrer-Policy` |

### 5.3. Cài đặt Pipeline CI/CD và Authenticated DAST
- **Quét song song & Supply Chain:** Các job `secrets`, `sast`, `sca` chạy đồng thời; job `sca` xuất thêm SBOM định dạng CycloneDX (`sbom-<target>.cdx.json`) và job `dast` quét cả container image sau build (`trivy image`).
- **Authenticated DAST cho `secure-app`:** Vì `secure-app` yêu cầu JWT Bearer ở các endpoint nhạy cảm, pipeline thực hiện đăng nhập `POST /login` trên container staging, trích xuất JWT token và truyền vào OWASP ZAP qua biến môi trường `ZAP_AUTH_HEADER=Authorization` và `ZAP_AUTH_HEADER_VALUE="Bearer $TOKEN"` để quét sâu bên trong các endpoint được bảo vệ.
- **Kiểm thử hồi quy PoC (`security_tests`):** Tự động chạy các payload khai thác thật bằng `FastAPI TestClient` để xác nhận `vulnerable-app` bị khai thác thành công (kể cả `VULN-02` BOLA/IDOR) và `secure-app` chặn toàn bộ (`401/403/404/422`).

### 5.4. Dashboard tổng hợp và kiểm thử đơn vị
- Giao diện Dashboard (`dashboard.py`) xuất HTML tĩnh hỗ trợ tiếng Việt có dấu, chế độ Sáng/Tối, lọc/tìm kiếm phát hiện, sao chép `fingerprint`, hiển thị biểu đồ SVG xu hướng theo build, phân bố nhóm lỗi, dòng **`💡 Khắc phục:`** cho từng phát hiện và ma trận đánh giá Ground Truth.
- Bộ unit test (`security-aggregator/tests/test_aggregator.py`) kiểm chứng đầy đủ chuẩn hóa đường dẫn, ánh xạ AST (`@app.*` và `APIRouter`), ẩn secret, tương quan đa công cụ, Quality Gate fail-closed, baseline hết hạn, SARIF, chỉ số Precision/F1/dedupe rate và chống XSS trên Dashboard.

---

## CHƯƠNG 6. THỰC NGHIỆM VÀ ĐÁNH GIÁ

> **[Ghi chú hoàn thiện số liệu thật]:** Sau khi chạy thành công workflow trên GitHub Actions (ví dụ lần chạy `#6`), bạn cập nhật các con số thực tế từ phần **Step Summary** và **Dashboard** của `vulnerable-app` và `secure-app` vào các bảng dưới đây và chèn ảnh chụp màn hình minh họa.

### 6.1. Kịch bản thực nghiệm và Ground Truth
Thực nghiệm chạy tự động toàn bộ pipeline trên GitHub Actions (`ubuntu-latest`) đối với cả `vulnerable-app` (`enforce: false`, đối chiếu `ground_truth.json`) và `secure-app` (`enforce: true`).

### 6.2. Kết quả phát hiện theo từng công cụ và kết hợp trên `vulnerable-app`

*(Điền số liệu thực tế từ bảng `Đánh giá khớp Ground Truth` trong Step Summary / Dashboard của `vulnerable-app`)*

| Công cụ | Phát hiện (khớp GT) | Recall | Precision | F1-score | Tổng phát hiện | Ngoài GT | Thời gian chạy (s) |
|---|---|---|---|---|---|---|---|
| Gitleaks | `[.../12]` | `[...%]` | `[...%]` | `[...%]` | `[...]` | `[...]` | `[...]` |
| Semgrep | `[.../12]` | `[...%]` | `[...%]` | `[...%]` | `[...]` | `[...]` | `[...]` |
| Trivy | `[.../12]` | `[...%]` | `[...%]` | `[...%]` | `[...]` | `[...]` | `[...]` |
| OWASP ZAP | `[.../12]` | `[...%]` | `[...%]` | `[...%]` | `[...]` | `[...]` | `[...]` |
| **Kết hợp (Aggregator)** | **`[.../12]`** | **`[...%]`** | **`[...%]`** | **`[...%]`** | **`[...]`** | **`[...]`** | — |

- **Hiệu quả giảm trùng lặp (Deduplication):** Tổng số phát hiện thô từ 4 công cụ là `[raw_total]`, sau bước tương quan `correlate()` giảm còn `[unique_total]` phát hiện duy nhất (giảm `[dedupe_rate]%`), giúp lập trình viên giảm đáng kể khối lượng cảnh báo trùng lặp.
- **Tương quan đa công cụ:** Có `[confirmed_multi_tool]` lỗ hổng được xác nhận độc lập bởi từ 2 công cụ trở lên (ví dụ Command Injection ở `GET /ping`, Path Traversal ở `GET /files`, Hardcoded Secret ở `app/main.py`, CORS...).

*[CHÈN ẢNH CHỤP MÀN HÌNH: Tab GitHub Actions xanh toàn bộ, Step Summary của `vulnerable-app` (FAILED) và Dashboard GitHub Pages]*

### 6.3. Kết quả đối chứng trên `secure-app` (So sánh trước / sau khi khắc phục)

| Tiêu chí | `vulnerable-app` (Trước sửa) | `secure-app` (Sau sửa) |
|---|---|---|
| Critical / High / Medium / Low | `[C / H / M / L]` | `[C / H / M / L]` |
| Risk Score | `[...]` | `[...]` |
| Trạng thái Quality Gate | **FAILED** (Chặn) | **PASSED** (Cho qua) |
| Kết quả PoC (`security-tests`) | Khai thác thành công | Chặn toàn bộ (`401/403/404/422`) |

Kết quả cho thấy hệ thống không chỉ phát hiện đúng các lỗ hổng trên mã nguồn lỗi mà còn **không chặn nhầm** khi ứng dụng đã được vá lỗi đúng chuẩn, kể cả khi OWASP ZAP thực hiện quét động có xác thực JWT.

*[CHÈN ẢNH CHỤP MÀN HÌNH: Step Summary của `secure-app` (PASSED) và ảnh bình luận tự động trên Pull Request]*

### 6.4. Phân tích False Positive, False Negative và bài học thực tiễn
1. **False Negative (Lỗ hổng bỏ sót của scanner tự động):** `VULN-02` (BOLA/IDOR ở `GET /users/{user_id}`) không bị Gitleaks, Semgrep, Trivy hay ZAP phát hiện do bản chất phụ thuộc ngữ cảnh phân quyền nghiệp vụ (API vẫn trả `200 OK` hợp lệ). Nhờ kết hợp tầng **`security-tests/test_security_poc.py`**, hệ thống đã kiểm chứng và chặn được lỗi logic này tự động trong CI.
2. **False Positive và cảnh báo ngoài Ground Truth:** Các cảnh báo phát sinh thêm ở mức Low/Info hoặc trùng lặp được xử lý qua tương quan đa công cụ và cơ chế `baseline.yml` có ghi rõ lý do, người chịu trách nhiệm và ngày hết hạn.
3. **Kinh nghiệm thực tế từ CI:** Trong quá trình chạy thực tế trên GitHub Actions, hệ thống đã phát hiện kịp thời các vấn đề môi trường thực tế như xung đột phụ thuộc `pip` backtracking (`idna<2.8` vs `anyio`), lỗi thiếu `pkg_resources` trên `setuptools` mới với Semgrep, và tự động phát hiện 1 CVE mức Critical + 5 CVE mức High mới phát sinh trong thư viện của `secure-app` (cơ chế fail-closed bảo vệ thành công trước khi nâng cấp lên `fastapi 0.165.0`).

---

## CHƯƠNG 7. KẾT LUẬN VÀ HƯỚNG PHÁT TRIỂN

### 7.1. Kết luận
Đồ án đã hoàn thành toàn bộ các mục tiêu đề ra trong đề cương: xây dựng thành công hệ thống tự động kiểm thử bảo mật cho ứng dụng Web/API trong môi trường CI/CD (GitHub Actions) kết hợp Gitleaks, Semgrep, Trivy, OWASP ZAP cùng bộ `security-aggregator` và kiểm thử PoC tự phát triển. Kết quả thực nghiệm trên hai ứng dụng đối chứng khẳng định tính khả thi và hiệu quả của việc kết hợp đa phương pháp kiểm thử (SAST + DAST + SCA + Secret + PoC), giúp phát hiện sớm lỗ hổng, giảm nhiễu cảnh báo trùng lặp và kiểm soát chất lượng bảo mật nhất quán qua Quality Gate.

### 7.2. Hạn chế còn tồn tại
- Mô-đun ánh xạ mã nguồn ↔ endpoint bằng AST (`RouteIndex`) hiện mới hỗ trợ ứng dụng Python (FastAPI/Flask); chưa hỗ trợ trực tiếp các ngôn ngữ khác như Java, Node.js hay Go.
- DAST với OWASP ZAP phụ thuộc vào đặc tả OpenAPI (`openapi.json`), nên các endpoint ẩn không khai báo trong OpenAPI sẽ không được quét tự động.
- Lịch sử các lần build hiện lưu dưới dạng tệp JSON trên nhánh `security-history` của Git, phù hợp quy mô vừa và nhỏ nhưng chưa tối ưu cho hàng trăm dự án đồng thời như một cơ sở dữ liệu chuyên dụng.

### 7.3. Hướng phát triển
1. Mở rộng bộ phân tích AST sang đa ngôn ngữ và đa framework (Node.js/Express, Java/Spring Boot, Go).
2. Bổ sung kiểm thử hạ tầng dưới dạng mã (**IaC scanning**) cho Terraform và Kubernetes manifests.
3. Lưu trữ lịch sử lỗ hổng vào cơ sở dữ liệu quan hệ/chuỗi thời gian (PostgreSQL) và tự động tạo ticket (Jira/GitHub Issues) kèm phân công xử lý.
4. Hoàn thiện bảo mật chuỗi cung ứng phần mềm bằng ký số container image và SBOM (Cosign/Sigstore).

---

## TÀI LIỆU THAM KHẢO

1. OWASP Foundation, *OWASP Top 10:2021 – The Ten Most Critical Web Application Security Risks*, https://owasp.org/Top10/.
2. OWASP Foundation, *OWASP API Security Top 10:2023*, https://owasp.org/API-Security/.
3. OASIS, *Static Analysis Results Interchange Format (SARIF) Version 2.1.0*.
4. Semgrep Inc., *Semgrep Documentation – Writing Custom Rules & Taint Tracking*, https://semgrep.dev/docs/.
5. Aqua Security, *Trivy Documentation – Vulnerability, Misconfiguration & SBOM Scanning*, https://trivy.dev/.
6. OWASP ZAP, *ZAP API Scan & Automated Authentication Documentation*, https://www.zaproxy.org/docs/.
7. Gitleaks, *Detecting Hardcoded Secrets in Git Repositories*, https://github.com/gitleaks/gitleaks.
8. GitHub, *GitHub Actions, Code Scanning & GitHub Pages Documentation*, https://docs.github.com/.
