# Dàn ý báo cáo

**Chương 1. Mở đầu**: bối cảnh, vấn đề (kiểm thử bảo mật thủ công chậm, muộn), mục tiêu, phạm vi, đóng góp.
**Chương 2. Cơ sở lý thuyết**: DevSecOps & shift-left; OWASP Top 10 (2021), OWASP API Security Top 10; SAST/DAST/SCA/secret scanning; CI/CD; SARIF; quality gate.
**Chương 3. Khảo sát công cụ**: so sánh Semgrep/Bandit/SonarQube, Trivy/Dependency-Check, Gitleaks/TruffleHog, ZAP/Burp/Nuclei; lý do chọn.
**Chương 4. Phân tích & thiết kế**: yêu cầu chức năng/phi chức năng, kiến trúc tổng thể, luồng pipeline, thiết kế `Finding`, thuật toán tương quan SAST↔DAST, công thức chấm điểm, chính sách gate, baseline.
**Chương 5. Cài đặt**: ứng dụng đối chứng (có lỗi / đã sửa), workflow GitHub Actions, rule Semgrep tự viết, aggregator, dashboard, thông báo, kiểm thử đơn vị.
**Chương 6. Thực nghiệm & đánh giá**: ground truth; recall từng tool và kết hợp; thời gian chạy; trước/sau khi sửa lỗi; so sánh với quét thủ công; false positive; lỗi bị bỏ sót (lỗi logic).
**Chương 7. Kết luận**: kết quả, hạn chế, hướng phát triển.
**Phụ lục**: mã nguồn chính, ảnh chụp pipeline/dashboard, hướng dẫn cài đặt.
