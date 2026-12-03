# Hướng dẫn bảo vệ đồ án

## Kịch bản demo (7–8 phút)
1. Mở repo, giải thích sơ đồ kiến trúc (`docs/ARCHITECTURE.md`).
2. Push một commit → vào tab **Actions**, chỉ 3 job quét tĩnh chạy song song, sau đó DAST, rồi Aggregate.
3. Mở **Step Summary** của `vulnerable-app`: gate **FAILED**, nêu lý do (high, secret).
4. Mở **dashboard** (GitHub Pages): xu hướng, bảng lỗi, điểm số, cột "công cụ xác nhận".
5. Mở bảng đánh giá: tool nào bắt được lỗi nào, lỗi nào không tool nào bắt được.
6. Chuyển sang `secure-app`: gate **PASSED** → không chặn nhầm.
7. Mở một Pull Request có bình luận kết quả tự động + (nếu bật) tin nhắn Telegram.

## Câu hỏi hội đồng hay hỏi
**Vì sao cần cả SAST, SCA, secret scan và DAST?** Mỗi loại thấy một phần: SAST thấy lỗi trong code nhưng không biết có khai thác được không; DAST khai thác thật nhưng không thấy code; SCA lo thư viện; secret scan lo khóa bị lộ. Bảng đánh giá chứng minh không tool đơn lẻ nào đạt 100% recall.

**Phần nào do em tự làm, không phải ghép tool?** Aggregator: chuẩn hóa 4 định dạng, tương quan SAST↔DAST bằng AST, chấm điểm, baseline có hạn, gate fail-closed, đánh giá tự động, dashboard, SARIF, thông báo; cùng 5 rule Semgrep tự viết và 2 ứng dụng đối chứng.

**Làm sao biết kết quả đúng (false positive/negative)?** Có `ground_truth.json` (lỗi cài sẵn, biết đáp án). Tính recall từng tool; kết quả không khớp ground truth được đếm riêng để triage thủ công. Lỗi logic (IDOR, mật khẩu plaintext) cố ý không tool nào bắt được → nêu rõ là giới hạn.

**Tại sao dùng điểm tăng 25% khi nhiều tool xác nhận?** Heuristic: lỗi được phát hiện độc lập bằng 2 phương pháp (đọc code và tấn công thật) ít khả năng là false positive. Hệ số 25% là lựa chọn thiết kế, có thể hiệu chỉnh trong `engine.score`.

**Pipeline có làm chậm dev không?** Các job chạy song song; số liệu thời gian từng tool được ghi trong báo cáo. DAST là bước lâu nhất nên chỉ chạy sau build; có thể chỉ chạy DAST trên nhánh main/nightly.

**Tại sao gate phải "fail-closed"?** Nếu ZAP lỗi mà pipeline vẫn xanh thì tạo cảm giác an toàn giả. Thiếu báo cáo của tool bắt buộc → FAIL.

**Baseline có bị lạm dụng không?** Mỗi ngoại lệ phải có lý do, người chịu trách nhiệm, ngày hết hạn; hết hạn tự động tính lại vào gate.

**Hạn chế?** Chỉ hỗ trợ ứng dụng Python/FastAPI cho phần tương quan code↔endpoint; DAST chỉ quét endpoint có trong OpenAPI; không bắt lỗi logic; lịch sử lưu dạng JSON trên nhánh git (đủ cho quy mô đồ án, không thay cho DB).

**Hướng phát triển?** Hỗ trợ thêm framework (Flask, Express), lưu lịch sử vào DB, tự động tạo issue, IaC scanning, quét ảnh container đã build.

## Việc bạn cần làm trước khi bảo vệ
- Tạo repo, push, bật **GitHub Pages** (branch `security-history`) và **Code scanning**, thêm secret `TELEGRAM_BOT_TOKEN`, `TELEGRAM_CHAT_ID`.
- Chạy pipeline thật vài lần, **chụp màn hình** các màn hình trong kịch bản demo và lấy số liệu thật cho báo cáo (số liệu trong `docs/sample-output` chỉ là mẫu từ fixture).
- Đọc hiểu từng module trong `security-aggregator/aggregator/` (mỗi file ngắn, có docstring) để trả lời được khi bị hỏi code.
