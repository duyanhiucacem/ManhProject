"""Chuẩn hóa loại lỗi (category) và ánh xạ sang OWASP Top 10 / API Top 10."""
import re

# (regex trên rule_id + title, category) - thứ tự quan trọng
CATEGORY_RULES = [
    (r"sql[\s_-]?inj|sqli|sql injection", "sqli"),
    (r"command[\s_-]?inj|cmdi|shell[\s_=-]?true|os command|remote os command", "cmdi"),
    (r"path[\s_-]?traversal|directory traversal|path traversal", "path-traversal"),
    (r"cors|cross-domain|cross domain|permissive cross", "cors"),
    (r"plaintext[\s_-]?passw|plain[\s_-]?text[\s_-]?passw|unhashed[\s_-]?passw", "plaintext-password"),
    (r"hard-?coded|secret|api[_-]?key|private[_-]?key|credential|generic-api-key", "secret"),
    (
        r"content security policy|anti-clickjacking|x-content-type|security header|"
        r"strict-transport|permissions policy|server leaks",
        "security-headers",
    ),
    (r"idor|bola|broken object", "bola"),
    (r"xss|cross[\s-]site scripting", "xss"),
]

OWASP = {
    "sqli": "A03:2021 Injection",
    "cmdi": "A03:2021 Injection",
    "xss": "A03:2021 Injection",
    "path-traversal": "A01:2021 Broken Access Control",
    "bola": "API1:2023 Broken Object Level Authorization",
    "secret": "A02:2021 Cryptographic Failures",
    "plaintext-password": "A02:2021 Cryptographic Failures",
    "vulnerable-dependency": "A06:2021 Vulnerable and Outdated Components",
    "container-misconfig": "A05:2021 Security Misconfiguration",
    "cors": "A05:2021 Security Misconfiguration",
    "security-headers": "A05:2021 Security Misconfiguration",
    "other": "Chưa phân loại",
}


def classify(rule_id: str, title: str, default: str = "other") -> str:
    text = f"{rule_id} {title}".lower()
    for pattern, category in CATEGORY_RULES:
        if re.search(pattern, text):
            return category
    return default


def owasp_for(category: str) -> str:
    return OWASP.get(category, OWASP["other"])


REMEDIATION = {
    "sqli": "Sử dụng truy vấn tham số hóa (parameterized query / prepared statement), không nối chuỗi trực tiếp vào SQL.",
    "cmdi": "Thay shell=True bằng danh sách đối số (shell=False) và kiểm tra chặt định dạng đầu vào theo whitelist.",
    "path-traversal": "Chuẩn hóa đường dẫn bằng os.path.realpath() và xác minh đường dẫn nằm trong thư mục gốc cho phép.",
    "cors": "Giới hạn allow_origins theo danh sách tên miền tin cậy cụ thể, không dùng ký tự đại diện '*'.",
    "security-headers": "Bổ sung các HTTP security header (Content-Security-Policy, X-Frame-Options, X-Content-Type-Options, Referrer-Policy).",
    "secret": "Thu hồi secret đã lộ, đưa ra khỏi mã nguồn và nạp qua biến môi trường hoặc Secret Manager.",
    "plaintext-password": "Không lưu hoặc so sánh mật khẩu dạng rõ; băm kèm salt bằng thuật toán mạnh (scrypt, bcrypt hoặc Argon2).",
    "vulnerable-dependency": "Nâng cấp thư viện phụ thuộc lên phiên bản đã vá CVE (FixedVersion) và kiểm tra lại với Trivy/SBOM.",
    "container-misconfig": "Chạy container bằng user không có quyền root (USER appuser), dùng base image tối giản và thêm HEALTHCHECK.",
    "bola": "Kiểm tra xác thực JWT và đối chiếu quyền sở hữu tài nguyên (owner/role) trước khi trả dữ liệu.",
    "xss": "Encode/escape dữ liệu đầu ra theo ngữ cảnh HTML và áp dụng chính sách Content-Security-Policy chặt chẽ.",
    "other": "Xem chi tiết mô tả kỹ thuật của công cụ quét để đánh giá rủi ro và áp dụng bản vá phù hợp.",
}


def remediation_for(category: str) -> str:
    return REMEDIATION.get(category, REMEDIATION["other"])
