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
