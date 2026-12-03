"""Mo hinh du lieu chung cho moi cong cu (Finding chuan hoa)."""
from dataclasses import dataclass, field, asdict

SEVERITIES = ["info", "low", "medium", "high", "critical"]
SEV_RANK = {s: i for i, s in enumerate(SEVERITIES)}
# Diem co so theo muc do (thang 0-10, tuong tu CVSS)
SEV_BASE_SCORE = {"info": 0.5, "low": 2.0, "medium": 5.0, "high": 7.5, "critical": 9.5}


@dataclass
class Finding:
    tool: str
    rule_id: str
    title: str
    severity: str            # info|low|medium|high|critical
    category: str            # sqli, cmdi, secret, vulnerable-dependency, ...
    location: str            # duong dan file (da chuan hoa) hoac "METHOD /path"
    line: int = 0
    endpoint: str = ""       # "POST /login" neu xac dinh duoc
    key: str = ""            # khoa de loai trung (vd: pkg@ver:CVE)
    description: str = ""
    cwe: str = ""
    owasp: str = ""
    remediation: str = ""
    # Các trường được điền bởi engine
    tools: list = field(default_factory=list)
    rule_ids: list = field(default_factory=list)
    fingerprint: str = ""
    score: float = 0.0
    suppressed: bool = False
    suppress_reason: str = ""

    def to_dict(self):
        return asdict(self)
