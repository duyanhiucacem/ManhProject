"""
Lien ket SAST <-> DAST: dung AST cua Python de anh xa (file, dong) -> endpoint API.

Vi du: Semgrep bao loi o dong 88 cua main.py; routes.py biet dong 88 nam trong
ham xu ly "POST /login". ZAP bao loi tai URL ".../login" (POST). Hai ket qua cung
tro ve endpoint "POST /login" nen duoc gop thanh mot loi duoc xac nhan boi 2 cong cu.
"""
import ast
import os
import re
from urllib.parse import urlparse

HTTP_METHODS = {"get", "post", "put", "delete", "patch", "head", "options"}


class RouteIndex:
    def __init__(self):
        self.routes = []   # (file, start, end, "METHOD /path")
        self._patterns = []  # (method, regex, "METHOD /path")

    @classmethod
    def build(cls, source_dir: str):
        idx = cls()
        if not source_dir or not os.path.isdir(source_dir):
            return idx
        for root, _, files in os.walk(source_dir):
            for fn in files:
                if not fn.endswith(".py"):
                    continue
                full = os.path.join(root, fn)
                rel = os.path.relpath(full, source_dir).replace(os.sep, "/")
                try:
                    tree = ast.parse(open(full, encoding="utf-8").read())
                except (SyntaxError, UnicodeDecodeError):
                    continue
                idx._scan(tree, rel)
        return idx

    def _scan(self, tree, rel):
        for node in ast.walk(tree):
            if not isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                continue
            for dec in node.decorator_list:
                if (isinstance(dec, ast.Call) and isinstance(dec.func, ast.Attribute)
                        and dec.func.attr in HTTP_METHODS and dec.args
                        and isinstance(dec.args[0], ast.Constant)
                        and isinstance(dec.args[0].value, str)):
                    method = dec.func.attr.upper()
                    path = dec.args[0].value
                    label = f"{method} {path}"
                    start = min([node.lineno] + [d.lineno for d in node.decorator_list])
                    self.routes.append((rel, start, node.end_lineno, label))
                    regex = re.compile("^" + re.sub(r"\{[^}]+\}", r"[^/]+", re.escape(path).replace("\\{", "{").replace("\\}", "}")) + "$")
                    self._patterns.append((method, regex, label))

    def endpoint_for_line(self, file: str, line: int) -> str:
        for rfile, start, end, label in self.routes:
            if rfile == file and start <= line <= end:
                return label
        return ""

    def endpoint_for_url(self, method: str, url: str) -> str:
        path = urlparse(url).path or "/"
        for m, regex, label in self._patterns:
            if m == method.upper() and regex.match(path):
                return label
        return f"{method.upper()} {path}"

    def source_for_endpoint(self, label: str):
        """(file, dong) cua ham xu ly endpoint - dung de gan loi DAST vao ma nguon (SARIF)."""
        for rfile, start, _end, lab in self.routes:
            if lab == label:
                return rfile, start
        return None
