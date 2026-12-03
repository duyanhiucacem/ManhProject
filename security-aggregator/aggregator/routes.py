"""
Liên kết SAST <-> DAST: dùng AST của Python để ánh xạ (file, dòng) -> endpoint API.

Hỗ trợ cả decorator trực tiếp (@app.get("/login")) lẫn tách module với
FastAPI APIRouter(prefix=...) và app.include_router(..., prefix=...).
"""
import ast
import os
import re
from urllib.parse import urlparse

HTTP_METHODS = {"get", "post", "put", "delete", "patch", "head", "options"}


def _join_paths(*parts: str) -> str:
    cleaned = [p.strip("/") for p in parts if p and p.strip("/")]
    return "/" + "/".join(cleaned) if cleaned else "/"


def _kw_str(call: ast.Call, name: str) -> str:
    for kw in call.keywords:
        if kw.arg == name and isinstance(kw.value, ast.Constant) and isinstance(kw.value.value, str):
            return kw.value.value
    return ""


class RouteIndex:
    def __init__(self):
        self.routes = []      # (file, start, end, "METHOD /path")
        self._patterns = []   # (method, regex, "METHOD /path")

    @classmethod
    def build(cls, source_dir: str):
        idx = cls()
        if not source_dir or not os.path.isdir(source_dir):
            return idx
        parsed = []
        router_prefixes = {}    # (rel, var_name) -> prefix
        include_prefixes = {}   # (module_or_var) -> prefix
        raw_routes = []         # (rel, start, end, method, path, owner_var)

        for root, _, files in os.walk(source_dir):
            for fn in sorted(files):
                if not fn.endswith(".py"):
                    continue
                full = os.path.join(root, fn)
                rel = os.path.relpath(full, source_dir).replace(os.sep, "/")
                try:
                    with open(full, encoding="utf-8") as fh:
                        tree = ast.parse(fh.read())
                except (SyntaxError, UnicodeDecodeError):
                    continue
                parsed.append((rel, tree))

        for rel, tree in parsed:
            mod_name = os.path.splitext(rel)[0].replace("/", ".")
            short_mod = mod_name.split(".")[-1]
            for node in ast.walk(tree):
                # router = APIRouter(prefix="/users")
                if isinstance(node, ast.Assign) and isinstance(node.value, ast.Call):
                    func = node.value.func
                    func_name = func.id if isinstance(func, ast.Name) else (
                        func.attr if isinstance(func, ast.Attribute) else ""
                    )
                    if func_name == "APIRouter":
                        pfx = _kw_str(node.value, "prefix")
                        for target in node.targets:
                            if isinstance(target, ast.Name):
                                router_prefixes[(rel, target.id)] = pfx
                # app.include_router(users.router, prefix="/api") or include_router(router, prefix="/api")
                if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and node.func.attr == "include_router":
                    pfx = _kw_str(node, "prefix")
                    if pfx and node.args:
                        arg0 = node.args[0]
                        if isinstance(arg0, ast.Attribute) and isinstance(arg0.value, ast.Name):
                            include_prefixes[(arg0.value.id, arg0.attr)] = pfx
                        elif isinstance(arg0, ast.Name):
                            include_prefixes[(short_mod, arg0.id)] = pfx
                            include_prefixes[("", arg0.id)] = pfx
                # @app.get("/path") / @router.post("/path")
                if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                    for dec in node.decorator_list:
                        if (
                            isinstance(dec, ast.Call)
                            and isinstance(dec.func, ast.Attribute)
                            and dec.func.attr in HTTP_METHODS
                            and dec.args
                            and isinstance(dec.args[0], ast.Constant)
                            and isinstance(dec.args[0].value, str)
                        ):
                            owner = dec.func.value.id if isinstance(dec.func.value, ast.Name) else ""
                            method = dec.func.attr.upper()
                            path = dec.args[0].value
                            start = min([node.lineno] + [d.lineno for d in node.decorator_list])
                            raw_routes.append((rel, start, node.end_lineno, method, path, owner))

        for rel, start, end, method, path, owner in raw_routes:
            short_mod = os.path.splitext(os.path.basename(rel))[0]
            own_pfx = router_prefixes.get((rel, owner), "")
            inc_pfx = (
                include_prefixes.get((short_mod, owner))
                or include_prefixes.get(("", owner))
                or ""
            )
            full_path = _join_paths(inc_pfx, own_pfx, path)
            label = f"{method} {full_path}"
            idx.routes.append((rel, start, end, label))
            escaped = re.escape(full_path).replace("\\{", "{").replace("\\}", "}")
            regex = re.compile("^" + re.sub(r"\{[^}]+\}", r"[^/]+", escaped) + "$")
            idx._patterns.append((method, regex, label))

        return idx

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
        """(file, dòng) của hàm xử lý endpoint - dùng để gắn lỗi DAST vào mã nguồn (SARIF)."""
        for rfile, start, _end, lab in self.routes:
            if lab == label:
                return rfile, start
        return None
