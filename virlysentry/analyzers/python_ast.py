"""AST + intra-function taint tracking for Python sources."""
import ast
import re
from typing import List, NamedTuple, Optional

CLEAN, UNKNOWN, USER = 0, 1, 2  # constant/sanitized, function parameter, HTTP request
CMD, PATH, HTML, URL = 1, 2, 4, 8

SANITIZERS = {
    "shlex.quote": CMD, "pipes.quote": CMD,
    "werkzeug.utils.secure_filename": PATH, "os.path.basename": PATH,
    "html.escape": HTML, "markupsafe.escape": HTML, "flask.escape": HTML,
    "urllib.parse.quote": URL | HTML, "urllib.parse.quote_plus": URL | HTML,
}
NEUTRAL = {"int", "float", "bool", "len", "ord", "uuid.UUID"}  # result can't carry a payload
PASSTHROUGH = {"str", "bytes", "repr", "list", "tuple", "dict", "os.path.join", "pathlib.Path"}
REQUEST_ATTRS = {"args", "form", "values", "json", "data", "cookies", "headers", "files",
                 "GET", "POST", "body", "query_params", "path_params", "get_json", "get_data"}
ROUTE = re.compile(r"\.(route|get|post|put|delete|patch)$")
FIXED_HOST = re.compile(r"^(https?://[^/{]+/|/[^/\\])")
SAFE_LOADERS = {"SafeLoader", "CSafeLoader", "BaseLoader", "CBaseLoader"}


class Hit(NamedTuple):
    rule_id: str
    line: int
    column: int
    confidence: str


class Value(NamedTuple):
    level: int = CLEAN
    safe: int = 0


def merge(*values: Value) -> Value:
    dirty = [v for v in values if v.level]
    if not dirty:
        return Value()
    safe = dirty[0].safe
    for v in dirty[1:]:
        safe &= v.safe
    return Value(max(v.level for v in dirty), safe)


class _Analyzer:
    def __init__(self, tree: ast.Module):
        self.imports = {}
        self.hits = {}
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for a in node.names:
                    self.imports[a.asname or a.name.split(".")[0]] = a.name if a.asname else a.name.split(".")[0]
            elif isinstance(node, ast.ImportFrom) and node.module:
                for a in node.names:
                    self.imports[a.asname or a.name] = f"{node.module}.{a.name}"

    def name(self, node) -> str:
        if isinstance(node, ast.Name):
            return self.imports.get(node.id, node.id)
        if isinstance(node, ast.Attribute):
            return f"{self.name(node.value)}.{node.attr}"
        if isinstance(node, ast.Call):
            return self.name(node.func) + "()"
        return ""

    def emit(self, rule: str, node, confidence: str = "high"):
        self.hits.setdefault((rule, node.lineno), Hit(rule, node.lineno, node.col_offset + 1, confidence))

    # -- expression taint -------------------------------------------------
    def is_request(self, dotted: str) -> bool:
        parts = dotted.replace("()", "").split(".")
        return any(p == "request" and i + 1 < len(parts) and parts[i + 1] in REQUEST_ATTRS
                   for i, p in enumerate(parts))

    def eval(self, node, env) -> Value:
        if node is None or isinstance(node, (ast.Constant, ast.Compare)):
            return Value()
        if isinstance(node, ast.Name):
            return env.get(node.id, Value())
        if isinstance(node, ast.Attribute):
            if self.is_request(self.name(node)):
                return Value(USER)
            return self.eval(node.value, env)
        if isinstance(node, ast.Call):
            fn = self.name(node.func)
            if self.is_request(fn):
                return Value(USER)
            args = merge(*[self.eval(a, env) for a in node.args],
                         *[self.eval(k.value, env) for k in node.keywords])
            if fn in NEUTRAL:
                return Value()
            if fn in SANITIZERS:
                return Value(args.level, args.safe | SANITIZERS[fn])
            if fn in PASSTHROUGH:
                return args
            if isinstance(node.func, ast.Attribute):
                owner = self.eval(node.func.value, env)
                if node.func.attr in ("format", "join"):
                    return merge(owner, args)
                return owner
            return Value()  # unknown helper: assume it validates, to avoid noise
        if isinstance(node, ast.Subscript):
            return self.eval(node.value, env)
        if isinstance(node, ast.IfExp):
            return merge(self.eval(node.body, env), self.eval(node.orelse, env))
        return merge(*[self.eval(c, env) for c in ast.iter_child_nodes(node) if isinstance(c, ast.expr)])

    def prefix(self, node, strs) -> str:
        if isinstance(node, ast.Constant) and isinstance(node.value, str):
            return node.value
        if isinstance(node, ast.JoinedStr) and node.values:
            return self.prefix(node.values[0], strs)
        if isinstance(node, ast.BinOp):
            return self.prefix(node.left, strs)
        if isinstance(node, ast.Name):
            return strs.get(node.id, "")
        return ""

    # -- sinks -------------------------------------------------------------
    def check(self, rule, node, expr, env, kind=0, unknown: Optional[str] = None):
        v = self.eval(expr, env)
        if v.safe & kind:
            return
        if v.level == USER:
            self.emit(rule, node)
        elif v.level == UNKNOWN and unknown:
            self.emit(rule, node, unknown)

    def call(self, node: ast.Call, env, strs):
        fn = self.name(node.func)
        attr = node.func.attr if isinstance(node.func, ast.Attribute) else ""
        kw = {k.arg: k.value for k in node.keywords if k.arg}
        first = node.args[0] if node.args else None
        true = lambda k: isinstance(kw.get(k), ast.Constant) and kw[k].value is True

        if attr in ("execute", "executemany", "executescript", "raw") and first is not None:
            self.check("SQLI-PY-001", node, first, env, unknown="medium")
        if fn in ("os.system", "os.popen", "subprocess.getoutput", "subprocess.getstatusoutput"):
            self.check("CMDI-PY-001", node, first, env, CMD, "medium")
        if fn in ("subprocess.run", "subprocess.call", "subprocess.Popen", "subprocess.check_output",
                  "subprocess.check_call"):
            cmd = first if first is not None else kw.get("args")
            if true("shell"):
                self.check("CMDI-PY-001", node, cmd, env, CMD, "medium")
            elif isinstance(cmd, (ast.List, ast.Tuple)) and cmd.elts:
                self.check("CMDI-PY-001", node, cmd.elts[0], env, CMD)
        if fn in ("eval", "exec"):
            self.check("EVAL-PY-001", node, first, env, unknown="medium")
        if fn in ("pickle.load", "pickle.loads", "_pickle.loads", "dill.loads", "marshal.loads"):
            self.emit("DESER-PY-001", node, "high" if self.eval(first, env).level == USER else "low")
        if fn in ("yaml.load", "yaml.load_all", "yaml.unsafe_load", "yaml.full_load"):
            loader = kw.get("Loader") or (node.args[1] if len(node.args) > 1 else None)
            loader_name = self.name(loader).split(".")[-1] if loader is not None else ""
            if loader_name not in SAFE_LOADERS:
                tainted = self.eval(first, env).level == USER
                risky = fn == "yaml.unsafe_load" or loader_name in ("", "Loader", "UnsafeLoader", "CLoader")
                if fn == "yaml.full_load":
                    risky = False
                self.emit("DESER-PY-002", node, "high" if tainted else "medium" if risky else "low")
        if fn in ("open", "io.open", "os.remove", "os.unlink", "flask.send_file", "shutil.rmtree"):
            self.check("LFI-PY-001", node, first, env, PATH)
        url = None
        if re.match(r"(requests|httpx)\.(get|post|put|patch|delete|head)$", fn) or fn == "urllib.request.urlopen":
            url = first if first is not None else kw.get("url")
        elif fn in ("requests.request", "httpx.request"):
            url = node.args[1] if len(node.args) > 1 else kw.get("url")
        if url is not None and not FIXED_HOST.match(self.prefix(url, strs)):
            self.check("SSRF-PY-001", node, url, env, URL)
        if fn.endswith(".redirect") or fn == "redirect":
            if first is not None and not FIXED_HOST.match(self.prefix(first, strs)):
                self.check("SSRF-REDIRECT-001", node, first, env, URL)
        if fn in ("flask.render_template_string", "render_template_string", "markupsafe.Markup", "flask.Markup"):
            self.check("XSS-FLASK-001", node, first, env, HTML)
        if attr == "run" and true("debug") and self.name(node.func.value).split(".")[-1] in ("app", "application"):
            self.emit("MISCONF-FLASK-001", node)
        if fn.startswith(("requests.", "httpx.")) and isinstance(kw.get("verify"), ast.Constant) \
                and kw["verify"].value is False:
            self.emit("CRYPTO-TLS-001", node)

    # -- statements --------------------------------------------------------
    def calls_in(self, node, env, strs):
        if node is None:
            return
        for child in ast.walk(node):
            if isinstance(child, ast.Call):
                self.call(child, env, strs)

    def bind(self, target, value: Value, env):
        if isinstance(target, ast.Name):
            env[target.id] = value
        elif isinstance(target, (ast.Tuple, ast.List)):
            for t in target.elts:
                self.bind(t, value, env)
        elif isinstance(target, ast.Subscript) and isinstance(target.value, ast.Name):
            env[target.value.id] = merge(env.get(target.value.id, Value()), value)

    def block(self, body, env, strs):
        for st in body:
            if isinstance(st, (ast.FunctionDef, ast.AsyncFunctionDef)):
                self.function(st, env, strs)
            elif isinstance(st, ast.ClassDef):
                self.block(st.body, dict(env), dict(strs))
            elif isinstance(st, (ast.Assign, ast.AnnAssign, ast.AugAssign)):
                if st.value is None:
                    continue
                self.calls_in(st.value, env, strs)
                value = self.eval(st.value, env)
                targets = st.targets if isinstance(st, ast.Assign) else [st.target]
                for t in targets:
                    if isinstance(st, ast.AugAssign) and isinstance(t, ast.Name):
                        env[t.id] = merge(env.get(t.id, Value()), value)
                        continue
                    self.bind(t, value, env)
                    if isinstance(t, ast.Name):
                        strs[t.id] = self.prefix(st.value, strs)
            elif isinstance(st, ast.If):
                self.calls_in(st.test, env, strs)
                a, b = dict(env), dict(env)
                self.block(st.body, a, strs)
                self.block(st.orelse, b, strs)
                for k in set(a) | set(b):
                    env[k] = merge(a.get(k, Value()), b.get(k, Value()))
            elif isinstance(st, (ast.For, ast.AsyncFor, ast.While)):
                if isinstance(st, ast.While):
                    self.calls_in(st.test, env, strs)
                else:
                    self.calls_in(st.iter, env, strs)
                    self.bind(st.target, self.eval(st.iter, env), env)
                self.block(st.body, env, strs)
                self.block(st.body, env, strs)  # second pass for loop-carried taint
                self.block(st.orelse, env, strs)
            elif isinstance(st, (ast.With, ast.AsyncWith)):
                for item in st.items:
                    self.calls_in(item.context_expr, env, strs)
                    if item.optional_vars is not None:
                        self.bind(item.optional_vars, self.eval(item.context_expr, env), env)
                self.block(st.body, env, strs)
            elif isinstance(st, ast.Try) or type(st).__name__ == "TryStar":
                self.block(st.body, env, strs)
                for h in st.handlers:
                    self.block(h.body, env, strs)
                self.block(st.orelse, env, strs)
                self.block(st.finalbody, env, strs)
            elif type(st).__name__ == "Match":
                self.calls_in(st.subject, env, strs)
                for case in st.cases:
                    self.block(case.body, env, strs)
            else:
                self.calls_in(st, env, strs)

    def function(self, fn, outer, strs):
        for dec in fn.decorator_list:
            self.calls_in(dec, outer, strs)
        is_route = any(isinstance(d, ast.Call) and ROUTE.search(self.name(d.func)) for d in fn.decorator_list)
        env = dict(outer)
        a = fn.args
        for arg in a.posonlyargs + a.args + a.kwonlyargs + [a.vararg, a.kwarg]:
            if arg is None or arg.arg in ("self", "cls", "request"):
                continue
            typed_safe = arg.annotation is not None and self.name(arg.annotation) in NEUTRAL
            env[arg.arg] = Value() if typed_safe else Value(USER if is_route else UNKNOWN)
        self.block(fn.body, env, dict(strs))


def analyze_python(source: str) -> Optional[List[Hit]]:
    """Return findings, or None when the file cannot be parsed (e.g. Python 2)."""
    try:
        tree = ast.parse(source)
        analyzer = _Analyzer(tree)
        analyzer.block(tree.body, {}, {})
    except (SyntaxError, ValueError, RecursionError):
        return None
    return list(analyzer.hits.values())
