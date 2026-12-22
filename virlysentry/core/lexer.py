"""Finds comment and string-literal spans so regex rules can ignore them."""
import bisect
import re

_C = r"//[^\n]*|/\*[\s\S]*?(?:\*/|$)"
_HASH = r"(?<![^\s;])#[^\n]*"
_HTML = r"<!--[\s\S]*?(?:-->|$)"
_STR = r'"(?:\\.|[^"\\\n])*"|\'(?:\\.|[^\'\\\n])*\''
_PY_STR = r'"""[\s\S]*?(?:"""|$)|\'\'\'[\s\S]*?(?:\'\'\'|$)|' + _STR
_JS_REGEX = r"(?:(?<=[(,=:\[!&|?{};])|^)[ \t]*/(?![/*])(?:\\.|\[(?:\\.|[^\]\\\n])*\]|[^/\\\n\[])+/"
_TEMPLATE = r"`(?:\\.|\$\{[^}]*\}|[^`\\])*`"


def _lexer(comment: str, string: str) -> "re.Pattern":
    return re.compile(f"(?P<c>{comment})|(?P<s>{string})", re.MULTILINE)


_LANGS = {}
for exts, lexer in (
    ((".py",), _lexer(r"#[^\n]*", _PY_STR)),
    ((".js", ".ts", ".jsx", ".tsx"), _lexer(_C, f"{_STR}|{_TEMPLATE}|{_JS_REGEX}")),
    ((".java", ".cs", ".c", ".cpp", ".h", ".hpp"), _lexer(_C, _STR)),
    ((".go",), _lexer(_C, _STR + r"|`[^`]*`")),
    ((".php",), _lexer(f"{_C}|{_HASH}", _STR)),
    ((".rb",), _lexer(_HASH + r"|^=begin[\s\S]*?^=end", _STR)),
    ((".yaml", ".yml", ".conf", ".env", ".toml", ".htaccess"), _lexer(_HASH, _STR)),
    ((".xml", ".html", ".cshtml", ".jsp", ".erb"), _lexer(_HTML, r"(?!)")),
):
    for ext in exts:
        _LANGS[ext] = lexer


class SourceMap:
    def __init__(self, content: str, ext: str):
        lexer = _LANGS.get(ext)
        self._spans = [(m.start(), m.end(), m.lastgroup) for m in lexer.finditer(content)] if lexer else []
        self._starts = [s for s, _, _ in self._spans]

    def kind_at(self, offset: int) -> str:
        """'c' = inside a comment, 's' = inside a string literal, '' = code."""
        i = bisect.bisect_right(self._starts, offset) - 1
        if i >= 0:
            start, end, kind = self._spans[i]
            if start < offset < end or (kind == "c" and offset == start):
                return kind
        return ""
