import ast
import re
from typing import Dict, List, Tuple

from virlysentry.core.models import DeadCodeFinding

class _DefinitionCollector(ast.NodeVisitor):
    def __init__(self, file_path: str):
        self.file_path = file_path
        self.definitions: List[Tuple[str, str, int, bool]] = []
        self._class_stack: List[bool] = []  # True when the class has a base

    def visit_FunctionDef(self, node: ast.FunctionDef):
        self._register_function(node)
        self.generic_visit(node)

    def visit_AsyncFunctionDef(self, node: ast.AsyncFunctionDef):
        self._register_function(node)
        self.generic_visit(node)

    def _register_function(self, node):
        in_class = bool(self._class_stack)
        # Decorators register callables with frameworks; test_/visit_ names and
        # methods of subclasses are invoked by convention, not by name.
        skip = (node.name.startswith(("__", "test", "visit_")) or node.name == "main"
                or bool(node.decorator_list) or (in_class and self._class_stack[-1]))
        if not skip:
            kind = "method" if in_class else "function"
            self.definitions.append((node.name, kind, node.lineno, node.name.startswith("_")))

    def visit_ClassDef(self, node: ast.ClassDef):
        self._class_stack.append(bool(node.bases))
        self.generic_visit(node)
        self._class_stack.pop()


class _UsageCollector(ast.NodeVisitor):
    def __init__(self):
        self.used_names: set = set()

    def visit_Name(self, node: ast.Name):
        self.used_names.add(node.id)
        self.generic_visit(node)

    def visit_Attribute(self, node: ast.Attribute):
        self.used_names.add(node.attr)
        self.generic_visit(node)

    def visit_ImportFrom(self, node: ast.ImportFrom):
        self.used_names.update(a.name for a in node.names)

    def visit_Constant(self, node: ast.Constant):
        # getattr(obj, "name"), __all__ and dotted-path configuration strings.
        if isinstance(node.value, str) and len(node.value) < 200:
            self.used_names.update(re.split(r"[.:]", node.value))


def analyze_python_dead_code(file_paths: List[str]) -> List[DeadCodeFinding]:
    all_definitions: Dict[str, List[Tuple[str, str, int, str]]] = {}
    global_usage: set = set()

    for path in file_paths:
        if not path.endswith(".py"):
            continue
        try:
            with open(path, "r", encoding="utf-8", errors="ignore") as fh:
                source = fh.read()
            tree = ast.parse(source, filename=path)
        except (SyntaxError, OSError, ValueError):
            continue

        defcol = _DefinitionCollector(path)
        defcol.visit(tree)
        for name, kind, lineno, is_private_entry in defcol.definitions:
            all_definitions.setdefault(name, []).append((kind, lineno, path, is_private_entry))

        usecol = _UsageCollector()
        usecol.visit(tree)
        global_usage.update(usecol.used_names)

    findings: List[DeadCodeFinding] = []
    for name, occurrences in all_definitions.items():
        referenced = name in global_usage
        if referenced:
            continue
        for kind, lineno, path, _is_private_entry in occurrences:
            findings.append(
                DeadCodeFinding(
                    kind=kind,
                    name=name,
                    file_path=path,
                    line_number=lineno,
                    reason=f"'{name}' is defined but never referenced anywhere else in the scanned source tree.",
                )
            )
    return findings
