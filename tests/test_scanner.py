import os
import tempfile
import unittest

from virlysentry.analyzers.python_ast import analyze_python
from virlysentry.config.loader import load_rule_database
from virlysentry.core.scanner import Scanner
from virlysentry.reporters.html_reporter import render_html_report

HEADER = "import os, subprocess, yaml, requests\nfrom flask import request\n"


def rules(body):
    return sorted({h.rule_id for h in analyze_python(HEADER + body) if h.confidence != "low"})


def scan(name, content):
    with tempfile.TemporaryDirectory() as tmp:
        with open(os.path.join(tmp, name), "w", encoding="utf-8") as fh:
            fh.write(content)
        return Scanner(load_rule_database()).scan(tmp)


class PythonAnalyzerTest(unittest.TestCase):
    def test_detects(self):
        cases = {
            "SQLI-PY-001": "q = f'SELECT * FROM t WHERE i={request.args[\"i\"]}'\ncur.execute(q)",
            "CMDI-PY-001": "os.system('ping ' + request.args.get('h'))",
            "LFI-PY-001": "open(os.path.join('/srv', request.args['f']))",
            "SSRF-PY-001": "u = request.args['u']\nrequests.get(u)",
        }
        for rule, body in cases.items():
            self.assertEqual(rules(body), [rule], body)

    def test_ignores_safe_code(self):
        for body in (
            "cur.execute('SELECT * FROM t WHERE i=?', (request.args['i'],))",
            "cur.execute(f\"SELECT * FROM t LIMIT {int(request.args['n'])}\")",
            "subprocess.run(['ping', '-c', '1', 'localhost'])",
            "yaml.load(request.data, Loader=yaml.CSafeLoader)",
            "requests.get('https://api.example.com/u/' + request.args['i'])",
            "x = 'eval(input())'  # os.system(cmd)",
        ):
            self.assertEqual(rules(body), [], body)


class ScannerTest(unittest.TestCase):
    def test_comments_and_placeholders_are_ignored(self):
        js = '// eval(x)\nconst help = "never use eval()";\nconst api_key = "your_api_key_goes_here";\n'
        self.assertEqual(scan("a.js", js).findings, [])

    def test_dotenv_secret_is_found(self):
        found = scan(".env", 'API_KEY="9aF3kLm2Qx7ZpT4vB8nR"\n').findings
        self.assertIn("SECRET-001", [f.rule_id for f in found])

    def test_html_report_escapes_scanned_code(self):
        result = scan("a.js", "eval('<script>alert(1)</script>')\n")
        self.assertTrue(result.findings)
        self.assertNotIn("<script>alert", render_html_report(result, "x"))


if __name__ == "__main__":
    unittest.main()
