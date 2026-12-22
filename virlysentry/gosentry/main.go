// Command gosentry is VirlySentry's AST + taint-tracking analyzer for Go.
// It reads one file path per line on stdin and writes a JSON report on stdout.
package main

import (
	"bufio"
	"encoding/json"
	"go/parser"
	"go/token"
	"os"
)

type Finding struct {
	File       string `json:"file"`
	RuleID     string `json:"rule_id"`
	Line       int    `json:"line"`
	Column     int    `json:"column"`
	Confidence string `json:"confidence"`
}

type Report struct {
	Findings []Finding `json:"findings"`
	Failed   []string  `json:"failed"` // unparsable files; the caller falls back to regex
}

// AnalyzeFile parses one Go file and returns its findings.
func AnalyzeFile(path string, src any) ([]Finding, error) {
	fset := token.NewFileSet()
	file, err := parser.ParseFile(fset, path, src, 0)
	if err != nil {
		return nil, err
	}
	return analyze(fset, path, file), nil
}

func main() {
	report := Report{Findings: []Finding{}, Failed: []string{}}
	in := bufio.NewScanner(os.Stdin)
	in.Buffer(make([]byte, 64*1024), 1024*1024)
	for in.Scan() {
		path := in.Text()
		if path == "" {
			continue
		}
		found, err := AnalyzeFile(path, nil)
		if err != nil {
			report.Failed = append(report.Failed, path)
			continue
		}
		report.Findings = append(report.Findings, found...)
	}
	if err := json.NewEncoder(os.Stdout).Encode(report); err != nil {
		os.Exit(1)
	}
}
