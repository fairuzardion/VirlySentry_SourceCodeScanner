package main

import (
	"go/ast"
	"go/token"
	"regexp"
	"strconv"
	"strings"
)

// Taint levels.
const (
	clean   = iota // constant or sanitized
	unknown        // function parameter: origin not visible
	user           // comes from an HTTP request
)

// Sink kinds a sanitizer can neutralise.
const (
	kPath = 1 << iota
	kHTML
	kURL
	kAll = kPath | kHTML | kURL
)

type value struct {
	level int
	safe  int // kinds for which this value has been sanitized
}

func merge(a, b value) value {
	switch {
	case a.level == clean:
		return b
	case b.level == clean:
		return a
	}
	level := a.level
	if b.level > level {
		level = b.level
	}
	return value{level, a.safe & b.safe}
}

var (
	sqlWords  = regexp.MustCompile(`(?i)\b(select\s.+\sfrom|insert\s+into|update\s+\S+\s+set|delete\s+from)\b`)
	dbName    = regexp.MustCompile(`(?i)(db|tx|conn|stmt|database)$`)
	pwName    = regexp.MustCompile(`(?i)(password|passwd|pwd)`)
	tokenName = regexp.MustCompile(`(?i)(token|session|password|otp|secret|nonce)`)
	fixedHost = regexp.MustCompile(`^(https?://[^/]+/|/[^/\\])`)
)

type scope struct {
	fset    *token.FileSet
	path    string
	imports map[string]string // local name -> import path
	vars    map[string]value
	reqs    map[string]string // variable -> "http" or "ctx"
	writers map[string]bool
	strs    map[string]string // variable -> literal prefix
	out     *[]Finding
	seen    map[string]bool
}

func analyze(fset *token.FileSet, path string, file *ast.File) []Finding {
	imports := map[string]string{}
	for _, imp := range file.Imports {
		p, _ := strconv.Unquote(imp.Path.Value)
		name := p[strings.LastIndex(p, "/")+1:]
		if imp.Name != nil {
			name = imp.Name.Name
		}
		imports[name] = p
	}
	out := []Finding{}
	seen := map[string]bool{}
	for _, decl := range file.Decls {
		s := &scope{fset: fset, path: path, imports: imports, out: &out, seen: seen,
			vars: map[string]value{}, reqs: map[string]string{}, writers: map[string]bool{}, strs: map[string]string{}}
		if fn, ok := decl.(*ast.FuncDecl); ok {
			if fn.Body != nil {
				s.params(fn.Type)
				s.walk(fn.Body)
			}
			continue
		}
		s.walk(decl)
	}
	return out
}

func typeName(e ast.Expr) string {
	switch t := e.(type) {
	case *ast.StarExpr:
		return typeName(t.X)
	case *ast.SelectorExpr:
		return typeName(t.X) + "." + t.Sel.Name
	case *ast.Ident:
		return t.Name
	}
	return ""
}

func (s *scope) params(ft *ast.FuncType) {
	if ft.Params == nil {
		return
	}
	for _, f := range ft.Params.List {
		t := typeName(f.Type)
		for _, n := range f.Names {
			switch t {
			case "http.Request":
				s.reqs[n.Name] = "http"
			case "gin.Context", "echo.Context", "fiber.Ctx":
				s.reqs[n.Name] = "ctx"
			case "http.ResponseWriter":
				s.writers[n.Name] = true
			case "string":
				s.vars[n.Name] = value{level: unknown}
			}
		}
	}
}

func (s *scope) emit(rule string, n ast.Node, conf string) {
	p := s.fset.Position(n.Pos())
	key := rule + ":" + strconv.Itoa(p.Line)
	if !s.seen[key] {
		s.seen[key] = true
		*s.out = append(*s.out, Finding{s.path, rule, p.Line, p.Column, conf})
	}
}

// walk visits statements in source order, updating taint as it goes.
func (s *scope) walk(root ast.Node) {
	ast.Inspect(root, func(n ast.Node) bool {
		switch x := n.(type) {
		case *ast.FuncLit:
			s.params(x.Type)
		case *ast.AssignStmt:
			s.assign(x.Lhs, x.Rhs, x.Tok)
		case *ast.ValueSpec:
			lhs := []ast.Expr{}
			for _, id := range x.Names {
				lhs = append(lhs, id)
			}
			s.assign(lhs, x.Values, token.DEFINE)
		case *ast.RangeStmt:
			if id, ok := x.Value.(*ast.Ident); ok {
				s.vars[id.Name] = s.eval(x.X)
			}
		case *ast.CallExpr:
			s.call(x)
		case *ast.KeyValueExpr:
			if id, ok := x.Key.(*ast.Ident); ok && id.Name == "InsecureSkipVerify" && isTrue(x.Value) {
				s.emit("CRYPTO-TLS-001", x, "high")
			}
		}
		return true
	})
}

func isTrue(e ast.Expr) bool {
	id, ok := e.(*ast.Ident)
	return ok && id.Name == "true"
}

func (s *scope) assign(lhs, rhs []ast.Expr, tok token.Token) {
	for i, l := range lhs {
		if sel, ok := l.(*ast.SelectorExpr); ok && sel.Sel.Name == "InsecureSkipVerify" && i < len(rhs) && isTrue(rhs[i]) {
			s.emit("CRYPTO-TLS-001", sel, "high")
		}
		id, ok := l.(*ast.Ident)
		if !ok || id.Name == "_" || len(rhs) == 0 {
			continue
		}
		var r ast.Expr
		if len(lhs) == len(rhs) {
			r = rhs[i]
		} else if i == 0 {
			r = rhs[0] // v, err := f()
		} else {
			continue
		}
		v := s.eval(r)
		if tok == token.ADD_ASSIGN {
			v = merge(s.vars[id.Name], v)
		} else {
			s.strs[id.Name] = s.prefix(r)
		}
		s.vars[id.Name] = v
		if c, ok := r.(*ast.CallExpr); ok && tokenName.MatchString(id.Name) {
			ast.Inspect(c, func(n ast.Node) bool {
				if sel, ok := n.(*ast.SelectorExpr); ok && s.pkg(sel.X) == "math/rand" {
					s.emit("CRYPTO-GO-002", sel, "high")
				}
				return true
			})
		}
	}
}

// pkg returns the import path when e names an imported package.
func (s *scope) pkg(e ast.Expr) string {
	if id, ok := e.(*ast.Ident); ok {
		if _, shadowed := s.vars[id.Name]; !shadowed {
			return s.imports[id.Name]
		}
	}
	return ""
}

// prefix returns the leading string literal of an expression, if any.
func (s *scope) prefix(e ast.Expr) string {
	switch x := e.(type) {
	case *ast.BasicLit:
		v, _ := strconv.Unquote(x.Value)
		return v
	case *ast.BinaryExpr:
		return s.prefix(x.X)
	case *ast.Ident:
		return s.strs[x.Name]
	case *ast.CallExpr:
		if sel, ok := x.Fun.(*ast.SelectorExpr); ok && s.pkg(sel.X) == "fmt" && sel.Sel.Name == "Sprintf" && len(x.Args) > 0 {
			p := s.prefix(x.Args[0])
			if i := strings.Index(p, "%"); i >= 0 {
				p = p[:i]
			}
			return p
		}
	}
	return ""
}

// rootIdent returns the left-most identifier of a selector/call chain.
func rootIdent(e ast.Expr) string {
	switch x := e.(type) {
	case *ast.Ident:
		return x.Name
	case *ast.SelectorExpr:
		return rootIdent(x.X)
	case *ast.CallExpr:
		return rootIdent(x.Fun)
	case *ast.IndexExpr:
		return rootIdent(x.X)
	}
	return ""
}

var ctxSources = map[string]bool{"Query": true, "Param": true, "PostForm": true, "DefaultQuery": true,
	"QueryParam": true, "FormValue": true, "GetHeader": true, "Params": true}

func (s *scope) eval(e ast.Expr) value {
	switch x := e.(type) {
	case *ast.Ident:
		return s.vars[x.Name]
	case *ast.BinaryExpr:
		if x.Op == token.ADD {
			return merge(s.eval(x.X), s.eval(x.Y))
		}
	case *ast.ParenExpr:
		return s.eval(x.X)
	case *ast.UnaryExpr:
		return s.eval(x.X)
	case *ast.StarExpr:
		return s.eval(x.X)
	case *ast.IndexExpr:
		return s.eval(x.X)
	case *ast.SliceExpr:
		return s.eval(x.X)
	case *ast.CompositeLit:
		v := value{}
		for _, el := range x.Elts {
			v = merge(v, s.eval(el))
		}
		return v
	case *ast.SelectorExpr:
		if s.reqs[rootIdent(x)] == "http" {
			switch x.Sel.Name {
			case "Body", "Path", "RawQuery", "Form", "PostForm", "Header", "RequestURI":
				return value{level: user}
			}
			return value{}
		}
		return s.eval(x.X)
	case *ast.CallExpr:
		return s.evalCall(x)
	}
	return value{}
}

func (s *scope) evalCall(c *ast.CallExpr) value {
	args := value{}
	for _, a := range c.Args {
		args = merge(args, s.eval(a))
	}
	sanitized := func(k int) value { return value{args.level, args.safe | k} }
	sel, ok := c.Fun.(*ast.SelectorExpr)
	if !ok {
		if id, ok := c.Fun.(*ast.Ident); ok && (id.Name == "string" || id.Name == "append") {
			return args
		}
		return value{} // unknown local helper: assume it validates, to avoid noise
	}
	switch s.pkg(sel.X) {
	case "strconv":
		if strings.HasPrefix(sel.Sel.Name, "Parse") || sel.Sel.Name == "Atoi" {
			return value{}
		}
		return args
	case "path/filepath", "path":
		if sel.Sel.Name == "Base" {
			return sanitized(kPath)
		}
		return args
	case "html", "html/template":
		return sanitized(kHTML)
	case "net/url":
		return sanitized(kURL | kHTML)
	case "fmt", "strings", "bytes", "io", "io/ioutil":
		return args
	case "github.com/gorilla/mux":
		return value{level: user}
	}
	root := rootIdent(sel)
	switch s.reqs[root] {
	case "http":
		switch sel.Sel.Name {
		case "Get", "FormValue", "PostFormValue", "Cookie", "UserAgent", "Referer", "PathValue":
			return value{level: user}
		}
		return value{}
	case "ctx":
		if ctxSources[sel.Sel.Name] {
			return value{level: user}
		}
		return value{}
	}
	if sel.Sel.Name == "String" || sel.Sel.Name == "Get" {
		return s.eval(sel.X)
	}
	return value{}
}

// sink reports rule when argument e is dangerous for the given kind.
func (s *scope) sink(rule string, at ast.Node, e ast.Expr, kind int) {
	if v := s.eval(e); v.level == user && v.safe&kind == 0 {
		s.emit(rule, at, "high")
	}
}

func (s *scope) call(c *ast.CallExpr) {
	sel, ok := c.Fun.(*ast.SelectorExpr)
	if !ok {
		return
	}
	name, args := sel.Sel.Name, c.Args
	arg := func(i int) ast.Expr {
		if i < len(args) {
			return args[i]
		}
		return &ast.BasicLit{Kind: token.STRING, Value: `""`}
	}
	switch s.pkg(sel.X) {
	case "os/exec":
		first := 0
		if name == "CommandContext" {
			first = 1
		} else if name != "Command" {
			return
		}
		s.sink("CMDI-GO-001", c, arg(first), 0)
		shell := s.prefix(arg(first))
		shell = shell[strings.LastIndex(shell, "/")+1:]
		flag := s.prefix(arg(first + 1))
		if (shell == "sh" || shell == "bash" || shell == "cmd" || shell == "cmd.exe") && (flag == "-c" || flag == "/c" || flag == "/C") {
			for i := first + 2; i < len(args); i++ {
				switch v := s.eval(args[i]); v.level {
				case user:
					s.emit("CMDI-GO-001", c, "high")
				case unknown:
					s.emit("CMDI-GO-001", c, "medium")
				}
			}
		}
		return
	case "os", "io/ioutil":
		switch name {
		case "Open", "OpenFile", "ReadFile", "WriteFile", "Create", "Remove", "RemoveAll", "ReadDir", "Mkdir", "MkdirAll":
			s.sink("PATHTRAV-GO-001", c, arg(0), kPath)
		}
		return
	case "net/http":
		switch name {
		case "Get", "Head", "Post", "PostForm", "NewRequest", "NewRequestWithContext":
			i := 0
			if name == "NewRequest" {
				i = 1
			} else if name == "NewRequestWithContext" {
				i = 2
			}
			if !fixedHost.MatchString(s.prefix(arg(i))) {
				s.sink("SSRF-GO-001", c, arg(i), kURL)
			}
		case "Redirect":
			if !fixedHost.MatchString(s.prefix(arg(2))) {
				s.sink("SSRF-REDIRECT-GO-001", c, arg(2), kURL)
			}
		case "ServeFile":
			s.sink("PATHTRAV-GO-001", c, arg(2), kPath)
		}
		return
	case "fmt", "io":
		if id, ok := arg(0).(*ast.Ident); ok && s.writers[id.Name] && (strings.HasPrefix(name, "Fprint") || name == "WriteString") {
			// Only HTML-looking output: plain text and JSON writes are too noisy.
			if len(args) > 1 && strings.Contains(s.prefix(args[1]), "<") {
				for _, a := range args[1:] {
					s.sink("XSS-GO-001", c, a, kHTML)
				}
			}
		}
		return
	case "html/template":
		if name == "HTML" || name == "JS" {
			s.sink("XSS-GO-001", c, arg(0), kHTML)
		}
		return
	case "crypto/md5", "crypto/sha1":
		for _, a := range args {
			ast.Inspect(a, func(n ast.Node) bool {
				if id, ok := n.(*ast.Ident); ok && pwName.MatchString(id.Name) {
					s.emit("CRYPTO-GO-001", c, "high")
				}
				return true
			})
		}
		return
	case "":
		// method call on a value: possible database handle
	default:
		return
	}

	i := -1
	switch name {
	case "Query", "QueryRow", "Exec", "Prepare", "Raw", "Queryx":
		i = 0
	case "QueryContext", "QueryRowContext", "ExecContext", "PrepareContext":
		i = 1
	}
	if i < 0 || i >= len(args) || s.reqs[rootIdent(sel)] != "" {
		return
	}
	recv := ""
	switch r := sel.X.(type) {
	case *ast.Ident:
		recv = r.Name
	case *ast.SelectorExpr:
		recv = r.Sel.Name
	}
	isSQL := sqlWords.MatchString(s.prefix(args[i]))
	if !isSQL && !dbName.MatchString(recv) {
		return
	}
	switch s.eval(args[i]).level {
	case user:
		s.emit("SQLI-GO-001", c, "high")
	case unknown:
		if isSQL {
			s.emit("SQLI-GO-001", c, "medium")
		}
	}
}
