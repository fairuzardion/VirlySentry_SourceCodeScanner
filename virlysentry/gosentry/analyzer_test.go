package main

import "testing"

const header = `package p
import ("net/http"; "os"; "os/exec"; "strconv"; "database/sql"; "path/filepath")
var db *sql.DB
func h(w http.ResponseWriter, r *http.Request) {
`

func rules(t *testing.T, body string) []Finding {
	t.Helper()
	found, err := AnalyzeFile("x.go", header+body+"\n}")
	if err != nil {
		t.Fatal(err)
	}
	return found
}

func TestDetects(t *testing.T) {
	cases := map[string]string{
		"SQLI-GO-001":     `id := r.FormValue("id"); q := "SELECT * FROM u WHERE id=" + id; db.Query(q)`,
		"CMDI-GO-001":     `exec.Command("sh", "-c", "ping "+r.FormValue("h"))`,
		"PATHTRAV-GO-001": `p := filepath.Join("/srv", r.URL.Query().Get("f")); os.ReadFile(p)`,
		"SSRF-GO-001":     `u := r.FormValue("u"); http.Get(u)`,
	}
	for want, body := range cases {
		got := rules(t, body)
		if len(got) != 1 || got[0].RuleID != want {
			t.Errorf("%s: got %+v", want, got)
		}
	}
}

func TestIgnoresSafeCode(t *testing.T) {
	cases := []string{
		`db.Query("SELECT * FROM u WHERE id=?", r.FormValue("id"))`,
		`n, _ := strconv.Atoi(r.FormValue("n")); os.ReadFile(strconv.Itoa(n))`,
		`os.ReadFile(filepath.Join("/srv", filepath.Base(r.FormValue("f"))))`,
		`http.Get("https://api.example.com/u/" + r.FormValue("id"))`,
		`exec.Command("ping", "-c", "1", "localhost")`,
	}
	for _, body := range cases {
		if got := rules(t, body); len(got) != 0 {
			t.Errorf("false positive for %q: %+v", body, got)
		}
	}
}
