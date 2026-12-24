package regocaps_test

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/open-policy-agent/opa/v1/ast"

	"github.com/yagihash/ghmint/internal/regocaps"
)

const header = "package ghmint\n\n"

// nested returns n array comprehensions nested inside each other.
func nested(n int) string {
	return header + "x := " + strings.Repeat("[y | y := ", n) + "1" + strings.Repeat("]", n) + "\n"
}

func limitError(t *testing.T, err error) *regocaps.LimitError {
	t.Helper()
	le, ok := errors.AsType[*regocaps.LimitError](err)
	if !ok {
		t.Fatalf("expected *LimitError, got %T: %v", err, err)
	}
	return le
}

func TestCheckSource(t *testing.T) {
	t.Run("accepts an ordinary file", func(t *testing.T) {
		if err := regocaps.CheckSource([]byte(header + "allow := true\n")); err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
	})
	t.Run("accepts a line of exactly the limit, with and without a final newline", func(t *testing.T) {
		line := strings.Repeat("a", regocaps.MaxLineBytes)
		for _, src := range []string{line, line + "\n", "x\n" + line} {
			if err := regocaps.CheckSource([]byte(src)); err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
		}
	})
	t.Run("rejects a file over the byte limit", func(t *testing.T) {
		src := strings.Repeat("# comment\n", regocaps.MaxPolicyBytes/10+1)
		le := limitError(t, regocaps.CheckSource([]byte(src)))
		if !strings.Contains(le.Message, "bytes; the limit is") {
			t.Errorf("unexpected message: %s", le.Message)
		}
	})
	t.Run("rejects a long line and reports where it is", func(t *testing.T) {
		src := header + "a := 1\nx := \"" + strings.Repeat("a", regocaps.MaxLineBytes) + "\"\n"
		le := limitError(t, regocaps.CheckSource([]byte(src)))
		if le.Line != 4 {
			t.Errorf("Line = %d, want 4", le.Line)
		}
		if !strings.HasPrefix(le.Error(), "line 4: ") {
			t.Errorf("Error() = %q, want it to start with the line", le.Error())
		}
	})
	t.Run("accepts non-ASCII text", func(t *testing.T) {
		if err := regocaps.CheckSource([]byte(header + "# ポリシー\nx := \"日本語\"\n")); err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
	})
	t.Run("rejects bytes that are not UTF-8 and reports where they are", func(t *testing.T) {
		le := limitError(t, regocaps.CheckSource([]byte(header+"x := \"\xff\"\n")))
		if le.Line != 3 {
			t.Errorf("Line = %d, want 3", le.Line)
		}
	})
}

func TestCheckLimits_ComprehensionDepth(t *testing.T) {
	parse := func(t *testing.T, src string) *ast.Module {
		t.Helper()
		m, err := ast.ParseModule("p.rego", src)
		if err != nil {
			t.Fatalf("parse: %v", err)
		}
		return m
	}

	t.Run("accepts nesting at the limit", func(t *testing.T) {
		if err := regocaps.CheckLimits(parse(t, nested(regocaps.MaxComprehensionDepth))); err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
	})
	t.Run("rejects nesting over the limit", func(t *testing.T) {
		le := limitError(t, regocaps.CheckLimits(parse(t, nested(regocaps.MaxComprehensionDepth+1))))
		if le.Line != 3 {
			t.Errorf("Line = %d, want 3", le.Line)
		}
	})
	t.Run("does not count sibling comprehensions as nested", func(t *testing.T) {
		var b strings.Builder
		b.WriteString(header + "x if {\n")
		for i := range 20 {
			fmt.Fprintf(&b, "\tcount([y | some y in input.a%d]) > 0\n", i)
		}
		b.WriteString("}\n")
		if err := regocaps.CheckLimits(parse(t, b.String())); err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
	})
	t.Run("counts set and object comprehensions, every and rule bodies", func(t *testing.T) {
		// 5 levels: every > array > set > object > array.
		src := header + `x if {
	every a in input.as {
		count([b | some b in a; count({c | some c in b; count({d: 1 | some d in c; count([e | some e in d]) > 0}) > 0}) > 0]) > 0
	}
}
`
		limitError(t, regocaps.CheckLimits(parse(t, src)))
	})
	t.Run("counts a comprehension inside the head of another", func(t *testing.T) {
		src := header + "x := " + strings.Repeat("[[y | y := ", regocaps.MaxComprehensionDepth+1) + "1" +
			strings.Repeat("] | true]", regocaps.MaxComprehensionDepth+1) + "\n"
		limitError(t, regocaps.CheckLimits(parse(t, src)))
	})
}

func TestCheckLimits_Nodes(t *testing.T) {
	var b strings.Builder
	b.WriteString(header + "x if {\n")
	for i := range regocaps.MaxNodes / 4 {
		fmt.Fprintf(&b, "\tinput.a%d == %d\n", i, i)
	}
	b.WriteString("}\n")
	m, err := ast.ParseModule("p.rego", b.String())
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	le := limitError(t, regocaps.CheckLimits(m))
	if !strings.Contains(le.Message, "too large") {
		t.Errorf("unexpected message: %s", le.Message)
	}
}

// wrapped repeats unit n times after prefix, starting a new line every 100
// units so that the line limit does not apply.
func wrapped(prefix, unit string, n int, suffix string) string {
	var b strings.Builder
	b.WriteString(prefix)
	for i := range n {
		if i%100 == 99 {
			b.WriteString("\n")
		}
		b.WriteString(unit)
	}
	b.WriteString(suffix)
	return b.String()
}

// The inputs below cost seconds to minutes of CPU, or gigabytes of memory,
// when handed to the parser and compiler without limits. ParseModule must
// turn each of them down before that work starts.
func TestParseModule_RejectsExpensiveInput(t *testing.T) {
	tests := map[string]struct {
		src  string
		want string
	}{
		// Compiling this takes about 10 seconds; each further level about 2.6 times more.
		"comprehensions nested 16 deep": {nested(16), "comprehensions are nested 16 deep"},
		// 27 seconds to compile.
		"arithmetic with 31000 terms on one line": {header + "x := 1" + strings.Repeat("+1", 31000) + "\n", "line is"},
		// The same spread over short lines: the parser recurses once for every term.
		"arithmetic with 3000 terms": {header + "x := 1" + strings.Repeat("\n\t+ 1", 3000) + "\n", "nested too deeply"},
		// Rule bodies are compiled in time quadratic in their length.
		"rule body with 1500 expressions": {header + "x if {" + strings.Repeat("\n\tinput.a == 1", 1500) + "\n}\n", "policy is too large"},
		// 32000 parse errors, each holding a copy of the 64 KiB line: 2 GiB.
		"string of unknown escapes on one line": {header + "x := \"" + strings.Repeat(`\q`, 32000) + "\"\n", "line is"},
		// One parse error for every byte, each with a copy of its line.
		"bytes that are not UTF-8": {header + "# " + strings.Repeat("\xff", 2000) + "\n", "not UTF-8 text"},
		"NUL bytes":                {header + "x := \"" + strings.Repeat("\x00", 2000) + "\"\n", "not UTF-8 text"},
		// Over 100 MiB of parser stack and syntax tree.
		"30000 opening brackets":             {wrapped(header+"x := ", "[", 30000, "\n"), "nested too deeply"},
		"arrays nested 20000 deep":           {wrapped(header+"x := ", "[", 20000, "1") + wrapped("", "]", 20000, "\n"), "nested too deeply"},
		"20000 unfinished parentheses":       {wrapped(header+"x := ", "1+(", 20000, "@\n"), "nested too deeply"},
		"comprehensions nested 5000 deep":    {wrapped(header+"x := ", "[y|y:=", 5000, "1") + wrapped("", "]", 5000, "\n"), "nested too deeply"},
		"template strings nested 20000 deep": {wrapped(header+"x := ", `$"{`, 20000, "@\n"), "nested too deeply"},
	}
	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			var before, after runtime.MemStats
			runtime.ReadMemStats(&before)
			start := time.Now()
			_, err := regocaps.ParseModule("p.rego", []byte(tt.src))
			elapsed := time.Since(start)
			runtime.ReadMemStats(&after)

			le := limitError(t, err)
			if !strings.Contains(le.Message, tt.want) {
				t.Errorf("message %q does not contain %q", le.Message, tt.want)
			}
			if elapsed > time.Second {
				t.Errorf("took %s; the limits should reject this before any expensive work", elapsed)
			}
			if allocated := after.TotalAlloc - before.TotalAlloc; allocated > 32<<20 {
				t.Errorf("allocated %d MiB", allocated>>20)
			}
		})
	}
}

// Nesting that real policies might use stays far below the parser's limit.
func TestParseModule_AcceptsOrdinaryNesting(t *testing.T) {
	tests := map[string]string{
		"arrays nested 40 deep":      "x := " + strings.Repeat("[", 40) + "1" + strings.Repeat("]", 40),
		"parentheses nested 40 deep": "x := " + strings.Repeat("(1 + ", 40) + "1" + strings.Repeat(")", 40),
		"calls nested 40 deep":       "x := " + strings.Repeat("abs(", 40) + "1" + strings.Repeat(")", 40),
		"objects nested 40 deep":     "x := " + strings.Repeat(`{"a": `, 40) + "1" + strings.Repeat("}", 40),
	}
	for name, src := range tests {
		t.Run(name, func(t *testing.T) {
			if _, err := regocaps.ParseModule("p.rego", []byte(header+src+"\n")); err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
		})
	}
}

func TestParseModule_SyntaxErrors(t *testing.T) {
	_, err := regocaps.ParseModule("p.rego", []byte(header+"x := := 1\n"))
	if _, ok := errors.AsType[ast.Errors](err); !ok {
		t.Fatalf("expected ast.Errors, got %T: %v", err, err)
	}
}

func TestParseModule_Empty(t *testing.T) {
	for name, src := range map[string]string{"empty": "", "only a comment": "# nothing here\n"} {
		t.Run(name, func(t *testing.T) {
			if m, err := regocaps.ParseModule("p.rego", []byte(src)); err == nil {
				t.Fatalf("expected an error, got module %v", m)
			}
		})
	}
}

// The limits must leave room for real policies: every policy shipped in this
// repository has to pass them.
func TestParseModule_AcceptsRepositoryPolicies(t *testing.T) {
	var files []string
	for _, pattern := range []string{"../../examples/*.rego", "../../.github/ghmint/*.rego"} {
		matches, err := filepath.Glob(pattern)
		if err != nil {
			t.Fatal(err)
		}
		files = append(files, matches...)
	}
	if len(files) == 0 {
		t.Fatal("no policy files found")
	}
	for _, f := range files {
		content, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := regocaps.ParseModule(f, content); err != nil {
			t.Errorf("%s: %v", f, err)
		}
	}
}

func TestErrorSummary(t *testing.T) {
	t.Run("stays short for a file with thousands of parse errors", func(t *testing.T) {
		_, err := regocaps.ParseModule("p.rego", []byte(wrapped(header+"x := ", `"a" `, 10000, "\n")))
		errs, ok := errors.AsType[ast.Errors](err)
		if !ok || len(errs) < 1000 {
			t.Fatalf("expected thousands of parse errors, got %T with %d", err, len(errs))
		}
		s := regocaps.ErrorSummary(err)
		if len(s) > 600 {
			t.Errorf("summary is %d bytes", len(s))
		}
		if !strings.Contains(s, "more errors") || !strings.Contains(s, "p.rego:") {
			t.Errorf("unexpected summary: %s", s)
		}
	})
	t.Run("truncates other errors", func(t *testing.T) {
		s := regocaps.ErrorSummary(errors.New(strings.Repeat("x", 10000)))
		if len(s) > 600 {
			t.Errorf("summary is %d bytes", len(s))
		}
	})
	t.Run("keeps a short error as it is", func(t *testing.T) {
		if s := regocaps.ErrorSummary(errors.New("boom")); s != "boom" {
			t.Errorf("got %q", s)
		}
	})
}
