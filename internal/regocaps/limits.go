package regocaps

import (
	"bytes"
	"errors"
	"fmt"
	"strings"
	"unicode/utf8"

	"github.com/open-policy-agent/opa/v1/ast"
)

// OPA parses and compiles a policy in time and memory that the size of the
// file does not bound, and neither step can be cancelled. The limits below
// keep a 64 KiB file, which may come from a stranger's pull request, from
// costing seconds of CPU or gigabytes of memory.
const (
	// MaxLineBytes is the longest line a policy may have. The parser keeps a
	// copy of the whole source line in every error it reports, and it can
	// report one error every two bytes of a line (an unknown escape sequence
	// in a string), so memory grows with the square of the line length: 8 MiB
	// at this limit, 2 GiB for a file that is one line.
	MaxLineBytes = 4096

	// maxParserDepth is the recursion limit the parser gets. OPA's default
	// is 100000, which is over 100 MiB of stack and syntax tree for a file of
	// nothing but opening brackets. At 1000 the parser still accepts about 50
	// levels of the most expensive nesting (a call inside an arithmetic
	// expression) and 100 levels of calls or comprehensions.
	maxParserDepth = 1000

	// MaxComprehensionDepth is how deeply comprehensions (and every bodies)
	// may be nested. OPA's type checker checks the body of a comprehension
	// once for every comprehension around it, so compile time more than
	// doubles with each level: a 250-byte policy nested 16 deep takes about
	// ten seconds to compile.
	MaxComprehensionDepth = 4

	// MaxNodes is how many terms and expressions a policy may contain. Some
	// compiler stages are quadratic in the size of a rule body, so the byte
	// limit alone leaves room for a file that takes tens of seconds.
	MaxNodes = 2000

	// maxSummaryBytes bounds ErrorSummary.
	maxSummaryBytes = 512
)

// LimitError reports a policy that is larger or more deeply nested than
// ghmint accepts. Line is 0 when the limit is not tied to one place.
type LimitError struct {
	Line    int
	Message string
}

func (e *LimitError) Error() string {
	if e.Line > 0 {
		return fmt.Sprintf("line %d: %s", e.Line, e.Message)
	}
	return e.Message
}

// ParseModule parses a policy with the capabilities policies are evaluated
// under, and applies every limit of this package. The pull request check and
// the policy evaluator both parse through it, so a file that passes the check
// is also accepted when a token is requested, and neither parses or compiles
// something the limits exclude.
//
// The error is a *LimitError, or what the parser returned (ast.Errors for
// syntax errors). Do not format a parser error with Error(): use ErrorSummary.
func ParseModule(filename string, content []byte) (*ast.Module, error) {
	if err := CheckSource(content); err != nil {
		return nil, err
	}

	caps := SafeCapabilities()

	// ast.ParseModuleWithOpts cannot be given a recursion limit, so the file
	// is parsed twice: first only to find out whether it nests too deeply.
	// Both passes run the same parser, so the syntax errors of the first pass
	// are the ones the second would report.
	_, _, errs := ast.NewParser().
		WithFilename(filename).
		WithReader(bytes.NewReader(content)).
		WithCapabilities(caps).
		WithMaxRecursionDepth(maxParserDepth).
		Parse()
	if len(errs) > 0 {
		for _, e := range errs {
			if e.Message != ast.ErrMaxParsingRecursionDepthExceeded.Error() {
				continue
			}
			le := &LimitError{Message: "expressions are nested too deeply"}
			if e.Location != nil {
				le.Line = e.Location.Row
			}
			return nil, le
		}
		return nil, errs
	}

	module, err := ast.ParseModuleWithOpts(filename, string(content), ast.ParserOptions{Capabilities: caps})
	if err != nil {
		return nil, err
	}
	if module == nil {
		return nil, errors.New("policy file is empty")
	}
	if err := CheckLimits(module); err != nil {
		return nil, err
	}
	return module, nil
}

// CheckSource rejects policy source that is not safe to hand to the parser:
// a file over MaxPolicyBytes, a line over MaxLineBytes, or bytes that are not
// UTF-8 text (the parser reports every such byte with a copy of its line).
func CheckSource(content []byte) error {
	if len(content) > MaxPolicyBytes {
		return &LimitError{Message: fmt.Sprintf("policy file is %d bytes; the limit is %d", len(content), MaxPolicyBytes)}
	}
	for line, rest := 1, content; len(rest) > 0; line++ {
		var cur []byte
		cur, rest, _ = bytes.Cut(rest, []byte{'\n'})
		if len(cur) > MaxLineBytes {
			return &LimitError{Line: line, Message: fmt.Sprintf("line is %d bytes; the limit is %d", len(cur), MaxLineBytes)}
		}
		if !utf8.Valid(cur) || bytes.IndexByte(cur, 0) >= 0 {
			return &LimitError{Line: line, Message: "line is not UTF-8 text"}
		}
	}
	return nil
}

// CheckLimits rejects a parsed module whose compile time is not bounded by
// its size.
func CheckLimits(module *ast.Module) error {
	nodes := 0
	ast.NewGenericVisitor(func(x any) bool {
		switch x.(type) {
		case *ast.Term, *ast.Expr:
			nodes++
		}
		return false
	}).Walk(module)
	if nodes > MaxNodes {
		return &LimitError{Message: fmt.Sprintf("policy is too large: %d terms and expressions; the limit is %d", nodes, MaxNodes)}
	}

	if depth, loc := comprehensionDepth(module); depth > MaxComprehensionDepth {
		e := &LimitError{Message: fmt.Sprintf("comprehensions are nested %d deep; the limit is %d", depth, MaxComprehensionDepth)}
		if loc != nil {
			e.Line = loc.Row
		}
		return e
	}
	return nil
}

// comprehensionDepth returns how deeply comprehensions and every bodies are
// nested under x, and where the deepest chain starts.
func comprehensionDepth(x any) (int, *ast.Location) {
	deepest := 0
	var where *ast.Location
	ast.WalkClosures(x, func(c any) bool {
		var inner []any
		var loc *ast.Location
		switch c := c.(type) {
		case *ast.ArrayComprehension:
			inner, loc = []any{c.Term, c.Body}, c.Term.Location
		case *ast.SetComprehension:
			inner, loc = []any{c.Term, c.Body}, c.Term.Location
		case *ast.ObjectComprehension:
			inner, loc = []any{c.Key, c.Value, c.Body}, c.Key.Location
		case *ast.Every:
			inner, loc = []any{c.Domain, c.Body}, c.Location
		default:
			// Other closures do not multiply the type checker's work; keep
			// walking so comprehensions inside them are still counted.
			return false
		}
		d := 1
		for _, part := range inner {
			if n, _ := comprehensionDepth(part); n+1 > d {
				d = n + 1
			}
		}
		if d > deepest {
			deepest, where = d, loc
		}
		// The recursion above already covered what is inside c.
		return true
	})
	return deepest, where
}

// ErrorSummary describes a parse, compile or evaluation error in a bounded
// number of bytes, for logs. A parser error list is not formatted with its
// own Error method: that prints the source line of every error, which for a
// file with thousands of errors is megabytes.
func ErrorSummary(err error) string {
	var s string
	if errs, ok := errors.AsType[ast.Errors](err); ok && len(errs) > 0 {
		first := errs[0]
		s = first.Message
		if first.Location != nil {
			s = fmt.Sprintf("%s:%d: %s", first.Location.File, first.Location.Row, first.Message)
		}
		if len(errs) > 1 {
			s += fmt.Sprintf(" (and %d more errors)", len(errs)-1)
		}
	} else {
		s = err.Error()
	}
	if len(s) > maxSummaryBytes {
		s = strings.ToValidUTF8(s[:maxSummaryBytes], "") + "..."
	}
	return s
}
