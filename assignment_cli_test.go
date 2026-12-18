package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestAssignmentCLI(t *testing.T) {
	var fixture strings.Builder
	fixture.WriteString(`@MAIN
#DIMS USER_S
USER_S '= "ab"
USER_S *= 3
IF USER_S != "ababab" ; medium ERA200
PRINTL unexpected
ENDIF
RETURN
@BAD_TYPE
#DIMS USER_S
USER_S *= "x" ; light ERA148
RETURN
@BAD_COUNT
#DIMS USER_S
USER_S *= 10000 ; medium ERA156
RETURN
@BAD_COMPARISON
PRINTV 1 / (0 <> 0) ; minimal ERA159
RETURN
@BAD_OPERATOR
#DIMS USER_S
USER_S ' = "ab" ; light ERA159
RETURN
@BAD_RHS
#DIM USER_N
#DIMS USER_S
USER_N = 0 <> 0 ; light ERA159
USER_N <<= 1..2 ; light ERA159
USER_S *= 1 $ 2 ; light ERA159
USER_S '= TOSTR(0 <> 0) ; light ERA159
USER_S = 0 <> 0
USER_N = 1 + () ; light ERA159
USER_N = (1 + ) ; light ERA159
USER_N = 1 ? # 2 ; light ERA159
USER_N = (1)(2) ; light ERA159
USER_N = (1 ? 2 # ) ; light ERA159
RETURN
@LISTS
#DIM USER_N,3
#DIMS USER_S,3
USER_N = ; light ERA159
USER_N += ; light ERA159
USER_N <<= ; light ERA159
USER_N = ,1 ; light ERA159
USER_N = 1,,3 ; light ERA159
USER_N = 1,, ; light ERA159
USER_N += 1,2 ; light ERA159
USER_N <<= 1,2 ; light ERA159
USER_S '= ; light ERA159
USER_S '= "a",,"b" ; light ERA159
USER_S += "a","b" ; light ERA159
USER_S *= 1,2 ; light ERA159
USER_N = 1,
USER_N = 1,2,
USER_N += 1,
USER_N = USER_F(,1)
USER_S =
USER_S = raw, text
USER_S '= "a","b",
USER_S += "a,b"
USER_S '= @"%TOSTR(5% 2)%"
TRYCGOTOFORM P%TOSTR(5 %2)%
PRINTL success
CATCH
PRINTL failure
ENDCATCH
RETURN
$P1
RETURN
@USER_F(ARG:0=0,ARG:1=0)
#FUNCTION
RETURNF 0
@BAD_GROUPING
#DIM USER_N,3
#DIMS USER_S,3
USER_N = (1,2) ; light ERA159
USER_N += (1,2) ; light ERA159
USER_N = (1,) ; light ERA159
USER_S '= ("a","b") ; light ERA159
USER_N = 1 # 2 ; light ERA159
USER_N = 2 ? 1 # 0 # 3 ; light ERA159
USER_N = (1 ? 2) # 3 ; light ERA159
USER_N = USER_F(1 ? 2, 3 # 4) ; light ERA159
USER_N = 1 ? 2 ? 3 # 4 # 5 ; light ERA159
USER_N = USER_F(1 ? 2 ? 3 # 4 # 5, 0) ; light ERA159
USER_N = (1 + 2),3
USER_N = USER_F(,1)
USER_N = 1 ? 2 # 3
USER_N = 1 ? (2 ? 3 # 4) # 5
USER_N = 1 ? 2 # 3 ? 4 # 5
USER_N = 1 ? USER_F(1,2) # 3
USER_N = USER_F(1 ? 2 # 3, 4)
USER_S '= TOSTR(USER_F(1,2))
RETURN
`)
	for i, tc := range []struct {
		op     string
		result int
	}{
		{"+=", 7}, {"-=", 3}, {"*=", 10}, {"/=", 2}, {"%=", 1},
		{"&=", 0}, {"|=", 7}, {"^=", 7}, {"<<=", 20}, {">>=", 1},
	} {
		fmt.Fprintf(&fixture, "@OP_%d\n#DIM USER_A,3\nUSER_A:1 = 5\nUSER_A:1 %s 2\nPRINTV 1 / (USER_A:1 - %d) ; medium ERA146\nRETURN\n", i, tc.op, tc.result)
	}
	type site struct{ code, severity string }
	syntax, semantic, flow := map[int]site{}, map[int]site{}, map[int]site{}
	var source strings.Builder
	line := 0
	for raw := range strings.Lines(fixture.String()) {
		line++
		text, expect, marked := strings.Cut(strings.TrimSuffix(raw, "\n"), " ; ")
		source.WriteString(text)
		source.WriteByte('\n')
		if !marked {
			continue
		}
		level, code, _ := strings.Cut(expect, " ")
		want := site{code, "error"}
		if code == "ERA148" || code == "ERA200" {
			want.severity = "warn"
		}
		switch level {
		case "minimal":
			syntax[line] = want
			fallthrough
		case "light":
			semantic[line] = want
			fallthrough
		case "medium":
			flow[line] = want
		default:
			t.Fatalf("invalid expectation %q", expect)
		}
	}
	root := t.TempDir()
	file := filepath.Join(root, "main.erb")
	if err := os.WriteFile(file, []byte(source.String()), 0600); err != nil {
		t.Fatal(err)
	}
	for _, engine := range []string{"common", "emuera-em", "emuera-1824"} {
		for _, level := range []string{"minimal", "light", "medium", "heavy", "full"} {
			want := flow
			switch level {
			case "minimal":
				want = syntax
			case "light":
				want = semantic
			}
			for _, target := range []string{file, root} {
				var out, stderr bytes.Buffer
				args := []string{"-engine", engine, "-analysis-level", level, "-format", "json", "-proofs", "-fail-level", "none", target}
				if run(args, &out, &stderr) != 0 {
					t.Fatalf("%v: %s", args, stderr.String())
				}
				var report jsonResult
				if err := json.Unmarshal(out.Bytes(), &report); err != nil {
					t.Fatal(err)
				}
				seen := make(map[int]bool)
				for _, d := range report.Diagnostics {
					if d.File != file || d.Column != 1 || seen[d.Line] || want[d.Line] != (site{d.Code, string(d.Severity)}) || d.Proof == nil || d.Proof.Kind == "" {
						t.Fatalf("%v: unexpected diagnostic %+v", args, d)
					}
					seen[d.Line] = true
				}
				if len(seen) != len(want) {
					t.Fatalf("%v: got lines %v, want %v", args, seen, want)
				}
			}
		}
	}
}
