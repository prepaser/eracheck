package application

import (
	"slices"
	"testing"

	"github.com/prepaser/eracheck/internal/proofkernel/source"
	"github.com/prepaser/eracheck/internal/proofkernel/summary/engine"
	"github.com/prepaser/eracheck/internal/proofkernel/summary/graph"
)

func TestVerifyFormChoiceArguments(t *testing.T) {
	for _, test := range []struct {
		name, suffix            string
		declarations, functions []string
		targets                 []string
		want                    []string
		valid                   bool
	}{
		{"no args", "", nil, []string{"@USER_A", "RETURN", "@USER_B", "RETURN"}, []string{"USER_A", "USER_B"}, nil, true},
		{"integer and string", `,3,"test"`, nil, []string{"@USER_A(USER_N,USER_S)", "#DIM USER_N", "#DIMS USER_S", "RETURN", "@USER_B(USER_N,USER_S)", "#DIM USER_N", "#DIMS USER_S", "RETURN"}, []string{"USER_A", "USER_B"}, []string{"3", `"test"`}, true},
		{"caller numeric", `,USER_INPUT`, []string{"#DIM USER_INPUT"}, []string{"@USER_A(USER_N)", "#DIM USER_N", "RETURN", "@USER_B(USER_N)", "#DIM USER_N", "RETURN"}, []string{"USER_A", "USER_B"}, []string{"USER_INPUT"}, true},
		{"caller string", `,USER_INPUT`, []string{"#DIMS USER_INPUT"}, []string{"@USER_A(USER_S)", "#DIMS USER_S", "RETURN", "@USER_B(USER_S)", "#DIMS USER_S", "RETURN"}, []string{"USER_A", "USER_B"}, []string{"USER_INPUT"}, true},
		{"optional constant", `,1`, nil, []string{"@USER_A(USER_N,USER_M=5)", "#DIM USER_N", "#DIM USER_M", "RETURN", "@USER_B(USER_N,USER_M=6)", "#DIM USER_N", "#DIM USER_M", "RETURN"}, []string{"USER_A", "USER_B"}, []string{"1"}, true},
		{"blank trailing", `,1,`, nil, []string{"@USER_A(USER_N,USER_S=\"a\")", "#DIM USER_N", "#DIMS USER_S", "RETURN", "@USER_B(USER_N,USER_S=\"b\")", "#DIM USER_N", "#DIMS USER_S", "RETURN"}, []string{"USER_A", "USER_B"}, []string{"1", ""}, true},
		{"blank intermediate", `,1,,2`, nil, []string{"@USER_A(USER_N,USER_S=\"a\",USER_M)", "#DIM USER_N", "#DIMS USER_S", "#DIM USER_M", "RETURN", "@USER_B(USER_N,USER_S=\"b\",USER_M)", "#DIM USER_N", "#DIMS USER_S", "#DIM USER_M", "RETURN"}, []string{"USER_A", "USER_B"}, []string{"1", "", "2"}, true},
		{"no comma", ` 1`, nil, []string{"@USER_A(USER_N)", "#DIM USER_N", "RETURN", "@USER_B(USER_N)", "#DIM USER_N", "RETURN"}, []string{"USER_A", "USER_B"}, nil, false},
		{"extra close", `,1)`, nil, []string{"@USER_A(USER_N)", "#DIM USER_N", "RETURN", "@USER_B(USER_N)", "#DIM USER_N", "RETURN"}, []string{"USER_A", "USER_B"}, nil, false},
		{"bad type", `,"str"`, nil, []string{"@USER_A(USER_N)", "#DIM USER_N", "RETURN", "@USER_B(USER_N)", "#DIM USER_N", "RETURN"}, []string{"USER_A", "USER_B"}, nil, false},
		{"different signatures", `,1`, nil, []string{"@USER_A(USER_N)", "#DIM USER_N", "RETURN", "@USER_B(USER_S)", "#DIMS USER_S", "RETURN"}, []string{"USER_A", "USER_B"}, nil, false},
		{"too many", `,1`, nil, []string{"@USER_A", "RETURN", "@USER_B", "RETURN"}, []string{"USER_A", "USER_B"}, nil, false},
		{"unsafe default", `,1`, nil, []string{"@USER_A(USER_N,USER_M=1/0)", "#DIM USER_N", "#DIM USER_M", "RETURN", "@USER_B(USER_N,USER_M=6)", "#DIM USER_N", "#DIM USER_M", "RETURN"}, []string{"USER_A", "USER_B"}, nil, false},
		{"caller ref", `,USER_INPUT`, []string{"#DIM REF USER_INPUT,0"}, []string{"@USER_A(USER_N)", "#DIM USER_N", "RETURN", "@USER_B(USER_N)", "#DIM USER_N", "RETURN"}, []string{"USER_A", "USER_B"}, nil, false},
		{"caller array", `,USER_INPUT`, []string{"#DIM USER_INPUT,2"}, []string{"@USER_A(USER_N)", "#DIM USER_N", "RETURN", "@USER_B(USER_N)", "#DIM USER_N", "RETURN"}, []string{"USER_A", "USER_B"}, nil, false},
		{"mutating argument", `,USER_INPUT++`, []string{"#DIM USER_INPUT"}, []string{"@USER_A(USER_N)", "#DIM USER_N", "RETURN", "@USER_B(USER_N)", "#DIM USER_N", "RETURN"}, []string{"USER_A", "USER_B"}, nil, false},
		{"forged target list", ``, nil, []string{"@USER_A", "RETURN", "@USER_B", "RETURN"}, []string{"USER_A"}, nil, false},
	} {
		for _, command := range []string{"CALLFORM", "TRYCALLFORM"} {
			t.Run(command+"/"+test.name, func(t *testing.T) {
				statement := command + ` %(USER_C ? "USER_A" # "USER_B")%` + test.suffix
				declarations := append([]string{"#DIM USER_C"}, test.declarations...)
				authority := choiceSetAuthority(t, declarations, []string{statement}, test.functions)
				got, ok := VerifyFormChoiceArguments(authority, "MAIN", statement, test.targets)
				if ok != test.valid || !slices.Equal(got, test.want) {
					t.Fatalf("arguments=%q valid=%v, want %q valid=%v", got, ok, test.want, test.valid)
				}
			})
		}
	}
}

func TestVerifyFormVariableChoiceArguments(t *testing.T) {
	for _, command := range []string{"CALLFORM", "TRYCALLFORM"} {
		for _, suffix := range []string{`,USER_INPUT`, `,1`, `,`} {
			statement := command + ` %USER_TARGET%` + suffix
			declarations := []string{"#DIMS USER_TARGET", "#DIM USER_C", "#DIM USER_INPUT"}
			body := []string{"IF USER_C", `USER_TARGET '= "USER_A"`, "ELSE", `USER_TARGET '= "USER_B"`, "ENDIF", statement}
			funcs := []string{"@USER_A(USER_N=3)", "#DIM USER_N", "RETURN", "@USER_B(USER_N=4)", "#DIM USER_N", "RETURN"}
			authority := choiceSetAuthority(t, declarations, body, funcs)
			got, ok := VerifyFormChoiceArguments(authority, "MAIN", statement, []string{"USER_A", "USER_B"})
			if !ok || len(got) > 1 {
				t.Fatalf("%s: arguments=%q valid=%v", statement, got, ok)
			}
			if _, ok := VerifyFormChoiceArguments(authority, "MAIN", statement, []string{"USER_A"}); ok {
				t.Fatalf("%s: accepted incomplete target set", statement)
			}
		}
	}
}

type formArgumentFile struct {
	name  string
	lines []source.Line
}

type formArgumentReader []formArgumentFile

func (r formArgumentReader) FileCount() int                { return len(r) }
func (r formArgumentReader) FileIdentity(i int) string     { return r[i].name }
func (r formArgumentReader) FileLineCount(i int) int       { return len(r[i].lines) }
func (r formArgumentReader) FileLine(i, j int) source.Line { return r[i].lines[j] }

func TestFormChoiceGlobalScalarArgument(t *testing.T) {
	statement := `CALLFORM %(USER_C ? "USER_A" # "USER_B")%,USER_INPUT`
	texts := []string{"@MAIN", "#DIM USER_C", statement, "RETURN", "@USER_A(USER_S)", "#DIMS USER_S", "RETURN", "@USER_B(USER_S)", "#DIMS USER_S", "RETURN"}
	main := formArgumentFile{name: "main.erb"}
	for i, text := range texts {
		main.lines = append(main.lines, source.Line{ID: uint64(i + 2), Line: uint32(i + 1), EndLine: uint32(i + 1), Text: text, Active: true})
	}
	globals := formArgumentFile{name: "globals.erh", lines: []source.Line{{ID: 1, Line: 1, EndLine: 1, Text: "#DIMS GLOBAL USER_INPUT", Active: true}}}
	context := graph.NewContext(source.CompileDeclarationSnapshot(formArgumentReader{globals, main}))
	defer context.Release()
	authority := engine.NewCFGAuthority(context, nil)
	if got, ok := VerifyFormChoiceArguments(authority, "MAIN", statement, []string{"USER_A", "USER_B"}); !ok || !slices.Equal(got, []string{"USER_INPUT"}) {
		t.Fatalf("arguments=%q valid=%v", got, ok)
	}
}

func TestFormChoiceArgumentsCacheIsDetached(t *testing.T) {
	statement := `CALLFORM %(USER_C ? "USER_A" # "USER_B")%,1`
	functions := []string{"@USER_A(USER_N)", "#DIM USER_N", "RETURN", "@USER_B(USER_N)", "#DIM USER_N", "RETURN"}
	authority := choiceSetAuthority(t, []string{"#DIM USER_C"}, []string{statement}, functions)
	targets := []string{"USER_A", "USER_B"}
	args, ok := VerifyFormChoiceArguments(authority, "MAIN", statement, targets)
	if !ok || !slices.Equal(args, []string{"1"}) {
		t.Fatal(args, ok)
	}
	args[0] = "2"
	args, ok = VerifyFormChoiceArguments(authority, "MAIN", statement, targets)
	if !ok || !slices.Equal(args, []string{"1"}) {
		t.Fatal(args, ok)
	}
	if _, ok := VerifyFormChoiceArguments(authority, "MAIN", statement, targets[:1]); ok {
		t.Fatal("cached argument validation accepted a changed candidate set")
	}
}
