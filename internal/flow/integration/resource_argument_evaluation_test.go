package integration

import (
	model "github.com/prepaser/eracheck/internal/model"

	floweval "github.com/prepaser/eracheck/internal/flow/internal/eval"
	flowir "github.com/prepaser/eracheck/internal/flow/internal/ir"

	flowvalue "github.com/prepaser/eracheck/internal/flow/internal/value"

	"fmt"
	"path/filepath"
	"strings"
	"testing"
)

func TestResourceArgumentEvaluation(t *testing.T) {
	cases := []struct {
		name   string
		source string
		line   int
	}{
		{"GCREATEFROMFILE", "@MAIN\n#DIM USER_N\n#DIM USER_ZERO\nUSER_ZERO = 0\nGDISPOSE 0\nUSER_N = GCREATEFROMFILE(0, TOSTR(1 / USER_ZERO), 1)\nRETURN\n", 6},
		{"GSETCOLOR", "@MAIN\n#DIM USER_N\n#DIM USER_ZERO\nUSER_ZERO = 0\nGCREATE 0, 1, 1\nUSER_N = GSETCOLOR(0, ABS(1 / USER_ZERO), 0, 0)\nRETURN\n", 6},
		{"GSETFONT", "@MAIN\n#DIM USER_N\n#DIM USER_ZERO\nUSER_ZERO = 0\nGCREATE 0, 1, 1\nUSER_N = GSETFONT(0, \"Arial\", ABS(1 / USER_ZERO))\nRETURN\n", 6},
		{"CBGSETG", "@MAIN\n#DIM USER_N\n#DIM USER_ZERO\nUSER_ZERO = 0\nGCREATE 0, 1, 1\nUSER_N = CBGSETG(0, ABS(1 / USER_ZERO), 0, 1)\nRETURN\n", 6},
		{"GLOAD", "@MAIN\n#DIM USER_N\n#DIM USER_ZERO\nUSER_ZERO = 0\nGDISPOSE 0\nUSER_N = GLOAD(0, ABS(1 / USER_ZERO))\nRETURN\n", 6},
		{"GSAVE", "@MAIN\n#DIM USER_N\n#DIM USER_ZERO\nUSER_ZERO = 0\nGCREATE 0, 1, 1\nUSER_N = GSAVE(0, ABS(1 / USER_ZERO))\nRETURN\n", 6},
		{"SPRITECREATE", "@MAIN\n#DIM USER_N\n#DIM USER_ZERO\nUSER_ZERO = 0\nSPRITEDISPOSE \"asset6\"\nGCREATE 0, 1, 1\nUSER_N = SPRITECREATE(\"asset6\", 0, ABS(1 / USER_ZERO), 0, 1, 1)\nRETURN\n", 7},
		{"SPRITEANIMECREATE", "@MAIN\n#DIM USER_N\n#DIM USER_ZERO\nUSER_ZERO = 0\nSPRITEDISPOSE \"asset6\"\nUSER_N = SPRITEANIMECREATE(\"asset6\", ABS(1 / USER_ZERO), 1)\nRETURN\n", 6},
		{"SPRITEANIMEADDFRAME", "@MAIN\n#DIM USER_N\n#DIM USER_ZERO\nUSER_ZERO = 0\nSPRITEDISPOSE \"asset6\"\nSPRITEANIMECREATE \"asset6\", 1, 1\nGCREATE 0, 1, 1\nUSER_N = SPRITEANIMEADDFRAME(\"asset6\", 0, ABS(1 / USER_ZERO), 0, 1, 1, 0, 0, 1)\nRETURN\n", 8},
	}
	for _, test := range cases {
		t.Run(test.name, func(t *testing.T) {
			root := t.TempDir()
			mustWriteFile(t, filepath.Join(root, testMainFile), []byte(test.source), 0o600)
			for _, engine := range []string{"common", "emuera-em", "emuera-1824"} {
				result, err := AnalyzeWithOptions(root, model.Config{Engine: engine, AnalysisLevel: "medium"})
				if err != nil {
					t.Fatal(err)
				}
				if !hasDiagnostic(result, "ERA146", test.line) {
					t.Fatalf("%s: missing ERA146: %+v", engine, result.Diagnostics)
				}
			}
		})
	}
}

func TestXMLSetValidPathEvaluatesValue(t *testing.T) {
	for _, path := range []string{`/r`, `/r/child`, `/missing`} {
		root := t.TempDir()
		source := "@MAIN\n#DIM USER_N\n#DIM USER_ZERO\nUSER_ZERO = 0\nXML_DOCUMENT 1, \"<r/>\"\nUSER_N = XML_SET(1, \"" + path + "\", TOSTR(1 / USER_ZERO))\nRETURN\n"
		mustWriteFile(t, filepath.Join(root, testMainFile), []byte(source), 0o600)
		result, err := AnalyzeWithOptions(root, model.Config{Engine: "emuera-em", AnalysisLevel: "medium"})
		if err != nil {
			t.Fatal(err)
		}
		if hasAnyDiagnostic(result, "ERA178") || !hasDiagnostic(result, "ERA146", 6) {
			t.Fatalf("valid path %q did not evaluate the value: %+v", path, result.Diagnostics)
		}
	}
}

func TestXMLSetUnsupportedPathDoesNotEvaluateValue(t *testing.T) {
	for _, path := range []string{`/root/p:child`, `/root/`, `/root//`, `count(/root)`, `false()`, `1`, `'text'`, "\u00a0/root", "/root\u00a0"} {
		root := t.TempDir()
		source := "@MAIN\n#DIM USER_N\n#DIM USER_ZERO\nUSER_ZERO = 0\nXML_DOCUMENT 1, \"<root><child/></root>\"\nUSER_N = XML_SET(1, \"" + path + "\", TOSTR(1 / USER_ZERO))\nRETURN\n"
		mustWriteFile(t, filepath.Join(root, testMainFile), []byte(source), 0o600)
		result, err := AnalyzeWithOptions(root, model.Config{Engine: "emuera-em", AnalysisLevel: "medium"})
		if err != nil {
			t.Fatal(err)
		}
		if hasDiagnostic(result, "ERA146", 6) {
			t.Fatalf("unsupported XPath %q evaluated the value: %+v", path, result.Diagnostics)
		}
	}
}

func TestXMLLiteralEncodingDeclarationUsesRuntimeContract(t *testing.T) {
	for _, encoding := range []string{"UTF/8", "UTF 8", "UTF:8", "1BAD", ""} {
		root := t.TempDir()
		document := `<?xml version="1.0" encoding="` + encoding + `"?><root/>`
		source := "@MAIN\n#DIM USER_N\nUSER_N = XML_GET(" + fmt.Sprintf("%q", document) + ", \"/root\")\nRETURN\n"
		mustWriteFile(t, filepath.Join(root, testMainFile), []byte(source), 0o600)
		result, err := AnalyzeWithOptions(root, model.Config{Engine: "emuera-em", AnalysisLevel: "medium"})
		if err != nil {
			t.Fatal(err)
		}
		if hasAnyDiagnostic(result, "ERA178") {
			t.Fatalf("runtime-accepted encoding %q was rejected: %+v", encoding, result.Diagnostics)
		}
	}
}

func TestXMLAddNodeEvaluationOrder(t *testing.T) {
	root := t.TempDir()
	mustWriteFile(t, filepath.Join(root, testMainFile), []byte("@MAIN\n#DIM USER_N\n#DIM USER_ZERO\nUSER_ZERO = 0\nUSER_N = XML_DOCUMENT(1, \"<root/>\")\nUSER_N = XML_ADDNODE(1, \"/root\", \"<x/>\", ABS(1 / USER_ZERO), 0)\nRETURN\n"), 0o600)
	result, err := AnalyzeWithOptions(root, model.Config{Engine: "emuera-em", AnalysisLevel: "medium"})
	if err != nil {
		t.Fatal(err)
	}
	if !hasDiagnostic(result, "ERA146", 6) {
		t.Fatalf("missing ERA146 for XML_ADDNODE method argument: %+v", result.Diagnostics)
	}
}

func TestXMLAddNodeMissingDocumentStillEvaluatesMethod(t *testing.T) {
	root := t.TempDir()
	mustWriteFile(t, filepath.Join(root, testMainFile), []byte("@MAIN\n#DIM USER_N\n#DIM USER_ZERO\nUSER_ZERO = 0\nUSER_N = XML_RELEASE(1)\nUSER_N = XML_ADDNODE(1, \"/root\", \"<x/>\", ABS(1 / USER_ZERO), 0)\nRETURN\n"), 0o600)
	result, err := AnalyzeWithOptions(root, model.Config{Engine: "emuera-em", AnalysisLevel: "medium"})
	if err != nil {
		t.Fatal(err)
	}
	if !hasDiagnostic(result, "ERA146", 6) {
		t.Fatalf("missing ERA146 before missing XML document return: %+v", result.Diagnostics)
	}
}

func TestXMLByNameEagerArgumentSurvivesNamedLifecycle(t *testing.T) {
	for _, method := range []string{
		`USER_N = XML_ADDNODE_BYNAME("named", "/root", "<x/>", ABS(1 / USER_ZERO), 0)`,
		`USER_N = XML_ADDATTRIBUTE_BYNAME("named", "/root", "x", "v", ABS(1 / USER_ZERO), 0)`,
	} {
		for _, lifecycle := range []string{
			"",
			`USER_N = XML_DOCUMENT("named", "<root/>")`,
			`USER_N = XML_RELEASE("named")`,
		} {
			root := t.TempDir()
			source := "@MAIN\n#DIM USER_N\n#DIM USER_ZERO\n" + lifecycle + "\nUSER_ZERO = 0\n" + method + "\nRETURN\n"
			mustWriteFile(t, filepath.Join(root, testMainFile), []byte(source), 0o600)
			result, err := AnalyzeWithOptions(root, model.Config{Engine: "emuera-em", AnalysisLevel: "medium", Proofs: true})
			if err != nil {
				t.Fatal(err)
			}
			assertNoUnexpectedErrors(t, result, "ERA146")
			if !hasDiagnostic(result, "ERA146", 6) {
				t.Fatalf("%s with lifecycle %q: missing ERA146: %+v", method, lifecycle, result.Diagnostics)
			}
		}
	}
}

func TestXMLXPathEvaluationAfterDocumentLookup(t *testing.T) {
	for _, method := range []struct {
		name, tail string
	}{
		{"XML_ADDNODE", `"<x/>"`},
		{"XML_ADDATTRIBUTE", `"x"`},
		{"XML_ADDATTRIBUTE", `"x", "y"`},
	} {
		for _, present := range []bool{false, true} {
			root := t.TempDir()
			lifecycle := `USER_N = XML_RELEASE(1)`
			if present {
				lifecycle = `USER_N = XML_DOCUMENT(1, "<root/>")`
			}
			source := "@MAIN\n#DIM USER_N\n#DIM USER_ZERO\nUSER_ZERO = 0\n" + lifecycle + "\nUSER_N = " + method.name + "(1, TOSTR(1 / USER_ZERO), " + method.tail + ")\nRETURN\n"
			mustWriteFile(t, filepath.Join(root, testMainFile), []byte(source), 0o600)
			result, err := AnalyzeWithOptions(root, model.Config{Engine: "emuera-em", AnalysisLevel: "medium"})
			if err != nil {
				t.Fatal(err)
			}
			assertNoUnexpectedErrors(t, result, "ERA146")
			if got := hasDiagnostic(result, "ERA146", 6); got != present {
				t.Fatalf("%s(%s), document present=%v: division diagnostic=%v: %+v", method.name, method.tail, present, got, result.Diagnostics)
			}
		}
	}
}

func TestDivisionRiskResourceGates(t *testing.T) {
	cases := []struct {
		name, expression string
		state            flowvalue.Env
		want             bool
	}{
		{"GSETCOLOR present", `GSETCOLOR(0, ABS(1 / USER_ZERO), 0, 0)`, flowvalue.Env{"$STATE:GRAPHICS:0": flowvalue.Constant(1), "USER_ZERO": flowvalue.Constant(0)}, true},
		{"GSETCOLOR missing", `GSETCOLOR(0, ABS(1 / USER_ZERO), 0, 0)`, flowvalue.Env{"$STATE:GRAPHICS:0": flowvalue.Constant(0), "USER_ZERO": flowvalue.Constant(0)}, false},
		{"GCREATEFROMFILE missing", `GCREATEFROMFILE(0, TOSTR(1 / USER_ZERO), 1)`, flowvalue.Env{"$STATE:GRAPHICS:0": flowvalue.Constant(0), "USER_ZERO": flowvalue.Constant(0)}, true},
		{"GCREATEFROMFILE present", `GCREATEFROMFILE(0, TOSTR(1 / USER_ZERO), 1)`, flowvalue.Env{"$STATE:GRAPHICS:0": flowvalue.Constant(1), "USER_ZERO": flowvalue.Constant(0)}, false},
		{"SPRITECREATE ready", `SPRITECREATE("asset6", 0, ABS(1 / USER_ZERO), 0, 1, 1)`, flowvalue.Env{"$STATE:SPRITE:ASSET6": flowvalue.Constant(0), "$STATE:GRAPHICS:0": flowvalue.Constant(1), "USER_ZERO": flowvalue.Constant(0)}, true},
		{"SPRITECREATE source missing", `SPRITECREATE("asset6", 0, ABS(1 / USER_ZERO), 0, 1, 1)`, flowvalue.Env{"$STATE:SPRITE:ASSET6": flowvalue.Constant(0), "$STATE:GRAPHICS:0": flowvalue.Constant(0), "USER_ZERO": flowvalue.Constant(0)}, false},
		{"SPRITEANIMEADDFRAME ready", `SPRITEANIMEADDFRAME("asset6", 0, ABS(1 / USER_ZERO), 0, 1, 1, 0, 0, 1)`, flowvalue.Env{"$STATE:SPRITE:ASSET6": flowvalue.Constant(1), "$STATE:SPRITEANIME:ASSET6": flowvalue.Constant(1), "$STATE:GRAPHICS:0": flowvalue.Constant(1), "USER_ZERO": flowvalue.Constant(0)}, true},
		{"SPRITEANIMEADDFRAME source missing", `SPRITEANIMEADDFRAME("asset6", 0, ABS(1 / USER_ZERO), 0, 1, 1, 0, 0, 1)`, flowvalue.Env{"$STATE:SPRITE:ASSET6": flowvalue.Constant(1), "$STATE:SPRITEANIME:ASSET6": flowvalue.Constant(1), "$STATE:GRAPHICS:0": flowvalue.Constant(0), "USER_ZERO": flowvalue.Constant(0)}, false},
	}
	for _, test := range cases {
		t.Run(test.name, func(t *testing.T) {
			arena := flowir.NewExprArena()
			id, ok := flowir.ParseExprInto(arena, test.expression)
			if !ok {
				t.Fatal("expression did not parse")
			}
			got, _ := floweval.DivisionRiskStateID(arena, id, floweval.Context{Reader: floweval.MapStateAccess(test.state)})
			if got != test.want {
				t.Fatalf("division risk = %v, want %v", got, test.want)
			}
		})
	}
}

func TestResourceAndXMLLateArgumentControls(t *testing.T) {
	cases := []struct {
		name, source string
	}{
		{"GSETCOLOR missing graphics", "@MAIN\n#DIM USER_N\n#DIM USER_ZERO\nUSER_ZERO = 0\nGDISPOSE 0\nUSER_N = GSETCOLOR(0, ABS(1 / USER_ZERO), 0, 0)\nRETURN\n"},
		{"GCREATEFROMFILE existing graphics", "@MAIN\n#DIM USER_N\n#DIM USER_ZERO\nUSER_ZERO = 0\nGCREATE 0, 1, 1\nUSER_N = GCREATEFROMFILE(0, TOSTR(1 / USER_ZERO), 1)\nRETURN\n"},
		{"SPRITEANIMEADDFRAME missing sprite", "@MAIN\n#DIM USER_N\n#DIM USER_ZERO\nUSER_ZERO = 0\nSPRITEDISPOSE \"asset6\"\nGCREATE 0, 1, 1\nUSER_N = SPRITEANIMEADDFRAME(\"asset6\", 0, ABS(1 / USER_ZERO), 0, 1, 1, 0, 0, 1)\nRETURN\n"},
		{"SPRITEANIMEADDFRAME ordinary sprite", "@MAIN\n#DIM USER_N\n#DIM USER_ZERO\nUSER_ZERO = 0\nSPRITEDISPOSE \"asset\"\nGCREATE 0, 1, 1\nSPRITECREATE \"asset\", 0, 0, 0, 1, 1\nUSER_N = SPRITEANIMEADDFRAME(\"asset\", 0, ABS(1 / USER_ZERO), 0, 1, 1, 0, 0, 1)\nRETURN\n"},
		{"SPRITEANIMEADDFRAME out of bounds skips tail", "@MAIN\n#DIM USER_N\n#DIM USER_ZERO\nUSER_ZERO = 0\nSPRITEDISPOSE \"asset6\"\nSPRITEANIMECREATE \"asset6\", 1, 1\nGCREATE 0, 1, 1\nUSER_N = SPRITEANIMEADDFRAME(\"asset6\", 0, 10, 0, 1, 1, ABS(1 / USER_ZERO), 0, 1)\nRETURN\n"},
		{"XML_ADDATTRIBUTE empty path result", "@MAIN\n#DIM USER_N\n#DIM USER_ZERO\nUSER_ZERO = 0\nUSER_N = XML_DOCUMENT(1, \"<root/>\")\nUSER_N = XML_ADDATTRIBUTE(1, \"/none\", TOSTR(1 / USER_ZERO), \"y\")\nRETURN\n"},
		{"XML_ADDNODE empty path result", "@MAIN\n#DIM USER_N\n#DIM USER_ZERO\nUSER_ZERO = 0\nUSER_N = XML_DOCUMENT(1, \"<root/>\")\nUSER_N = XML_ADDNODE(1, \"/none\", \"<x/>\", 0, ABS(1 / USER_ZERO))\nRETURN\n"},
	}
	for _, test := range cases {
		t.Run(test.name, func(t *testing.T) {
			root := t.TempDir()
			mustWriteFile(t, filepath.Join(root, testMainFile), []byte(test.source), 0o600)
			engine := "common"
			if strings.HasPrefix(test.name, "XML") {
				engine = "emuera-em"
			}
			result, err := AnalyzeWithOptions(root, model.Config{Engine: engine, AnalysisLevel: "medium"})
			if err != nil {
				t.Fatal(err)
			}
			if hasAnyDiagnostic(result, "ERA146") {
				t.Fatalf("late argument was incorrectly evaluated: %+v", result.Diagnostics)
			}
		})
	}
}

func TestGraphicsLateArgumentsUseAuthenticatedState(t *testing.T) {
	for _, expression := range []string{
		`GFILLRECTANGLE(0, 0, 0, ABS(1 / USER_ZERO), 1)`,
		`GCLEAR(0, ABS(1 / USER_ZERO))`,
	} {
		root := t.TempDir()
		source := "@MAIN\n#DIM USER_N\n#DIM USER_ZERO\nUSER_ZERO = 0\nGCREATE 0, 1, 1\nUSER_N = " + expression + "\nRETURN\n"
		mustWriteFile(t, filepath.Join(root, testMainFile), []byte(source), 0o600)
		result, err := AnalyzeWithOptions(root, model.Config{Engine: "emuera-em", AnalysisLevel: "medium", Proofs: true})
		if err != nil {
			t.Fatal(err)
		}
		if !hasDiagnostic(result, "ERA146", 6) {
			t.Fatalf("%s: missing ERA146: %+v", expression, result.Diagnostics)
		}
	}
}

func TestGraphicsStateSurvivesReadonlyNumericCall(t *testing.T) {
	root := t.TempDir()
	source := "@MAIN\n#DIM USER_N\n#DIM USER_COLOR\n#DIM USER_ZERO\nUSER_ZERO = 0\nGCREATE 0, 1, 1\nUSER_COLOR = RAND(3) + 1\nUSER_N = GFILLRECTANGLE(0, 0, 0, USER_COLOR, ABS(1 / USER_ZERO))\nRETURN\n"
	mustWriteFile(t, filepath.Join(root, testMainFile), []byte(source), 0o600)
	result, err := AnalyzeWithOptions(root, model.Config{Engine: "emuera-em", AnalysisLevel: "medium", Proofs: true})
	if err != nil {
		t.Fatal(err)
	}
	if !hasDiagnostic(result, "ERA146", 8) {
		t.Fatalf("missing ERA146 after readonly numeric call: %+v", result.Diagnostics)
	}
}
