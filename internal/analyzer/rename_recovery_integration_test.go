package analyzer

import (
	"strings"
	"testing"
)

func TestRenamePossibilitiesPreserveControlFlow(t *testing.T) {
	files := map[string]string{
		"emuera.config":   "Use _Rename.csv file:YES\nUseRenameFile:YES\n",
		"CSV/_Rename.csv": "FOO,A,IGNORED\n",
		"ERB/main.erb":    "@MAIN\nGOTO FOO_SUFFIX\nRETURN\n$[[A]]_SUFFIX\nRETURN\n",
	}
	result := analyzeFixture(t, files, Options{Engine: "common", World: "closed"})
	for _, issue := range result.Diagnostics {
		if issue.Code == "ERA101" || issue.Code == "ERA200" && issue.Line == 5 {
			t.Fatalf("possible target was rejected: %+v", result.Diagnostics)
		}
		if issue.Code == "ERA200" && issue.Line == 3 && !strings.Contains(issue.Message, "lines 3-3") {
			t.Fatalf("possible target was included in unreachable region: %+v", issue)
		}
	}
}

func TestUnreadableRenameKeepsLocalTargetPossible(t *testing.T) {
	files := map[string]string{
		"emuera.config":   "Use _Rename.csv file:YES\nUseRenameFile:YES\n",
		"CSV/_Rename.csv": string([]byte{0xff, 0xfe, 0}),
		"ERB/main.erb":    "@MAIN\nGOTO FOO_SUFFIX\nRETURN\n$[[A]]_SUFFIX\nRETURN\n",
	}
	result := analyzeFixture(t, files, Options{Engine: "common", World: "closed"})
	for _, issue := range result.Diagnostics {
		if issue.Code == "ERA101" || issue.Code == "ERA200" && issue.Line == 3 && !strings.Contains(issue.Message, "lines 3-3") {
			t.Fatalf("possible target was rejected: %+v", result.Diagnostics)
		}
	}
}

func TestRenameCanIntroduceSourceMarker(t *testing.T) {
	for _, test := range []struct{ name, row, source, code string }{
		{"function", "@,X,IGNORED\n", "[[X]]FOO\nRETURN\n@MAIN\nCALL FOO\nRETURN\n", "ERA100"},
		{"label", "$ ,X,IGNORED\n", "@MAIN\nGOTO FOO\nRETURN\n[[X]]FOO\nRETURN\n", "ERA101"},
	} {
		t.Run(test.name, func(t *testing.T) {
			files := map[string]string{"emuera.config": "Use _Rename.csv file:YES\nUseRenameFile:YES\n", "CSV/_Rename.csv": test.row, "ERB/main.erb": test.source}
			result := analyzeFixture(t, files, Options{Engine: "common", World: "closed"})
			for _, issue := range result.Diagnostics {
				if issue.Code == test.code || test.name == "label" && issue.Code == "ERA200" && !strings.Contains(issue.Message, "lines 3-3") {
					t.Fatalf("possible target was rejected: %+v", result.Diagnostics)
				}
			}
		})
	}
}

func TestLegacyRenameCollisionPreservesOrder(t *testing.T) {
	for _, second := range []string{"[[B]],A\nFOO,B\n", "FOO,B\n[[B]],A\n"} {
		files := map[string]string{
			"emuera.config": "UseRenameFile:YES\n", "CSV/_Rename.csv": "[[B]],A\nFOO,B\n", "CSV/_rename.csv": second,
			"ERB/main.erb": "@[[A]]\nRETURN\n@MAIN\nCALL FOO\nRETURN\n",
		}
		result := analyzeFixture(t, files, Options{Engine: "emuera-1824", World: "closed"})
		if second == "[[B]],A\nFOO,B\n" && result.Functions != 2 {
			t.Fatalf("legacy function was lost: %+v", result)
		}
		for _, issue := range result.Diagnostics {
			if issue.Code == "ERA055" || issue.Code == "ERA037" || issue.Code == "ERA100" {
				t.Fatalf("legacy replacement lost: %+v", result.Diagnostics)
			}
		}
	}
}

func TestRenameAlternativesCompareAppliedSource(t *testing.T) {
	config := "UseRenameFile:YES\nUse _Rename.csv file:YES\nSearchSubdirectory:YES\nSearch subfolders:YES\n"
	t.Run("self replacement", func(t *testing.T) {
		result := analyzeFixture(t, map[string]string{
			"emuera.config": config, "CSV/_Rename.csv": "\ufeff[[X]]😀,X\n",
			"ERB/main.erb": "@MAIN\nPRINTV ENCODETOUNI(\"[[X]][[X]]\",8)\nRETURN\n",
		}, Options{Engine: "common", World: "closed"})
		for _, issue := range result.Diagnostics {
			if issue.Code == "ERA178" {
				t.Fatalf("profile-dependent replacement was diagnosed: %+v", result.Diagnostics)
			}
		}
	})
	for _, test := range []struct {
		name, engine string
		collision    bool
	}{{"common", "common", false}, {"legacy collision", "emuera-1824", true}} {
		t.Run(test.name, func(t *testing.T) {
			rename := "[,A\n[,B\n],C\n],D\nFOO,X\n"
			files := map[string]string{
				"emuera.config": config, "CSV/_Rename.csv": rename,
				"ERB/main.erb": "@[[A]][[B]]X[[C]][[D]]\nRETURN\n@MAIN\nCALL FOO\nRETURN\n",
			}
			if test.collision {
				files["CSV/_rename.csv"] = rename
			}
			result := analyzeFixture(t, files, Options{Engine: test.engine, World: "closed"})
			for _, issue := range result.Diagnostics {
				if issue.Code == "ERA055" || issue.Code == "ERA037" || issue.Code == "ERA100" {
					t.Fatalf("possible legacy replacement was rejected: %+v", result.Diagnostics)
				}
			}
			if test.collision && result.Functions != 2 {
				t.Fatalf("legacy replacement lost its target: %+v", result)
			}
		})
	}
}

func TestRenameOutputAmbiguityKeepsIndependentCallChecks(t *testing.T) {
	config := "UseRenameFile:YES\nUse _Rename.csv file:YES\nSearchSubdirectory:YES\nSearch subfolders:YES\n"
	for _, test := range []struct {
		name, engine, source, rename, alternative string
	}{
		{"common self reference", "common", `PRINTS "[[X]][[X]]"`, "\ufeff[[X]]😀,X\n", ""},
		{"common replacement name", "common", `PRINTS "[[X]]"`, "USER_MISSING,X,IGNORED\n", ""},
		{"legacy order", "emuera-1824", `PRINTS "[[A]]"`, "[[B]],A\nFOO,B\n", "FOO,B\n[[B]],A\n"},
	} {
		t.Run(test.name, func(t *testing.T) {
			files := map[string]string{
				"emuera.config": config, "CSV/_Rename.csv": test.rename,
				"ERB/main.erb": "@MAIN\n" + test.source + "\nCALL USER_MISSING\nRETURN\n",
			}
			if test.alternative != "" {
				files["CSV/_rename.csv"] = test.alternative
			}
			result := analyzeFixture(t, files, Options{Engine: test.engine, World: "closed"})
			for _, issue := range result.Diagnostics {
				if issue.Code == "ERA100" && issue.Line == 3 && strings.Contains(issue.Message, "USER_MISSING") {
					return
				}
			}
			t.Fatalf("unrelated undefined call was suppressed: %+v", result.Diagnostics)
		})
	}
}

func TestRenameHeaderAlternativesKeepOtherCallChecks(t *testing.T) {
	result := analyzeFixture(t, map[string]string{
		"emuera.config":   "UseRenameFile:YES\nSearchSubdirectory:YES\n",
		"CSV/_Rename.csv": "USER_A,X\n", "CSV/_rename.csv": "USER_B,X\n",
		"ERB/main.erb": "@[[X]]\nRETURN\n@MAIN\nCALL USER_MISSING\nRETURN\n",
	}, Options{Engine: "emuera-1824", World: "closed"})
	for _, issue := range result.Diagnostics {
		if issue.Code == "ERA100" && issue.Line == 4 && strings.Contains(issue.Message, "USER_MISSING") {
			return
		}
	}
	t.Fatalf("call unrelated to either header was suppressed: %+v", result.Diagnostics)
}

func TestRenamedLabelStaysInItsFunction(t *testing.T) {
	files := map[string]string{
		"emuera.config": "Use _Rename.csv file:YES\nUseRenameFile:YES\n", "CSV/_Rename.csv": "$ ,X,IGNORED\n",
		"ERB/main.erb": "@FIRST\nGOTO FOO\nRETURN\n[[X]]FOO\nRETURN\n@OTHER\nGOTO FOO\nRETURN\n",
	}
	result := analyzeFixture(t, files, Options{Engine: "common", World: "closed"})
	found := false
	for _, issue := range result.Diagnostics {
		if issue.Code == "ERA101" {
			if issue.Line != 7 {
				t.Fatalf("possible local label was rejected: %+v", result.Diagnostics)
			}
			found = true
		}
	}
	if !found {
		t.Fatalf("label leaked into another function: %+v", result.Diagnostics)
	}
}

func TestAuxiliaryDecodeFailureSurvivesFilteredOutput(t *testing.T) {
	files := map[string]string{
		"ERB/main.erb": "@MAIN\nRETURN\n",
		"CSV/Item.csv": string([]byte{0xff, 0xfe, 0}),
	}
	result := analyzeFixture(t, files, Options{Engine: "emuera-em"})
	if result.Analysis == nil || !result.Analysis.IncompleteAuxiliaryData {
		t.Fatalf("missing completeness metadata: %+v", result)
	}
}

func TestRenameAgreedLinesRemainAnalyzable(t *testing.T) {
	for _, test := range []struct {
		name, engine, rename, alternative string
	}{
		{"common", "common", "[[B]],A\nFOO,B\n1/0,X\n", ""},
		{"legacy", "emuera-1824", "[[B]],A\nFOO,B\n1/0,X\n", "FOO,B\n[[B]],A\n1/0,X\n"},
	} {
		t.Run(test.name, func(t *testing.T) {
			files := map[string]string{
				"emuera.config":   "UseRenameFile:YES\nUse _Rename.csv file:YES\n",
				"CSV/_Rename.csv": test.rename,
				"ERB/main.erb":    "@MAIN\nPRINTS \"[[A]]\"\nPRINTV [[X]]\nRETURN\n",
			}
			if test.alternative != "" {
				files["CSV/_rename.csv"] = test.alternative
			}
			result := analyzeFixture(t, files, Options{Engine: test.engine, World: "closed", AnalysisLevel: "full"})
			for _, issue := range result.Diagnostics {
				if issue.Code == "ERA146" && issue.Line == 3 {
					return
				}
			}
			t.Fatalf("agreed rename was lost: %+v", result.Diagnostics)
		})
	}
}

func TestRenameHeaderAlternativesExpandMacros(t *testing.T) {
	for _, test := range []struct {
		name, engine, first, second, macros string
		wantFunction                        bool
	}{
		{"common", "common", "[[B]],A\nFOO,B\nFN,X\n", "", "#DEFINE FN USER_F\n", true},
		{"legacy agreed after macro", "emuera-1824", "FN1,X\n", "FN2,X\n", "#DEFINE FN1 USER_F\n#DEFINE FN2 USER_F\n", true},
		{"legacy different functions", "emuera-1824", "FN1,X\n", "FN2,X\n", "#DEFINE FN1 USER_F\n#DEFINE FN2 USER_G\n", false},
	} {
		t.Run(test.name, func(t *testing.T) {
			files := map[string]string{
				"emuera.config":   "UseRenameFile:YES\nUse _Rename.csv file:YES\n",
				"CSV/_Rename.csv": test.first,
				"ERB/vars.erh":    test.macros,
				"ERB/main.erb":    "@[[X]]\nPRINTV 1/0\nRETURN\n@MAIN\nPRINTS \"[[A]]\"\nCALL USER_F\nRETURN\n",
			}
			if test.second != "" {
				files["CSV/_rename.csv"] = test.second
			}
			result := analyzeFixture(t, files, Options{Engine: test.engine, World: "closed", AnalysisLevel: "full"})
			found := false
			for _, issue := range result.Diagnostics {
				if issue.Code == "ERA100" && issue.Line == 6 {
					t.Fatalf("possible function was rejected: %+v", result.Diagnostics)
				}
				found = found || issue.Code == "ERA146" && issue.Line == 2
			}
			if found != test.wantFunction {
				t.Fatalf("agreed function body = %t, want %t: %+v", found, test.wantFunction, result.Diagnostics)
			}
		})
	}
}

func TestRenameHeaderAlternativesRejectOmittedFormal(t *testing.T) {
	for _, test := range []struct {
		name, first, second string
		wantDivision        bool
	}{
		{"valid", "FN1,X\n", "", true},
		{"invalid", "FN2,X\n", "", false},
		{"ambiguous", "FN1,X\n", "FN2,X\n", false},
	} {
		t.Run(test.name, func(t *testing.T) {
			files := map[string]string{
				"emuera.config":   "UseRenameFile:YES\nUse _Rename.csv file:YES\n",
				"CSV/_Rename.csv": test.first,
				"ERB/macros.erh":  "#DEFINE FN1 USER_F()\n#DEFINE FN2 USER_F(,)\n",
				"ERB/main.erb":    "@[[X]]\nPRINTV 1/0\nRETURN\n@MAIN\nCALL USER_F\nRETURN\n",
			}
			if test.second != "" {
				files["CSV/_rename.csv"] = test.second
			}
			result := analyzeFixture(t, files, Options{Engine: "emuera-1824", World: "closed", AnalysisLevel: "full"})
			found := false
			for _, issue := range result.Diagnostics {
				found = found || issue.Code == "ERA146" && issue.Line == 2
			}
			if found != test.wantDivision {
				t.Fatalf("body diagnostic = %t, want %t: %+v", found, test.wantDivision, result.Diagnostics)
			}
		})
	}
}

func TestRenameDifferentPlainPrintsPreserveFlow(t *testing.T) {
	for _, test := range []struct {
		name, engine, first, second string
	}{
		{"common", "common", "[[B]],A\nFOO,B\n1,X\n", ""},
		{"legacy", "emuera-1824", "[[B]],A\nFOO,B\n1,X\n", "FOO,B\n[[B]],A\n1,X\n"},
	} {
		t.Run(test.name, func(t *testing.T) {
			files := map[string]string{
				"emuera.config":   "UseRenameFile:YES\nUse _Rename.csv file:YES\nReduce argument on load:NO\nReduceArgumentOnLoad:NO\n",
				"CSV/_Rename.csv": test.first,
				"ERB/main.erb":    "@MAIN\n#DIM USER_X\nUSER_X=0\nIF [[X]]\nUSER_X=1\nENDIF\nPRINTS \"[[A]]\"\nIF USER_X==0\nPRINTV 1/0\nENDIF\nRETURN\n",
			}
			if test.second != "" {
				files["CSV/_rename.csv"] = test.second
			}
			result := analyzeFixture(t, files, Options{Engine: test.engine, World: "closed", AnalysisLevel: "full"})
			for _, issue := range result.Diagnostics {
				if issue.Code == "ERA146" && issue.Line == 9 {
					t.Fatalf("unreachable division was reported: %+v", result.Diagnostics)
				}
			}
		})
	}
}

func TestRenamePrintExpressionEffectsRemainUncertain(t *testing.T) {
	files := map[string]string{
		"emuera.config":   "UseRenameFile:YES\nReduce argument on load:NO\n",
		"CSV/_Rename.csv": "safe,A\n",
		"CSV/_rename.csv": "x\"+TOSTR(++USER_X)+\",A\n",
		"ERB/main.erb":    "@MAIN\n#DIM USER_X\nUSER_X=0\nPRINTS \"[[A]]\"\nPRINTV 1/USER_X\nRETURN\n",
	}
	result := analyzeFixture(t, files, Options{Engine: "emuera-1824", World: "closed", AnalysisLevel: "full"})
	for _, issue := range result.Diagnostics {
		if issue.Code == "ERA146" && issue.Line == 5 {
			t.Fatalf("possible print expression mutation was ignored: %+v", result.Diagnostics)
		}
	}
}

func TestUncertainFunctionNameKeepsIndependentLocalValidation(t *testing.T) {
	for _, function := range []string{"@FN", "@USER___UNCERTAIN_MACRO_F(ARG:FN)", "@USER_UNCERTAIN_MACRO_F(ARG:FN)"} {
		files := map[string]string{
			"emuera.config":     "SearchSubdirectory:YES\nSearch subfolders:YES\n",
			"ERB/macros.erh":    "#DEFINE FN USER_F ; α\n",
			"ERB/ambiguous.erb": function + "\nRETURN\n",
			"ERB/check.erb":     "@USER_CHECK\n#DIM CONST USER_K=0\n#DIM USER_X\nUSER_X=++USER_K\nPRINTV (\"string\"+1)\nRETURN\n",
		}
		result := analyzeFixture(t, files, Options{Engine: "common", World: "closed"})
		seen := map[string]bool{}
		for _, diagnostic := range result.Diagnostics {
			if strings.HasSuffix(diagnostic.File, "check.erb") {
				seen[diagnostic.Code] = true
			}
		}
		if !seen["ERA156"] || !seen["ERA159"] {
			t.Fatalf("%s: %+v", function, result.Diagnostics)
		}
	}
}
