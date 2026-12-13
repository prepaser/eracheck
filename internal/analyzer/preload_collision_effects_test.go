package analyzer

import (
	"fmt"
	"os"
	"path/filepath"
	"testing"

	"github.com/prepaser/eracheck/internal/frontend"
)

func TestPreloadCollisionDoesNotPublishImpossibleFunctions(t *testing.T) {
	for _, test := range []struct {
		name                  string
		second                string
		excluded              []string
		condition             string
		wantError, wantSource bool
	}{
		{"colliding", "a.ERB", nil, `EXISTFUNCTION("FIRST") && EXISTFUNCTION("SECOND")`, false, true},
		{"distinct", "b.ERB", nil, `EXISTFUNCTION("FIRST") && EXISTFUNCTION("SECOND")`, true, false},
		{"excluded collision", "a.ERB", []string{"a.ERB"}, `EXISTFUNCTION("FIRST")`, false, true},
		{"excluded distinct", "b.ERB", []string{"b.ERB"}, `EXISTFUNCTION("FIRST")`, true, false},
	} {
		t.Run(test.name, func(t *testing.T) {
			root := t.TempDir()
			files := map[string]string{
				"A.ERB":     "@FIRST\nRETURN\n",
				test.second: "@SECOND\nRETURN\n",
				"main.ERB":  "@MAIN\n#DIM USER_X\nUSER_X=1\nIF " + test.condition + "\nUSER_X=0\nENDIF\nPRINTV 1/USER_X\nRETURN\n",
			}
			for name, source := range files {
				if err := os.WriteFile(filepath.Join(root, name), []byte(source), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			if test.second == "a.ERB" {
				first, err := os.Stat(filepath.Join(root, "A.ERB"))
				if err != nil {
					t.Fatal(err)
				}
				second, err := os.Stat(filepath.Join(root, test.second))
				if err != nil {
					t.Fatal(err)
				}
				if os.SameFile(first, second) {
					t.Skip("filesystem does not support case-distinct filenames")
				}
			}
			loaded, err := frontend.Load(frontend.Request{Root: root, Engine: "emuera-em", Excludes: test.excluded})
			if err != nil {
				t.Fatal(err)
			}
			if loaded.Project.SourceSetAmbiguous() != test.wantSource {
				t.Fatalf("source ambiguity=%v want %v", loaded.Project.SourceSetAmbiguous(), test.wantSource)
			}
			result, err := AnalyzeWithOptions(root, Options{Engine: "emuera-em", Exclude: test.excluded, Proofs: true})
			if err != nil {
				t.Fatal(err)
			}
			found := false
			for _, diagnostic := range result.Diagnostics {
				found = found || diagnostic.Code == "ERA146"
			}
			if found != test.wantError {
				t.Fatalf("ERA146=%v want %v: %#v", found, test.wantError, result.Diagnostics)
			}
		})
	}
}

func TestCollidingHeaderMacrosRemainUnknown(t *testing.T) {
	for _, collision := range []bool{false, true} {
		root := t.TempDir()
		files := map[string]string{
			"A.ERH":    "#DEFINE USER_DEN 0\n",
			"main.ERB": "@MAIN\nPRINTV 1/USER_DEN\nRETURN\n",
		}
		if collision {
			files["a.ERH"] = "#DEFINE USER_DEN 1\n"
		}
		for name, source := range files {
			if err := os.WriteFile(filepath.Join(root, name), []byte(source), 0o600); err != nil {
				t.Fatal(err)
			}
		}
		if collision {
			upper, err := os.Stat(filepath.Join(root, "A.ERH"))
			if err != nil {
				t.Fatal(err)
			}
			lower, err := os.Stat(filepath.Join(root, "a.ERH"))
			if err != nil {
				t.Fatal(err)
			}
			if os.SameFile(upper, lower) {
				t.Skip("filesystem does not support case-distinct filenames")
			}
		}
		result, err := AnalyzeWithOptions(root, Options{Engine: "emuera-em", Proofs: true})
		if err != nil {
			t.Fatal(err)
		}
		found := false
		for _, diagnostic := range result.Diagnostics {
			found = found || diagnostic.Code == "ERA146"
		}
		if found == collision {
			t.Fatalf("collision=%v ERA146=%v: %#v", collision, found, result.Diagnostics)
		}
	}
}

func TestCollidingHeadersDoNotPublishExactLoaderEffects(t *testing.T) {
	for _, test := range []struct {
		name          string
		first, second string
		offset        int
		wantError     bool
	}{
		{"collision zero", "A.ERB", "a.ERB", 0, false},
		{"collision one", "A.ERB", "a.ERB", 1, false},
		{"distinct zero", "a.ERB", "b.ERB", 0, false},
		{"distinct one", "a.ERB", "b.ERB", 1, true},
	} {
		t.Run(test.name, func(t *testing.T) {
			root := t.TempDir()
			files := map[string]string{
				"emuera.config": "Sort filenames:YES\n",
				"global.ERH":    "#DIM USER_X=0\n#DIM USER_Y=0\n",
				test.first:      "@INC(ARG=GETNUM(ITEMPRICE,\"KEY\",++USER_X))\n#FUNCTION\nRETURNF ARG\n",
				test.second:     "@NOOP\nRETURN\n",
				"z.ERB":         fmt.Sprintf("@CHECK(ARG=GETNUM(ITEMPRICE,\"KEY\",1/(USER_X-%d)))\n#FUNCTION\nRETURNF ARG\n@CONTROL(ARG=GETNUM(ITEMPRICE,\"KEY\",1/USER_Y))\n#FUNCTION\nRETURNF ARG\n", test.offset),
			}
			for name, source := range files {
				if err := os.WriteFile(filepath.Join(root, name), []byte(source), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			if test.first == "A.ERB" {
				first, err := os.Stat(filepath.Join(root, test.first))
				if err != nil {
					t.Fatal(err)
				}
				second, err := os.Stat(filepath.Join(root, test.second))
				if err != nil {
					t.Fatal(err)
				}
				if os.SameFile(first, second) {
					t.Skip("filesystem does not support case-distinct filenames")
				}
			}
			result, err := AnalyzeWithOptions(root, Options{Engine: "emuera-em", Proofs: true})
			if err != nil {
				t.Fatal(err)
			}
			found, control := false, false
			for _, d := range result.Diagnostics {
				found = found || d.Code == "ERA176" && d.Line == 1 && filepath.Base(d.File) == "z.ERB"
				control = control || d.Code == "ERA176" && d.Line == 4 && filepath.Base(d.File) == "z.ERB"
			}
			if found != test.wantError {
				t.Fatalf("ERA176=%v want %v: %#v", found, test.wantError, result.Diagnostics)
			}
			if !control {
				t.Fatalf("unrelated USER_Y initial value was lost: %#v", result.Diagnostics)
			}
		})
	}
}

func TestExcludedPreloadCollisionMakesLoaderEffectsOpaque(t *testing.T) {
	for _, offset := range []int{0, 1} {
		root := t.TempDir()
		files := map[string]string{
			"emuera.config": "Sort filenames:YES\n",
			"global.ERH":    "#DIM USER_X=0\n",
			"A.ERB":         "@NOOP\nRETURN\n",
			"a.ERB":         "@INC(ARG=GETNUM(ITEMPRICE,\"KEY\",++USER_X))\n#FUNCTION\nRETURNF ARG\n",
			"z.ERB":         fmt.Sprintf("@CHECK(ARG=GETNUM(ITEMPRICE,\"KEY\",1/(USER_X-%d)))\n#FUNCTION\nRETURNF ARG\n", offset),
		}
		for name, source := range files {
			if err := os.WriteFile(filepath.Join(root, name), []byte(source), 0o600); err != nil {
				t.Fatal(err)
			}
		}
		upper, err := os.Stat(filepath.Join(root, "A.ERB"))
		if err != nil {
			t.Fatal(err)
		}
		lower, err := os.Stat(filepath.Join(root, "a.ERB"))
		if err != nil {
			t.Fatal(err)
		}
		if os.SameFile(upper, lower) {
			t.Skip("filesystem does not support case-distinct filenames")
		}
		loaded, err := frontend.Load(frontend.Request{Root: root, Engine: "emuera-em", Excludes: []string{"a.ERB"}})
		if err != nil {
			t.Fatal(err)
		}
		opaque := false
		for _, source := range loaded.Project.Sources() {
			if filepath.Base(source.Path) == "A.ERB" {
				opaque = source.LoaderEffectsOpaque
			}
		}
		if !opaque {
			t.Fatal("unread cache alternative did not mark loader effects opaque")
		}
		result, err := AnalyzeWithOptions(root, Options{Engine: "emuera-em", Exclude: []string{"a.ERB"}, Proofs: true})
		if err != nil {
			t.Fatal(err)
		}
		for _, diagnostic := range result.Diagnostics {
			if diagnostic.Code == "ERA176" && filepath.Base(diagnostic.File) == "z.ERB" {
				t.Fatalf("offset=%d: exact loader fact from an opaque source: %#v", offset, result.Diagnostics)
			}
		}
	}
}

func TestExcludedHeaderCollisionDoesNotCertifyUnknownMacros(t *testing.T) {
	for _, test := range []struct {
		name, other string
		wantError   bool
	}{
		{"collision", "B.ERH", false},
		{"distinct", "c.ERH", true},
	} {
		t.Run(test.name, func(t *testing.T) {
			root := t.TempDir()
			files := map[string]string{
				"emuera.config": "Sort filenames:YES\n",
				"b.ERH":         "; no definitions\n",
				test.other:      "#DEFINE USER_X USER_Y\n",
				"z.ERB":         "@USER_X\nRETURN\n@USER_Y\nRETURN\n@SYSTEM_TITLE\n#DIM USER_VAR\nUSER_VAR=0\nIF EXISTFUNCTION(\"USER_X\")\nUSER_VAR=1\nENDIF\nPRINTV 1/(USER_VAR-1)\nQUIT\n",
			}
			for name, source := range files {
				if err := os.WriteFile(filepath.Join(root, name), []byte(source), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			if test.other == "B.ERH" {
				upper, err := os.Stat(filepath.Join(root, "B.ERH"))
				if err != nil {
					t.Fatal(err)
				}
				lower, err := os.Stat(filepath.Join(root, "b.ERH"))
				if err != nil {
					t.Fatal(err)
				}
				if os.SameFile(upper, lower) {
					t.Skip("filesystem does not support case-distinct filenames")
				}
			}
			result, err := AnalyzeWithOptions(root, Options{Engine: "emuera-em", Exclude: []string{test.other}, Proofs: true})
			if err != nil {
				t.Fatal(err)
			}
			found := false
			for _, d := range result.Diagnostics {
				found = found || d.Code == "ERA146"
			}
			if found != test.wantError {
				t.Fatalf("ERA146=%v want %v: %#v", found, test.wantError, result.Diagnostics)
			}
		})
	}
}

func TestExcludedPreloadCollisionDoesNotCertifyBuiltinShadow(t *testing.T) {
	for _, collision := range []bool{false, true} {
		root := t.TempDir()
		files := map[string]string{
			"A.ERB": "@ABS(ARG)\nRETURN\n",
			"z.ERB": "@SYSTEM_TITLE\n#DIM USER_X\nUSER_X=ABS(1)\nPRINTV 1/(USER_X-1)\nQUIT\n",
		}
		if collision {
			files["a.ERB"] = "@ABS(ARG)\n#FUNCTION\nRETURNF 0\n"
		}
		for name, source := range files {
			if err := os.WriteFile(filepath.Join(root, name), []byte(source), 0o600); err != nil {
				t.Fatal(err)
			}
		}
		if collision {
			first, err := os.Stat(filepath.Join(root, "A.ERB"))
			if err != nil {
				t.Fatal(err)
			}
			second, err := os.Stat(filepath.Join(root, "a.ERB"))
			if err != nil {
				t.Fatal(err)
			}
			if os.SameFile(first, second) {
				t.Skip("filesystem does not support case-distinct filenames")
			}
			loaded, err := frontend.Load(frontend.Request{Root: root, Engine: "emuera-em", Excludes: []string{"a.ERB"}})
			if err != nil {
				t.Fatal(err)
			}
			opaque := false
			for _, source := range loaded.Project.Sources() {
				if filepath.Base(source.Path) == "A.ERB" {
					opaque = source.LoaderEffectsOpaque
				}
			}
			if !loaded.Project.SourceSetAmbiguous() || !opaque {
				t.Fatal("excluded preload alternative was not marked opaque")
			}
		}
		result, err := AnalyzeWithOptions(root, Options{Engine: "emuera-em", Exclude: []string{"a.ERB"}, Proofs: true})
		if err != nil {
			t.Fatal(err)
		}
		found := false
		for _, d := range result.Diagnostics {
			found = found || d.Code == "ERA146"
		}
		if found == collision {
			t.Fatalf("collision=%v ERA146=%v: %#v", collision, found, result.Diagnostics)
		}
	}
}

func TestObservedPreloadCollisionDoesNotCertifyBuiltinShadow(t *testing.T) {
	root := t.TempDir()
	files := map[string]string{
		"A.ERB": "@ABS(ARG)\nRETURN\n",
		"a.ERB": "@ABS(ARG)\n#FUNCTION\nRETURNF 0\n",
		"z.ERB": "@SYSTEM_TITLE\n#DIM USER_X\nUSER_X=ABS(1)\nPRINTV 1/(USER_X-1)\nQUIT\n",
	}
	for name, source := range files {
		if err := os.WriteFile(filepath.Join(root, name), []byte(source), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	first, err := os.Stat(filepath.Join(root, "A.ERB"))
	if err != nil {
		t.Fatal(err)
	}
	second, err := os.Stat(filepath.Join(root, "a.ERB"))
	if err != nil {
		t.Fatal(err)
	}
	if os.SameFile(first, second) {
		t.Skip("filesystem does not support case-distinct filenames")
	}
	loaded, err := frontend.Load(frontend.Request{Root: root, Engine: "emuera-em"})
	if err != nil {
		t.Fatal(err)
	}
	if !loaded.Project.SourceSetAmbiguous() {
		t.Fatal("observed preload alternatives were not marked ambiguous")
	}
	for _, source := range loaded.Project.Sources() {
		if source.LoaderEffectsOpaque {
			t.Fatalf("observed alternative marked opaque: %s", source.Path)
		}
	}
	result, err := AnalyzeWithOptions(root, Options{Engine: "emuera-em", Proofs: true})
	if err != nil {
		t.Fatal(err)
	}
	for _, d := range result.Diagnostics {
		if d.Code == "ERA146" {
			t.Fatalf("uncertain builtin shadow was certified: %#v", result.Diagnostics)
		}
	}
}

func TestIdenticalPreloadHeadersKeepDefiniteDuplicateDiagnostic(t *testing.T) {
	root := t.TempDir()
	files := map[string]string{
		"A.ERH": "#DEFINE USER_ALIAS 1\n",
		"a.ERH": "#DEFINE USER_ALIAS 1\n",
		"z.ERB": "@SYSTEM_TITLE\nQUIT\n",
	}
	for name, source := range files {
		if err := os.WriteFile(filepath.Join(root, name), []byte(source), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	upper, err := os.Stat(filepath.Join(root, "A.ERH"))
	if err != nil {
		t.Fatal(err)
	}
	lower, err := os.Stat(filepath.Join(root, "a.ERH"))
	if err != nil {
		t.Fatal(err)
	}
	if os.SameFile(upper, lower) {
		t.Skip("filesystem does not support case-distinct filenames")
	}
	for _, engine := range []string{"emuera-em", "common"} {
		loaded, err := frontend.Load(frontend.Request{Root: root, Engine: engine})
		if err != nil {
			t.Fatal(err)
		}
		if loaded.Project.SourceSetAmbiguous() {
			t.Fatalf("%s: identical observed preload sources marked ambiguous", engine)
		}
		result, err := AnalyzeWithOptions(root, Options{Engine: engine})
		if err != nil {
			t.Fatal(err)
		}
		found := false
		for _, d := range result.Diagnostics {
			found = found || d.Code == "ERA143"
		}
		if !found {
			t.Fatalf("%s: missing duplicate macro diagnostic: %#v", engine, result.Diagnostics)
		}
	}
}
