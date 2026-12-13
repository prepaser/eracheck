package integration

import (
	"path/filepath"
	"strings"
	"testing"
)

func TestLazyProviderMustSelectARealOccurrence(t *testing.T) {
	for _, test := range []struct {
		name, manifest string
		wantShadow     bool
	}{
		{"missing", "F\tq.erb\n", false},
		{"wrong-function", "F\tother.erb\n", false},
		{"first", "F\ta.erb\n", true},
		{"second", "F\tb.erb\n", true},
	} {
		t.Run(test.name, func(t *testing.T) {
			result := analyzeSemanticFiles(t, "emuera-em", map[string]string{
				"lazyloading.cfg": ".", "lazyloading.dat": test.manifest,
				"ERB/a.erb": "@F\nRETURN\n", "ERB/b.erb": "@F\nRETURN\n",
				"ERB/other.erb": "@OTHER\nRETURN\n",
			})
			shadowed := false
			for _, issue := range result.Candidates {
				shadowed = shadowed || issue.Code == "ERA209"
			}
			if shadowed != test.wantShadow {
				t.Fatalf("shadowed = %v, want %v: %#v", shadowed, test.wantShadow, result.Candidates)
			}
		})
	}
}

func TestLazyProviderKeepsFirstDefinitionInOneFile(t *testing.T) {
	result := analyzeSemanticFiles(t, "emuera-em", map[string]string{
		"lazyloading.cfg": ".", "lazyloading.dat": "F\ta.erb\n",
		"ERB/a.erb": "@F\nRETURN\n@F\nRETURN\n",
	})
	for _, issue := range result.Candidates {
		if issue.Code == "ERA209" {
			if issue.At.Line != 3 {
				t.Fatalf("first definition was shadowed: %#v", issue)
			}
			return
		}
	}
	t.Fatalf("duplicate definition was not reported: %#v", result.Candidates)
}

func TestLazyProviderAfterTwoDefinitions(t *testing.T) {
	result := analyzeSemanticFiles(t, "emuera-em", map[string]string{
		"lazyloading.cfg": ".", "lazyloading.dat": "F\tc.erb\n",
		"ERB/a.erb": "@F\nRETURN\n", "ERB/b.erb": "@F\nRETURN\n", "ERB/c.erb": "@F\nRETURN\n",
	})
	shadowed := 0
	for _, issue := range result.Candidates {
		if issue.Code == "ERA209" {
			shadowed++
			want := filepath.Join(filepath.Dir(issue.At.File), "c.erb") + ":1"
			if !strings.Contains(issue.Message, want) {
				t.Fatalf("provider location = %q, want %q", issue.Message, want)
			}
		}
	}
	if shadowed != 2 {
		t.Fatalf("shadowed = %d, want 2: %#v", shadowed, result.Candidates)
	}
}

func TestLazyProviderWithConditionalDefinitionIsUncertain(t *testing.T) {
	result := analyzeSemanticFiles(t, "emuera-em", map[string]string{
		"lazyloading.cfg": ".", "lazyloading.dat": "F\tc.erb\n",
		"ERB/a.erb": "@F\nRETURN\n", "ERB/b.erb": "@F\nRETURN\n",
		"ERB/c.erb": "[IF FEATURE]\n@F\nRETURN\n[ENDIF]\n",
	})
	for _, issue := range result.Candidates {
		if issue.Code == "ERA209" {
			t.Fatalf("conditional provider was treated as definite: %#v", issue)
		}
	}
}

func TestLazyProviderKeepsEarlierConditionalSignatureUncertain(t *testing.T) {
	result := analyzeSemanticFiles(t, "emuera-em", map[string]string{
		"lazyloading.cfg": ".", "lazyloading.dat": "F\tc.erb\n",
		"ERB/a.erb":    "@F(ARG,ARG:1,ARG:2)\nRETURN\n",
		"ERB/b.erb":    "@F(ARG,ARG:1,ARG:2)\nRETURN\n",
		"ERB/c.erb":    "[IF FEATURE]\n@F(ARG,ARG:1)\nRETURN\n[ENDIF]\n@F(ARG)\nRETURN\n",
		"ERB/main.erb": "@MAIN\nCALL F,1,2\nRETURN\n",
	})
	for _, issue := range result.Candidates {
		if issue.Code == "ERA139" || issue.Code == "ERA209" {
			t.Fatalf("conditional provider selected a definite signature: %#v", result.Candidates)
		}
	}
}

func TestUncertainMacroFunctionNameKeepsScopeAndProviderUnknown(t *testing.T) {
	result := analyzeSemanticFiles(t, "emuera-em", map[string]string{
		"emuera.config":   "SortWithFilename:NO\n",
		"lazyloading.cfg": ".", "lazyloading.dat": "F\tc.erb\n",
		"ERB/a.erh": "#DEFINE FN F\n", "ERB/b.erh": "#DEFINE FN G\n",
		"ERB/c.erb": "@FN\nRETURN\n", "ERB/main.erb": "@MAIN\nCALL F\nRETURN\n",
	})
	for _, issue := range result.Candidates {
		if issue.Code == "ERA037" || issue.Code == "ERA100" || issue.Code == "ERA173" {
			t.Fatalf("uncertain function treated as absent: %#v", result.Candidates)
		}
	}
}

func TestLazyProviderDoesNotBindHeaderFunction(t *testing.T) {
	result := analyzeSemanticFiles(t, "emuera-em", map[string]string{
		"lazyloading.cfg": ".", "lazyloading.dat": "F\tc.erh\n",
		"ERB/a.erb": "@F\nRETURN\n", "ERB/b.erb": "@F\nRETURN\n",
		"ERB/c.erh": "@F\nRETURN\n",
	})
	for _, issue := range result.Candidates {
		if issue.Code == "ERA209" {
			t.Fatalf("header function was treated as a provider: %#v", issue)
		}
	}
}

func TestLazyProviderSourcePresenceAndConditionalDefinition(t *testing.T) {
	for _, test := range []struct {
		name, source, want string
	}{
		{"empty", "; no functions\n", "does not declare function"},
		{"other", "@OTHER\nRETURN\n", "does not declare function"},
		{"conditional", "[IF FEATURE]\n@F\nRETURN\n[ENDIF]\n", ""},
		{"present", "@F\nRETURN\n", ""},
	} {
		t.Run(test.name, func(t *testing.T) {
			result := analyzeSemanticFiles(t, "emuera-em", map[string]string{
				"lazyloading.cfg": ".", "lazyloading.dat": "F\tc.erb\n",
				"ERB/c.erb": test.source,
			})
			got := ""
			for _, issue := range result.Candidates {
				if issue.Code == "ERA173" {
					got = issue.Message
				}
			}
			if test.want == "" && got != "" || test.want != "" && !strings.Contains(got, test.want) {
				t.Fatalf("ERA173 = %q, want %q", got, test.want)
			}
		})
	}
}

func TestLazyProviderDiagnosticUsesSourceLocation(t *testing.T) {
	result := analyzeSemanticFiles(t, "emuera-em", map[string]string{
		"lazyloading.cfg": ".", "lazyloading.dat": "F\ta.erb\n",
		"ERB/a.erb": "@F\nRETURN\n", "ERB/b.erb": "@F\nRETURN\n",
	})
	for _, issue := range result.Candidates {
		if issue.Code == "ERA209" {
			want := filepath.Join(filepath.Dir(issue.At.File), "a.erb") + ":1"
			if !strings.Contains(issue.Message, want) {
				t.Fatalf("provider location = %q, want %q", issue.Message, want)
			}
			return
		}
	}
	t.Fatalf("missing ERA209: %#v", result.Candidates)
}
