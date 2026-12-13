package integration

import (
	"path/filepath"
	"testing"
)

func TestLazyFunctionRefreshKeepsSourceLocalTypes(t *testing.T) {
	result := analyzeSemanticFiles(t, "common", map[string]string{
		"ERB/global.erh":  "#DIMS CONST USER_TEXT = \"text\"\n#DIM CONST USER_NUMBER = 1\n",
		"ERB/a.erb":       "@F\n#DIMS CONST USER_VALUE = \"text\"\n#DIMS USER_COPY = USER_TEXT\nRETURN\n",
		"ERB/b.erb":       "@F\n#DIM CONST USER_VALUE = 1\n#DIM USER_COPY = USER_NUMBER\nRETURN\n",
		"ERB/main.erb":    "@MAIN\nCALL F\n",
		"lazyloading.cfg": ".\n",
		"lazyloading.dat": "F\tb.erb\n",
	})
	shadowed := false
	for _, candidate := range result.Candidates {
		shadowed = shadowed || candidate.Code == "ERA209"
		if candidate.Code == "ERA170" && filepath.Base(candidate.At.File) == "a.erb" && candidate.At.Line == 3 {
			t.Fatalf("source-local type was replaced by the lazy provider: %#v", result.Candidates)
		}
	}
	if !shadowed {
		t.Fatalf("lazy provider did not shadow the other definition: %#v", result.Candidates)
	}
}

func TestUnknownFunctionCasePolicyDoesNotBindQualifiedLocal(t *testing.T) {
	result := analyzeSemanticFiles(t, "common", map[string]string{
		"emuera.config": "Ignore case:YES\nCompatiFunctionNoignoreCase:YES\n",
		"EMUERA.CONFIG": "Ignore case:YES\nCompatiFunctionNoignoreCase:NO\n",
		"main.erb":      "@TARGET(OUT)\n#DIM REF OUT,0,0\nRETURN\n@Foo\n#LOCALSIZE 2\nRETURN\n@MAIN\nCALL TARGET, LOCAL@foo:2\nRETURN\n",
	})
	if len(result.Calls) != 1 || len(result.Calls[0].Arguments) != 1 || result.Calls[0].Arguments[0].Declared {
		t.Fatalf("qualified local resolution was not uncertain: %#v", result.Calls)
	}
	for _, candidate := range result.Candidates {
		if candidate.Code == "ERA172" {
			t.Fatalf("qualified local was bound despite an unknown function case policy: %#v", result.Candidates)
		}
	}
}
