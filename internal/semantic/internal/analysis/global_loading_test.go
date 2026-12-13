package analysis

import "testing"

func TestGlobalLoadingRetriesForwardDimensions(t *testing.T) {
	result := analyzeCleanInitialValueFiles(t, map[string]string{
		"global.erh": "#DIM USER_ARRAY, USER_SIZE\n#DIM CONST USER_SIZE = 2\n",
	})
	for _, global := range result.Globals {
		if global.Name == "USER_ARRAY" {
			if len(global.Dimensions) != 1 || global.Dimensions[0] != 2 {
				t.Fatalf("dimensions = %v, want [2]", global.Dimensions)
			}
			return
		}
	}
	t.Fatalf("retried declaration missing: %#v, diagnostics: %#v", result.Globals, result.Candidates)
}

func TestGlobalLoadingDoesNotChooseBetweenHeaders(t *testing.T) {
	result := analyzeCleanInitialValueFiles(t, map[string]string{
		"one.erh": "#DIM USER_ARRAY, 2\n",
		"two.erh": "#DIM USER_ARRAY, 3\n",
	})
	for _, global := range result.Globals {
		if global.Name == "USER_ARRAY" && global.Known {
			t.Fatalf("ambiguous declaration published as definite: %#v", global)
		}
	}
}

func TestGlobalLoadingUsesKnownSortedHeaderOrder(t *testing.T) {
	result := analyzeCleanInitialValueFiles(t, map[string]string{
		"emuera.config": "Sort filenames:YES\n",
		"one.erh":       "#DIM USER_ARRAY, 2\n",
		"two.erh":       "#DIM USER_ARRAY, 3\n",
	})
	for _, global := range result.Globals {
		if global.Name == "USER_ARRAY" && global.Known && len(global.Dimensions) == 1 && global.Dimensions[0] == 2 {
			return
		}
	}
	t.Fatalf("first sorted declaration missing: %#v", result.Globals)
}
