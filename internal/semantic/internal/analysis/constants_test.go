package analysis

import "testing"

func TestResetConstantsReusesDetachedScope(t *testing.T) {
	globals := map[string]int{"global": 3}
	scope := resetConstants(nil, globals)
	previous := scope
	scope["local"] = 7

	nextGlobals := map[string]int{"global": 5, "other": 2}
	scope = resetConstants(scope, nextGlobals)
	if len(scope) != 2 || scope["global"] != 5 || scope["other"] != 2 {
		t.Fatalf("reset scope = %v", scope)
	}
	if _, exists := previous["local"]; exists {
		t.Fatalf("reset retained local value: %v", previous)
	}
	scope["global"] = 9
	if globals["global"] != 3 || nextGlobals["global"] != 5 {
		t.Fatalf("scope mutation reached globals: initial=%v next=%v", globals, nextGlobals)
	}
}
