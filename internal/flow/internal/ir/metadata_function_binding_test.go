package ir

import (
	"testing"

	pkpolicy "github.com/prepaser/eracheck/internal/proofkernel/policy"
)

func TestMetadataBuiltinIgnoresOnlyDefiniteCommandFunctions(t *testing.T) {
	for _, test := range []struct {
		name     string
		function Function
		complete bool
		shadowed bool
	}{
		{"command", Function{Definite: true}, true, false},
		{"method", Function{Definite: true, Expression: true}, true, true},
		{"duplicate", Function{Definite: true, Duplicate: true}, true, true},
		{"ambiguous", Function{Definite: true, Ambiguous: true}, true, true},
		{"indefinite", Function{}, true, true},
		{"incomplete", Function{Definite: true}, false, true},
	} {
		t.Run(test.name, func(t *testing.T) {
			view := &ModelStatementView{metadataShadowed: map[string]bool{"GETNUM": true}}
			view.BindMetadataFunctions(map[string]Function{"GETNUM": test.function}, nil, test.complete)
			statement := Statement{Model: view}
			if got := statement.MetadataBuiltinShadowed("GETNUM"); got != test.shadowed {
				t.Fatalf("shadow = %t, want %t", got, test.shadowed)
			}
		})
	}
}

func TestMetadataBuiltinKeepsConfiguredExtensionUnknown(t *testing.T) {
	view := &ModelStatementView{metadataShadowed: map[string]bool{"GETNUM": true}}
	view.BindMetadataFunctions(map[string]Function{"GETNUM": {Definite: true}}, map[string]bool{"getnum": true}, true)
	if !view.metadataShadowed["GETNUM"] {
		t.Fatal("configured extension was treated as a native metadata builtin")
	}
}

func TestDefiniteExpressionMethodRequiresCompleteUnambiguousBinding(t *testing.T) {
	for _, test := range []struct {
		name     string
		function Function
		custom   map[string]bool
		complete bool
		want     bool
	}{
		{"method", Function{Definite: true, Expression: true}, nil, true, true},
		{"command", Function{Definite: true}, nil, true, false},
		{"conditional", Function{Definite: true, Expression: true, Ambiguous: true}, nil, true, false},
		{"duplicate", Function{Definite: true, Expression: true, Duplicate: true}, nil, true, false},
		{"incomplete", Function{Definite: true, Expression: true}, nil, false, false},
		{"custom", Function{Definite: true, Expression: true}, map[string]bool{"change": true}, true, false},
	} {
		t.Run(test.name, func(t *testing.T) {
			view := &ModelStatementView{}
			view.BindMetadataFunctions(map[string]Function{"CHANGE": test.function}, test.custom, test.complete)
			if got := (Statement{Model: view}).DefiniteExpressionMethod("CHANGE"); got != test.want {
				t.Fatalf("method = %t, want %t", got, test.want)
			}
		})
	}
}

func TestConstantCallBindingsKeepConfiguredExtensionUnknown(t *testing.T) {
	bindings := NewConstantCallBindings(map[string]Function{"ABS": {Definite: true}}, "emuera-em", pkpolicy.NamePolicy{}, true, map[string]bool{"abs": true})
	if _, known := bindings.ConstantCallName("ABS", 1); known {
		t.Fatal("configured extension was bound as a native constant call")
	}
}
