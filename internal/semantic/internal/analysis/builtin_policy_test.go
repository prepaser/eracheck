package analysis

import (
	"testing"

	"github.com/prepaser/eracheck/internal/model"
	"github.com/prepaser/eracheck/internal/semantic/internal/symbols"
)

func TestCustomBuiltinUsesFunctionNamePolicy(t *testing.T) {
	caseInsensitive := projectAnalyzer{
		config: model.Config{Builtins: map[string]bool{"CUSTOM": true}},
		names:  symbols.NewPolicy(model.RuntimeSettings{}),
	}
	if !caseInsensitive.customBuiltin("custom") {
		t.Fatal("case-insensitive custom builtin was not found")
	}
	caseSensitive := projectAnalyzer{
		config: model.Config{Builtins: map[string]bool{"custom": true}},
		names: symbols.NewPolicy(model.RuntimeSettings{
			IgnoreCase: model.TriEnabled, CompatiFunctionNoignoreCase: model.TriEnabled,
		}),
	}
	if !caseSensitive.customBuiltin("custom") || caseSensitive.customBuiltin("CUSTOM") {
		t.Fatal("case-sensitive custom builtin lookup ignored function policy")
	}
}
