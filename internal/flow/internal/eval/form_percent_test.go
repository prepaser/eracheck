package eval

import (
	"slices"
	"testing"
)

func TestFormattedExpressionModuloWhitespace(t *testing.T) {
	for _, expr := range []string{"5%2", "5% 2", "5 %2", "5 % 2"} {
		body := "prefix %TOSTR(" + expr + ")% suffix"
		want := []string{"TOSTR(" + expr + ")"}
		if got := FormattedExpressionEffectSources(body); !slices.Equal(got, want) {
			t.Errorf("FormattedExpressionEffectSources(%q) = %q, want %q", body, got, want)
		}
		var observed []string
		_, ok := SelectFormattedBody(body, nil, func(expr string, _ bool) { observed = append(observed, expr) })
		if !ok || !slices.Equal(observed, want) {
			t.Errorf("SelectFormattedBody(%q) observed %q, %v", body, observed, ok)
		}
	}
}
