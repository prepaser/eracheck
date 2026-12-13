package symbols

import (
	"testing"

	"github.com/prepaser/eracheck/internal/model"
)

func TestPolicyUsesRuntimeNamespaces(t *testing.T) {
	policy := NewPolicy(model.RuntimeSettings{Engine: "emuera-em", Loaded: true, IgnoreCase: model.TriEnabled})
	if policy.Variable(" value ") != "VALUE" {
		t.Fatalf("variable normalization = %q", policy.Variable(" value "))
	}
	if policy.Function("main") != "MAIN" {
		t.Fatalf("function normalization = %q", policy.Function("main"))
	}
	if got := policy.VariableReference("ARG@main"); got != "ARG@MAIN" {
		t.Fatalf("qualified local = %q", got)
	}
}

func TestPolicyPreservesUnknownNames(t *testing.T) {
	policy := NewPolicy(model.RuntimeSettings{Loaded: true, IgnoreCase: model.TriUnknown})
	if policy.Variable("AbC") != "AbC" || policy.FunctionKnown() {
		t.Fatalf("unknown policy changed name or known state: %#v", policy)
	}
}

func TestLabelPrefixIndexMatchesPairwisePolicy(t *testing.T) {
	settings := []model.RuntimeSettings{
		{Engine: "emuera-em"},
		{Engine: "emuera-1824"},
		{Engine: "common"},
		{Engine: "common", Loaded: true, IgnoreCase: model.TriUnknown},
	}
	names := []string{"target", "TARGET_SUFFIX", "İSTANBUL", "λ", "K", ""}
	prefixes := []string{"target", "TARGET", "tar", "i", "İ", "λ", "k", "missing", ""}
	for _, setting := range settings {
		policy := NewPolicy(setting)
		for length := 0; length <= len(names); length++ {
			labels := names[:length]
			index := policy.NewLabelPrefixIndex(labels)
			for _, prefix := range prefixes {
				want := false
				for _, name := range labels {
					want = want || name == "" || policy.LabelMayHavePrefix(name, prefix)
				}
				if got := index.MayHavePrefix(prefix); got != want {
					t.Fatalf("%s labels=%q prefix=%q: got %v, want %v", setting.Engine, labels, prefix, got, want)
				}
			}
		}
	}
}
