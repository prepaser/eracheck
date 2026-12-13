package model

import "testing"

func TestNamePolicyUsesEngineSpecificFunctionCase(t *testing.T) {
	settings := RuntimeSettings{
		Engine: "emuera-em", Loaded: true, IgnoreCase: TriEnabled,
		CompatiFunctionNoignoreCase: TriEnabled,
	}
	policy := NamePolicyForRuntime(settings)
	if got, ok := policy.Normalize(NameFunctions, "abs"); !ok || got != "ABS" {
		t.Fatalf("modern EM function policy = %q, %v", got, ok)
	}
	settings.Engine = "emuera-1824"
	policy = NamePolicyForRuntime(settings)
	if got, ok := policy.Normalize(NameFunctions, "abs"); !ok || got != "abs" {
		t.Fatalf("legacy function policy = %q, %v", got, ok)
	}
	settings.Engine = "common"
	policy = NamePolicyForRuntime(settings)
	if policy.Functions != NameMatchUnknown {
		t.Fatalf("common function policy = %v, want unknown", policy.Functions)
	}
	settings.IgnoreCase = TriDisabled
	policy = NamePolicyForRuntime(settings)
	if got, ok := policy.Normalize(NameFunctions, "abs"); !ok || got != "abs" {
		t.Fatalf("common exact function policy = %q, %v", got, ok)
	}
}

func TestNamePolicySeparatesFunctionDefinitionsFromReferences(t *testing.T) {
	policy := NamePolicyForRuntime(RuntimeSettings{
		Engine: "emuera-1824", Loaded: true, IgnoreCase: TriEnabled,
		CompatiFunctionNoignoreCase: TriEnabled,
	})
	if got, ok := policy.NormalizeDefinition(NameFunctions, "foo"); !ok || got != "FOO" {
		t.Fatalf("legacy function definition = %q, %v", got, ok)
	}
	if got, ok := policy.Normalize(NameFunctions, "foo"); !ok || got != "foo" {
		t.Fatalf("legacy function reference = %q, %v", got, ok)
	}
	if _, ok := policy.NormalizeDefinition(NameFunctions, "sign"); ok {
		t.Fatal("legacy culture-dependent definition was certified")
	}
	if got, ok := policy.NormalizeDefinition(NameFunctions, "SIGN"); !ok || got != "SIGN" {
		t.Fatalf("uppercase legacy definition = %q, %v", got, ok)
	}
}

func TestModernNamePolicyUsesOrdinalIgnoreCase(t *testing.T) {
	policy := NamePolicyForRuntime(RuntimeSettings{
		Engine: "emuera-em", Loaded: true, IgnoreCase: TriEnabled,
	})
	if !policy.OrdinalIgnoreCase {
		t.Fatal("modern runtime did not select ordinal casing")
	}
	for _, test := range []struct {
		left, right string
		equal       bool
	}{
		{"XS", "Xſ", false},
		{"XI", "Xı", false},
		{"Σ", "σ", true},
		{"Σ", "ς", true},
	} {
		if got := policy.Equal(NameVariables, test.left, test.right); got != test.equal {
			t.Fatalf("modern equality %q/%q = %v, want %v", test.left, test.right, got, test.equal)
		}
	}
	legacy := NamePolicyForRuntime(RuntimeSettings{
		Engine: "emuera-1824", Loaded: true, IgnoreCase: TriEnabled,
	})
	if legacy.OrdinalIgnoreCase {
		t.Fatal("legacy runtime selected modern casing")
	}
	if !legacy.Equal(NameVariables, "XS", "Xſ") {
		t.Fatal("legacy fold semantics changed")
	}
	common := NamePolicyForRuntime(RuntimeSettings{
		Engine: "common", Loaded: true, IgnoreCase: TriEnabled,
	})
	if !common.CommonFold {
		t.Fatal("common runtime did not select conservative fold")
	}
	if !common.Equal(NameVariables, "ASSET", "asset") {
		t.Fatal("common fold lost stable ASCII equivalence")
	}
	if common.Equal(NameVariables, "ASCII", "ascii") {
		t.Fatal("common fold certified culture-dependent ASCII equivalence")
	}
	if common.Equal(NameVariables, "XS", "Xſ") {
		t.Fatal("common fold certified divergent long-s equivalence")
	}
}
