package engine

import (
	"crypto/sha256"
	"encoding/hex"
	pksyntax "github.com/prepaser/eracheck/internal/proofkernel/syntax"
	"testing"

	policy2 "github.com/prepaser/eracheck/internal/proofkernel/policy"
	value2 "github.com/prepaser/eracheck/internal/proofkernel/value"
)

func referenceNamePolicyRevision(policy policy2.NamePolicy) string {
	if !policy.Configured && policy.Variables == policy2.NameMatchUnknown && policy.Functions == policy2.NameMatchUnknown && policy.Labels == policy2.NameMatchUnknown {
		policy = defaultNamePolicy()
	}
	digest := sha256.Sum256([]byte{byte(policy.Variables), byte(policy.Functions), byte(policy.Labels)})
	return hex.EncodeToString(digest[:])
}
func referenceSyntaxPolicyRevision(policy policy2.SyntaxPolicy) string {
	if !policy.Configured {
		policy.AllowFullWidthSpace = true
	}
	value := byte(0)
	if policy.AllowFullWidthSpace {
		value = 1
	}
	digest := sha256.Sum256([]byte{value})
	return hex.EncodeToString(digest[:])
}

func TestPolicyRevisionKnownAndFallbackParity(t *testing.T) {
	for _, configured := range []bool{false, true} {
		for variables := policy2.NameMatchUnknown; variables <= policy2.NameMatchExact; variables++ {
			for functions := policy2.NameMatchUnknown; functions <= policy2.NameMatchExact; functions++ {
				for labels := policy2.NameMatchUnknown; labels <= policy2.NameMatchExact; labels++ {
					policy := policy2.NamePolicy{Variables: variables, Functions: functions, Labels: labels, Configured: configured}
					if policy.Revision() != referenceNamePolicyRevision(policy) {
						t.Fatalf("name revision %+v", policy)
					}
				}
			}
		}
	}
	for _, invalid := range []policy2.NameMatch{3, 17, 255} {
		for _, policy := range []policy2.NamePolicy{{Variables: invalid, Functions: policy2.NameMatchFold, Labels: policy2.NameMatchExact, Configured: true}, {Variables: policy2.NameMatchFold, Functions: invalid, Labels: policy2.NameMatchExact}, {Variables: policy2.NameMatchFold, Functions: policy2.NameMatchExact, Labels: invalid, Configured: true}} {
			if policy.Revision() != referenceNamePolicyRevision(policy) {
				t.Fatalf("invalid name revision %+v", policy)
			}
		}
	}
	for _, policy := range []policy2.SyntaxPolicy{{}, {Configured: true}, {AllowFullWidthSpace: true}, {AllowFullWidthSpace: true, Configured: true}} {
		if policy.Revision() != referenceSyntaxPolicyRevision(policy) {
			t.Fatalf("syntax revision %+v", policy)
		}
	}
}

func TestPolicyRevisionTracksUnicodeFoldMode(t *testing.T) {
	base := policy2.NamePolicy{Variables: policy2.NameMatchFold, Functions: policy2.NameMatchFold, Labels: policy2.NameMatchFold, Configured: true}
	common := base
	common.CommonFold = true
	modern := base
	modern.OrdinalIgnoreCase = true
	if base.Revision() == common.Revision() || base.Revision() == modern.Revision() || common.Revision() == modern.Revision() {
		t.Fatal("Unicode fold modes shared a policy revision")
	}
}
func TestNamePolicyRevisionCanonicalizesUnconfiguredFold(t *testing.T) {
	if (policy2.NamePolicy{}).Revision() != defaultNamePolicy().Revision() {
		t.Fatal("zero and default fold policies must share a certificate revision")
	}
}
func TestNamePolicyPreservesNonRuntimeWhitespaceInIdentifiers(t *testing.T) {
	for _, policy := range []policy2.NamePolicy{{Variables: policy2.NameMatchFold, Functions: policy2.NameMatchFold, Labels: policy2.NameMatchFold}, {Variables: policy2.NameMatchExact, Functions: policy2.NameMatchExact, Labels: policy2.NameMatchExact, Configured: true}} {
		plain, _ := policy.Normalize(policy2.NameVariables, "X")
		spaced, _ := policy.Normalize(policy2.NameVariables, "\u00a0X")
		if plain == spaced || policy.Equal(policy2.NameVariables, "X", "\u00a0X") {
			t.Fatalf("identifier whitespace normalized for %+v", policy)
		}
	}
}
func TestNamePolicySeparatesFunctionDefinitionsFromReferences(t *testing.T) {
	policy := policy2.NamePolicy{Variables: policy2.NameMatchFold, Functions: policy2.NameMatchExact, Labels: policy2.NameMatchFold, CultureSensitive: true, Configured: true}
	if got, ok := policy.NormalizeDefinition(policy2.NameFunctions, "foo"); !ok || got != "FOO" {
		t.Fatalf("definition = %q/%v", got, ok)
	}
	if got, ok := policy.Normalize(policy2.NameFunctions, "foo"); !ok || got != "foo" {
		t.Fatalf("reference = %q/%v", got, ok)
	}
	if _, ok := policy.NormalizeDefinition(policy2.NameFunctions, "sign"); ok {
		t.Fatal("culture-dependent definition certified")
	}
}
func TestLiteralNamePolicyDoesNotTrimLookupArguments(t *testing.T) {
	policy := policy2.NamePolicy{Variables: policy2.NameMatchFold, Functions: policy2.NameMatchFold, Labels: policy2.NameMatchFold, OrdinalIgnoreCase: true, Configured: true}
	if got, _ := policy.NormalizeLiteral(policy2.NameVariables, " VALUE "); got != " VALUE " {
		t.Fatalf("literal lookup = %q", got)
	}
	if got, _ := policy.NormalizeLiteral(policy2.NameVariables, "ς"); got != "Σ" {
		t.Fatalf("literal ordinal fold = %q", got)
	}
}
func TestInvariantUpperMatchesEmCaseInsensitiveFunctionLookup(t *testing.T) {
	for _, test := range []struct{ source, want string }{{"Xſ", "XS"}, {"ı", "ı"}, {"ς", "Σ"}} {
		if got := InvariantUpper(test.source); got != test.want {
			t.Errorf("InvariantUpper(%q) = %q", test.source, got)
		}
	}
}

func TestSummaryEvaluationKeepsExactFunctionNamesSeparateFromBuiltins(t *testing.T) {
	policy := policy2.NamePolicy{Variables: policy2.NameMatchExact, Functions: policy2.NameMatchExact, Labels: policy2.NameMatchExact, Configured: true}
	arena := &summaryExprArena{policy: policy}
	expression, ok := parseSummaryExpressionWithPolicies(arena, "abs(1)", policy, policy2.SyntaxPolicy{})
	if !ok {
		t.Fatal("exact expression did not parse")
	}
	states := map[string]summaryState{"abs": {namePolicy: policy, profile: value2.EngineCommon, returnKnown: true, returnValue: Constant(17)}}
	result := evalSummaryResultIn(expression, nil, nil, nil, states, nil, value2.EngineCommon)
	if result.State != pksyntax.ConstantKnown || result.Value != Constant(17) {
		t.Fatalf("exact user function = %#v", result)
	}
	arena = &summaryExprArena{policy: policy}
	expression, ok = parseSummaryExpressionWithPolicies(arena, "ABS(1)", policy, policy2.SyntaxPolicy{})
	if !ok {
		t.Fatal("exact builtin did not parse")
	}
	result = evalSummaryResultIn(expression, nil, nil, nil, states, nil, value2.EngineCommon)
	if result.State == pksyntax.ConstantKnown && result.Value == Constant(17) {
		t.Fatal("exact builtin confused with user function")
	}
}
func TestSummaryEvaluationKeepsExactVariableNamesSeparate(t *testing.T) {
	policy := policy2.NamePolicy{Variables: policy2.NameMatchExact, Functions: policy2.NameMatchExact, Labels: policy2.NameMatchExact, Configured: true}
	arena := &summaryExprArena{policy: policy}
	expression, _ := parseSummaryExpressionWithPolicies(arena, "value", policy, policy2.SyntaxPolicy{})
	result := evalSummaryResultIn(expression, nil, nil, nil, nil, map[string]value2.Value{"value": Constant(3)}, value2.EngineCommon)
	if result.State != pksyntax.ConstantKnown || result.Value != Constant(3) {
		t.Fatalf("exact variable = %#v", result)
	}
	arena = &summaryExprArena{policy: policy}
	expression, _ = parseSummaryExpressionWithPolicies(arena, "VALUE", policy, policy2.SyntaxPolicy{})
	result = evalSummaryResultIn(expression, nil, nil, nil, nil, map[string]value2.Value{"value": Constant(3)}, value2.EngineCommon)
	if result.State == pksyntax.ConstantKnown {
		t.Fatal("exact variable folded spelling")
	}
}

func TestSummaryLocalFactsPreserveExactSpelling(t *testing.T) {
	policy := policy2.NamePolicy{Variables: policy2.NameMatchExact, Functions: policy2.NameMatchExact, Labels: policy2.NameMatchExact, Configured: true}
	function := localSummaryFunction("LOCAL_CASE", "@LOCAL_CASE", "#DIM DYNAMIC value", "value = 7", "RETURNF value")
	function.NamePolicy = policy
	locals := summarySourceLocalVariables(function)
	if !locals["value"] || locals["VALUE"] {
		t.Fatalf("exact local facts folded spelling: %#v", locals)
	}
}
