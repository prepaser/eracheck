package claims

import (
	"testing"

	application "github.com/prepaser/eracheck/internal/proofkernel/summary/application"
	"github.com/prepaser/eracheck/internal/proofkernel/summary/engine"
)

const summaryFormTargetAuth = "target-v1"

func authorizedCanonicalFormProof(t *testing.T, source, target string, facts []FormFact, policies ...NamePolicy) *FormTargetProof {
	t.Helper()
	return issueConstantFormProof(t, "CALLFORM", source, target, facts, policies...)
}

func authenticateFormTestNode(node Node) Node {
	cfg := CFGCertificate{NamePolicy: defaultNamePolicy(), Profile: EngineCommon, Nodes: []Node{node}}
	nodes := engine.AuthenticatedNodes(cfg)
	if len(nodes) == 0 {
		return Node{}
	}
	return nodes[0]
}

func TestCompactFormTargetProofReevaluatesSource(t *testing.T) {
	facts := []FormFact{
		{Name: "SUFFIX", Value: String("END"), Auth: "suffix-v1", Present: true},
		{Name: "INDEX", Value: Constant(12), Auth: "index-v1", Present: true},
	}
	proof := authorizedCanonicalFormProof(t, `TARGET_{INDEX}_%SUFFIX%`, "TARGET_12_END", facts)
	if proof == nil {
		t.Fatal("source-authorized FORM proof was not issued")
	}
	if !application.VerifyFormTargetProof(`TARGET_{INDEX}_%SUFFIX%`, "TARGET_12_END", proof) {
		t.Fatal("mixed FORM target was not verified")
	}
	if application.VerifyFormTargetProof(`TARGET_{INDEX}_%SUFFIX%`, "OTHER", proof) {
		t.Fatal("mismatched target was verified")
	}

	proof.Facts[0].Value = Constant(13)
	if application.VerifyFormTargetProof(`TARGET_{INDEX}_%SUFFIX%`, "TARGET_13_END", proof) {
		t.Fatal("mutated compact proof was verified")
	}
}

func TestCompactFormTargetPreservesDynamicRuntimeName(t *testing.T) {
	proof := issueConstantFormProof(t, "CALLFORM", `%"STOP,1"%`, "STOP,1", nil)
	if !application.VerifyFormTargetProof(`%"STOP,1"%`, "STOP,1", proof) {
		t.Fatal("dynamic runtime name was truncated during proof verification")
	}
	if application.VerifyFormTargetProof(`%"STOP,1"%`, "STOP", proof) {
		t.Fatal("dynamic runtime name was accepted after syntax truncation")
	}
	for _, source := range []string{`%" STOP "%`, `%"\"STOP\""%`} {
		if application.VerifyCanonicalFormTargetFacts(source, "STOP", nil) {
			t.Fatalf("raw computed target was normalized as source syntax: %q", source)
		}
	}
}

func TestFormTargetProofKeepsExactNamesSeparate(t *testing.T) {
	policy := NamePolicy{Variables: NameMatchExact, Functions: NameMatchExact, Labels: NameMatchExact, Configured: true}
	facts := []FormFact{{Name: "i", Value: String("foo"), Auth: "exact", Present: true}}
	proof := authorizedCanonicalFormProof(t, "{i}", "foo", facts, policy)
	if proof == nil {
		t.Fatal("exact source-authorized FORM proof was not issued")
	}
	if !application.VerifyFormTargetProof("{i}", "foo", proof) {
		t.Fatal("exact FORM target was rejected")
	}
	if application.VerifyFormTargetProof("{I}", "foo", proof) || application.VerifyFormTargetProof("{i}", "FOO", proof) {
		t.Fatal("exact FORM spelling was folded")
	}
}

func TestCompactFormTargetProofRejectsMissingAndMutatedFacts(t *testing.T) {
	missing := []FormFact{{Name: "TARGET", Auth: "missing", Present: false}}
	if _, ok := application.VerifyFormTargetFacts(`%TARGET%`, "STOP", missing); ok {
		t.Fatal("missing target fact was verified")
	}
	present := authorizedCanonicalFormProof(t, `%TARGET%`, "STOP", []FormFact{{
		Name: "TARGET", Value: String("STOP"), Auth: summaryFormTargetAuth, Present: true,
	}})
	if !application.VerifyFormTargetProof(`%TARGET%`, "STOP", present) {
		t.Fatal("source-authorized fact proof was rejected")
	}
	present.Facts[0].Auth = "target-v2"
	if application.VerifyFormTargetProof(`%TARGET%`, "STOP", present) {
		t.Fatal("mutated fact authentication was verified")
	}
	for _, mutate := range []func(*FormTargetProof){
		func(proof *FormTargetProof) { proof.Facts[0].Name = "OTHER" },
		func(proof *FormTargetProof) { proof.Facts[0].Value = String("OTHER") },
		func(proof *FormTargetProof) { proof.Facts[0].Present = false },
	} {
		proof := authorizedCanonicalFormProof(t, `%TARGET%`, "STOP", []FormFact{{
			Name: "TARGET", Value: String("STOP"), Auth: summaryFormTargetAuth, Present: true,
		}})
		mutate(proof)
		if application.VerifyFormTargetProof(`%TARGET%`, "STOP", proof) {
			t.Fatal("mutated fact proof was verified")
		}
	}
	valid := authorizedCanonicalFormProof(t, `%TARGET%`, "STOP", []FormFact{{
		Name: "TARGET", Value: String("STOP"), Auth: summaryFormTargetAuth, Present: true,
	}})
	if application.VerifyFormTargetProof(`%OTHER%`, "STOP", valid) || application.VerifyFormTargetProof(`"STOP"`, "STOP", valid) ||
		application.VerifyFormTargetProof(`%TARGET%`, "OTHER", valid) {
		t.Fatal("mutated source or target was verified")
	}
}

func TestCompactFormTargetVerifierReusesArena(t *testing.T) {
	facts := []FormFact{{Name: "INDEX", Value: Constant(2), Auth: "index-v1", Present: true}}
	_, valid := application.FormTargetFactsFingerprint(facts)
	if !valid {
		t.Fatal("valid facts were rejected")
	}
	var verifier application.FormTargetVerifier
	if !verifier.VerifyCanonical(`TARGET_{INDEX}`, "TARGET_2", facts) {
		t.Fatal("verifier rejected first target")
	}
	facts[0].Value = Constant(3)
	if !verifier.VerifyCanonical(`NEXT_{INDEX}`, "NEXT_3", facts) || verifier.VerifyCanonical(`NEXT_{INDEX}`, "NEXT_2", facts) {
		t.Fatal("reused verifier retained an earlier target or fact")
	}
	verifier.Reset()
	facts[0].Value = Constant(4)
	if !verifier.VerifyCanonical(`RESET_{INDEX}`, "RESET_4", facts) || verifier.VerifyCanonical(`RESET_{INDEX}`, "RESET_3", facts) {
		t.Fatal("reset verifier rejected target")
	}
}

func TestCompactFormTargetAuthenticatesEveryCallVariant(t *testing.T) {
	for _, command := range []string{
		"CALLFORM", "CALLFORMF", "JUMPFORM", "TRYCALLFORM", "TRYCALLFORMF",
		"TRYCCALLFORM", "TRYCCALLFORMF", "TRYJUMPFORM", "TRYCJUMPFORM",
	} {
		t.Run(command, func(t *testing.T) {
			proof := issueConstantFormProof(t, command, "{TARGET}", "STOP", []FormFact{{
				Name: "TARGET", Value: String("STOP"), Auth: summaryFormTargetAuth, Present: true,
			}})
			if proof == nil {
				t.Fatal("source-authorized FORM proof was not issued")
			}
			node := authenticateFormTestNode(Node{
				Source: command + " {TARGET}", Target: "STOP", DynamicTarget: true, FormTarget: proof.Binding(),
			})
			if node.Command != command || node.Target != "STOP" {
				t.Fatalf("authenticated node = %#v", node)
			}
		})
	}
}

func TestCompactFormTargetDoesNotMakeOptionalCallsNonReturning(t *testing.T) {
	for _, command := range []string{"TRYCALLFORM", "TRYCCALLFORM"} {
		node := authenticateFormTestNode(Node{Source: command + " {TARGET}", Target: "STOP", DynamicTarget: true})
		proof := issueConstantFormProof(t, command, "{TARGET}", "STOP", []FormFact{{
			Name: "TARGET", Value: String("STOP"), Auth: summaryFormTargetAuth, Present: true,
		}})
		node.FormTarget = proof.Binding()
		if proof == nil {
			t.Fatal("source-authorized FORM proof was not issued")
		}
		compiled := engine.Compile(CFGCertificate{Profile: EngineCommon, Nodes: []Node{node}, NonReturningTargets: map[string]bool{"STOP": true}})
		if compiled.IsNonReturning(0) {
			t.Fatalf("%s was treated as non-returning", command)
		}
	}
	proof := issueConstantFormProof(t, "CALLFORM", "{TARGET}", "STOP", []FormFact{{
		Name: "TARGET", Value: String("STOP"), Auth: summaryFormTargetAuth, Present: true,
	}})
	mandatory := authenticateFormTestNode(Node{
		Source: "CALLFORM {TARGET}", Target: "STOP", DynamicTarget: true, FormTarget: proof.Binding(),
	})
	compiled := engine.Compile(CFGCertificate{Profile: EngineCommon, Nodes: []Node{mandatory}, NonReturningTargets: map[string]bool{"STOP": true}})
	if !compiled.IsNonReturning(0) {
		t.Fatal("mandatory CALLFORM was not treated as non-returning")
	}
}

func TestCompactFormTargetExpressionFamilies(t *testing.T) {
	tests := []struct {
		name, source, target string
		facts                []FormFact
	}{
		{name: "literal-binary", source: "TARGET_{1 + 2}", target: "TARGET_3"},
		{name: "string", source: `%"STOP"%`, target: "STOP"},
		{name: "unary", source: "TARGET_{!ZERO}", target: "TARGET_1", facts: []FormFact{
			{Name: "ZERO", Value: Constant(0), Auth: "zero", Present: true},
		}},
		{name: "short-circuit", source: "TARGET_{0 && MISSING}", target: "TARGET_0"},
		{name: "conditional", source: "TARGET_{FLAG ? 1 # 2}", target: "TARGET_2", facts: []FormFact{
			{Name: "FLAG", Value: Constant(0), Auth: "flag", Present: true},
		}},
		{name: "array", source: "TARGET_{TABLE:1}", target: "TARGET_4", facts: []FormFact{
			{Name: "$ARRAY:TABLE:1", Value: Constant(4), Auth: "array", Present: true},
		}},
		{name: "builtin", source: "TARGET_{ABS(-2)}", target: "TARGET_2"},
		{name: "summary", source: "TARGET_{VALUE()}", target: "TARGET_3", facts: []FormFact{
			{Name: "$FUNC:VALUE", Value: Constant(3), Auth: "summary", Present: true},
		}},
		{name: "context", source: "TARGET_{GETDOINGFUNCTION()}", target: "TARGET_MAIN", facts: []FormFact{
			{Name: "$CONTEXT:FUNCTION", Value: String("MAIN"), Auth: "context", Present: true},
		}},
		{name: "function-variable", source: "TARGET_{__FUNCTION__}", target: "TARGET_MAIN", facts: []FormFact{
			{Name: "$CONTEXT:FUNCTION_VARIABLE", Value: String("MAIN"), Auth: "context-variable", Present: true},
		}},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			facts := append([]FormFact(nil), test.facts...)
			fingerprint, ok := application.VerifyFormTargetFacts(test.source, test.target, facts)
			if !ok || fingerprint == ([32]byte{}) {
				t.Fatalf("compact verification = %x, %v", fingerprint, ok)
			}
			if !application.VerifyCanonicalFormTargetFacts(test.source, test.target, facts) {
				t.Fatal("canonical compact verification failed")
			}
		})
	}
}

func TestCompactFormTargetRejectsUnsupportedExpressionsAndFacts(t *testing.T) {
	invalid := [][]FormFact{
		{{Name: "", Value: Constant(1), Auth: "empty", Present: true}},
		{{Name: "VALUE", Value: Unknown(), Auth: "unknown", Present: true}},
		{{Name: "VALUE", Value: Constant(1), Present: true}},
		{{Name: "VALUE", Value: Constant(1), Auth: "absent", Present: false}},
		{{Name: "VALUE", Value: Constant(1), Auth: "first", Present: true},
			{Name: "VALUE", Value: Constant(1), Auth: "second", Present: true}},
	}
	for _, facts := range invalid {
		if _, ok := application.VerifyFormTargetFacts("TARGET_{VALUE}", "TARGET_1", facts); ok {
			t.Fatalf("invalid facts were accepted: %#v", facts)
		}
	}
	for _, source := range []string{
		"TARGET_{1 +}", "TARGET_{MISSING}", "TARGET_{TABLE:1}", "TARGET_{UNKNOWN(1)}",
	} {
		if application.VerifyCanonicalFormTargetFacts(source, "TARGET_1", nil) {
			t.Fatalf("unsupported source was accepted: %q", source)
		}
	}
	disabled := []FormFact{{Name: "$DISABLED:ABS", Value: Constant(1), Auth: "disabled", Present: true}}
	if application.VerifyCanonicalFormTargetFacts("TARGET_{ABS(-1)}", "TARGET_1", disabled) {
		t.Fatal("disabled builtin was accepted")
	}
	var verifier *application.FormTargetVerifier
	if verifier.VerifyCanonical("TARGET_1", "TARGET_1", nil) {
		t.Fatal("nil verifier accepted a target")
	}
}
