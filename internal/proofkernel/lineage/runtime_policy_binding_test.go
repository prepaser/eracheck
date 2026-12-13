package lineage

import "testing"

func TestRuntimeSourceDigestBindsRuntimeContext(t *testing.T) {
	base := CFGCertificate{Nodes: []Node{{Source: "VALUE = 1"}}}
	digest := RuntimeSourceDigest(base)
	if digest == RuntimeSourceDigest(CFGCertificate{Nodes: append([]Node(nil), base.Nodes...), NamePolicy: NamePolicy{Variables: NameMatchExact, Functions: NameMatchFold, Labels: NameMatchFold, Configured: true}}) {
		t.Fatal("name policy was not bound to runtime source identity")
	}
	if digest == RuntimeSourceDigest(CFGCertificate{Nodes: append([]Node(nil), base.Nodes...), SyntaxPolicy: SyntaxPolicy{Configured: true}}) {
		t.Fatal("syntax policy was not bound to runtime source identity")
	}
	if digest == RuntimeSourceDigest(CFGCertificate{Nodes: append([]Node(nil), base.Nodes...), Profile: EngineEmueraEM}) {
		t.Fatal("engine profile was not bound to runtime source identity")
	}
	if digest == RuntimeSourceDigest(CFGCertificate{Nodes: append([]Node(nil), base.Nodes...), FunctionIdentity: "fixture:1:@OTHER"}) {
		t.Fatal("function identity was not bound to runtime source identity")
	}
	if digest != RuntimeSourceDigest(CFGCertificate{Nodes: append([]Node(nil), base.Nodes...)}) {
		t.Fatal("nodes-only source identity was not stable")
	}
}

func TestRuntimeFactLineageRejectsNestedPolicyContext(t *testing.T) {
	policy := NamePolicy{Variables: NameMatchExact, Functions: NameMatchExact, Labels: NameMatchExact, Configured: true}
	witness := RuntimeFactLineageWitness{
		CFG:  CFGCertificate{NamePolicy: policy, Nodes: []Node{{Source: "VALUE = 1"}, {Source: "IF VALUE == 1"}}},
		Node: 1, Fact: "VALUE", Value: Constant(1),
		Transitions: []RuntimeFactTransition{{Node: 0, Witness: RuntimeFactWitness{
			Kind: RuntimeFactDirectAssignment, Source: "VALUE = 1", Fact: "VALUE", Target: "VALUE", Value: Constant(1),
			Declarations: []MutationDeclaration{{Name: "VALUE", Source: "#DIM VALUE"}}, NamePolicy: policy,
		}}, {Node: 1, Preserve: true}},
	}
	if !VerifyRuntimeFactLineage(witness) {
		t.Fatal("same-policy lineage fixture was rejected")
	}
	witness.Transitions[0].Witness.NamePolicy = defaultNamePolicy()
	if VerifyRuntimeFactLineage(witness) {
		t.Fatal("nested folded witness crossed exact lineage policy")
	}
}

func TestRuntimeSelectorBindingUsesCFGSyntaxPolicy(t *testing.T) {
	witness := selectorBindingWitness(t, "TARGET = 0", "IF CFLAG:TARGET:0 != 2")
	witness.CFG.Nodes[1].Source = "IF\u3000CFLAG:TARGET:0 != 2"
	witness.CFG.SyntaxPolicy = SyntaxPolicy{AllowFullWidthSpace: false, Configured: true}
	witness.SelectorLineage.CFG = witness.CFG
	witness.SourceDigest = RuntimeSourceDigest(witness.CFG)
	if VerifyRuntimeSelectorBinding(witness) {
		t.Fatal("selector parser ignored the CFG syntax policy")
	}
}
