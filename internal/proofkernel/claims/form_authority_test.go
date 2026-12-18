package claims

import (
	"strconv"
	"testing"

	"github.com/prepaser/eracheck/internal/proofkernel/summary/engine"
)

const formTargetAuth = "fixture"

func issueConstantFormProof(t *testing.T, command, source, target string, facts []FormFact, policies ...NamePolicy) *FormTargetProof {
	t.Helper()
	policy := defaultNamePolicy()
	if len(policies) != 0 {
		policy = policies[0]
	}
	declarations := make([]MutationDeclaration, 0, len(facts))
	for _, fact := range facts {
		if fact.Name == "" || !fact.Present || !fact.Value.Tracked() {
			return nil
		}
		literal := strconv.Itoa(fact.Value.Min)
		if fact.Value.Kind == StringValue {
			literal = strconv.Quote(fact.Value.Text)
		}
		declarationCommand := "#DIM"
		if fact.Value.Kind == StringValue {
			declarationCommand = "#DIMS"
		}
		declarations = append(declarations, MutationDeclaration{
			Name: fact.Name, Source: declarationCommand + " CONST " + fact.Name + " = " + literal,
		})
	}
	cfg := CFGCertificate{
		NamePolicy: policy,
		Nodes:      []Node{{Source: command + " " + source}},
	}
	return issueConstantFormProofInCFG(t, cfg, 0, target, facts, declarations)
}

func issueConstantFormProofInCFG(t *testing.T, cfg CFGCertificate, node int, target string, facts []FormFact, declarations []MutationDeclaration) *FormTargetProof {
	t.Helper()
	return IssueFormTargetProof(FormTargetWitness{
		CFG:       cfg,
		Node:      node,
		Target:    target,
		Facts:     facts,
		Constants: declarations,
		Header:    "@MAIN",
	})
}

func authenticatedNodes(nodes []Node, policy NamePolicy) []Node {
	return engine.AuthenticatedNodes(CFGCertificate{Nodes: nodes, NamePolicy: policy})
}

func TestIssuedFormTargetProofRejectsChangedCFGSource(t *testing.T) {
	cfg := CFGCertificate{Nodes: []Node{{Source: "CALLFORM {TARGET}"}}}
	facts := []FormFact{{Name: "TARGET", Value: String("STOP"), Auth: formTargetAuth, Present: true}}
	proof := issueConstantFormProofInCFG(t, cfg, 0, "STOP", facts, []MutationDeclaration{{
		Name: "TARGET", Source: `#DIMS CONST TARGET = "STOP"`,
	}})
	if proof == nil {
		t.Fatal("source-authorized FORM proof was not issued")
	}
	cfg.Nodes[0].FormTarget = proof.Binding()
	cfg.Nodes[0].Target = "STOP"
	cfg.Nodes[0].DynamicTarget = true
	if node := authenticatedNodes(cfg.Nodes, cfg.NamePolicy)[0]; node.FormTarget == nil {
		t.Fatal("original CFG source rejected its issued FORM proof")
	}
	cfg.Nodes[0].Source = "CALLFORM {OTHER}"
	if node := authenticatedNodes(cfg.Nodes, cfg.NamePolicy)[0]; node.FormTarget != nil {
		t.Fatal("changed CFG source retained an issued FORM proof")
	}
}

func TestIssuedFormTargetProofAuthenticatesExactRuntimeFactLineage(t *testing.T) {
	policy := NamePolicy{Variables: NameMatchExact, Functions: NameMatchExact, Labels: NameMatchExact, Configured: true}
	cfg := CFGCertificate{
		NamePolicy: policy,
		Nodes: []Node{
			{Source: `NAME '= "SET"`},
			{Source: "CALLFORM %NAME%,foo"},
		},
	}
	lineageWitness := RuntimeFactLineageWitness{
		CFG: cfg, Node: 1, Fact: "NAME", Value: String("SET"),
		Transitions: []RuntimeFactTransition{
			{Node: 0, Witness: RuntimeFactWitness{
				Kind: RuntimeFactDirectAssignment, Source: `NAME '= "SET"`, Fact: "NAME", Target: "NAME", Value: String("SET"),
				Declarations: []MutationDeclaration{{Name: "NAME", Source: `#DIMS NAME`}}, NamePolicy: policy,
			}},
			{Node: 1, PreserveStatement: &RuntimeStatementPreservationWitness{
				Source: "CALLFORM %NAME%,foo", Fact: "NAME",
			}},
		},
	}
	witness := FormTargetWitness{
		CFG: cfg, Node: 1, Target: "SET", Facts: []FormFact{{Name: "NAME", Value: String("SET"), Auth: formTargetAuth, Present: true}},
		Lineages: []RuntimeFactLineageWitness{lineageWitness}, Profile: EngineCommon,
	}
	if IssueFormTargetProof(witness) == nil {
		t.Fatal("exact runtime fact lineage was not accepted")
	}

	folded := lineageWitness
	folded.Transitions = append([]RuntimeFactTransition(nil), lineageWitness.Transitions...)
	folded.Transitions[0].Witness.NamePolicy = defaultNamePolicy()
	witness.Lineages = []RuntimeFactLineageWitness{folded}
	if IssueFormTargetProof(witness) != nil {
		t.Fatal("folded witness was accepted for an exact CFG")
	}

	forged := lineageWitness
	forged.Fact = "name"
	witness.Lineages = []RuntimeFactLineageWitness{forged}
	if IssueFormTargetProof(witness) != nil {
		t.Fatal("case-variant fact was accepted for an exact CFG")
	}

	forged = lineageWitness
	forged.CFG.Nodes = append([]Node(nil), cfg.Nodes...)
	forged.CFG.Nodes[0].Source = `name '= "SET"`
	forged.Transitions = append([]RuntimeFactTransition(nil), lineageWitness.Transitions...)
	forged.Transitions[0].Witness.Source = forged.CFG.Nodes[0].Source
	witness.CFG = forged.CFG
	witness.Lineages = []RuntimeFactLineageWitness{forged}
	if IssueFormTargetProof(witness) != nil {
		t.Fatal("case-variant assignment authenticated a different exact fact")
	}
}

func TestConditionalFormTargetBindsSelectedArm(t *testing.T) {
	for _, tc := range []struct {
		source, target string
		valid          bool
	}{
		{`\@1?MISSING#KNOWN\@`, "MISSING", true},
		{`\@1?MISSING#KNOWN\@`, "KNOWN", false},
		{`\@0?MISSING#KNOWN\@`, "KNOWN", true},
		{`\@ARG?MISSING#KNOWN\@`, "MISSING", false},
	} {
		proof := issueConstantFormProof(t, "CALLFORM", tc.source, tc.target, nil)
		if (proof != nil) != tc.valid {
			t.Errorf("%s => %s: proof valid=%v", tc.source, tc.target, proof != nil)
		}
	}
}
