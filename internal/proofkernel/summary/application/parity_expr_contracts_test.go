package application

import (
	pkexpr "github.com/prepaser/eracheck/internal/proofkernel/expr"
	engine "github.com/prepaser/eracheck/internal/proofkernel/summary/engine"
	graph "github.com/prepaser/eracheck/internal/proofkernel/summary/graph"
	value "github.com/prepaser/eracheck/internal/proofkernel/value"
	"strconv"
	"testing"
)

func TestBranchRefArithmeticConcreteOracle(t *testing.T) {
	for _, op := range []string{"+", "-", "*"} {
		for literal := -3; literal <= 3; literal++ {
			for input := -3; input <= 3; input++ {
				certificate, witness := branchRefCertificate(t, "OUT:0"+op+"("+strconv.Itoa(literal)+")")
				fact := pkexpr.Fact{Value: engine.Constant(input), Auth: "source assignment"}
				witness.Facts["$ARRAY:TABLE:0"] = fact
				certificate.Facts = factMap{"$ARRAY:TABLE:0": fact}
				bindSummaryApplication(t, &certificate, 3, witness)
				want := input + literal
				switch op {
				case "-":
					want = input - literal
				case "*":
					want = input * literal
				}
				if got, ok := pkexpr.Verify(certificate); !ok || got != engine.Constant(want) {
					t.Fatalf("%d %s %d = %v/%v, want %d", input, op, literal, got, ok, want)
				}
			}
		}
	}
}

func TestBranchRefZeroProductStillAuthenticatesRead(t *testing.T) {
	for _, mutation := range []string{"missing", "auth", "declaration"} {
		certificate, witness := branchRefCertificate(t, "OUT:0*0")
		if got, ok := pkexpr.Verify(certificate); !ok || got != engine.Constant(0) {
			t.Fatal("valid zero product rejected")
		}
		switch mutation {
		case "missing":
			delete(witness.Facts, "$ARRAY:TABLE:0")
			certificate.Facts = factMap{}
		case "auth":
			fact := witness.Facts["$ARRAY:TABLE:0"]
			fact.Auth = "forged"
			witness.Facts["$ARRAY:TABLE:0"] = fact
		case "declaration":
			declaration := witness.Declarations[0]
			declaration.Digest = "forged"
			witness.Declarations[0] = declaration
		}
		if issueBranchRefApplication(certificate, witness) {
			t.Fatalf("%s bypassed read authentication", mutation)
		}
	}
	certificate, witness := branchRefUnboundCertificate(t, "OUT:9*0")
	fact := pkexpr.Fact{Value: engine.Constant(7), Auth: "outside"}
	witness.Facts = map[string]pkexpr.Fact{"$ARRAY:TABLE:9": fact}
	certificate.Facts = factMap{"$ARRAY:TABLE:9": fact}
	if issueBranchRefApplication(certificate, witness) {
		t.Fatal("out-of-bounds zero product received application evidence")
	}
	if _, ok := pkexpr.Verify(certificate); ok {
		t.Fatal("out-of-bounds zero product accepted")
	}
}

func TestExpressionCallEvaluationArgumentsConservativePrefix(t *testing.T) {
	base := pkexpr.ExprCertificate{
		Nodes: []pkexpr.ExprNode{
			{},
			{Kind: pkexpr.ExprInteger, Provenance: pkexpr.LiteralProvenance, Value: engine.Constant(-1)},
			{Kind: pkexpr.ExprInteger, Provenance: pkexpr.LiteralProvenance, Value: engine.Constant(1)},
		},
		Args: []uint32{1, 2}, UseVerifierContracts: true, Profile: value.EngineCommon,
	}
	node := pkexpr.ExprNode{Kind: pkexpr.ExprCall, Provenance: pkexpr.BuiltinProvenance, Symbol: "GCLEAR", First: 0, Count: 2}
	if got := pkexpr.ExpressionCallEvaluationArguments(base, node, base.Args); len(got) != 1 {
		t.Fatalf("known eager-prefix arguments = %v, want one argument", got)
	}

	unknown := base
	unknown.Nodes = append([]pkexpr.ExprNode(nil), base.Nodes...)
	unknown.Nodes[1] = pkexpr.ExprNode{Kind: pkexpr.ExprFact, Provenance: pkexpr.MutableFactProvenance, Symbol: "X", Value: engine.Constant(0), Auth: "x", Present: true}
	if got := pkexpr.ExpressionCallEvaluationArguments(unknown, node, unknown.Args); len(got) != 2 {
		t.Fatalf("unknown eager-prefix arguments = %v, want all arguments", got)
	}

	shadow := base
	shadow.Summaries = summaryApplicationFacts{"GCLEAR": applicationCapability(t, engine.SummaryFunction{
		Name: "GCLEAR", Header: "@GCLEAR", CFG: graph.CFGCertificate{Nodes: []graph.Node{{Source: "RETURNF 1"}}},
		ClaimReturn: engine.Constant(1), ClaimMayReturn: true, ClaimPure: true,
	})}
	if got := pkexpr.ExpressionCallEvaluationArguments(shadow, node, shadow.Args); len(got) != 2 {
		t.Fatalf("shadowed builtin eager-prefix arguments = %v, want all arguments", got)
	}
}
