package engine

import (
	policy2 "github.com/prepaser/eracheck/internal/proofkernel/policy"
	graph "github.com/prepaser/eracheck/internal/proofkernel/summary/graph"

	"strings"
	"testing"

	value "github.com/prepaser/eracheck/internal/proofkernel/value"

	source "github.com/prepaser/eracheck/internal/proofkernel/source"

	pkexpr "github.com/prepaser/eracheck/internal/proofkernel/expr"
)

func zeroDivisionSummaryBundle(t *testing.T) SummaryCallCapability {
	t.Helper()
	return applicationCapability(t, SummaryFunction{
		Name: "F", Header: "@F(ARG)", Parameters: []string{"ARG"}, RefParameters: []bool{false},
		CFG:             graph.CFGCertificate{Nodes: []graph.Node{{Source: "RETURNF ARG"}}},
		ClaimExpression: "ARG", ClaimDependencies: []uint64{1}, ClaimPure: true, ClaimMayReturn: true,
	})
}

func zeroDivisionSummaryCallCertificate(bundle SummaryCallCapability) pkexpr.ExprCertificate {
	return pkexpr.ExprCertificate{
		Nodes: []pkexpr.ExprNode{{},
			{Kind: pkexpr.ExprInteger, Provenance: pkexpr.LiteralProvenance, Value: Constant(1)},
			{Kind: pkexpr.ExprInteger, Provenance: pkexpr.LiteralProvenance, Value: Constant(0)},
			{Kind: pkexpr.ExprBinary, Symbol: "/", Left: 1, Right: 2},
			{Kind: pkexpr.ExprCall, Provenance: pkexpr.SummaryProvenance, Symbol: "F", First: 0, Count: 1},
		},
		Args: []uint32{3}, Root: 4, Summaries: summaryApplicationFacts{"F": bundle},
	}
}

func TestHasZeroDivisionAuthenticatesSummaryCallBeforeArguments(t *testing.T) {
	bundle := zeroDivisionSummaryBundle(t)
	base := zeroDivisionSummaryCallCertificate(bundle)
	if !pkexpr.HasZeroDivision(base) {
		t.Fatal("authenticated summary call did not expose zero-divisor argument")
	}

	for name, mutate := range map[string]func(*pkexpr.ExprCertificate){
		"missing capability": func(c *pkexpr.ExprCertificate) { c.Summaries = nil },
		"wrong name":         func(c *pkexpr.ExprCertificate) { c.Summaries = summaryApplicationFacts{"G": bundle} },
		"wrong profile":      func(c *pkexpr.ExprCertificate) { c.Profile = value.EngineEmueraEM },
		"wrong revision": func(c *pkexpr.ExprCertificate) {
			stale := bundle
			stale.Revision = source.Revision{Identity: "F", SHA256: strings.Repeat("0", 64)}
			c.Summaries = summaryApplicationFacts{"F": stale}
		},
		"forged signature": func(c *pkexpr.ExprCertificate) {
			forged := bundle
			capability := *bundle.Capability
			capability.seal[0] ^= 1
			forged.Capability = &capability
			c.Summaries = summaryApplicationFacts{"F": forged}
		},
		"missing actual": cNodeCount(0),
		"extra actual":   cNodeCount(2),
	} {
		t.Run(name, func(t *testing.T) {
			candidate := base
			candidate.Nodes = append([]pkexpr.ExprNode(nil), base.Nodes...)
			mutate(&candidate)
			if pkexpr.HasZeroDivision(candidate) {
				t.Fatal("unauthenticated summary call exposed argument fault")
			}
		})
	}
}

func cNodeCount(count uint32) func(*pkexpr.ExprCertificate) {
	return func(c *pkexpr.ExprCertificate) { c.Nodes[4].Count = count }
}

func TestHasZeroDivisionSummaryCallAllowsNormalArguments(t *testing.T) {
	bundle := zeroDivisionSummaryBundle(t)
	certificate := zeroDivisionSummaryCallCertificate(bundle)
	certificate.Nodes[2] = pkexpr.ExprNode{Kind: pkexpr.ExprInteger, Provenance: pkexpr.LiteralProvenance, Value: Constant(2)}
	if pkexpr.HasZeroDivision(certificate) {
		t.Fatal("normal authenticated summary argument was treated as a zero divisor")
	}
}

func TestHasZeroDivisionSummaryCallUsesAuthenticatedFunctionPolicy(t *testing.T) {
	policy := policy2.NamePolicy{Variables: policy2.NameMatchExact, Functions: policy2.NameMatchExact, Labels: policy2.NameMatchExact, Configured: true}
	bundle := applicationCapability(t, SummaryFunction{
		Name: "zero", Header: "@zero(ARG)", NamePolicy: policy,
		Parameters: []string{"ARG"}, RefParameters: []bool{false},
		CFG:            graph.CFGCertificate{NamePolicy: policy, Nodes: []graph.Node{{Source: "RETURNF 0"}}},
		ClaimReturn:    Constant(0),
		ClaimPure:      true,
		ClaimMayReturn: true,
	})
	certificate := pkexpr.ExprCertificate{
		Nodes: []pkexpr.ExprNode{{},
			{Kind: pkexpr.ExprInteger, Provenance: pkexpr.LiteralProvenance, Value: Constant(1)},
			{Kind: pkexpr.ExprInteger, Provenance: pkexpr.LiteralProvenance, Value: Constant(0)},
			{Kind: pkexpr.ExprBinary, Symbol: "/", Left: 1, Right: 2},
			{Kind: pkexpr.ExprCall, Provenance: pkexpr.SummaryProvenance, Symbol: "zero", Count: 1},
		},
		Args: []uint32{3}, Root: 4, NamePolicy: policy,
		Summaries: summaryApplicationFacts{"zero": bundle},
	}
	if !pkexpr.HasZeroDivision(certificate) {
		t.Fatal("exact-case summary call was not authenticated")
	}

	upper := certificate
	upper.Nodes = append([]pkexpr.ExprNode(nil), certificate.Nodes...)
	upper.Nodes[4].Symbol = "ZERO"
	upper.Summaries = summaryApplicationFacts{"ZERO": bundle}
	if pkexpr.HasZeroDivision(upper) {
		t.Fatal("exact-case spelling mismatch was accepted")
	}

	mismatched := certificate
	mismatched.NamePolicy = defaultNamePolicy()
	if pkexpr.HasZeroDivision(mismatched) {
		t.Fatal("summary from a different function name policy was accepted")
	}
}

func TestHasZeroDivisionRejectsArithmeticActualForRefFormal(t *testing.T) {
	bundle := applicationCapability(t, SummaryFunction{
		Name: "F", Header: "@F(INPUT)", Parameters: []string{"INPUT"}, RefParameters: []bool{true},
		Declarations:    []string{"#DIM REF INPUT, 3"},
		CFG:             graph.CFGCertificate{Nodes: []graph.Node{{Source: "RETURNF INPUT:0"}}},
		ClaimExpression: "INPUT:0", ClaimDependencies: []uint64{1}, ClaimPure: true, ClaimMayReturn: true,
	})
	certificate := zeroDivisionSummaryCallCertificate(bundle)
	if pkexpr.HasZeroDivision(certificate) {
		t.Fatal("arithmetic actual was accepted for a REF formal")
	}
}

func TestHasZeroDivisionSummaryArityRequiresDefaults(t *testing.T) {
	state := summaryState{
		summaryParameterMetadata: summaryParameterMetadata{
			parameters: []string{"ARG"}, parameterOptional: []bool{true}, parameterDefaults: []string{""},
		},
	}
	if validZeroDivisionSummaryArity(0, state) {
		t.Fatal("missing optional default was accepted")
	}
	state.parameterDefaults[0] = "0"
	if !validZeroDivisionSummaryArity(0, state) {
		t.Fatal("source-constant optional default was rejected")
	}
}

func TestHasZeroDivisionPreflightsEarlierActuals(t *testing.T) {
	bundle := applicationCapability(t, SummaryFunction{
		Name: "F", Header: "@F(A, B)", Parameters: []string{"A", "B"}, RefParameters: []bool{false, false},
		CFG:         graph.CFGCertificate{Nodes: []graph.Node{{Source: "RETURNF 0"}}},
		ClaimReturn: Constant(0), ClaimPure: true, ClaimMayReturn: true,
	})
	certificate := pkexpr.ExprCertificate{
		Nodes: []pkexpr.ExprNode{{},
			{Kind: pkexpr.ExprCall, Provenance: pkexpr.SummaryProvenance, Symbol: "UNKNOWN"},
			{Kind: pkexpr.ExprInteger, Provenance: pkexpr.LiteralProvenance, Value: Constant(1)},
			{Kind: pkexpr.ExprInteger, Provenance: pkexpr.LiteralProvenance, Value: Constant(0)},
			{Kind: pkexpr.ExprBinary, Symbol: "/", Left: 2, Right: 3},
			{Kind: pkexpr.ExprCall, Provenance: pkexpr.SummaryProvenance, Symbol: "F", First: 0, Count: 2},
		},
		Args: []uint32{1, 4}, Root: 5, Summaries: summaryApplicationFacts{"F": bundle},
	}
	if pkexpr.HasZeroDivision(certificate) {
		t.Fatal("later fault hid an invalid earlier actual")
	}
}

func TestHasZeroDivisionAllowsUnknownIntegerActualBeforeFault(t *testing.T) {
	bundle := applicationCapability(t, SummaryFunction{
		Name: "F", Header: "@F(A, B)", Parameters: []string{"A", "B"}, RefParameters: []bool{false, false},
		Declarations: []string{"#DIM A", "#DIM B"},
		CFG:          graph.CFGCertificate{Nodes: []graph.Node{{Source: "RETURNF 0"}}},
		ClaimReturn:  Constant(0), ClaimPure: true, ClaimMayReturn: true,
	})
	certificate := pkexpr.ExprCertificate{
		Nodes: []pkexpr.ExprNode{{},
			{Kind: pkexpr.ExprFact, Provenance: pkexpr.MutableFactProvenance, Symbol: "UNKNOWN", Value: Unknown(), Present: false},
			{Kind: pkexpr.ExprInteger, Provenance: pkexpr.LiteralProvenance, Value: Constant(1)},
			{Kind: pkexpr.ExprInteger, Provenance: pkexpr.LiteralProvenance, Value: Constant(0)},
			{Kind: pkexpr.ExprBinary, Symbol: "/", Left: 2, Right: 3},
			{Kind: pkexpr.ExprCall, Provenance: pkexpr.SummaryProvenance, Symbol: "F", First: 0, Count: 2},
		},
		Args: []uint32{1, 4}, Root: 5, Facts: factMap{}, Summaries: summaryApplicationFacts{"F": bundle},
	}
	if !pkexpr.HasZeroDivision(certificate) {
		t.Fatal("unknown integer actual prevented later definite fault")
	}
}

func TestHasZeroDivisionDivisionEvaluatesRightBeforeLeft(t *testing.T) {
	base := pkexpr.ExprCertificate{Nodes: []pkexpr.ExprNode{{},
		{Kind: pkexpr.ExprCall, Provenance: pkexpr.SummaryProvenance, Symbol: "UNKNOWN"},
		{Kind: pkexpr.ExprInteger, Provenance: pkexpr.LiteralProvenance, Value: Constant(0)},
		{Kind: pkexpr.ExprBinary, Symbol: "/", Left: 1, Right: 2},
	}, Root: 3}
	if pkexpr.HasZeroDivision(base) {
		t.Fatal("zero RHS bypassed numerator binding authentication")
	}
	base.Nodes[1] = pkexpr.ExprNode{Kind: pkexpr.ExprFact, Provenance: pkexpr.MutableFactProvenance, Symbol: "X", Value: Unknown(), Present: false}
	base.Facts = factMap{}
	if !pkexpr.HasZeroDivision(base) {
		t.Fatal("authenticated unknown numerator prevented a definite fault")
	}
	base.Nodes[2].Value = Constant(1)
	if pkexpr.HasZeroDivision(base) {
		t.Fatal("invalid LHS was not rejected after nonzero RHS")
	}
	base.Nodes[1] = pkexpr.ExprNode{Kind: pkexpr.ExprBinary, Symbol: "/", Left: 2, Right: 2}
	base.Nodes[2].Value = Constant(1)
	if pkexpr.HasZeroDivision(base) {
		t.Fatal("invalid RHS was not evaluated before LHS")
	}
}
