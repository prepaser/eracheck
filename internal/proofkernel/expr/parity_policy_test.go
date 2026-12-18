package expr

import (
	"testing"

	"github.com/prepaser/eracheck/internal/proofkernel/contracts"
	"github.com/prepaser/eracheck/internal/proofkernel/policy"
)

func TestSTRFORMTripleModeIsBoundOutsideFactReader(t *testing.T) {
	certificate := ExprCertificate{
		Nodes: []ExprNode{
			{},
			{Kind: ExprString, Provenance: LiteralProvenance, Symbol: "***", Value: String("***")},
			{Kind: ExprCall, Provenance: BuiltinProvenance, Symbol: "STRFORM", First: 0, Count: 1},
		},
		Args: []uint32{1}, Root: 2, Source: `STRFORM("***")`,
		Facts:     factMap{"$RUNTIME:SYSTEM_IGNORE_TRIPLE_SYMBOL": {Value: Constant(0), Auth: "injected"}},
		Contracts: contracts.VerifierContracts, Profile: EngineEmueraEM, UseVerifierContracts: true,
		TripleSymbolMode: policy.TripleSymbolExpand,
	}
	if value, ok := Verify(certificate); ok || value.Tracked() {
		t.Fatalf("expanded STRFORM became a fabricated constant = %#v, %v", value, ok)
	}
	certificate.Facts = factMap{"$RUNTIME:SYSTEM_IGNORE_TRIPLE_SYMBOL": {Value: Constant(1), Auth: "injected"}}
	if value, ok := Verify(certificate); ok || value.Tracked() {
		t.Fatalf("fact-reader mutation changed expanded STRFORM = %#v, %v", value, ok)
	}

	certificate.TripleSymbolMode = policy.TripleSymbolLiteral
	value, ok := Verify(certificate)
	if !ok || value != String("***") {
		t.Fatalf("fact-reader mutation changed bound STRFORM = %#v, %v", value, ok)
	}
	certificate.Facts = factMap{"$RUNTIME:SYSTEM_IGNORE_TRIPLE_SYMBOL": {Value: Constant(0), Auth: "injected"}}
	if value, ok = Verify(certificate); !ok || value != String("***") {
		t.Fatalf("fact-reader mutation changed literal STRFORM = %#v, %v", value, ok)
	}
}

func TestRuntimeCharacterVariableRankRespectsVariablePolicy(t *testing.T) {
	exact := NamePolicy{Variables: NameMatchExact, Configured: true}
	if rank, ok := RuntimeCharacterVariableRankWithPolicy("cflag", exact); ok || rank != 0 {
		t.Fatalf("exact lower-case builtin collision = %d, %t", rank, ok)
	}
	if rank, ok := RuntimeCharacterVariableRankWithPolicy("CFLAG", exact); !ok || rank == 0 {
		t.Fatalf("exact builtin = %d, %t", rank, ok)
	}
	if rank, ok := RuntimeCharacterVariableRankWithPolicy("cflag", NamePolicy{}); !ok || rank == 0 {
		t.Fatalf("folded builtin = %d, %t", rank, ok)
	}
	unknown := NamePolicy{Variables: policy.NameMatchUnknown, Configured: true}
	if rank, ok := RuntimeCharacterVariableRankWithPolicy("cflag", unknown); !ok || rank == 0 {
		t.Fatalf("unknown-policy builtin fallback = %d, %t", rank, ok)
	}
}
