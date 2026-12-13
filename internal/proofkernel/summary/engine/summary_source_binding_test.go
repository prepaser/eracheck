package engine

import (
	"testing"

	policy "github.com/prepaser/eracheck/internal/proofkernel/policy"
	value "github.com/prepaser/eracheck/internal/proofkernel/value"
)

func TestSummaryRejectsIncompleteSourceCFG(t *testing.T) {
	for _, test := range []struct {
		name   string
		change func(*SummaryFunction)
	}{
		{"omitted-call", func(f *SummaryFunction) { f.CFG.Nodes = f.CFG.Nodes[1:] }},
		{"forged-source", func(f *SummaryFunction) { f.SourceLines[0].Source = "RETURN" }},
		{"omitted-source", func(f *SummaryFunction) { f.SourceLines = nil }},
		{"forged-node", func(f *SummaryFunction) { f.CFG.Nodes[0].Source = "RETURN" }},
	} {
		t.Run(test.name, func(t *testing.T) {
			f := localSummaryFunction("SAFE", "@SAFE", "CALL UNKNOWN", "RETURN")
			f.RequestCapability, f.ClaimMayReturn = true, true
			test.change(&f)
			caller := localSummaryFunction("CALLER", "@CALLER", "CALL SAFE", "RETURN")
			caller.Calls = map[int][]SummaryCall{0: {{Target: "SAFE"}}}
			caller.RequestCapability = true
			for name, result := range VerifySummaryClaims([]SummaryFunction{f, caller}, nil) {
				if result.Fields != 0 || result.Capability != nil || result.Preservation.Valid() || len(result.PostTokens) != 0 {
					t.Fatalf("incomplete source certified %s: %#v", name, result)
				}
			}
		})
	}
	f := localSummaryFunction("SAFE", "@SAFE", "RETURN")
	f.RequestCapability, f.ClaimMayReturn = true, true
	if result := VerifySummaryClaims([]SummaryFunction{f}, nil)[f.Name]; !result.Capability.ValidForSource(f) {
		t.Fatalf("complete source rejected: %#v", result)
	}
}

func TestSummaryRejectsCFGPolicyMismatch(t *testing.T) {
	for _, test := range []struct {
		name   string
		change func(*SummaryFunction)
	}{
		{"names", func(f *SummaryFunction) {
			f.NamePolicy = policy.NamePolicy{Configured: true, Functions: policy.NameMatchExact}
		}},
		{"syntax", func(f *SummaryFunction) {
			f.SyntaxPolicy = policy.SyntaxPolicy{Configured: true, CommandCaseSensitive: true}
		}},
		{"runtime", func(f *SummaryFunction) { f.Profile = value.EngineEmueraEM }},
	} {
		t.Run(test.name, func(t *testing.T) {
			f := localSummaryFunction("SAFE", "@SAFE", "RETURN")
			f.RequestCapability, f.ClaimMayReturn = true, true
			test.change(&f)
			if result := VerifySummaryClaims([]SummaryFunction{f}, nil)[f.Name]; result.Fields != 0 || result.Capability != nil {
				t.Fatalf("mismatched CFG policy certified: %#v", result)
			}
			f.CFG.NamePolicy, f.CFG.SyntaxPolicy, f.CFG.Profile = f.NamePolicy, f.SyntaxPolicy, f.Profile
			if result := VerifySummaryClaims([]SummaryFunction{f}, nil)[f.Name]; !result.Capability.Valid() {
				t.Fatalf("matching CFG policy rejected: %#v", result)
			}
		})
	}
}

func TestSummaryRejectsUnclaimedSourceRefDeclaration(t *testing.T) {
	f := localSummaryFunction("SET", "@SET(ARG)", "#DIM REF ARG", "ARG = 1", "RETURN")
	f.Parameters, f.RefParameters = []string{"ARG"}, []bool{false}
	f.RequestCapability, f.ClaimMayReturn = true, true
	if result := VerifySummaryClaims([]SummaryFunction{f}, nil)[f.Name]; result.Fields != 0 || result.Capability != nil {
		t.Fatalf("unclaimed source REF declaration certified: %#v", result)
	}
	f.RefParameters, f.Declarations = []bool{true}, []string{"#DIM REF ARG"}
	if result := VerifySummaryClaims([]SummaryFunction{f}, nil)[f.Name]; !result.Capability.Valid() {
		t.Fatalf("matching source REF declaration rejected: %#v", result)
	}
}
