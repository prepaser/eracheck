package call

import (
	"crypto/sha256"
	"encoding/hex"
	"strconv"
	"testing"

	"github.com/prepaser/eracheck/internal/contracts"
	source2 "github.com/prepaser/eracheck/internal/proofkernel/source"

	graph "github.com/prepaser/eracheck/internal/proofkernel/summary/graph"

	pksummary "github.com/prepaser/eracheck/internal/proofkernel/summary/engine"

	pkvalue "github.com/prepaser/eracheck/internal/proofkernel/value"
)

func summaryAuthorityFixture(t *testing.T, name, source string, value int) Summary {
	t.Helper()
	function := pksummary.SummaryFunction{
		ReturnDirective: "#FUNCTION",
		Name:            name, Header: "@" + name, RequestCapability: true,
		CFG:          graph.CFGCertificate{Nodes: []graph.Node{{Source: "RETURNF " + source}}},
		ClaimEffects: uint64(contracts.EffectEngine), ClaimReturn: pkvalue.Constant(value), ClaimMayReturn: true, ClaimPure: true,
	}
	function.DefinitionIdentity = "main.erb:1"
	for index, text := range []string{"RETURNF " + source} {
		hash := sha256.Sum256([]byte(text))
		function.SourceLines = append(function.SourceLines, source2.FunctionLine{
			Index: index, Identity: "main.erb:" + strconv.Itoa(index+2), EndLine: index + 2,
			Source: text, SHA256: hex.EncodeToString(hash[:]), Active: true,
		})
	}
	function.SourceLineCount = len(function.SourceLines)
	function.DefinitionEndLine = function.SourceLineCount + 1
	verification := pksummary.VerifySummaryClaims([]pksummary.SummaryFunction{function}, nil)[name]
	if verification.Capability == nil || !verification.Capability.ValidForRevision(verification.Capability.SourceRevision()) {
		t.Fatal("invalid summary authority fixture")
	}
	return Summary{Capability: verification.Capability, SourceRevision: verification.Capability.SourceRevision()}
}

func TestSummaryAuthorityVisibilityMatchesReferencedFacts(t *testing.T) {
	table := FunctionSummaryAuthorities(map[string]Summary{
		"A": summaryAuthorityFixture(t, "A", "1", 1),
		"B": summaryAuthorityFixture(t, "B", "2", 2),
	})
	selected := table.SelectReferenced(map[string]bool{"A": true})
	if _, ok := selected.LookupSummary("A"); !ok {
		t.Fatal("referenced summary authority was not selected")
	}
	if _, ok := selected.LookupSummary("B"); ok {
		t.Fatal("unreferenced summary authority leaked into the state")
	}
	if _, ok := table.LookupSummary("B"); !ok {
		t.Fatal("selection removed an entry from the parent")
	}
	if _, ok := selected.WithExistCSV(source2.ExistCSVCapability{}, true).LookupSummary("B"); ok {
		t.Fatal("adding CSV capability restored a hidden summary")
	}
	if _, ok := selected.WithERD(source2.ERDNameCatalog{}, true).LookupSummary("B"); ok {
		t.Fatal("adding ERD capability restored a hidden summary")
	}
	nested := selected.SelectReferenced(map[string]bool{"A": false, "B": true})
	if _, ok := nested.LookupSummary("A"); ok {
		t.Fatal("unselected summary survived the nested selection")
	}
	if _, ok := nested.LookupSummary("B"); ok {
		t.Fatal("nested selection restored a hidden summary")
	}
}

func TestSummaryAuthorityMissingLookupRemainsAbsent(t *testing.T) {
	var table *Lookup
	if _, ok := table.LookupSummary("MISSING"); ok {
		t.Fatal("missing summary authority was synthesized")
	}
	if _, ok := table.LookupBranchReturn("MISSING"); ok {
		t.Fatal("missing branch authority was synthesized")
	}
}
