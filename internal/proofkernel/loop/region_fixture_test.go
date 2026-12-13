package loop

import (
	"github.com/prepaser/eracheck/internal/proofkernel/expr"
	pksource "github.com/prepaser/eracheck/internal/proofkernel/source"
	pkvalue "github.com/prepaser/eracheck/internal/proofkernel/value"
)

type factMap map[string]expr.Fact

func (m factMap) Lookup(name string) (expr.Fact, bool) { f, ok := m[name]; return f, ok }
func regionGateFromSource(s *Source, name string) ReturnRegionsGate {
	snapshot, ok := pksource.InspectFileFunctionSnapshot(s.identity, s.lines, name, s.NamePolicy)
	if !ok {
		return ReturnRegionsGate{}
	}
	return AuthenticateReturnRegions(snapshot)
}
func regionForFixture(body []string, last string) ReturnRegionForWitness {
	texts := []string{"@MAIN", "FOR LOCAL,1,61"}
	texts = append(texts, body...)
	texts = append(texts, "NEXT", "@ITEM_LABEL(ARG)", "#FUNCTIONS", "SELECTCASE ARG", "CASE 1 TO "+last, `RETURNF "item"`, "CASEELSE", `RETURNF ""`, "ENDSELECT")
	lines := make([]pksource.Line, len(texts))
	for i, text := range texts {
		lines[i] = pksource.Line{ID: uint64(i + 1), Text: text, Active: true}
	}
	source := CompileSource("MAIN.ERB", lines)
	scope, _ := source.Bind(source.Digest(), 2, 3)
	constant := func(n int) expr.ExprCertificate {
		return expr.ExprCertificate{Nodes: []expr.ExprNode{{}, {Kind: expr.ExprInteger, Value: pkvalue.Constant(n), Provenance: expr.LiteralProvenance}}, Root: 1}
	}
	declaration := "#DIM SAVEDATA ITEM_VALUES,60"
	return ReturnRegionForWitness{
		Scope: scope, Counter: "LOCAL", ArrayName: "ITEM_VALUES",
		Index: expr.ExprCertificate{Nodes: []expr.ExprNode{{}, {Kind: expr.ExprFact, Symbol: "LOCAL", Value: pkvalue.Interval(1, 60), Provenance: expr.MutableFactProvenance, Present: true, Auth: "for"}}, Root: 1, Facts: factMap{"LOCAL": {Value: pkvalue.Interval(1, 60), Auth: "for"}}},
		Range: RangeWitness{IndexSource: "LOCAL", Counter: "LOCAL", Start: constant(1), End: constant(61), Step: constant(1), Array: pksource.ArrayDeclarationWitness{Source: declaration, File: "ITEM.ERH", Line: 6, Name: "ITEM_VALUES", Size: 60, Dimension: 1, Digest: sourceDigest(declaration)}},
		Guard: ReturnRegionsGuard{Source: `ITEM_LABEL(LOCAL) != "" && ITEM_VALUES:(LOCAL)`, Gate: regionGateFromSource(source, "ITEM_LABEL"), Callee: regionGateFromSource(source, "ITEM_LABEL").identity},
	}
}
