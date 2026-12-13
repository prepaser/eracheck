package lineage

import (
	"testing"

	"github.com/prepaser/eracheck/internal/proofkernel/source"
	"github.com/prepaser/eracheck/internal/proofkernel/summary/engine"
	"github.com/prepaser/eracheck/internal/proofkernel/summary/graph"
)

type opaqueFunctionReader struct {
	declarationCatalogReader
	opaque bool
}

func (r opaqueFunctionReader) FunctionNamesOpaque() bool { return r.opaque }

func TestOpaqueFunctionNamesRejectForeignShadow(t *testing.T) {
	texts := []string{"@MAIN", "#DIM USER_R", `RESULTS '= "OLD"`, `USER_R=ENUMFUNCBEGINSWITH("HIDDEN")`, `IF RESULTS=="OLD"`, "ENDIF", "RETURN"}
	lines := make([]source.Line, len(texts))
	for i, text := range texts {
		lines[i] = source.Line{ID: uint64(i + 1), Line: uint32(i + 1), EndLine: uint32(i + 1), Text: text, Active: true}
	}
	reader := opaqueFunctionReader{declarationCatalogReader: declarationCatalogReader{paths: []string{"MAIN.ERB", "A.ERB"}, files: [][]source.Line{lines, nil}}}
	cleanCatalog := source.CompileDeclarationSnapshot(reader)
	cleanContext := graph.NewContext(cleanCatalog)
	defer cleanContext.Release()
	shadow, ok := cleanCatalog.IssueFunctionShadowAuthority()
	if !ok {
		t.Fatal("complete source did not issue a shadow authority")
	}
	reader.opaque = true
	opaqueCatalog := source.CompileDeclarationSnapshot(reader)
	opaqueContext := graph.NewContext(opaqueCatalog)
	defer opaqueContext.Release()
	if _, ok := opaqueCatalog.IssueFunctionShadowAuthority(); ok {
		t.Fatal("opaque source issued a shadow authority")
	}
	if opaqueCatalog.Digest() == cleanCatalog.Digest() || opaqueCatalog.SourceRevision() == cleanCatalog.SourceRevision() {
		t.Fatal("opaque source shared the complete source context")
	}
	authority := engine.NewCFGAuthority(opaqueContext, nil, EngineEmueraEM)
	if !authority.Valid() {
		t.Fatal("opaque source authority was unavailable")
	}
	if _, known := authority.Resolve(NameFunctions, "HIDDEN_ONE"); known {
		t.Fatal("opaque name was resolved as absent")
	}
	if got := AuthenticatedBuiltinOutput(authority, "MAIN", 4, texts[3], "ENUMFUNCBEGINSWITH"); got != BuiltinOutputUnknown {
		t.Fatalf("opaque output effect = %v", got)
	}
	function, ok := engine.CurrentSourceFunction(authority, "MAIN")
	if !ok {
		t.Fatal("visible source function was unavailable")
	}
	cfg := function.CFG
	cfg.Nodes = []Node{{Source: texts[2]}, {Source: texts[3]}, {Source: texts[4]}, {Source: texts[5]}, {Source: texts[6]}}
	preserve := RuntimeStatementPreservationWitness{
		Source: texts[3], Fact: "RESULTS", Declarations: []MutationDeclaration{{Name: "USER_R", Source: "#DIM USER_R"}},
		FunctionOwner: "MAIN", SourceNode: 1, NamePolicy: cfg.NamePolicy, SyntaxPolicy: cfg.SyntaxPolicy,
		RequireFunctionShadowAuthority: true, FunctionShadowAuthority: &shadow,
	}
	if VerifyRuntimeStatementPreservationWithCFG(preserve, cfg).Certified {
		t.Fatal("accepted preservation under opaque function names")
	}
	witness := RuntimeFactLineageWitness{CFG: cfg, Node: 2, Fact: "RESULTS", Value: String("OLD"), Transitions: []RuntimeFactTransition{
		{Node: 0, Witness: RuntimeFactWitness{Kind: RuntimeFactDirectAssignment, Source: texts[2], Fact: "RESULTS", Target: "RESULTS", Value: String("OLD"), NamePolicy: cfg.NamePolicy, SyntaxPolicy: cfg.SyntaxPolicy}},
		{Node: 1, PreserveStatement: &preserve},
	}}
	if DiagnoseRuntimeFactLineage(witness).Verified {
		t.Fatal("accepted a shadow authority from a different source context")
	}
}
