package claims

import (
	"strings"
	"testing"

	graph "github.com/prepaser/eracheck/internal/proofkernel/summary/graph"

	"github.com/prepaser/eracheck/internal/proofkernel/expr"
	proofsource "github.com/prepaser/eracheck/internal/proofkernel/source"
	"github.com/prepaser/eracheck/internal/proofkernel/summary/engine"
)

type columnEvaluationSource struct {
	statement uint32
	source    string
	digest    string
	function  string
}

func (s columnEvaluationSource) LookupEvaluationSource(statement uint32) (string, bool) {
	return s.source, statement == s.statement
}

func (s columnEvaluationSource) LookupEvaluationContext(statement uint32) (string, string, bool) {
	return s.digest, s.function, statement == s.statement
}

func columnProofFixture(t *testing.T, middle string) (CFGCertificate, expr.ExprCertificate, int, uint32) {
	t.Helper()
	texts := []string{"@MAIN", `RESULT = DT_RELEASE("db")`, `RESULT = DT_CREATE("db")`, middle, `RESULT = DT_COLUMN_ADD("db", "label", 1)`, "RETURN"}
	lines := make([]proofsource.Line, len(texts))
	for index, source := range texts {
		lines[index] = proofsource.Line{ID: uint64(index + 1), Line: uint32(index + 1), EndLine: uint32(index + 1), Text: source, Active: true}
	}
	catalog := newForExecutionTestCatalog(t, map[string][]proofsource.Line{"MAIN.ERB": lines})
	authority := engine.NewCFGAuthority(graph.NewContext(catalog), nil, EngineEmueraEM)
	function, known := engine.CurrentSourceFunction(authority, "MAIN")
	if !known {
		t.Fatal("missing source function")
	}
	at, statement := 3, uint32(5)
	certificate := expr.ExprCertificate{
		Source: `DT_COLUMN_ADD("db", "label", 1)`, Root: 4, Args: []uint32{1, 2, 3},
		FunctionOwner: function.Name,
		Profile:       EngineEmueraEM, NamePolicy: function.NamePolicy, SyntaxPolicy: function.SyntaxPolicy,
		Nodes: []ExprNode{{},
			{Kind: ExprString, Provenance: LiteralProvenance, Symbol: "db", Value: String("db")},
			{Kind: ExprString, Provenance: LiteralProvenance, Symbol: "label", Value: String("label")},
			{Kind: ExprInteger, Provenance: LiteralProvenance, Value: Constant(1)},
			{Kind: ExprCall, Provenance: BuiltinProvenance, Symbol: "DT_COLUMN_ADD", Count: 3},
		},
		EvaluationSources: columnEvaluationSource{statement: statement, source: texts[4], digest: authority.SourceDigest(), function: function.CFG.FunctionIdentity},
	}
	return function.CFG, certificate, at, statement
}

func TestDataTableColumnProofBindsSourceHistoryAndExpression(t *testing.T) {
	cfg, certificate, at, statement := columnProofFixture(t, "RESULT = ABS(1)")
	if !BindDataTableColumnPresenceProof(cfg, at, &certificate, certificate.Root, certificate.Source, statement) {
		t.Fatal("fresh column proof was not issued")
	}
	if present, known := expr.DataTableColumnPresence(certificate, certificate.Root); !known || present {
		t.Fatalf("fresh column presence = %v, %v", present, known)
	}
	t.Run("changed history", func(t *testing.T) {
		currentCFG, current, currentAt, currentStatement := columnProofFixture(t, `RESULT = DT_COLUMN_ADD("db", "label", 1)`)
		current.DataTableColumns = certificate.DataTableColumns
		if _, known := expr.DataTableColumnPresence(current, current.Root); known {
			t.Fatal("old proof survived changed predecessors with the same statement text and ID")
		}
		if BindDataTableColumnPresenceProof(currentCFG, currentAt, &current, current.Root, current.Source, currentStatement) {
			t.Fatal("existing column received fresh-column evidence")
		}
	})
	t.Run("wrong occurrence", func(t *testing.T) {
		currentCFG, current, _, laterStatement := columnProofFixture(t, `RESULT = DT_COLUMN_ADD("db", "label", 1)`)
		if BindDataTableColumnPresenceProof(currentCFG, 2, &current, current.Root, current.Source, laterStatement) {
			t.Fatal("later identical statement borrowed an earlier fresh occurrence")
		}
	})
	t.Run("forged predecessors", func(t *testing.T) {
		forged := cfg
		forged.Nodes = append([]Node(nil), cfg.Nodes...)
		forged.Nodes[2].Source = "RESULT = ABS(2)"
		copy := certificate
		if BindDataTableColumnPresenceProof(forged, at, &copy, copy.Root, copy.Source, statement) {
			t.Fatal("CFG not belonging to the source authority received evidence")
		}
	})
	t.Run("changed expression", func(t *testing.T) {
		copy := certificate
		copy.Nodes = append([]ExprNode(nil), certificate.Nodes...)
		copy.Source = strings.ReplaceAll(copy.Source, "label", "other")
		copy.Nodes[2].Symbol, copy.Nodes[2].Value = "other", String("other")
		if BindDataTableColumnPresenceProof(cfg, at, &copy, copy.Root, copy.Source, statement) {
			t.Fatal("expression not present at the source statement received evidence")
		}
	})
	t.Run("missing source context", func(t *testing.T) {
		copy := certificate
		copy.EvaluationSources = nil
		if _, known := expr.DataTableColumnPresence(copy, copy.Root); known {
			t.Fatal("column evidence was accepted without current source context")
		}
	})
}

func TestDataTableOptionsCachedSourceBinding(t *testing.T) {
	texts := []string{"@MAIN", `DT_RELEASE "db"`, `DT_CREATE "db"`, `DT_COLUMN_OPTIONS "db","id",DEFAULT,1`, "RETURN"}
	lines := make([]proofsource.Line, len(texts))
	for i, text := range texts {
		lines[i] = proofsource.Line{ID: uint64(i + 1), Line: uint32(i + 1), EndLine: uint32(i + 1), Text: text, Active: true}
	}
	reader := forExecutionTestCatalogReader{paths: []string{"MAIN.ERB"}, files: map[string][]proofsource.Line{"MAIN.ERB": lines}}
	catalog := proofsource.CompileDeclarationSnapshot(reader)
	authority := engine.NewCFGAuthority(graph.NewContext(catalog), nil, EngineEmueraEM)
	function, ok := engine.CurrentSourceFunction(authority, "MAIN")
	if !ok {
		t.Fatal("missing source function")
	}
	verifier := NewDataTableColumnOutputVerifier(function.CFG, "MAIN")
	if !verifier.matchesSource(function.CFG, 2, "MAIN", 4) {
		t.Fatal("current source was rejected")
	}
	if verifier.matchesSource(function.CFG, 2, "MAIN", 3) || verifier.matchesSource(function.CFG, 2, "OTHER", 4) {
		t.Fatal("wrong statement or owner was accepted")
	}
	changed := function.CFG
	changed.Nodes = append([]Node(nil), function.CFG.Nodes...)
	changed.Nodes[0].Source = `DT_RELEASE "other"`
	if verifier.matchesSource(changed, 2, "MAIN", 4) {
		t.Fatal("changed predecessors were accepted")
	}
}
