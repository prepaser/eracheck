package summary

import (
	"crypto/sha256"
	"encoding/hex"
	"strconv"
	"testing"

	"github.com/prepaser/eracheck/internal/proofkernel/expr"
	source "github.com/prepaser/eracheck/internal/proofkernel/source"
	"github.com/prepaser/eracheck/internal/proofkernel/summary/application"
	"github.com/prepaser/eracheck/internal/proofkernel/summary/engine"
	"github.com/prepaser/eracheck/internal/proofkernel/summary/graph"
	"github.com/prepaser/eracheck/internal/proofkernel/value"
)

func TestNormalCompletionExactInputAuthorizesExpressionPrefix(t *testing.T) {
	f := engine.SummaryFunction{Name: "BOUNDED", Header: "@BOUNDED(ARG)", DefinitionIdentity: "/fixture/bounded.erb:1", ReturnDirective: "#FUNCTION", RequestCapability: true, ClaimMayReturn: true, ClaimEffects: engine.SummaryEffectEngine, Declarations: []string{"#DIM I"}, Parameters: []string{"ARG"}, ParameterTargets: []string{"ARG"}, RefParameters: []bool{false}}
	sources := []string{"#DIM I", "FOR I, 0, ARG, 2", "NEXT", "RETURNF 1"}
	for i, s := range sources {
		d := sha256.Sum256([]byte(s))
		line := i + 2
		f.SourceLines = append(f.SourceLines, source.FunctionLine{Index: i, Identity: "/fixture/bounded.erb:" + strconv.Itoa(line), EndLine: line, Source: s, SHA256: hex.EncodeToString(d[:]), Active: true})
		if i > 0 {
			f.CFG.Nodes = append(f.CFG.Nodes, graph.Node{Source: s})
		}
	}
	f.SourceLineCount = len(f.SourceLines)
	f.DefinitionEndLine = len(sources) + 1
	result := VerifySummaryClaims([]engine.SummaryFunction{f}, nil)["BOUNDED"]
	if result.Capability == nil {
		t.Fatal("bounded function received no capability")
	}
	bundle := engine.SummaryCallCapability{Capability: result.Capability, Revision: engine.SummaryFunctionRevision(f)}
	facts := application.SummaryApplicationMap{"BOUNDED": bundle}
	certificate := expr.ExprCertificate{Nodes: []expr.ExprNode{{}, {Kind: expr.ExprInteger, Provenance: expr.LiteralProvenance, Value: value.Constant(3)}, {Kind: expr.ExprCall, Provenance: expr.SummaryProvenance, Symbol: "BOUNDED", Count: 1}}, Args: []uint32{1}, Root: 2}
	if !application.BindApplications(&certificate, facts, nil) {
		t.Fatal("exact call input did not receive application evidence")
	}
	if !expr.CertificatePrefixCompletes(certificate, certificate.Root) {
		t.Fatal("source-authenticated exact call input did not authorize the expression prefix")
	}
	certificate.Nodes[1].Value = value.Interval(0, 3)
	if expr.CertificatePrefixCompletes(certificate, certificate.Root) {
		t.Fatal("non-exact call input authorized the expression prefix")
	}
}
