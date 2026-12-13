package proof

import (
	"crypto/sha256"
	"fmt"
	"testing"

	flowcall "github.com/prepaser/eracheck/internal/flow/internal/call"
	flowcertificate "github.com/prepaser/eracheck/internal/flow/internal/certificate"
	floweval "github.com/prepaser/eracheck/internal/flow/internal/eval"
	flowir "github.com/prepaser/eracheck/internal/flow/internal/ir"
	flowstate "github.com/prepaser/eracheck/internal/flow/internal/state"
	flowvalue "github.com/prepaser/eracheck/internal/flow/internal/value"
	pkexpr "github.com/prepaser/eracheck/internal/proofkernel/expr"
	proofsource "github.com/prepaser/eracheck/internal/proofkernel/source"
	pkvalue "github.com/prepaser/eracheck/internal/proofkernel/value"
)

func existCSVAdmissionCatalog() proofsource.CharacterCatalog {
	source := "NO,1\nCFLAG,0,0\n"
	return proofsource.CharacterCatalog{Complete: true, SPCharacters: proofsource.CharacterSPDisabled,
		Sources: []proofsource.CharacterCatalogSource{{Identity: "CSV/Chara1.csv", Source: source, SHA256: fmt.Sprintf("%x", sha256.Sum256([]byte(source)))}}}
}

func TestExistCSVProductionCapability(t *testing.T) {
	catalog := existCSVAdmissionCatalog()
	capability, ok := proofsource.IssueExistCSVCapability(catalog)
	if !ok {
		t.Fatal("valid catalog was not authenticated")
	}
	if value, ok := capability.Query(pkvalue.EngineCommon, 1, false); !ok || value != pkvalue.Constant(1) {
		t.Fatal("valid catalog query failed")
	}
	catalog.Complete = false
	partial, ok := proofsource.IssueExistCSVCapability(catalog)
	if !ok {
		t.Fatal("authenticated partial catalog was not retained")
	}
	if _, known := partial.Query(pkvalue.EngineCommon, 1, false); known {
		t.Fatal("incomplete catalog produced an exact result")
	}
}

func TestExistCSVAuthorityBackendParity(t *testing.T) {
	capability, ok := proofsource.IssueExistCSVCapability(existCSVAdmissionCatalog())
	if !ok {
		t.Fatal("missing test capability")
	}
	authority := flowcall.FunctionSummaryAuthorities(nil).WithExistCSV(capability, true)
	base := floweval.MapStateView{Values: flowvalue.Env{}, Authority: authority}
	interner := flowstate.NewFactInterner()
	facts := flowstate.FactStateFromEnv(interner, flowvalue.Env{}, flowstate.FactState{})
	fact := floweval.FactStateView{State: &facts, Interner: interner, Authority: authority}
	overlay := floweval.NewOverlayStateWithAuthority(flowvalue.Env{}, authority, base.NamePolicy)
	small := floweval.NewSmallStateWithAuthority(flowvalue.Env{}, authority, base.NamePolicy)
	readers := []flowstate.Reader{
		base, fact, overlay, small,
		fallbackStateReader{primary: integerFactReader{}, fallback: base},
		chainedStateReader{readers: []flowstate.Reader{integerFactReader{}, base}},
		&floweval.RecordingStateReader{Source: base},
		floweval.OverlayStateReader{Parent: base, Values: map[string]flowvalue.Value{"ARG": flowvalue.Constant(1)}},
	}
	for _, reader := range readers {
		for _, test := range []struct {
			source string
			want   int
		}{{"EXISTCSV(1)", 1}, {"EXISTCSV(9)", 0}} {
			operand := flowir.NewOperandIRIn(flowir.NewExprArena(), test.source)
			value := floweval.EvalAbstractReaderID(operand.Arena, operand.Expression, reader)
			if !value.IsConstant() || value.Min != test.want {
				t.Fatalf("%T %s = %+v", reader, test.source, value)
			}
			certificate := floweval.BuildSourceProofCertificate(flowir.ExprRef{Arena: operand.Arena, ID: operand.Expression}, reader, test.source)
			proved, valid := pkexpr.Verify(flowcertificate.KernelProofCertificate(certificate))
			if !valid || !proved.Constant() || proved.Min != test.want {
				t.Fatalf("%T did not independently replay %s: %+v", reader, test.source, proved)
			}
		}
	}
	operand := flowir.NewOperandIRIn(flowir.NewExprArena(), "EXISTCSV(1)")
	if value := floweval.EvalAbstractReaderID(operand.Arena, operand.Expression, floweval.MapStateView{}); value.IsConstant() {
		t.Fatal("contextless evaluation invented catalog evidence")
	}
}
