package eval

import (
	model "github.com/prepaser/eracheck/internal/model"

	flowcertificate "github.com/prepaser/eracheck/internal/flow/internal/certificate"
	flowir "github.com/prepaser/eracheck/internal/flow/internal/ir"
	flowstate "github.com/prepaser/eracheck/internal/flow/internal/state"
	flowvalue "github.com/prepaser/eracheck/internal/flow/internal/value"

	"strings"

	pkexpr "github.com/prepaser/eracheck/internal/proofkernel/expr"
)

type evaluationValueReader struct{ state flowstate.Reader }

func (r evaluationValueReader) ValueAt(ref flowir.ExprRef) flowvalue.Value {
	return EvalAbstractReaderID(ref.Arena, ref.ID, r.state)
}

func BuildProofCertificate(ref flowir.ExprRef, state flowstate.Reader) flowcertificate.Certificate {
	return buildProofCertificateWithSummaryDeclarations(ref, state, flowcertificate.SummaryDeclarationSource{})
}

func buildProofCertificateWithSummaryDeclarations(ref flowir.ExprRef, state flowstate.Reader, declarations flowcertificate.SummaryDeclarationSource) flowcertificate.Certificate {
	return BuildProofCertificateWithSummaryDeclarationsOwner(ref, state, declarations, "")
}

func BuildProofCertificateWithOwner(ref flowir.ExprRef, state flowstate.Reader, owner string) flowcertificate.Certificate {
	return BuildProofCertificateWithSummaryDeclarationsOwner(ref, state, flowcertificate.SummaryDeclarationSource{}, owner)
}

func BuildProofCertificateWithSummaryDeclarationsOwner(ref flowir.ExprRef, state flowstate.Reader, declarations flowcertificate.SummaryDeclarationSource, owner string) flowcertificate.Certificate {
	return flowcertificate.CaptureProofCertificate(ref, state, declarations, owner, evaluationValueReader{state: state})
}

func BuildSourceProofCertificate(ref flowir.ExprRef, state flowstate.Reader, source string) flowcertificate.Certificate {
	certificate := buildProofCertificateWithSummaryDeclarations(ref, state, flowcertificate.SummaryDeclarationSource{})
	certificate.Source = source
	return certificate
}

func BuildSourceProofCertificateWithSummaryDeclarationsOwner(ref flowir.ExprRef, state flowstate.Reader, source string, declarations flowcertificate.SummaryDeclarationSource, owner string) flowcertificate.Certificate {
	certificate := BuildProofCertificateWithSummaryDeclarationsOwner(ref, state, declarations, owner)
	certificate.Source = source
	return certificate
}

func dataTableColumnArgumentPresence(arena *flowir.Arena, call model.ExprID, state Context) (bool, bool) {
	if arena == nil || !arena.Contains(call) || state.RuntimeProof == nil || state.Statement == 0 ||
		state.RuntimeProof.CfgAuthority == nil {
		return false, false
	}
	owner := state.RuntimeProof.Evidence.Owner(state.Statement)
	certificate := BuildSourceProofCertificateWithSummaryDeclarationsOwner(
		flowir.ExprRef{Arena: arena, ID: call}, state.Reader, flowir.ExpressionSourceID(arena, call),
		flowcertificate.SummaryDeclarationSource{Authority: state.RuntimeProof, Statement: state.Statement, Owner: owner}, owner,
	)
	certificate.Values = nil
	out := flowcertificate.KernelProofCertificate(certificate)
	return pkexpr.DataTableColumnPresence(out, out.Root)
}

func dataTableColumnOperandPresence(operands []flowir.OperandIR, state Context) (bool, bool) {
	if state.RuntimeProof == nil || state.Statement == 0 || len(operands) < 2 {
		return false, false
	}
	owner := state.RuntimeProof.Evidence.Owner(state.Statement)
	certificate := flowcertificate.Certificate{
		Values: evaluationValueReader{state: state.Reader}, State: state.Reader, Owner: owner, NamePolicy: state.Policy(), SyntaxPolicy: state.RuntimeProof.SyntaxPolicy,
		SummaryDeclarations: flowcertificate.SummaryDeclarationSource{Authority: state.RuntimeProof, Statement: state.Statement, Owner: owner},
		Nodes:               []flowcertificate.ProofCertificateNode{{}},
	}
	parts := make([]string, len(operands))
	arguments := make([]uint32, len(operands))
	for index, operand := range operands {
		if !operand.Parsed {
			return false, false
		}
		parts[index] = flowir.ExpressionSourceID(operand.Arena, operand.Expression)
		arguments[index] = certificate.Capture(operand.Arena, operand.Expression, state.Reader, nil)
	}
	first := uint32(len(certificate.Args))
	certificate.Args = append(certificate.Args, arguments...)
	certificate.Root = uint32(len(certificate.Nodes))
	certificate.Nodes = append(certificate.Nodes, flowcertificate.ProofCertificateNode{Kind: flowcertificate.ProofCertificateCall, Provenance: flowcertificate.ProofProvenanceBuiltin,
		Symbol: "DT_COLUMN_ADD", First: first, Count: uint32(len(arguments))})
	certificate.Source = "DT_COLUMN_ADD(" + strings.Join(parts, ",") + ")"
	certificate.Values = nil
	out := flowcertificate.KernelProofCertificate(certificate)
	return pkexpr.DataTableColumnPresence(out, out.Root)
}
