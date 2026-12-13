package proof

import (
	flowcfg "github.com/prepaser/eracheck/internal/flow/internal/cfg"

	flowir "github.com/prepaser/eracheck/internal/flow/internal/ir"
	flowreport "github.com/prepaser/eracheck/internal/flow/internal/report"
	flowvalue "github.com/prepaser/eracheck/internal/flow/internal/value"
	"github.com/prepaser/eracheck/internal/model"
	pklineage "github.com/prepaser/eracheck/internal/proofkernel/lineage"
)

func loadConstructionZeroProof(at int, node flowcfg.Node, verifier *runtimeFactLineageVerifier) *constructionZeroProof {
	if verifier == nil || verifier.proof == nil || verifier.proof.CfgAuthority == nil ||
		verifier.proof.Runtime.ReduceArgumentOnLoad != model.ArgumentReduction("YES") || !flowir.PrintValueCommand(node.Command()) {
		return nil
	}
	ir := flowcfg.CfgNodeIR(node)
	operands := flowcfg.CfgNodeEvaluatedOperands(node, false)
	if len(operands) != 1 {
		return nil
	}
	operand := operands[0]
	call, ok := operand.Node()
	if !ok || call.Kind != model.ExprCall || call.Count != 3 || flowir.Key(operand.Arena.SymbolValue(call.Symbol())) != "GETNUM" {
		return nil
	}
	mode := operand.Arena.NodeAt(operand.Arena.ArgumentAt(int(call.Left) + 2))
	if mode.Kind != model.ExprBinary || operand.Arena.SymbolValue(mode.Symbol()) != "/" && operand.Arena.SymbolValue(mode.Symbol()) != "%" {
		return nil
	}
	proof := &constructionZeroProof{cfg: pklineage.CFGCertificate{
		Nodes: verifier.SourceNodes(), FunctionIdentity: flowir.StatementFunctionIdentity(ir),
		NamePolicy: verifier.proof.NamePolicy, SyntaxPolicy: verifier.proof.SyntaxPolicy,
		Profile: verifier.proof.Profile, Authority: verifier.proof.CfgAuthority,
	}, at: at, shadow: verifier.proof.FunctionShadowAuthority, load: verifier.proof}
	if !proof.verify(model.StatementID(ir.Index())) {
		return nil
	}
	return proof
}

func (c abstractCheckContext) reportLoadConstructionZero(at int, node flowcfg.Node) bool {
	proof, present := evidenceAt[constructionZeroProof](c.outcomes, at)
	if !present && c.outcomes != nil {
		return false
	}
	if !present {
		verifier := c.FactLineage()
		current := loadConstructionZeroProof(at, node, &verifier)
		if current == nil {
			return false
		}
		proof = *current
	}
	if !proof.verify(model.StatementID(flowcfg.CfgNodeIR(node).Index())) {
		return false
	}
	c.result.Metrics.RecordProofSemanticCandidate(flowreport.ProofZeroDivisor)
	return addSemanticProofClaim(c.result, node.Location(), proofClaim{
		kind: flowreport.ProofZeroDivisor, statement: model.StatementID(flowcfg.CfgNodeIR(node).Index()),
		severity: flowreport.Error, code: "ERA146", message: "division by a divisor proven to be zero during argument construction",
		proofKind: flowvalue.AbstractInterpretationProof, facts: []string{"divisor is zero during load-time argument construction"}, constructionZero: &proof,
	})
}

func (c abstractCheckContext) userCallConstructionZero(at int, node flowcfg.Node) *constructionZeroProof {
	if c.runtimeProof == nil || !flowir.PrintValueCommand(node.Command()) {
		return nil
	}
	candidate := false
	for _, operand := range flowcfg.CfgNodeEvaluatedOperands(node, false) {
		call, ok := operand.Node()
		if !ok || call.Kind != model.ExprCall || call.Count != 1 {
			continue
		}
		arg := operand.Arena.NodeAt(operand.Arena.ArgumentAt(int(call.Left)))
		if arg.Kind != model.ExprBinary || operand.Arena.SymbolValue(arg.Symbol()) != "/" && operand.Arena.SymbolValue(arg.Symbol()) != "%" {
			continue
		}
		left, right := operand.Arena.NodeAt(arg.Left), operand.Arena.NodeAt(arg.Right)
		if left.Kind == model.ExprInteger && right.Kind == model.ExprInteger && right.Integer() == 0 {
			candidate = true
			break
		}
	}
	if !candidate {
		return nil
	}
	ir := flowcfg.CfgNodeIR(node)
	verifier := c.FactLineage()
	proof := &constructionZeroProof{cfg: pklineage.CFGCertificate{
		Nodes: verifier.SourceNodes(), FunctionIdentity: flowir.StatementFunctionIdentity(ir),
		NamePolicy: c.runtimeProof.NamePolicy, SyntaxPolicy: c.runtimeProof.SyntaxPolicy,
		Profile: c.runtimeProof.Profile, Authority: c.runtimeProof.CfgAuthority,
	}, at: at, shadow: c.runtimeProof.FunctionShadowAuthority, load: c.runtimeProof, userCall: true}
	if !proof.verify(model.StatementID(ir.Index())) {
		return nil
	}
	return proof
}

func (c abstractCheckContext) reportUserCallConstructionZero(at int, node flowcfg.Node) bool {
	proof := c.userCallConstructionZero(at, node)
	if proof == nil {
		return false
	}
	c.result.Metrics.RecordProofSemanticCandidate(flowreport.ProofZeroDivisor)
	location := node.Location()
	deferTerminalReport(c.result, location, proofClaim{
		kind: flowreport.ProofZeroDivisor, statement: model.StatementID(flowcfg.CfgNodeIR(node).Index()),
		severity: flowreport.Error, code: "ERA146", message: "division by a divisor proven to be zero during argument construction",
		proofKind: flowvalue.AbstractInterpretationProof, facts: []string{"divisor is zero during argument construction"}, expressionSource: node.Operands(),
	}, []terminalReportOrigin{{location.File, location.Line, "ERA146"}})
	return true
}
