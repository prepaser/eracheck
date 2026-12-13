package proof

import (
	"strings"

	flowcertificate "github.com/prepaser/eracheck/internal/flow/internal/certificate"
	flowcfg "github.com/prepaser/eracheck/internal/flow/internal/cfg"
	floweval "github.com/prepaser/eracheck/internal/flow/internal/eval"
	flowir "github.com/prepaser/eracheck/internal/flow/internal/ir"
	flowreport "github.com/prepaser/eracheck/internal/flow/internal/report"
	flowstate "github.com/prepaser/eracheck/internal/flow/internal/state"
	flowvalue "github.com/prepaser/eracheck/internal/flow/internal/value"
	"github.com/prepaser/eracheck/internal/model"
	pkexpr "github.com/prepaser/eracheck/internal/proofkernel/expr"
	pklineage "github.com/prepaser/eracheck/internal/proofkernel/lineage"
	proofsource "github.com/prepaser/eracheck/internal/proofkernel/source"
)

type constructionZeroProof struct {
	cfg      pklineage.CFGCertificate
	at       int
	shadow   *proofsource.FunctionShadowAuthority
	load     *flowcertificate.SourceAuthorities
	userCall bool
}

func (p *constructionZeroProof) verify(statement model.StatementID) bool {
	if p.userCall {
		return p.load != nil && p.load.CfgAuthority == p.cfg.Authority &&
			pklineage.CertifiesUserCallConstructionZero(p.cfg, p.at, uint64(statement), p.shadow)
	}
	if p.load != nil {
		return p.load.CfgAuthority == p.cfg.Authority && p.load.Runtime.ReduceArgumentOnLoad == model.ArgumentReduction("YES") &&
			pklineage.CertifiesLoadConstructionZero(p.cfg, p.at, uint64(statement), p.shadow)
	}
	return pklineage.CertifiesConstructionZero(p.cfg, p.at, uint64(statement), p.shadow)
}

func (c abstractCheckContext) sourceConstructionZeroDivision(node flowcfg.Node, operand flowir.OperandIR, state flowstate.Reader) bool {
	source := operand.Source()
	if c.runtimeProof == nil || !strings.ContainsAny(source, "/%") {
		return false
	}
	upper := strings.ToUpper(source)
	if !strings.Contains(upper, "REPLACE") && !strings.Contains(upper, "GETNUM") && !strings.Contains(upper, "ERDNAME") {
		return false
	}
	statement := model.StatementID(flowcfg.CfgNodeIR(node).Index())
	certificate := floweval.BuildSourceProofCertificateWithSummaryDeclarationsOwner(
		flowir.ExprRef{Arena: operand.Arena, ID: operand.Expression}, state, source,
		flowcertificate.SummaryDeclarationSource{Authority: c.runtimeProof, Owner: c.functionName, Statement: statement}, c.functionName,
	)
	return pkexpr.HasLiteralZeroDivision(flowcertificate.KernelProofCertificate(certificate))
}

func (c abstractCheckContext) reportConstructionZero(at int, node flowcfg.Node, state flowstate.Reader) bool {
	if c.runtimeProof == nil || c.loadTimeReduction || c.runtimeProof.Profile != pklineage.EngineEmueraEM ||
		c.runtimeProof.Runtime.ReduceArgumentOnLoad != model.ArgumentReduction("NO") ||
		!verifiedNodeReachable(c.verifyReachable, at) {
		return false
	}
	ir := flowcfg.CfgNodeIR(node)
	source := ir.Statement().Operands
	if !strings.ContainsAny(source, "/%") {
		return false
	}
	upper := strings.ToUpper(source)
	if !strings.Contains(upper, "REPLACE") && !strings.Contains(upper, "GETNUM") && !strings.Contains(upper, "ERDNAME") {
		return false
	}
	mode, ok := constructionModeOperand(ir)
	if !ok {
		return false
	}
	operator, ok := mode.Node()
	if !ok || operator.Kind != model.ExprBinary {
		return false
	}
	symbol := mode.Arena.SymbolValue(operator.Symbol())
	if symbol != "/" && symbol != "%" || !mode.Arena.Contains(operator.Right) {
		return false
	}
	cfg := pklineage.CFGCertificate{
		Nodes: c.FactLineage().SourceNodes(), FunctionIdentity: flowir.StatementFunctionIdentity(ir),
		NamePolicy: c.runtimeProof.NamePolicy, SyntaxPolicy: c.runtimeProof.SyntaxPolicy,
		Profile: c.runtimeProof.Profile, Authority: c.runtimeProof.CfgAuthority,
	}
	if !pklineage.CertifiesConstructionZero(cfg, at, uint64(ir.Index()), c.runtimeProof.FunctionShadowAuthority) {
		return false
	}
	expression := flowir.ExprRef{Arena: mode.Arena, ID: mode.Expression}
	if !c.FactLineage().VerifyExpression(at, expression) {
		return false
	}
	definite, _ := floweval.DivisionRiskStateID(mode.Arena, mode.Expression, floweval.Context{Reader: state, RuntimeProof: c.runtimeProof, Statement: model.StatementID(ir.Index())})
	if !definite {
		return false
	}
	c.result.Metrics.RecordProofSemanticCandidate(flowreport.ProofZeroDivisor)
	return addSemanticProofClaim(c.result, node.Location(), proofClaim{
		kind: flowreport.ProofZeroDivisor, operands: []flowir.OperandIR{mode}, state: state, summaryOwner: c.functionName,
		statement: model.StatementID(ir.Index()), severity: flowreport.Error, code: "ERA146",
		message: "division by a divisor proven to be zero", proofKind: flowvalue.AbstractInterpretationProof,
		facts: []string{"divisor abstract value is exactly 0"}, constructionZero: &constructionZeroProof{
			cfg: cfg, at: at, shadow: c.runtimeProof.FunctionShadowAuthority,
		},
	})
}

func constructionModeOperand(ir flowir.Statement) (flowir.OperandIR, bool) {
	if flowir.Key(ir.Statement().Command) == "REPLACE" {
		if ir.CachedOperands().Len() != 4 {
			return flowir.OperandIR{}, false
		}
		mode, ok := ir.CachedOperands().At(3)
		return mode, ok && mode.Parsed
	}
	if !flowir.PrintStringExpressionCommand(ir.Statement().Command) && !flowir.PrintValueCommand(ir.Statement().Command) {
		return flowir.OperandIR{}, false
	}
	arena := flowir.NewExprArena()
	arena.NamePolicy = ir.NamePolicy()
	operand := flowir.NewOperandIRIn(arena, ir.Statement().Operands)
	call, ok := operand.Node()
	if !ok || call.Kind != model.ExprCall {
		return flowir.OperandIR{}, false
	}
	name := flowir.FunctionReferenceName(ir.NamePolicy(), arena.SymbolValue(call.Symbol()))
	index := 2
	if name == "REPLACE" {
		index = 3
	} else if name != "GETNUM" && name != "ERDNAME" {
		return flowir.OperandIR{}, false
	}
	if int(call.Count) != index+1 {
		return flowir.OperandIR{}, false
	}
	mode := operand.Subexpression(arena.ArgumentAt(int(call.Left) + index))
	return mode, mode.Parsed
}
