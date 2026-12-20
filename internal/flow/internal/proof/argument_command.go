package proof

import (
	flowcertificate "github.com/prepaser/eracheck/internal/flow/internal/certificate"
	floweval "github.com/prepaser/eracheck/internal/flow/internal/eval"
	flowir "github.com/prepaser/eracheck/internal/flow/internal/ir"
	flowstate "github.com/prepaser/eracheck/internal/flow/internal/state"
	flowvalue "github.com/prepaser/eracheck/internal/flow/internal/value"
	"github.com/prepaser/eracheck/internal/model"
	pkexpr "github.com/prepaser/eracheck/internal/proofkernel/expr"
)

func (g *argumentGuard) commandSuppressed() bool {
	switch g.check.ArgumentGuard {
	case model.ArgumentGuardArrayCopyName:
		if !g.ctx.commandTypeAdmission(g.node, g.state) || !g.ctx.commandRuntimeAdmission(g.node, g.state) {
			return true
		}
		message, failed := g.ctx.arrayCopyFailure(g.at, g.node, g.state, g.args)
		if failed {
			g.check.Candidate.Message = message
		}
		return !failed
	case model.ArgumentGuardBitCommand:
		bitIndex := g.check.GuardOperands.Index
		if bitIndex < 1 || bitIndex >= len(g.args) || !g.ctx.commandTypeAdmission(g.node, g.state) || !g.ctx.commandRuntimeAdmission(g.node, g.state) {
			return true
		}
		ready := true
		if bitIndex > 1 {
			target, targetParsed := g.args[0].Node()
			if !targetParsed || (target.Kind != model.ExprName && target.Kind != model.ExprArray) ||
				floweval.ExpressionHasStateMutation(g.args[0].Arena, g.args[0].Expression) ||
				floweval.ExpressionHasUnsafeCall(g.args[0].Arena, g.args[0].Expression, g.state) {
				return true
			}
			targetName := flowcertificate.ScopedVariableName(g.state, g.ctx.namePolicy, g.args[0].Arena.SymbolValue(target.Symbol()))
			_, targetRef := g.state.LookupFact(flowstate.NewFactKey("$CONTEXT:REF:" + targetName))
			if targetRef || !bitOperandIndependent(g.args[bitIndex], g.state, targetName) {
				return true
			}
			for i := 1; i < bitIndex; i++ {
				value, known := g.value(i)
				if !known || !value.Known() || value.Min < 0 || value.Max >= 64 ||
					floweval.ExpressionHasStateMutation(g.args[i].Arena, g.args[i].Expression) {
					ready = false
					break
				}
			}
			if ready {
				sequential := cloneSequentialDiagnosticState(g.state)
				frontier := diagnosticCommandFrontier{context: *g.ctx, at: g.at, node: g.node, incoming: g.state}
				ready = !frontier.bitTargetCannotComplete(g.args[0], sequential)
			}
		}
		if ready {
			value, known := g.value(bitIndex)
			ready = known && value.Known() && (value.Max < 0 || value.Min >= 64)
		}
		return !ready
	case model.ArgumentGuardArrayCommand:
		if len(g.args) == 0 || !g.ctx.commandTypeAdmission(g.node, g.state) || !g.ctx.commandRuntimeAdmission(g.node, g.state) {
			return true
		}
		target, valid := g.args[0].Node()
		if !valid || target.Kind != model.ExprName && target.Kind != model.ExprArray {
			return true
		}
		if target.Kind == model.ExprArray {
			ref := flowir.ExprRef{Arena: g.args[0].Arena, ID: g.args[0].Expression}
			certificate := floweval.BuildSourceProofCertificateWithSummaryDeclarationsOwner(ref, g.state, g.args[0].Source(),
				flowcertificate.SummaryDeclarationSource{Authority: g.ctx.runtimeProof, Owner: g.ctx.functionName, Statement: g.statement}, g.ctx.functionName)
			if !pkexpr.CertifiesExpressionConstruction(flowcertificate.KernelProofCertificate(certificate)) {
				return true
			}
			for _, selector := range g.args[0].Arena.ArgSpan(target.Left, target.Count) {
				_, valid = g.ctx.verifiedRuntimeOperand(g.at, g.statement, g.args[0].Subexpression(selector), g.state)
				if !valid {
					break
				}
			}
			if !valid {
				return true
			}
		}
		if g.check.ArrayCommandDynamic && g.name == "VARSET" && !g.traced && g.ctx.varSetBoundsInRange(g.node, g.args, g.state, g.check.ArrayLimit) {
			return true
		}
		if g.check.ArrayCommandDynamic {
			if !g.ctx.arrayCommandDeclarationCertified(g.args[0], g.check.ArrayLimit, g.check.ArrayString, g.check.ArrayCharacter) {
				return true
			}
			message, failed, arrayAccess := dynamicArrayCommandFailure(g.name, len(g.args), g.check.ArrayLimit, g.check.ArrayString, floweval.ResourceContractEngine(g.state), g.value)
			if failed && g.check.ArrayCharacter && arrayAccess && !g.ctx.arrayCommandCharacterTargetReady(g.at, g.args[0], g.state) {
				failed = false
			}
			if failed {
				g.check.Candidate.Message = message
			}
			return !failed
		}
		if g.name == "VARSET" || g.name == "CVARSET" {
			for index, argument := range g.args[1:] {
				if g.check.GuardOperands.Mask&(uint64(1)<<uint(index+1)) != 0 && argument.Parsed && (floweval.ExpressionHasStateMutation(argument.Arena, argument.Expression) || floweval.ExpressionHasUnsafeCall(argument.Arena, argument.Expression, g.state)) {
					valid = false
					break
				}
			}
			if !valid {
				return true
			}
		}
		values := make([]flowvalue.Value, len(g.args))
		for i := 1; i < len(g.args); i++ {
			if g.check.GuardOperands.Mask&(uint64(1)<<i) != 0 {
				values[i], valid = g.value(i)
				if !valid {
					break
				}
			}
		}
		if !valid {
			return true
		}
		switch g.name {
		case "VARSET", "CVARSET":
			valid = g.ctx.varSetGuardReady(g.at, g.check, values, g.state)
		case "ARRAYREMOVE":
			if g.check.GuardOperands.Index == 2 {
				valid = values[1].Known() && int32(values[1].Min) >= 0
			}
		case "ARRAYSORT":
			if g.check.GuardOperands.Index == 3 {
				valid = values[2].Known() && int32(values[2].Min) >= 0
			}
		case "ARRAYSHIFT":
			if g.check.GuardOperands.Index >= 4 && len(g.args) > 3 {
				valid = values[3].Known() && int32(values[3].Min) >= 0
			}
			if valid && g.check.GuardOperands.Index == 5 && len(g.args) > 4 {
				valid = values[4].Known() && int32(values[4].Min) > 0
			}
		}
		if valid && g.check.ArrayCharacter {
			valid = g.ctx.arrayCommandCharacterTargetReady(g.at, g.args[0], g.state)
		}
		return !valid
	default:
		return true
	}
}
