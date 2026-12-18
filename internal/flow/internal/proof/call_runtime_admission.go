package proof

import (
	"strings"

	"github.com/prepaser/eracheck/internal/contracts"
	flowcertificate "github.com/prepaser/eracheck/internal/flow/internal/certificate"
	flowcfg "github.com/prepaser/eracheck/internal/flow/internal/cfg"
	floweval "github.com/prepaser/eracheck/internal/flow/internal/eval"
	flowir "github.com/prepaser/eracheck/internal/flow/internal/ir"
	flowstate "github.com/prepaser/eracheck/internal/flow/internal/state"
	"github.com/prepaser/eracheck/internal/model"
	pkexpr "github.com/prepaser/eracheck/internal/proofkernel/expr"
	pkpolicy "github.com/prepaser/eracheck/internal/proofkernel/policy"
	proofsource "github.com/prepaser/eracheck/internal/proofkernel/source"
	"github.com/prepaser/eracheck/internal/proofkernel/syntax"
	pkvalue "github.com/prepaser/eracheck/internal/proofkernel/value"
)

func callArguments(node flowcfg.Node) []flowir.OperandIR {
	ir := flowcfg.CfgNodeIR(node)
	operands := ir.CachedCallArguments().Slice()
	if flowir.IsFormCall(node.Command()) {
		_, _, arguments, ok := ir.CachedFormTarget()
		if !ok {
			return nil
		}
		operands = arguments.Slice()
	}
	if node.Scratch != nil {
		for i := range operands {
			operands[i] = node.Scratch.ParsedOperand(operands[i])
		}
	}
	return operands
}

func callConstructionOperands(node flowcfg.Node) []flowir.OperandIR {
	ir := flowcfg.CfgNodeIR(node)
	if ir.Model != nil {
		if record := ir.Model.Reader.StatementRef(model.StatementID(ir.Index())); record != nil {
			if detail, ok := ir.Model.Reader.StatementDetail(record.Detail); ok && detail.Construction.Count != 0 {
				view := flowir.OperandView{Arena: ir.Model.Arena, Reader: ir.Model.Reader, Span: detail.Construction}
				operands := view.Slice()
				if node.Scratch != nil {
					for i := range operands {
						operands[i] = node.Scratch.ParsedOperand(operands[i])
					}
				}
				return operands
			}
		}
	}
	return callArguments(node)
}

func (c abstractCheckContext) callConstructionRejected(node flowcfg.Node, state flowstate.Reader) bool {
	if c.runtimeProof == nil || !flowir.IsStaticCall(node.Command()) && !flowir.IsFormCall(node.Command()) {
		return false
	}
	operands := callConstructionOperands(node)
	for _, operand := range operands {
		if operand.Parsed && c.operandConstructionRejected(node, operand, state) {
			return true
		}
	}
	return c.orderedOperandConstructionRejected(node, operands, state)
}

func (c abstractCheckContext) orderedOperandConstructionRejected(node flowcfg.Node, operands []flowir.OperandIR, state flowstate.Reader) bool {
	for _, operand := range operands {
		if !operand.Parsed {
			return false
		}
		if floweval.LoadTimeKnownNonDivisionFailure(operand.Arena, operand.Expression, state) {
			return true
		}
		if strings.ContainsAny(operand.Source(), "/%") && pkexpr.HasLiteralZeroDivision(c.printOperandCertificate(node, operand, state)) {
			return false
		}
		array, ok := operand.Node()
		if !ok || array.Kind != model.ExprArray || array.Count != 1 {
			continue
		}
		index := operand.Arena.NodeAt(operand.Arena.ArgumentAt(int(array.Left)))
		if index.Kind != model.ExprInteger {
			continue
		}
		name := flowir.StateName(c.namePolicy, pkpolicy.NameVariables, operand.Arena.SymbolValue(array.Symbol()))
		declaration, found := c.runtimeProof.SummaryArrayDeclaration(c.functionName, name)
		if !found || declaration.CharacterData || declaration.Dimension != 1 || declaration.SourceAuthority == nil ||
			!declaration.SourceAuthority.ValidConsumer(c.functionName, declaration) || !proofsource.CertifiesArrayAggregateDeclaration(declaration, c.namePolicy) {
			continue
		}
		limit := declaration.Size
		if len(declaration.Dimensions) == 1 {
			limit = declaration.Dimensions[0]
		}
		value := int64(int32(index.Integer()))
		certificate := c.printOperandCertificate(node, operand, state)
		if limit > 0 && (value < 0 || value >= int64(limit)) && pkexpr.VerifySourceExpression(operand.Source(), certificate) {
			return true
		}
	}
	return false
}

// Lookup follows name evaluation and precedes runtime argument evaluation.
// A rejected lookup does not suppress construction-time checks.
func (c abstractCheckContext) runtimeCallTarget(at int, node flowcfg.Node) (string, bool) {
	target := node.TargetName()
	if target == "" && node.Plan().Call == contracts.CallForm && c.authority != nil && c.authority.lineage != nil {
		target = c.authority.lineage.formTargets[at].target
	}
	target = flowir.FunctionReferenceName(c.namePolicy, target)
	return target, target != "" && c.available[target] && !node.OptionalTargetAbsent
}

func (c abstractCheckContext) callReadsArgument(at int, node flowcfg.Node, index int) bool {
	if c.runtimeProof == nil {
		return false
	}
	target, present := c.runtimeCallTarget(at, node)
	if !present {
		return false
	}
	signature, known := c.runtimeProof.CertificateCallAdmission(target)
	return known && index < len(signature.Refs) && !signature.Refs[index]
}

// callRuntimeRejected returns a definite argument-binding rejection and whether
// a literal optional method call continues without evaluating its actuals.
func (c abstractCheckContext) callRuntimeRejected(at int, node flowcfg.Node, state flowstate.Reader) (bool, bool) {
	if c.runtimeProof == nil || c.runtimeProof.CfgAuthority == nil {
		return false, false
	}
	command := flowir.Key(node.Command())
	if !flowir.IsStaticCall(command) && !flowir.IsFormCall(command) {
		return false, false
	}
	operands := callArguments(node)
	possibleFault := false
	for _, operand := range operands {
		if strings.ContainsAny(operand.Source(), "/%:") {
			possibleFault = true
			break
		}
	}
	if !possibleFault {
		return false, false
	}
	ir := flowcfg.CfgNodeIR(node)
	target, present := c.runtimeCallTarget(at, node)
	if !present {
		return false, false
	}
	signature, known := c.runtimeProof.CertificateCallAdmission(target)
	if !known {
		return false, false
	}
	optional := command == "TRYCALLF" || command == "TRYCALLFORMF"
	literal := true
	if flowir.IsFormCall(command) {
		name := syntax.FormName(node.Operands(), c.runtimeProof.SyntaxPolicy)
		literal = name != "" && !strings.ContainsAny(name, "{%")
	}
	skip := optional && literal && c.runtimeProof.Runtime.Engine == "emuera-em"
	if strings.HasSuffix(command, "F") && !signature.Method {
		return true, skip
	}
	if len(operands) > len(signature.Kinds) {
		return true, skip
	}
	for index := range signature.Kinds {
		if index >= len(operands) || strings.TrimSpace(operands[index].Source()) == "" {
			if signature.Refs[index] || !signature.Optional[index] && c.runtimeProof.Runtime.AllowOmittedArguments == model.TriDisabled {
				return true, skip
			}
			continue
		}
		operand := operands[index]
		if signature.Refs[index] {
			actual, parsed := operand.Node()
			if parsed && actual.Kind != model.ExprName && actual.Kind != model.ExprArray {
				return true, skip
			}
			if parsed && actual.Kind == model.ExprName {
				name := operand.Arena.SymbolValue(actual.Symbol())
				shape, known := c.runtimeProof.CertificateVariableShape(c.functionName, name)
				if known && shape.ValidFor(c.functionName, name, c.namePolicy.Revision(), c.runtimeProof.SyntaxPolicy.Revision(), c.runtimeProof.Profile) &&
					(shape.IsNumericScalar() || shape.IsStringScalar()) {
					return true, skip
				}
			}
			continue
		}
		ambiguous := false
		if operand.Parsed {
			visitExpressionCallNodes(operand.Arena, operand.Expression, func(call model.ExprNode) {
				name := operand.Arena.SymbolValue(call.Symbol())
				ambiguous = ambiguous || ir.MetadataBuiltinShadowed(name) || flowcertificate.AbstractBuiltinShadowed(state, name)
			})
		}
		if ambiguous {
			continue
		}
		isString, valid := c.operandStringType(operand, state)
		if valid && isString && signature.Kinds[index] == pkvalue.IntegerValue {
			return true, skip
		}
		if valid && !isString && signature.Kinds[index] == pkvalue.StringValue && c.runtimeProof.Runtime.AutoConvertArguments == model.TriDisabled {
			return true, skip
		}
	}
	return false, false
}
