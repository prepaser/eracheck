package proof

import (
	"fmt"

	flowcertificate "github.com/prepaser/eracheck/internal/flow/internal/certificate"
	flowcfg "github.com/prepaser/eracheck/internal/flow/internal/cfg"
	floweval "github.com/prepaser/eracheck/internal/flow/internal/eval"
	flowir "github.com/prepaser/eracheck/internal/flow/internal/ir"
	flowreport "github.com/prepaser/eracheck/internal/flow/internal/report"
	flowstate "github.com/prepaser/eracheck/internal/flow/internal/state"
	flowvalue "github.com/prepaser/eracheck/internal/flow/internal/value"
	"github.com/prepaser/eracheck/internal/model"
	pkexpr "github.com/prepaser/eracheck/internal/proofkernel/expr"
	pkpolicy "github.com/prepaser/eracheck/internal/proofkernel/policy"
	proofsource "github.com/prepaser/eracheck/internal/proofkernel/source"
)

func (c abstractCheckContext) cvarsetKey(target flowir.OperandIR, key string) (bool, bool) {
	_, exists, known := c.cvarsetKeyIndex(target, key)
	return exists, known
}

func (c abstractCheckContext) cvarsetKeyIndex(target flowir.OperandIR, key string) (int, bool, bool) {
	table, known := c.cvarsetKeyTable(target)
	if !known {
		return 0, false, false
	}
	if table == "" {
		return 0, false, true
	}
	return c.runtimeProof.CharacterKeyIndex(table, key)
}

func (c abstractCheckContext) cvarsetKeyTable(target flowir.OperandIR) (string, bool) {
	if c.runtimeProof == nil {
		return "", false
	}
	node, ok := target.Node()
	if !ok || node.Kind != model.ExprName && node.Kind != model.ExprArray {
		return "", false
	}
	name := target.Arena.SymbolValue(node.Symbol())
	if declaration, found := c.runtimeProof.SummaryArrayDeclaration(c.functionName, name); found {
		if declaration.CharacterData && proofsource.CertifiesArrayValueDeclaration(declaration, c.namePolicy) {
			return "", true
		}
		return "", false
	}
	name, ok = c.namePolicy.Normalize(pkpolicy.NameVariables, name)
	if !ok {
		return "", false
	}
	switch name {
	case "MAXBASE", "DOWNBASE":
		name = "BASE"
	case "JUEL", "GOTJUEL", "CUP", "CDOWN":
		name = "PALAM"
	case "NOWEX":
		name = "EX"
	}
	return name, true
}

func (c abstractCheckContext) reportCVarSetLiteralKeyFailure(at int, node flowcfg.Node, state flowstate.Reader) bool {
	if node.Command() != "CVARSET" || !verifiedNodeReachable(c.verifyReachable, at) {
		return false
	}
	ir := flowcfg.CfgNodeIR(node)
	operands := ir.CachedOperands().Slice()
	if len(operands) < 2 {
		return false
	}
	target, targetOK := operands[0].Node()
	_, literalKey := literalCVarSetKey(operands[1])
	if !targetOK || target.Kind != model.ExprName && target.Kind != model.ExprArray || !literalKey {
		return false
	}
	rank, character := floweval.CharacterReferenceRank(operands[0], state)
	if !character || rank != 1 || !c.commandTypeAdmission(node, state) {
		return false
	}
	statement := model.StatementID(ir.Index())
	value, valid := c.verifiedRuntimeOperand(at, model.StatementID(ir.Index()), operands[1], state)
	if !valid || value.Kind != flowvalue.StringValue {
		return false
	}
	exists, known := c.cvarsetKey(operands[0], value.Text)
	if exists {
		return false
	}
	if !known {
		return false
	}
	if shape, found := c.runtimeProof.CertificateVariableShape(c.functionName, operands[0].Arena.SymbolValue(target.Symbol())); found && shape.IsConstant() {
		return false
	}
	if !c.cvarsetConstructionValid(statement, operands, state) {
		return false
	}
	for _, operand := range operands {
		if operand.Parsed && floweval.LoadTimeReductionZeroDivision(operand.Arena, operand.Expression, state) {
			return false
		}
	}
	for _, index := range runtimeCheckIndexes(c.result, statement) {
		check := &c.result.RuntimeChecks[index]
		if check.OnConstruction && !check.Suppressed && !check.Unreachable {
			return true
		}
		if !check.OnConstruction {
			check.Unreachable = true
		}
	}
	if known {
		c.reportCVarSetKey(node, value.Text)
	}
	return true
}

func (c abstractCheckContext) reportUnreachableCVarSetLiteralKeyFailure(node flowcfg.Node) bool {
	if node.Command() != "CVARSET" || !c.loadTimeReduction {
		return false
	}
	ir := flowcfg.CfgNodeIR(node)
	operands := ir.CachedOperands().Slice()
	if len(operands) < 2 {
		return false
	}
	target, targetOK := operands[0].Node()
	value, literalKey := literalCVarSetKey(operands[1])
	if !targetOK || target.Kind != model.ExprName && target.Kind != model.ExprArray || !literalKey {
		return false
	}
	state := floweval.MapStateView{Values: c.initial}
	rank, character := floweval.CharacterReferenceRank(operands[0], state)
	if !character || rank != 1 || !c.commandTypeAdmission(node, state) || !c.commandRuntimeAdmission(node, state) {
		return false
	}
	statement := model.StatementID(ir.Index())
	if !c.cvarsetConstructionValid(statement, operands, state) {
		return false
	}
	for _, index := range runtimeCheckIndexes(c.result, statement) {
		check := c.result.RuntimeChecks[index]
		if check.OnConstruction && !check.Suppressed && !check.Unreachable {
			return false
		}
	}
	exists, known := c.cvarsetKey(operands[0], value)
	if !known || exists {
		return false
	}
	c.reportCVarSetKey(node, value)
	return true
}

func literalCVarSetKey(operand flowir.OperandIR) (string, bool) {
	node, ok := operand.Node()
	if !ok {
		return "", false
	}
	if node.Kind == model.ExprString {
		return operand.Arena.SymbolValue(node.Symbol()), !node.FormattedDynamic()
	}
	if node.Kind != model.ExprBinary || operand.Arena.SymbolValue(node.Symbol()) != "+" {
		return "", false
	}
	left, leftOK := literalCVarSetKey(operand.Subexpression(node.Left))
	right, rightOK := literalCVarSetKey(operand.Subexpression(node.Right))
	return left + right, leftOK && rightOK
}

func (c abstractCheckContext) cvarsetIndexStopsFill(at int, node flowcfg.Node, operands []flowir.OperandIR, values []flowvalue.Value, incoming, state flowstate.Reader, count flowvalue.Value, countOK bool) bool {
	if len(operands) < 3 {
		return false
	}
	rank, character := floweval.CharacterReferenceRank(operands[0], state)
	if !character || rank != 1 {
		return false
	}
	key := values[1]
	if key.Kind != flowvalue.StringValue {
		isString, known := c.cvarsetIndexStringType(operands[1], state)
		if known && isString && (countOK || len(operands) == 3) && c.result != nil && verifiedNodeReachable(c.verifyReachable, at) {
			table, tableKnown := c.cvarsetKeyTable(operands[0])
			empty := tableKnown && (table == "" || c.runtimeProof.CharacterKeysEmpty(table))
			for index := 2; empty && index < len(operands)-1; index++ {
				empty = values[index].IsConstant() && !invalidCVarSetBound(int(int32(values[index].Min)), count.Min, index == 3)
			}
			if empty && c.cvarsetUnknownStringCompletes(at, node, operands[1], incoming) {
				c.reportCVarSetUnknownKey(node)
			}
		}
		return known && isString
	}
	statement := model.StatementID(flowcfg.CfgNodeIR(node).Index())
	for _, index := range runtimeCheckIndexes(c.result, statement) {
		check := c.result.RuntimeChecks[index]
		if check.OnConstruction && !check.Suppressed && !check.Unreachable {
			return true
		}
	}
	value, valid := c.verifiedRuntimeOperand(at, statement, operands[1], incoming)
	if !valid || value.Kind != flowvalue.StringValue || value.Text != key.Text {
		return true
	}
	exists, known := c.cvarsetKey(operands[0], key.Text)
	if known && exists {
		return false
	}
	if !c.cvarsetConstructionValid(statement, operands, incoming) {
		return true
	}
	if !known || !verifiedNodeReachable(c.verifyReachable, at) {
		return true
	}
	target, targetOK := operands[0].Node()
	if !targetOK || target.Kind != model.ExprName && target.Kind != model.ExprArray {
		return true
	}
	value, valid = c.verifiedRuntimeOperand(at, statement, operands[1], state)
	if !valid || value.Kind != flowvalue.StringValue || value.Text != key.Text {
		return true
	}
	for index := 2; index < len(operands)-1; index++ {
		if !countOK || !values[index].IsConstant() || invalidCVarSetBound(int(int32(values[index].Min)), count.Min, index == 3) {
			return true
		}
	}
	c.reportCVarSetKey(node, key.Text)
	return true
}

func (c abstractCheckContext) cvarsetUnknownStringCompletes(at int, node flowcfg.Node, operand flowir.OperandIR, state flowstate.Reader) bool {
	root, ok := operand.Node()
	if !ok {
		return false
	}
	if root.Kind == model.ExprBinary && operand.Arena.SymbolValue(root.Symbol()) == "+" {
		return c.cvarsetUnknownStringCompletes(at, node, operand.Subexpression(root.Left), state) &&
			c.cvarsetUnknownStringCompletes(at, node, operand.Subexpression(root.Right), state)
	}
	return c.formattedFieldCompletes(at, node, operand, state, true)
}

func (c abstractCheckContext) reportCVarSetUnknownKey(node flowcfg.Node) {
	const message = "CVARSET index names an undefined character key"
	at := model.Location(node.Location())
	for _, diagnostic := range c.result.Diagnostics {
		if diagnostic.File == at.File && diagnostic.Line == at.Line && diagnostic.Column == at.Column && diagnostic.Code == "ERA156" && diagnostic.Message == message {
			return
		}
	}
	Add(c.result, node.Location(), flowreport.Error, "ERA156", message)
}

func (c abstractCheckContext) cvarsetConstructionValid(statement model.StatementID, operands []flowir.OperandIR, state flowstate.Reader) bool {
	declarations := flowcertificate.SummaryDeclarationSource{Authority: c.runtimeProof, Owner: c.functionName, Statement: statement}
	for _, operand := range operands {
		if !operand.Parsed {
			return false
		}
		ref := flowir.ExprRef{Arena: operand.Arena, ID: operand.Expression}
		certificate := floweval.BuildSourceProofCertificateWithSummaryDeclarationsOwner(ref, state, operand.Source(), declarations, c.functionName)
		if !pkexpr.CertifiesExpressionConstruction(flowcertificate.KernelProofCertificate(certificate)) {
			return false
		}
	}
	return true
}

func (c abstractCheckContext) cvarsetIndexStringType(operand flowir.OperandIR, state flowstate.Reader) (bool, bool) {
	if value, known := c.operandStringType(operand, state); known {
		return value, true
	}
	node, ok := operand.Node()
	if !ok {
		return false, false
	}
	var left, right model.ExprID
	switch {
	case node.Kind == model.ExprBinary && operand.Arena.SymbolValue(node.Symbol()) == "+":
		left, right = node.Left, node.Right
	case node.Kind == model.ExprConditional:
		left, right = node.Right, node.Third
	default:
		return false, false
	}
	leftString, leftKnown := c.cvarsetIndexStringType(operand.Subexpression(left), state)
	rightString, rightKnown := c.cvarsetIndexStringType(operand.Subexpression(right), state)
	return leftString && rightString, leftKnown && rightKnown && leftString == rightString
}

func (c abstractCheckContext) reportCVarSetKey(node flowcfg.Node, key string) {
	at := model.Location(node.Location())
	message := fmt.Sprintf("CVARSET index names an undefined character key %q", key)
	for _, diagnostic := range c.result.Diagnostics {
		if diagnostic.File == at.File && diagnostic.Line == at.Line && diagnostic.Column == at.Column && diagnostic.Code == "ERA156" && diagnostic.Message == message {
			return
		}
	}
	AddCandidates(c.result, []model.DiagnosticCandidate{{At: at, Code: "ERA156", Message: message}})
}
