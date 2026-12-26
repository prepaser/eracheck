package proof

import (
	"strconv"
	"strings"

	"github.com/prepaser/eracheck/internal/contracts"
	flowcertificate "github.com/prepaser/eracheck/internal/flow/internal/certificate"
	flowcfg "github.com/prepaser/eracheck/internal/flow/internal/cfg"
	floweval "github.com/prepaser/eracheck/internal/flow/internal/eval"
	"github.com/prepaser/eracheck/internal/flow/internal/execution"
	flowir "github.com/prepaser/eracheck/internal/flow/internal/ir"
	flowstate "github.com/prepaser/eracheck/internal/flow/internal/state"
	flowvalue "github.com/prepaser/eracheck/internal/flow/internal/value"
	"github.com/prepaser/eracheck/internal/model"
	pkclaims "github.com/prepaser/eracheck/internal/proofkernel/claims"
	pkexpr "github.com/prepaser/eracheck/internal/proofkernel/expr"
	pkpolicy "github.com/prepaser/eracheck/internal/proofkernel/policy"
	proofsource "github.com/prepaser/eracheck/internal/proofkernel/source"
	"github.com/prepaser/eracheck/internal/proofkernel/xmlproof"
)

func (c abstractCheckContext) xmlGetOutputRejected(args []flowir.OperandIR, state flowstate.Reader) bool {
	if len(args) < 3 || len(args) > 4 || c.runtimeProof == nil {
		return false
	}
	output := args[2]
	isString, known := c.operandStringType(output, state)
	if !known || !isString {
		return false
	}
	term, parsed := output.Node()
	if !parsed {
		return false
	}
	if term.Kind != model.ExprName && term.Kind != model.ExprArray {
		return true
	}
	name := output.Arena.SymbolValue(term.Symbol())
	if shape, found := c.runtimeProof.CertificateVariableShape(c.functionName, name); found &&
		shape.ValidFor(c.functionName, name, c.namePolicy.Revision(), c.runtimeProof.SyntaxPolicy.Revision(), c.runtimeProof.Profile) && shape.IsConstant() {
		return true
	}
	declaration, found := c.runtimeProof.SummaryArrayDeclaration(c.functionName, name)
	if !found || !proofsource.CertifiesArrayValueDeclaration(declaration, c.namePolicy) {
		return false
	}
	return declaration.String && (declaration.Dimension != 1 || declaration.CharacterData)
}

func (c abstractCheckContext) xmlGetOutputConstructionRejected(node flowcfg.Node, operand flowir.OperandIR, state flowstate.Reader) bool {
	source := operand.Source()
	if !operand.Parsed || !strings.Contains(source, "(") || !strings.Contains(strings.ToUpper(source), "XML_GET") {
		return false
	}
	rejected := false
	visitExpressionCallNodes(operand.Arena, operand.Expression, func(call model.ExprNode) {
		spelling := operand.Arena.SymbolValue(call.Symbol())
		name := flowir.Key(spelling)
		if rejected || name != "XML_GET" && name != "XML_GET_BYNAME" ||
			!c.namePolicy.Equal(pkpolicy.NameFunctions, spelling, name) ||
			!floweval.BuiltinAvailableInState(name, state) || flowcertificate.AbstractBuiltinShadowed(state, name) ||
			flowcfg.CfgNodeIR(node).MetadataBuiltinShadowed(name) {
			return
		}
		ids := operand.Arena.ArgSpan(call.Left, call.Count)
		args := make([]flowir.OperandIR, len(ids))
		for i, id := range ids {
			args[i] = operand.Subexpression(id)
		}
		rejected = c.xmlGetOutputRejected(args, state)
	})
	return rejected
}

func (c abstractCheckContext) xmlGetNestedExpressionFault(at int, node flowcfg.Node, operand flowir.OperandIR, state flowstate.Reader) bool {
	source := operand.Source()
	if !strings.Contains(source, "(") || !strings.Contains(strings.ToUpper(source), "XML_GET") {
		return false
	}
	return c.reachedNestedFault(at, node, operand, state, func(reached flowir.OperandIR) bool {
		return c.xmlGetExpressionFault(at, node, reached, state)
	})
}

func (c abstractCheckContext) xmlMutationNestedExpressionFault(at int, node flowcfg.Node, operand flowir.OperandIR, state flowstate.Reader) bool {
	return c.walkNestedXML(at, node, operand, state, nil)
}

func (c abstractCheckContext) walkNestedXML(at int, node flowcfg.Node, operand flowir.OperandIR, state flowstate.Reader, division *[]flowir.OperandIR) bool {
	if execution.Inspect(operand)&execution.Call == 0 || !xmlArgumentReadsDocument(operand) {
		return false
	}
	return c.reachedNestedFault(at, node, operand, state, func(reached flowir.OperandIR) bool {
		call, ok := reached.Node()
		if !ok || call.Kind != model.ExprCall {
			return false
		}
		name := reached.Arena.SymbolValue(call.Symbol())
		key := flowir.Key(name)
		if !pkexpr.XMLAddOrRemove(key) && (division != nil || key != "XML_SET" && key != "XML_SET_BYNAME") {
			return false
		}
		if !c.namePolicy.Equal(pkpolicy.NameFunctions, name, key) || flowcfg.CfgNodeIR(node).MetadataBuiltinShadowed(name) {
			return false
		}
		ids := reached.Arena.ArgSpan(call.Left, call.Count)
		args := make([]flowir.OperandIR, len(ids))
		for i, id := range ids {
			args[i] = reached.Subexpression(id)
		}
		outcome := c.walkXMLMutation(at, node, key, args, state, division)
		if division != nil {
			if outcome.failure == domainXMLOperand || reached.Expression == operand.Expression && len(*division) > 0 {
				return true
			}
			*division = nil
			return outcome.Stops()
		}
		if outcome.Failed() && len(args) > 0 {
			outcome.name = flowir.Key(name)
			outcome.arena, outcome.operand = args[0].Arena, args[0].Expression
			c.outcomes.recordDomain(at, outcome)
		}
		return outcome.Stops()
	})
}

func (c abstractCheckContext) xmlGetExpressionFault(at int, node flowcfg.Node, operand flowir.OperandIR, state flowstate.Reader) bool {
	call, ok := operand.Node()
	if !ok || call.Kind != model.ExprCall || call.Count < 2 || call.Count > 4 || c.runtimeProof == nil {
		return false
	}
	spelling := operand.Arena.SymbolValue(call.Symbol())
	name := flowir.Key(spelling)
	if name != "XML_GET" && name != "XML_GET_BYNAME" || !c.namePolicy.Equal(pkpolicy.NameFunctions, spelling, name) || !floweval.BuiltinAvailableInState(name, state) ||
		flowcertificate.AbstractBuiltinShadowed(state, name) || flowcfg.CfgNodeIR(node).MetadataBuiltinShadowed(name) ||
		!pkexpr.CertifiesExpressionConstruction(c.printOperandCertificate(node, operand, state)) {
		return false
	}
	args := operand.Arena.ArgSpan(call.Left, call.Count)
	inputs := []flowir.OperandIR{operand.Subexpression(args[0]), operand.Subexpression(args[1])}
	outcome := c.xmlGetPrefix(at, node, name, inputs, state)
	if outcome.Failed() {
		outcome.name = name
		outcome.arena, outcome.operand = inputs[0].Arena, inputs[0].Expression
		c.outcomes.recordDomain(at, outcome)
	}
	return outcome.Stops()
}

func (c abstractCheckContext) retainedXMLCall(at int, name string, args []flowir.OperandIR) (domainOutcome, bool) {
	if len(args) > 0 {
		if outcome, ok := evidenceAt[domainOutcome](c.outcomes, at); ok && outcome.name == flowir.Key(name) &&
			outcome.arena == args[0].Arena && outcome.operand == args[0].Expression {
			return outcome, true
		}
	}
	return domainOutcome{}, false
}

func (c abstractCheckContext) xmlGetDiagnosticOutcome(at int, node flowcfg.Node, name string, args []flowir.OperandIR, state flowstate.Reader) domainOutcome {
	if outcome, ok := c.retainedXMLCall(at, name, args); ok {
		return outcome
	}
	return c.xmlGetPrefix(at, node, name, args, state)
}

func (c abstractCheckContext) xmlGetPrefix(at int, node flowcfg.Node, name string, args []flowir.OperandIR, state flowstate.Reader) domainOutcome {
	if len(args) < 2 || (name != "XML_GET" && name != "XML_GET_BYNAME") ||
		!floweval.BuiltinAvailableInState(name, state) || flowcertificate.AbstractBuiltinShadowed(state, name) ||
		flowcfg.CfgNodeIR(node).MetadataBuiltinShadowed(name) {
		return domainOutcome{}
	}
	statement := model.StatementID(flowcfg.CfgNodeIR(node).Index())
	document, known := c.verifiedRuntimeOperand(at, statement, args[0], state)
	if !known {
		return domainOutcome{}
	}
	stored := document.IsConstant() || name == "XML_GET_BYNAME"
	if stored {
		var found bool
		document.Text, found = c.storedXMLDocument(node, state, document)
		if !found {
			return domainOutcome{}
		}
	}
	if !stored && xmlproof.InvalidXMLDocument(document.Text) {
		return domainOutcome{Outcome: execution.Failure(execution.Runtime, 1), failure: domainXMLDocument}
	}
	if !xmlproof.ValidLiteralXMLDocument(document.Text) {
		return domainOutcome{}
	}
	path, known := c.verifiedRuntimeOperand(at, statement, args[1], state)
	if known && path.Kind == flowvalue.StringValue && xmlproof.InvalidXMLXPath(path.Text) {
		return domainOutcome{Outcome: execution.Failure(execution.Runtime, 2), failure: domainXMLXPath}
	}
	if known && path.Kind == flowvalue.StringValue && xmlproof.XMLXPathCanSelectNodes(path.Text) {
		return domainOutcome{Outcome: execution.Outcome{Completion: pkexpr.CompletionNormal, Phase: execution.Runtime, Reached: 2}}
	}
	return domainOutcome{}
}

func (c abstractCheckContext) xmlDocumentExecution(at int, node flowcfg.Node, state flowstate.Reader) domainOutcome {
	if node.Command() != "XML_DOCUMENT" || c.runtimeProof == nil || !floweval.BuiltinAvailableInState("XML_DOCUMENT", state) ||
		flowcertificate.AbstractBuiltinShadowed(state, "XML_DOCUMENT") || flowcfg.CfgNodeIR(node).MetadataBuiltinShadowed("XML_DOCUMENT") {
		return domainOutcome{}
	}
	args := cfgNodeAllOperands(node)
	if len(args) != 2 {
		return domainOutcome{}
	}
	statement := model.StatementID(flowcfg.CfgNodeIR(node).Index())
	id, idKnown := c.verifiedRuntimeOperand(at, statement, args[0], state)
	payload, payloadKnown := c.verifiedRuntimeOperand(at, statement, args[1], state)
	if !idKnown || !payloadKnown || payload.Kind != flowvalue.StringValue || !xmlproof.InvalidXMLDocument(payload.Text) {
		return domainOutcome{}
	}
	key, known := floweval.ResourceStateKeyValueForProfile(contracts.BuiltinResourceXML, id, flowcertificate.KernelProofProfile(state))
	if !known {
		return domainOutcome{}
	}
	present, found := state.LookupFact(flowstate.NewFactKey(key))
	if found && present.IsConstant() && present.Min == 0 && c.FactLineage().VerifyResourceOrigin(at, key, present) {
		return domainOutcome{Outcome: execution.Failure(execution.Runtime, 2), failure: domainXMLDocument}
	}
	return domainOutcome{}
}

func (c abstractCheckContext) storedXMLDocument(node flowcfg.Node, state flowstate.Reader, id flowvalue.Value) (string, bool) {
	key, known := xmlStorageKey(id)
	if !known {
		return "", false
	}
	certificate, at, ok := c.dataTableOptionsSourceCFG(node, state)
	if !ok {
		return "", false
	}
	cache := c.dataTableOptionsCache
	if cache == nil || certificate.Authority == nil || certificate.Authority.Catalog() == nil ||
		!certificate.Authority.Catalog().HasPrivateSnapshot() {
		return pkclaims.XMLStoredDocument(certificate, at, c.functionName, key)
	}
	if cache.xmlAuthority != certificate.Authority || cache.xmlIdentity != certificate.FunctionIdentity {
		cache.xmlAuthority = certificate.Authority
		cache.xmlIdentity = certificate.FunctionIdentity
		cache.xmlVerifier = pkclaims.NewXMLStoredDocumentVerifier(certificate, c.functionName)
	}
	return cache.xmlVerifier.Document(at, key)
}

func (c abstractCheckContext) xmlMutationTypeRejected(name string, args []flowir.OperandIR, state flowstate.Reader) bool {
	name = flowir.Key(name)
	byName := strings.HasSuffix(name, "_BYNAME")
	name = strings.TrimSuffix(name, "_BYNAME")
	var stringCount int
	switch name {
	case "XML_ADDATTRIBUTE":
		stringCount = 4
	case "XML_ADDNODE", "XML_SET":
		stringCount = 3
	case "XML_REMOVENODE", "XML_REMOVEATTRIBUTE":
		stringCount = 2
	default:
		return false
	}
	for index, arg := range args {
		if index == 0 && !byName {
			if stringValue, known := c.operandStringType(arg, state); known && stringValue {
				ref, parsed := arg.Node()
				if parsed && ref.Kind != model.ExprName && ref.Kind != model.ExprArray {
					return true
				}
			}
			continue
		}
		if strings.TrimSpace(arg.Source()) == "" {
			continue
		}
		if isString, known := c.operandStringType(arg, state); known && isString != (index < stringCount) {
			return true
		}
	}
	return false
}

func (c abstractCheckContext) xmlMutationExecution(at int, node flowcfg.Node, state flowstate.Reader) domainOutcome {
	return c.xmlMutationPrefix(at, node, flowir.Key(node.Command()), cfgNodeAllOperands(node), state)
}

func (c abstractCheckContext) xmlMutationPrefix(at int, node flowcfg.Node, name string, args []flowir.OperandIR, state flowstate.Reader) domainOutcome {
	return c.walkXMLMutation(at, node, name, args, state, nil)
}

func (c abstractCheckContext) walkXMLMutation(at int, node flowcfg.Node, name string, args []flowir.OperandIR, state flowstate.Reader, selectedArgs *[]flowir.OperandIR) domainOutcome {
	name = flowir.Key(name)
	baseName := strings.TrimSuffix(name, "_BYNAME")
	remove := baseName == "XML_REMOVENODE" || baseName == "XML_REMOVEATTRIBUTE"
	if !pkexpr.XMLAddOrRemove(name) && baseName != "XML_SET" || c.runtimeProof == nil ||
		!floweval.BuiltinAvailableInState(name, state) || flowcertificate.AbstractBuiltinShadowed(state, name) ||
		flowcfg.CfgNodeIR(node).MetadataBuiltinShadowed(name) {
		return domainOutcome{}
	}
	minimum, maximum := 3, 5
	if remove {
		minimum, maximum = 2, 3
	}
	if baseName == "XML_ADDATTRIBUTE" {
		maximum = 6
	}
	if len(args) < minimum || len(args) > maximum {
		return domainOutcome{}
	}
	if c.xmlMutationTypeRejected(name, args, state) {
		return domainOutcome{Outcome: execution.Failure(execution.Construction, 0), failure: domainXMLType}
	}
	for _, arg := range args {
		if strings.TrimSpace(arg.Source()) == "" {
			continue
		}
		if !arg.Parsed || !pkexpr.CertifiesExpressionConstruction(c.printOperandCertificate(node, arg, state)) {
			return domainOutcome{}
		}
	}
	statement := model.StatementID(flowcfg.CfgNodeIR(node).Index())
	values := make([]flowvalue.Value, len(args))
	current := cloneSequentialDiagnosticState(state)
	order := contracts.MethodArgumentOrder(name, len(args), floweval.ResourceContractEngine(state) == "emuera-em")
	if !remove && len(order) != len(args) {
		return domainOutcome{}
	}
	reached := 0
	failed := func(cause domainFailure) domainOutcome {
		return domainOutcome{Outcome: execution.Failure(execution.Runtime, reached), failure: cause}
	}
	setAll := 4
	if baseName == "XML_ADDATTRIBUTE" {
		setAll = 5
	} else if baseName == "XML_SET" {
		setAll = 3
	}
	var nonElement, attribute, selected bool
	var released string
	hasRelease := false
	for position := range args {
		index := position
		if order != nil {
			index = order[position]
		}
		reached++
		arg := args[index]
		if hasRelease && xmlArgumentReadsDocument(arg) {
			return domainOutcome{}
		}
		if selectedArgs != nil {
			*selectedArgs = append(*selectedArgs, arg)
		}
		if c.ordinaryZeroOperand(at, node, arg, current) {
			if selectedArgs != nil && current.revision == 0 {
				// Preserve the verified site without executing a completed call again.
				*selectedArgs = []flowir.OperandIR{arg}
			}
			return failed(domainXMLOperand)
		}
		value, known := c.verifiedRuntimeOperand(at, statement, arg, current)
		if !known && index >= 2 {
			if reached == 1 {
				if key, ok := c.xmlReleaseKey(at, node, arg, current); ok {
					released, hasRelease = key, true
					continue
				}
			}
			value, known = c.xmlNumericOperand(at, node, arg, current)
		}
		if !known {
			return domainOutcome{}
		}
		values[index] = value
		switch index {
		case 0:
			if strings.HasSuffix(name, "_BYNAME") || values[0].IsConstant() {
				if hasRelease {
					if key, ok := xmlStorageKey(value); !ok || key == released {
						return domainOutcome{}
					}
				}
				document, known := c.storedXMLDocument(node, current, value)
				if !known {
					if selectedArgs != nil && c.xmlResourceExists(at, current, values[0]) {
						*selectedArgs = append(*selectedArgs, args[1])
					}
					return domainOutcome{}
				}
				values[0] = flowvalue.StringConstant(document)
			}
			if values[0].Kind != flowvalue.StringValue {
				return domainOutcome{}
			}
			if xmlproof.InvalidXMLDocument(values[0].Text) {
				return failed(domainXMLDocument)
			}
			if !xmlproof.ValidLiteralXMLDocument(values[0].Text) {
				return domainOutcome{}
			}
		case 1:
			if values[1].Kind != flowvalue.StringValue {
				return domainOutcome{}
			}
			if xmlproof.InvalidXMLXPath(values[1].Text) {
				return failed(domainXMLXPath)
			}
			nonElement = xmlproof.XMLXPathSelectsNonElement(values[0].Text, values[1].Text)
			attribute = xmlproof.XMLXPathSelectsAttribute(values[0].Text, values[1].Text)
			selected = nonElement || attribute || xmlproof.XMLXPathSelectsNodes(values[0].Text, values[1].Text)

			if !selected && baseName != "XML_SET" {
				return domainOutcome{}
			}
		case 2:
			if remove {
				return domainOutcome{}
			}
			if values[2].Kind != flowvalue.StringValue || !selected {
				return domainOutcome{}
			}
			switch baseName {
			case "XML_ADDATTRIBUTE":
				if xmlproof.InvalidXMLAttributeName(value.Text) {
					return failed(domainXMLContent)
				}
				if !xmlproof.XMLSimpleName(value.Text) {
					return domainOutcome{}
				}
			case "XML_ADDNODE":
				if xmlproof.InvalidXMLDocument(value.Text) {
					return failed(domainXMLContent)
				}
			}
		}
	}
	if remove || hasRelease {
		return domainOutcome{}
	}
	if !nonElement && !attribute && !xmlproof.XMLXPathSelectsSingleNode(values[0].Text, values[1].Text) &&
		(setAll >= len(values) || !values[setAll].Known() || values[setAll].Min <= 0 && values[setAll].Max >= 0) {
		return domainOutcome{}
	}
	if baseName == "XML_SET" {
		style := 0
		if len(values) > 4 {
			if !values[4].IsConstant() {
				return domainOutcome{}
			}
			style = values[4].Min
		}
		var cause domainFailure
		if xmlproof.XMLXPathSetNodeFails(values[0].Text, values[1].Text, values[2].Text, style) {
			cause |= domainXMLSetNode
		}
		if !nonElement && style == 2 && !strings.ContainsAny(values[2].Text, ":&") && xmlproof.InvalidXMLDocument("<r>"+values[2].Text+"</r>") {
			cause |= domainXMLContent
		}
		if cause != 0 {
			return failed(cause)
		}
		return domainOutcome{}
	}
	method := 3
	if baseName == "XML_ADDATTRIBUTE" {
		method = 4
	}
	if method < len(values) {
		if !values[method].IsConstant() || int32(values[method].Min) == 1 || int32(values[method].Min) == 2 {
			return domainOutcome{}
		}
	}
	if nonElement || attribute {
		return failed(domainXMLInsertion)
	}
	return domainOutcome{}
}

func xmlArgumentReadsDocument(arg flowir.OperandIR) bool {
	found := false
	visitExpressionCallNodes(arg.Arena, arg.Expression, func(call model.ExprNode) {
		if contracts.ExecutionFor(flowir.Key(arg.Arena.SymbolValue(call.Symbol()))).Operation == contracts.OpXML {
			found = true
		}
	})
	return found
}

func xmlStorageKey(value flowvalue.Value) (string, bool) {
	if value.IsConstant() {
		return strconv.Itoa(value.Min), true
	}
	return value.Text, value.Kind == flowvalue.StringValue
}

func (c abstractCheckContext) xmlResourceExists(at int, state flowstate.Reader, id flowvalue.Value) bool {
	key, ok := floweval.ResourceStateKeyValueForProfile(contracts.BuiltinResourceXML, id, flowcertificate.KernelProofProfile(state))
	if !ok {
		return false
	}
	present, found := state.LookupFact(flowstate.NewFactKey(key))
	return found && present.IsConstant() && present.Min == 1 && c.FactLineage().VerifyResourceOrigin(at, key, present)
}

func (c abstractCheckContext) xmlReleaseKey(at int, node flowcfg.Node, arg flowir.OperandIR, state flowstate.Reader) (string, bool) {
	call, ok := arg.Node()
	if !ok || call.Kind != model.ExprCall || call.Count != 1 {
		return "", false
	}
	name := flowir.FunctionReferenceName(arg.ArenaPolicy(), arg.Arena.SymbolValue(call.Symbol()))
	if name != "XML_RELEASE" || !floweval.BuiltinAvailableInState(name, state) || flowcertificate.AbstractBuiltinShadowed(state, name) || flowcfg.CfgNodeIR(node).MetadataBuiltinShadowed(name) {
		return "", false
	}
	id, known := c.verifiedRuntimeOperand(at, node.Plan().ID, arg.Subexpression(arg.Arena.ArgumentAt(int(call.Left))), state)
	if !known {
		return "", false
	}
	return xmlStorageKey(id)
}

func (c abstractCheckContext) xmlNumericOperand(at int, node flowcfg.Node, arg flowir.OperandIR, state *sequentialDiagnosticState) (flowvalue.Value, bool) {
	if !c.FactLineage().VerifyExpression(at, flowir.ExprRef{Arena: arg.Arena, ID: arg.Expression}) {
		return flowvalue.Unknown(), false
	}
	value, writes, ok, _ := pkexpr.ReplayOrderedNumericExpression(c.printOperandCertificate(node, arg, state), nil)
	if !ok {
		return flowvalue.Unknown(), false
	}
	for name, v := range writes {
		state.SetFact(flowstate.NewFactKey(name), flowvalue.Constant(v.Min))
	}
	return flowvalue.Constant(value.Min), true
}

func (c abstractCheckContext) xmlDivisionOperands(at int, node flowcfg.Node, state flowstate.Reader, fallback []flowir.OperandIR) []flowir.OperandIR {
	name := flowir.Key(node.Command())
	var reached []flowir.OperandIR
	if pkexpr.XMLAddOrRemove(name) {
		outcome := c.walkXMLMutation(at, node, name, cfgNodeAllOperands(node), state, &reached)
		if outcome.failure == domainXMLType {
			return nil
		}
	} else {
		ir := flowcfg.CfgNodeIR(node)
		if assignment, ok := ir.CachedAssignment(); ok && !node.RawStringAssignment {
			target, valid := assignment.Target.Node()
			if valid && target.Kind == model.ExprName && assignment.Operator == "=" {
				c.walkNestedXML(at, node, assignment.Value, state, &reached)
			}
		} else if flowir.PrintValueCommand(name) {
			for _, arg := range ordinaryPrintedOperands(ir) {
				if c.walkNestedXML(at, node, arg, state, &reached) || !c.ordinaryOperandCompletes(at, node, arg, state) {
					break
				}
			}
		}
	}
	if len(reached) == 0 {
		return fallback
	}
	return reached
}
