package proof

import (
	"strings"

	"github.com/prepaser/eracheck/internal/contracts"
	flowcertificate "github.com/prepaser/eracheck/internal/flow/internal/certificate"
	flowcfg "github.com/prepaser/eracheck/internal/flow/internal/cfg"
	floweval "github.com/prepaser/eracheck/internal/flow/internal/eval"
	flowir "github.com/prepaser/eracheck/internal/flow/internal/ir"
	flowstate "github.com/prepaser/eracheck/internal/flow/internal/state"
	flowvalue "github.com/prepaser/eracheck/internal/flow/internal/value"
	"github.com/prepaser/eracheck/internal/model"
	pkexpr "github.com/prepaser/eracheck/internal/proofkernel/expr"
	proofsource "github.com/prepaser/eracheck/internal/proofkernel/source"
	"github.com/prepaser/eracheck/internal/proofkernel/xmlproof"
)

func (c abstractCheckContext) CheckGuardedMethodChecks(at int, node flowcfg.Node, state flowstate.Reader) {
	c.checkGuardedMethodChecks(at, node, state, false, nil)
}

func (c abstractCheckContext) checkGuardedMethodChecks(at int, node flowcfg.Node, state flowstate.Reader, selectedFormatted bool, numericReady *bool) {
	ir := flowcfg.CfgNodeIR(node)
	if state == nil || ir.UncertainOperands() ||
		at < len(c.skipDisplay) && c.skipDisplay[at] == flowcfg.SkipDisplayOn && flowcfg.SkipDisplayOutputNode(c.nodes, at) {
		return
	}
	cache := runtimeCheckExecutionCache{captureState: true}
	statement := model.StatementID(ir.Index())
	type verifiedOperand struct {
		value flowvalue.Value
		valid bool
	}
	var entryValues map[string]verifiedOperand
	for _, index := range runtimeCheckIndexes(c.result, statement) {
		check := &c.result.RuntimeChecks[index]
		if check.ArgumentGuard == model.ArgumentGuardNone || !check.Suppressed || check.OnConstruction || check.DeferredFormatted {
			continue
		}
		if check.Site == 0 && (check.ArgumentGuard == model.ArgumentGuardArrayCopyName || check.ArgumentGuard == model.ArgumentGuardArrayCommand && check.ArrayCommandDynamic) {
			if failure, ok := evidenceAt[arrayCommandFailure](c.outcomes, at); ok && failure.guard == check.ArgumentGuard && check.GuardBuiltin == node.Command() {
				if c.commandRuntimeAdmission(node, state) {
					check.Candidate.Message = failure.message
					check.Suppressed = false
				}
				continue
			}
		}
		var execution runtimeCheckSiteExecution
		traced := false
		if !selectedFormatted {
			execution, traced = cache.Lookup(node, check.Site, state, c.runtimeProof)
		}
		if traced && execution.execution[execution.target].skipped {
			continue
		}
		callState := state
		if traced && execution.execution[execution.target].stateBefore != nil {
			callState = execution.execution[execution.target].stateBefore
		} else if !selectedFormatted && check.ArgumentGuard != model.ArgumentGuardArrayCommand && check.ArgumentGuard != model.ArgumentGuardBitCommand &&
			check.ArgumentGuard != model.ArgumentGuardArrayCopyName &&
			!(check.ArgumentGuard == model.ArgumentGuardXMLMutation && check.Site == 0 && flowir.Key(check.GuardBuiltin) == "XML_ADDATTRIBUTE") && floweval.StatementHasStateMutation(ir) {
			continue
		}
		name, args, ok := graphicsRuntimeCall(node, check.Site)
		if check.ArgumentGuard == model.ArgumentGuardArrayCommand || check.ArgumentGuard == model.ArgumentGuardBitCommand || check.ArgumentGuard == model.ArgumentGuardArrayCopyName {
			args = ir.CachedOperands().Slice()
		}
		if !ok || !strings.EqualFold(check.GuardBuiltin, name) {
			continue
		}
		if (check.ArgumentGuard == model.ArgumentGuardXMLGetSelector || check.ArgumentGuard == model.ArgumentGuardXMLGetXPath || check.ArgumentGuard == model.ArgumentGuardXMLInlineDocument || check.ArgumentGuard == model.ArgumentGuardXMLDocumentPayload || check.ArgumentGuard == model.ArgumentGuardXMLMutation || check.ArgumentGuard == model.ArgumentGuardXMLInsertion || check.ArgumentGuard == model.ArgumentGuardXMLSetNode || check.ArgumentGuard == model.ArgumentGuardDataTableType) && check.Site == 0 {
			args = cfgNodeAllOperands(node)
		}
		if strings.HasPrefix(flowir.Key(name), "XML_") && c.xmlMutationTypeRejected(name, args, callState) {
			continue
		}
		if (flowir.Key(name) == "XML_GET" || flowir.Key(name) == "XML_GET_BYNAME") && c.xmlGetOutputRejected(args, callState) {
			continue
		}
		var prefixState flowstate.Reader
		prefixChecked := false
		verifiedPrefix := func() flowstate.Reader {
			if prefixChecked {
				return prefixState
			}
			prefixChecked = true
			if !traced || execution.execution[execution.target].entryUnchanged {
				return nil
			}
			operands := flowcfg.CfgNodeEvaluatedOperands(node, false)
			if len(operands) != 2 || !flowir.PrintValueCommand(strings.TrimPrefix(flowir.Key(node.Command()), "DEBUG")) {
				return nil
			}
			first := operands[0]
			expression, ok := first.Node()
			if !ok || expression.Kind != model.ExprUnary || !floweval.IsIncrementOperator(first.Arena.SymbolValue(expression.Symbol())) {
				return nil
			}
			second, ok := operands[1].Node()
			if !ok || second.Kind != model.ExprCall || !strings.EqualFold(operands[1].Arena.SymbolValue(second.Symbol()), name) {
				return nil
			}
			statement := model.StatementID(ir.Index())
			value, _, ok := c.verifiedFormattedIncrement(at, statement, first, state)
			if !ok {
				return nil
			}
			sequential := cloneSequentialDiagnosticState(state)
			var memo *floweval.AbstractEvaluationMemo
			actual := applySequentialDiagnosticExpression(first.Arena, first.Expression, sequential, &memo, c.runtimeProof, statement)
			if flowvalue.SameProofValue(value, actual) {
				prefixState = sequential
			}
			return prefixState
		}

		verifiedValue := func(index int) (flowvalue.Value, bool) {
			if index >= len(args) || strings.TrimSpace(args[index].Source()) == "" {
				return flowvalue.Unknown(), false
			}
			arg := args[index]
			ref := arg
			if expression, ok := arg.Node(); ok && expression.Kind == model.ExprUnary && floweval.IsIncrementOperator(arg.Arena.SymbolValue(expression.Symbol())) {
				ref = arg.Subexpression(expression.Left)
			}
			var before flowvalue.Value
			var original bool
			if term, ok := ref.Node(); ok && term.Kind == model.ExprName && traced && execution.execution[execution.target].entryUnchanged {
				name := ref.Source()
				entry, cached := entryValues[name]
				if !cached {
					entry.value, entry.valid = c.verifiedRuntimeOperand(at, statement, ref, state)
					if entryValues == nil {
						entryValues = make(map[string]verifiedOperand)
					}
					entryValues[name] = entry
				}
				before, original = entry.value, entry.valid
			} else {
				before, original = c.verifiedRuntimeOperand(at, statement, ref, state)
			}
			current, preserved := before, original
			if traced && !execution.execution[execution.target].entryUnchanged {
				current, preserved = c.verifiedRuntimeOperand(at, model.StatementID(ir.Index()), ref, callState)
			}
			if !original || !preserved {
				return flowvalue.Unknown(), false
			}
			if !flowvalue.SameProofValue(before, current) {
				prefix := verifiedPrefix()
				if prefix == nil {
					return flowvalue.Unknown(), false
				}
				value, ok := c.verifiedRuntimeOperand(at, model.StatementID(ir.Index()), ref, prefix)
				if !ok || !flowvalue.SameProofValue(value, current) {
					return flowvalue.Unknown(), false
				}
			}
			if ref.Expression == arg.Expression {
				return current, true
			}
			expression := flowir.ExprRef{Arena: arg.Arena, ID: arg.Expression}
			certificate := floweval.BuildSourceProofCertificateWithSummaryDeclarationsOwner(expression, callState, arg.Source(),
				flowcertificate.SummaryDeclarationSource{Authority: c.runtimeProof, Owner: c.functionName, Statement: model.StatementID(ir.Index())}, c.functionName)
			value, valid, _ := verifyProofCertificateWithFailure(certificate)
			if !valid || !pkexpr.CertificatePrefixCompletes(flowcertificate.KernelProofCertificate(certificate), certificate.Root) {
				return flowvalue.Unknown(), false
			}
			return value, true
		}
		knownInteger := func(index, fallback int) (int, bool) {
			if index >= len(args) || strings.TrimSpace(args[index].Source()) == "" {
				return fallback, check.ArgumentGuard == model.ArgumentGuardArrayRange || check.ArgumentGuard == model.ArgumentGuardArrayExtrema || check.ArgumentGuard == model.ArgumentGuardArrayStart || check.ArgumentGuard == model.ArgumentGuardArraySelector || check.ArgumentGuard == model.ArgumentGuardArrayDynamicRange
			}
			value, ok := verifiedValue(index)
			return value.Min, ok && value.IsConstant()
		}
		rgbValue := func(index int) (flowvalue.Value, bool) {
			mutates := false
			for i := range index {
				mutates = mutates || floweval.ExpressionHasStateMutation(args[i].Arena, args[i].Expression)
			}
			if !mutates {
				return verifiedValue(index)
			}
			if !traced || !execution.execution[execution.target].entryUnchanged {
				return flowvalue.Unknown(), false
			}
			sequential := cloneSequentialDiagnosticState(callState)
			statement := model.StatementID(ir.Index())
			for i := range index {
				arg := args[i]
				if !floweval.ExpressionHasStateMutation(arg.Arena, arg.Expression) {
					if _, ok := c.verifiedRuntimeOperand(at, statement, arg, sequential); !ok {
						return flowvalue.Unknown(), false
					}
					continue
				}
				value, _, ok := c.verifiedFormattedIncrement(at, statement, arg, sequential)
				if !ok || !value.Known() || value.Min < 0 || value.Max > 255 {
					return flowvalue.Unknown(), false
				}
				var memo *floweval.AbstractEvaluationMemo
				actual := applySequentialDiagnosticExpression(arg.Arena, arg.Expression, sequential, &memo, c.runtimeProof, statement)
				if !flowvalue.SameProofValue(value, actual) {
					return flowvalue.Unknown(), false
				}
			}
			arg := args[index]
			if floweval.ExpressionHasStateMutation(arg.Arena, arg.Expression) {
				value, _, ok := c.verifiedFormattedIncrement(at, statement, arg, sequential)
				return value, ok
			}
			return c.verifiedRuntimeOperand(at, statement, arg, sequential)
		}
		arraySelectorReady := func() bool {
			if len(args) == 0 {
				return false
			}
			for _, arg := range args[1:] {
				if arg.Parsed && (floweval.ExpressionHasStateMutation(arg.Arena, arg.Expression) || floweval.ExpressionHasUnsafeCall(arg.Arena, arg.Expression, callState)) {
					return false
				}
			}
			node, ok := args[0].Node()
			if !ok {
				return false
			}
			if node.Kind == model.ExprName {
				return true
			}
			if node.Kind != model.ExprArray || check.ArrayLimit < 0 {
				return false
			}
			selectors := args[0].Arena.ArgSpan(node.Left, node.Count)
			var dimensions []int
			if len(selectors) > 1 {
				if c.runtimeProof == nil {
					return false
				}
				declaration, ok := c.runtimeProof.SummaryArrayDeclaration(c.functionName, args[0].Arena.SymbolValue(node.Symbol()))
				if !ok || len(declaration.Dimensions) != len(selectors) {
					return false
				}
				dimensions = declaration.Dimensions
			}
			for axis, id := range selectors {
				bound := check.ArrayLimit
				if len(dimensions) != 0 {
					bound = dimensions[axis]
				}
				selector := args[0].Subexpression(id)
				if term, ok := selector.Node(); ok && term.Kind == model.ExprUnary && floweval.IsIncrementOperator(selector.Arena.SymbolValue(term.Symbol())) {
					if !traced || !execution.execution[execution.target].entryUnchanged {
						return false
					}
					value, _, valid := c.verifiedFormattedIncrement(at, model.StatementID(ir.Index()), selector, callState)
					if !valid || !value.Known() || value.Min < 0 || value.Max >= bound {
						return false
					}
					continue
				}
				before, original := c.verifiedRuntimeOperand(at, model.StatementID(ir.Index()), selector, state)
				value, known := before, original
				if traced && !execution.execution[execution.target].entryUnchanged {
					value, known = c.verifiedRuntimeOperand(at, model.StatementID(ir.Index()), selector, callState)
				}
				if !original || !known || !flowvalue.SameProofValue(before, value) || !value.Known() ||
					value.Min < 0 || value.Max >= bound {
					return false
				}
			}
			return true
		}
		xmlFailure := func(failure domainFailure) {
			var outcome domainOutcome
			var ok bool
			if check.Site == 0 && flowir.Key(node.Command()) == flowir.Key(name) {
				outcome, ok = evidenceAt[domainOutcome](c.outcomes, at)
				ok = ok && outcome.arena == nil
			}
			if !ok && check.Site != 0 {
				outcome, ok = c.retainedXMLCall(at, name, args)
			}
			if !ok {
				outcome = c.xmlMutationPrefix(at, node, name, args, callState)
			}
			check.Suppressed = !outcome.Failed() || outcome.failure&failure == 0
		}
		switch check.ArgumentGuard {
		case model.ArgumentGuardArrayCopyName:
			if !c.commandTypeAdmission(node, state) || !c.commandRuntimeAdmission(node, state) {
				continue
			}
			message, failed := c.arrayCopyFailure(at, node, state, args)
			if failed {
				check.Candidate.Message = message
			}
			check.Suppressed = !failed
		case model.ArgumentGuardNumericValue:
			count := check.GuardOperands.Count
			var buffer [3]flowvalue.Value
			if count <= 0 || count > len(buffer) || count > len(args) || check.GuardOperands.Index < 0 || check.GuardOperands.Index >= count {
				continue
			}
			values := buffer[:count]
			ready := true
			for i := range values {
				if floweval.ExpressionHasStateMutation(args[i].Arena, args[i].Expression) && (!selectedFormatted || i != len(args)-1) {
					ready = false
					break
				}
				value, known := verifiedValue(i)
				if !known || !value.Known() {
					ready = false
					break
				}
				values[i] = value
			}
			if !ready {
				continue
			}
			if numericReady != nil {
				*numericReady = true
			}
			check.Suppressed = !numericArgumentInvalid(flowir.Key(check.GuardBuiltin), check.GuardOperands.Index, values)
		case model.ArgumentGuardXMLGetXPath:
			if c.runtimeProof == nil || traced && !execution.execution[execution.target].entryUnchanged {
				continue
			}
			check.Suppressed = c.xmlGetDiagnosticOutcome(at, node, flowir.Key(name), args, callState).failure != domainXMLXPath
		case model.ArgumentGuardXMLInlineDocument:
			if c.runtimeProof == nil || len(args) == 0 || traced && !execution.execution[execution.target].entryUnchanged {
				continue
			}
			if flowir.Key(name) == "XML_GET" {
				check.Suppressed = c.xmlGetDiagnosticOutcome(at, node, "XML_GET", args, callState).failure != domainXMLDocument
				continue
			}
			base := strings.TrimSuffix(flowir.Key(name), "_BYNAME")
			if base == "XML_ADDNODE" || base == "XML_ADDATTRIBUTE" || base == "XML_SET" {
				xmlFailure(domainXMLDocument)
				continue
			}
			methodIndex := -1
			if flowir.Key(name) == "XML_ADDNODE" && len(args) >= 4 {
				methodIndex = 3
			} else if flowir.Key(name) == "XML_ADDATTRIBUTE" && len(args) >= 5 {
				methodIndex = 4
			}
			if methodIndex >= 0 {
				if !args[methodIndex].Parsed || floweval.ExpressionHasStateMutation(args[methodIndex].Arena, args[methodIndex].Expression) || floweval.ExpressionHasUnsafeCall(args[methodIndex].Arena, args[methodIndex].Expression, callState) {
					continue
				}
				method, known := verifiedValue(methodIndex)
				if !known || !method.Known() {
					continue
				}
			}
			if flowir.Key(name) == "XML_REPLACE" {
				if len(args) < 3 || !args[2].Parsed || floweval.ExpressionHasStateMutation(args[2].Arena, args[2].Expression) || floweval.ExpressionHasUnsafeCall(args[2].Arena, args[2].Expression, callState) {
					continue
				}
				payload, known := verifiedValue(2)
				if !known || payload.Kind != flowvalue.StringValue || !xmlproof.ValidLiteralXMLDocument(payload.Text) {
					continue
				}
			}
			document, known := verifiedValue(0)
			check.Suppressed = !known || document.Kind != flowvalue.StringValue || !xmlproof.InvalidXMLDocument(document.Text)
		case model.ArgumentGuardXMLDocumentPayload:
			if c.runtimeProof == nil || len(args) < 2 || traced && !execution.execution[execution.target].entryUnchanged {
				continue
			}
			if check.Site == 0 && flowir.Key(node.Command()) == flowir.Key(name) {
				if outcome, ok := evidenceAt[domainOutcome](c.outcomes, at); ok && outcome.Failed() {
					check.Suppressed = outcome.failure&domainXMLDocument == 0
					continue
				}
			}
			if !args[0].Parsed || floweval.ExpressionHasStateMutation(args[0].Arena, args[0].Expression) || floweval.ExpressionHasUnsafeCall(args[0].Arena, args[0].Expression, callState) {
				continue
			}
			id, idKnown := verifiedValue(0)
			payload, payloadKnown := verifiedValue(1)
			if !idKnown || !payloadKnown || payload.Kind != flowvalue.StringValue || !xmlproof.InvalidXMLDocument(payload.Text) {
				continue
			}
			resource, ok := floweval.ResourceStateKeyValueForProfile(contracts.BuiltinResourceXML, id, flowcertificate.KernelProofProfile(state))
			if !ok {
				continue
			}
			present, found := callState.LookupFact(flowstate.NewFactKey(resource))
			check.Suppressed = !found || !present.IsConstant() || present.Min != 0 || !c.FactLineage().VerifyOrigin(at, resource, present)
		case model.ArgumentGuardXMLInsertion:
			if c.runtimeProof == nil || len(args) < 3 || traced && !execution.execution[execution.target].entryUnchanged {
				continue
			}
			xmlFailure(domainXMLInsertion)
		case model.ArgumentGuardXMLSetNode:
			if c.runtimeProof == nil || len(args) < 3 || len(args) > 5 || traced && !execution.execution[execution.target].entryUnchanged {
				continue
			}
			xmlFailure(domainXMLSetNode)
		case model.ArgumentGuardXMLMutation:
			if c.runtimeProof == nil || len(args) < 3 || traced && !execution.execution[execution.target].entryUnchanged {
				continue
			}
			xmlFailure(domainXMLContent)
		case model.ArgumentGuardDataTableType:
			if !check.PreconditionSatisfied {
				continue
			}
			if check.Site == 0 && flowir.Key(node.Command()) == "DT_COLUMN_ADD" {
				if outcome, ok := evidenceAt[domainOutcome](c.outcomes, at); ok && outcome.Failed() {
					check.Suppressed = outcome.failure&domainDTColumnType == 0
					continue
				}
			}
			value, known := verifiedValue(2)
			if (!known || !value.Tracked()) && len(args) > 2 {
				operand := args[2]
				term, parsed := operand.Node()
				if parsed && term.Kind == model.ExprCall && term.Count == 1 && flowir.Key(operand.Arena.SymbolValue(term.Symbol())) == "ABS" &&
					floweval.BuiltinAvailableInState("ABS", callState) && !flowcertificate.AbstractBuiltinShadowed(callState, "ABS") {
					arg := operand.Subexpression(operand.Arena.ArgumentAt(int(term.Left)))
					if input, valid := c.verifiedRuntimeOperand(at, statement, arg, callState); valid && input.IsConstant() {
						result, valid := pkexpr.BuiltinResultUnprofiled("ABS", []pkexpr.Value{flowcertificate.KernelProofValue(input)})
						if valid {
							value, known = flowcertificate.AbstractValueFromKernel(result), true
						}
					}
				}
			}
			if (!known || !value.Tracked()) && len(args) > 2 && c.runtimeProof != nil {
				operand := args[2]
				term, parsed := operand.Node()
				catalog := c.runtimeProof.DeclarationCatalog()
				if parsed && term.Kind == model.ExprName && catalog != nil {
					name := operand.Arena.SymbolValue(term.Symbol())
					scope := flowir.StatementFunctionOwner(ir)
					declarations := catalog.SourceDeclarations(proofsource.DeclarationConst, scope, name)
					if len(declarations) == 0 && len(catalog.SourceDeclarations(proofsource.DeclarationArray, scope, name)) == 0 {
						scope = ""
						declarations = catalog.SourceDeclarations(proofsource.DeclarationConst, scope, name)
					}
					if len(declarations) == 1 && !declarations[0].Ambiguous && declarations[0].Value.Kind == pkexpr.StringValue {
						if _, valid := catalog.IssueConstDeclaration(scope, name, declarations[0].Value); valid {
							value, known = flowcertificate.AbstractValueFromKernel(declarations[0].Value), true
						}
					}
				}
			}
			if !known || value.Kind != flowvalue.StringValue && !value.IsConstant() {
				continue
			}
			check.Suppressed = pkexpr.DataTableColumnTypeValid(flowcertificate.KernelProofValue(value))
		case model.ArgumentGuardXMLGetSelector:
			if c.runtimeProof == nil || len(args) < 3 || traced && !execution.execution[execution.target].entryUnchanged {
				continue
			}
			stable := true
			for _, index := range []int{0, 1, 3} {
				if index < len(args) && args[index].Parsed && (floweval.ExpressionHasStateMutation(args[index].Arena, args[index].Expression) || floweval.ExpressionHasUnsafeCall(args[index].Arena, args[index].Expression, callState)) {
					stable = false
					break
				}
			}
			if !stable {
				continue
			}
			document, known := verifiedValue(0)
			if !known {
				continue
			}
			documentReady := false
			if flowir.Key(name) == "XML_GET" && document.Kind == flowvalue.StringValue {
				documentReady = xmlproof.ValidLiteralXMLDocument(document.Text)
			} else {
				resource, ok := floweval.ResourceStateKeyValueForProfile(contracts.BuiltinResourceXML, document, flowcertificate.KernelProofProfile(state))
				if !ok {
					continue
				}
				present, found := callState.LookupFact(flowstate.NewFactKey(resource))
				documentReady = found && present.IsConstant() && present.Min == 1 && c.FactLineage().VerifyOrigin(at, resource, present)
			}
			path, pathKnown := verifiedValue(1)
			if !documentReady || !pathKnown || path.Kind != flowvalue.StringValue || !xmlproof.XMLXPathCanSelectNodes(path.Text) {
				continue
			}
			if len(args) > 3 {
				style, styleKnown := verifiedValue(3)
				if !styleKnown || !style.Known() {
					continue
				}
			}
			selector, selectorKnown := verifiedValue(2)
			check.Suppressed = !selectorKnown || !selector.IsConstant() || selector.Min != 0
		case model.ArgumentGuardRGB:
			ready := true
			for i := 0; i < check.GuardOperands.Count; i++ {
				value, known := rgbValue(i)
				ready = ready && known && value.Known() && value.Min >= 0 && value.Max <= 255
			}
			check.Suppressed = !ready
		case model.ArgumentGuardRGBValue:
			ready := true
			for i := 0; i < check.GuardOperands.Index; i++ {
				value, known := rgbValue(i)
				ready = ready && known && value.Known() && value.Min >= 0 && value.Max <= 255
			}
			if ready {
				value, known := rgbValue(check.GuardOperands.Index)
				ready = known && value.Known() && (value.Max < 0 || value.Min > 255)
			}
			check.Suppressed = !ready
		case model.ArgumentGuardNumeric:
			value, known := verifiedValue(0)
			check.Suppressed = !known || !value.Known()
		case model.ArgumentGuardOperands, model.ArgumentGuardBarLength:
			ready := len(args) >= check.GuardOperands.Count
			for i := 0; ready && i < check.GuardOperands.Count; i++ {
				_, ready = verifiedValue(i)
			}
			if ready && check.ArgumentGuard == model.ArgumentGuardBarLength {
				maximum, ok := verifiedValue(1)
				ready = ok && maximum.Known() && maximum.Min > 0
			}
			check.Suppressed = !ready
		case model.ArgumentGuardMask:
			ready := true
			for i := range args {
				if check.GuardOperands.Mask&(uint64(1)<<i) != 0 {
					_, ready = verifiedValue(i)
					if !ready {
						break
					}
				}
			}
			check.Suppressed = !ready
		case model.ArgumentGuardArrayRange:
			if check.ArrayLimit < 0 {
				continue
			}
			start, startKnown := knownInteger(2, 0)
			end, endKnown := knownInteger(3, check.ArrayLimit)
			_, exactKnown := knownInteger(4, 0)
			check.Suppressed = !startKnown || !endKnown || !exactKnown ||
				start < 0 || start > check.ArrayLimit || end < 0 || end > check.ArrayLimit || !arraySelectorReady()
		case model.ArgumentGuardArraySelector:
			ready := arraySelectorReady()
			start := check.GuardOperands.Count
			if start == 0 {
				start = 2
			}
			for i := start; ready && i < len(args); i++ {
				_, ready = knownInteger(i, 0)
			}
			check.Suppressed = !ready
		case model.ArgumentGuardBitCommand:
			bitIndex := check.GuardOperands.Index
			if bitIndex < 1 || bitIndex >= len(args) || !c.commandTypeAdmission(node, state) || !c.commandRuntimeAdmission(node, state) {
				continue
			}
			ready := true
			if bitIndex > 1 {
				target, targetParsed := args[0].Node()
				if !targetParsed || (target.Kind != model.ExprName && target.Kind != model.ExprArray) ||
					floweval.ExpressionHasStateMutation(args[0].Arena, args[0].Expression) ||
					floweval.ExpressionHasUnsafeCall(args[0].Arena, args[0].Expression, state) {
					continue
				}
				targetName := flowcertificate.ScopedVariableName(state, c.namePolicy, args[0].Arena.SymbolValue(target.Symbol()))
				_, targetRef := state.LookupFact(flowstate.NewFactKey("$CONTEXT:REF:" + targetName))
				if targetRef || !bitOperandIndependent(args[bitIndex], state, targetName) {
					continue
				}
				for i := 1; i < bitIndex; i++ {
					value, known := verifiedValue(i)
					if !known || !value.Known() || value.Min < 0 || value.Max >= 64 ||
						floweval.ExpressionHasStateMutation(args[i].Arena, args[i].Expression) {
						ready = false
						break
					}
				}
				if ready {
					sequential := cloneSequentialDiagnosticState(state)
					frontier := diagnosticCommandFrontier{context: c, at: at, node: node, incoming: state}
					ready = !frontier.bitTargetCannotComplete(args[0], sequential)
				}
			}
			if ready {
				value, known := verifiedValue(bitIndex)
				ready = known && value.Known() && (value.Max < 0 || value.Min >= 64)
			}
			check.Suppressed = !ready
		case model.ArgumentGuardArrayCommand:
			if len(args) == 0 || !c.commandTypeAdmission(node, state) || !c.commandRuntimeAdmission(node, state) {
				continue
			}
			target, valid := args[0].Node()
			if !valid || target.Kind != model.ExprName && target.Kind != model.ExprArray {
				continue
			}
			if target.Kind == model.ExprArray {
				ref := flowir.ExprRef{Arena: args[0].Arena, ID: args[0].Expression}
				certificate := floweval.BuildSourceProofCertificateWithSummaryDeclarationsOwner(ref, state, args[0].Source(),
					flowcertificate.SummaryDeclarationSource{Authority: c.runtimeProof, Owner: c.functionName, Statement: model.StatementID(ir.Index())}, c.functionName)
				if !pkexpr.CertifiesExpressionConstruction(flowcertificate.KernelProofCertificate(certificate)) {
					continue
				}
				for _, selector := range args[0].Arena.ArgSpan(target.Left, target.Count) {
					_, valid = c.verifiedRuntimeOperand(at, model.StatementID(ir.Index()), args[0].Subexpression(selector), state)
					if !valid {
						break
					}
				}
				if !valid {
					continue
				}
			}
			if check.ArrayCommandDynamic && name == "VARSET" && !traced && c.varSetBoundsInRange(node, args, state, check.ArrayLimit) {
				continue
			}
			if check.ArrayCommandDynamic {
				if !c.arrayCommandDeclarationCertified(args[0], check.ArrayLimit, check.ArrayString, check.ArrayCharacter) {
					continue
				}
				message, failed, arrayAccess := dynamicArrayCommandFailure(name, len(args), check.ArrayLimit, check.ArrayString, floweval.ResourceContractEngine(state), verifiedValue)
				if failed && check.ArrayCharacter && arrayAccess && !c.arrayCommandCharacterTargetReady(at, args[0], state) {
					failed = false
				}
				if failed {
					check.Candidate.Message = message
				}
				check.Suppressed = !failed
				continue
			}
			if name == "VARSET" || name == "CVARSET" {
				for index, argument := range args[1:] {
					if check.GuardOperands.Mask&(uint64(1)<<uint(index+1)) != 0 && argument.Parsed && (floweval.ExpressionHasStateMutation(argument.Arena, argument.Expression) || floweval.ExpressionHasUnsafeCall(argument.Arena, argument.Expression, state)) {
						valid = false
						break
					}
				}
				if !valid {
					continue
				}
			}
			values := make([]flowvalue.Value, len(args))
			for i := 1; i < len(args); i++ {
				if check.GuardOperands.Mask&(uint64(1)<<i) != 0 {
					values[i], valid = verifiedValue(i)
					if !valid {
						break
					}
				}
			}
			if !valid {
				continue
			}
			switch name {
			case "VARSET", "CVARSET":
				valid = c.varSetGuardReady(at, check, values, state)
			case "ARRAYREMOVE":
				if check.GuardOperands.Index == 2 {
					valid = values[1].Known() && int32(values[1].Min) >= 0
				}
			case "ARRAYSORT":
				if check.GuardOperands.Index == 3 {
					valid = values[2].Known() && int32(values[2].Min) >= 0
				}
			case "ARRAYSHIFT":
				if check.GuardOperands.Index >= 4 && len(args) > 3 {
					valid = values[3].Known() && int32(values[3].Min) >= 0
				}
				if valid && check.GuardOperands.Index == 5 && len(args) > 4 {
					valid = values[4].Known() && int32(values[4].Min) > 0
				}
			}
			if valid && check.ArrayCharacter {
				valid = c.arrayCommandCharacterTargetReady(at, args[0], state)
			}
			check.Suppressed = !valid
		case model.ArgumentGuardArrayDynamicRange:
			start, startKnown := knownInteger(2, 0)
			end, endKnown := knownInteger(3, check.ArrayLimit)
			_, exactKnown := knownInteger(4, 0)
			ready := startKnown && endKnown && exactKnown && arraySelectorReady()
			if check.GuardOperands.Index == 2 {
				ready = ready && (start < 0 || start > check.ArrayLimit)
			} else {
				ready = ready && start >= 0 && start <= check.ArrayLimit && (end < 0 || end > check.ArrayLimit)
			}
			check.Suppressed = !ready
		case model.ArgumentGuardArrayExtrema:
			end, known := knownInteger(check.GuardOperands.Index, check.ArrayLimit)
			check.Suppressed = !known || end < 0 || end > check.ArrayLimit || !arraySelectorReady()
		case model.ArgumentGuardArrayStart:
			_, known := knownInteger(check.GuardOperands.Index, 0)
			check.Suppressed = !known || !arraySelectorReady()
		}
	}
	c.suppressDataTableColumnTailChecks(node, statement)
}

func (c abstractCheckContext) verifiedRuntimeOperand(at int, statement model.StatementID, arg flowir.OperandIR, state flowstate.Reader) (flowvalue.Value, bool) {
	if !arg.Parsed || floweval.ExpressionHasUnsafeCall(arg.Arena, arg.Expression, state) ||
		floweval.ExpressionHasStateMutation(arg.Arena, arg.Expression) {
		return flowvalue.Unknown(), false
	}
	ref := flowir.ExprRef{Arena: arg.Arena, ID: arg.Expression}
	if !c.FactLineage().VerifyExpression(at, ref) {
		return flowvalue.Unknown(), false
	}
	value := floweval.EvalAbstractRuntimeReaderID(arg.Arena, arg.Expression, state, c.runtimeProof, statement)
	return c.verifyRuntimeOperandValue(statement, arg, state, value)
}

func (c abstractCheckContext) verifyRuntimeOperandValue(statement model.StatementID, arg flowir.OperandIR, state flowstate.Reader, value flowvalue.Value) (flowvalue.Value, bool) {
	ref := flowir.ExprRef{Arena: arg.Arena, ID: arg.Expression}
	certificate := floweval.BuildSourceProofCertificateWithSummaryDeclarationsOwner(ref, state, arg.Source(),
		flowcertificate.SummaryDeclarationSource{Authority: c.runtimeProof, Owner: c.functionName, Statement: statement}, c.functionName)
	verified, ok, _ := verifyProofCertificateWithFailure(certificate)
	if !ok || !flowvalue.SameProofValue(value, verified) || !pkexpr.CertificatePrefixCompletes(flowcertificate.KernelProofCertificate(certificate), certificate.Root) {
		return flowvalue.Unknown(), false
	}
	return value, true
}

func (c abstractCheckContext) verifiedSequentialOperand(at int, statement model.StatementID, arg flowir.OperandIR, state *sequentialDiagnosticState) (flowvalue.Value, bool) {
	if !floweval.ExpressionHasStateMutation(arg.Arena, arg.Expression) {
		return c.verifiedRuntimeOperand(at, statement, arg, state)
	}
	value, next, verified := c.verifiedFormattedIncrement(at, statement, arg, state)
	if !verified {
		return flowvalue.Unknown(), false
	}
	var memo *floweval.AbstractEvaluationMemo
	actual := applySequentialDiagnosticExpression(arg.Arena, arg.Expression, state, &memo, c.runtimeProof, statement)
	expression, _ := arg.Node()
	variable := arg.Arena.NodeAt(expression.Left)
	target := flowcertificate.ScopedVariableName(state, c.namePolicy, arg.Arena.SymbolValue(variable.Symbol()))
	after, known := flowstate.LookupAbstractWriteFact(state, target)
	return value, known && flowvalue.SameProofValue(value, actual) && flowvalue.SameProofValue(next, after)
}
