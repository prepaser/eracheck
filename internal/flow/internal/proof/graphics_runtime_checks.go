package proof

import (
	graph "github.com/prepaser/eracheck/internal/proofkernel/summary/graph"

	contracts "github.com/prepaser/eracheck/internal/contracts"

	flowcall "github.com/prepaser/eracheck/internal/flow/internal/call"

	flowcertificate "github.com/prepaser/eracheck/internal/flow/internal/certificate"

	flowcfg "github.com/prepaser/eracheck/internal/flow/internal/cfg"

	floweval "github.com/prepaser/eracheck/internal/flow/internal/eval"

	flowir "github.com/prepaser/eracheck/internal/flow/internal/ir"

	flowstate "github.com/prepaser/eracheck/internal/flow/internal/state"

	"strings"

	flowvalue "github.com/prepaser/eracheck/internal/flow/internal/value"
	"github.com/prepaser/eracheck/internal/model"

	pkclaims "github.com/prepaser/eracheck/internal/proofkernel/claims"

	"github.com/prepaser/eracheck/internal/proofkernel/xmlproof"
)

func suppressGraphicsLazyRuntimeChecks(result *WorkResult, nodes []flowcfg.Node, states flowcfg.States, runtimeProof *flowcertificate.SourceAuthorities) {
	suppressGraphicsLazyRuntimeChecksWithEffects(result, nodes, states, runtimeProof, nil, "")
}

// Resource facts must survive every operand evaluated before their lookup.
func suppressGraphicsLazyRuntimeChecksWithEffects(
	result *WorkResult,
	nodes []flowcfg.Node,
	states flowcfg.States,
	runtimeProof *flowcertificate.SourceAuthorities,
	effects map[string]flowcall.Summary,
	owner string,
) {
	if result == nil || len(result.RuntimeChecks) == 0 {
		return
	}
	executionCache := runtimeCheckExecutionCache{}
	var columnOutput *pkclaims.DataTableColumnOutputVerifier
	columnOutputReady := false
	for index, node := range nodes {
		state, reached := states.Reader(index)
		if !reached {
			continue
		}
		statement := model.StatementID(flowcfg.CfgNodeIR(node).Index())
		for _, checkIndex := range runtimeCheckIndexes(result, statement) {
			check := &result.RuntimeChecks[checkIndex]
			validation := check.PreconditionBuiltin
			expectedName := validation
			if base, suffix, ok := strings.Cut(validation, ":"); ok && suffix == "PAYLOAD" {
				expectedName = base
			}
			if expectedName == "" {
				continue
			}
			if expectedName == "DT_COLUMN_ADD" || expectedName == "DT_COLUMN_NAMES" {
				check.Suppressed = true
				if runtimeProof != nil {
					if !columnOutputReady {
						columnOutput = pkclaims.NewDataTableColumnOutputVerifier(graph.CFGCertificate{
							Nodes: runtimeFactLineageNodes(nodes), Profile: runtimeProof.Profile, NamePolicy: runtimeProof.NamePolicy,
							SyntaxPolicy: runtimeProof.SyntaxPolicy, Authority: runtimeProof.CfgAuthority,
							FunctionIdentity: flowir.StatementFunctionIdentity(flowcfg.CfgNodeIR(node)),
						}, owner, runtimeProof.VariableSizeCatalog)
						columnOutputReady = true
					}
					if expectedName == "DT_COLUMN_ADD" {
						ready := columnOutput.TypeValidationReached(index)
						check.PreconditionSatisfied = ready
						check.Suppressed = !ready || check.ArgumentGuard == model.ArgumentGuardDataTableType
					} else {
						check.Suppressed = !columnOutput.Overflow(index, check.ArrayLimit)
					}
				}
				continue
			}
			callName, operands, ok := graphicsRuntimeCall(node, check.Site)
			if !ok || flowir.Key(callName) != flowir.Key(expectedName) {
				continue
			}
			if check.Site == 0 && (flowir.Key(callName) == "XML_REPLACE" || flowir.Key(callName) == "XML_REPLACE_BYNAME" || validation == "XML_ADDNODE:PAYLOAD") {
				operands = cfgNodeAllOperands(node)
			}
			if validation == "XML_ADDNODE:PAYLOAD" {
				stable := true
				for _, position := range []int{0, 1, 3, 4} {
					if position >= len(operands) {
						continue
					}
					operand := operands[position]
					if !operand.Parsed || floweval.ExpressionHasStateMutation(operand.Arena, operand.Expression) || floweval.ExpressionHasUnsafeCall(operand.Arena, operand.Expression, state) {
						stable = false
						break
					}
				}
				if !stable {
					continue
				}
			}
			if floweval.LegacyWinAPIGraphicsGuard(callName, state) {
				check.Suppressed = true
				continue
			}
			check.Suppressed = true
			args := graphicsRuntimeArguments(operands, state, runtimeProof, statement)
			mutated := false
			for _, target := range graphicsRuntimeResourceTargets(callName, args, state) {
				if runtimeCheckEarlierResourceMutation(&executionCache, node, check.Site, state, runtimeProof, effects, target.family, target.key) {
					mutated = true
					break
				}
			}
			if mutated {
				continue
			}
			if graphicsRuntimeResourcePrefixMutates(callName, operands, args, state, effects) {
				continue
			}
			check.Suppressed = !provablyReadsBuiltinValidation(validation, args, state)
		}
	}
}

func graphicsRuntimeResourcePrefixMutates(
	name string,
	operands []flowir.OperandIR,
	args []flowvalue.Value,
	state flowstate.Reader,
	effects map[string]flowcall.Summary,
) bool {
	if state == nil || len(operands) == 0 || len(args) == 0 {
		return false
	}
	name = floweval.BuiltinPreconditionName(name)
	order := contracts.MethodArgumentOrder(name, len(operands), false)
	if len(order) == 0 {
		order = make([]int, len(operands))
		for index := range order {
			order[index] = index
		}
	}
	targets := graphicsRuntimeResourceTargets(name, args, state)
	if len(targets) == 0 {
		return false
	}
	last := targets[len(targets)-1].index
	for _, target := range targets {
		for _, index := range order {
			if index < 0 || index >= len(operands) {
				continue
			}
			operand := operands[index]
			if operand.Parsed && expressionResourcePrefixMutates(operand.Arena, operand.Expression, target.family, target.key, state, effects) {
				return true
			}
			if index == last {
				break
			}
		}
	}
	return false
}

type graphicsResourceTarget struct {
	family contracts.BuiltinResourceFamily
	index  int
	want   bool
	key    string
}

func graphicsRuntimeResourceTargets(name string, args []flowvalue.Value, state flowstate.Reader) []graphicsResourceTarget {
	name = floweval.BuiltinPreconditionName(name)
	var targets []graphicsResourceTarget
	add := func(family contracts.BuiltinResourceFamily, index int, want bool) {
		var key string
		if index < len(args) {
			key, _ = floweval.ResourceStateKeyValueForProfile(family, args[index], flowcertificate.KernelProofProfile(state))
		}
		targets = append(targets, graphicsResourceTarget{family: family, index: index, want: want, key: key})
	}
	switch name {
	case "GCREATE", "GCREATEFROMFILE", "GLOAD":
		add(contracts.BuiltinResourceGraphics, 0, false)
	case "SPRITEANIMECREATE":
		add(contracts.BuiltinResourceSprite, 0, false)
	case "SPRITECREATE":
		add(contracts.BuiltinResourceSprite, 0, false)
		add(contracts.BuiltinResourceGraphics, 1, true)
	case "GDRAWG", "GDRAWGWITHROTATE", "GDRAWGWITHMASK":
		add(contracts.BuiltinResourceGraphics, 0, true)
		add(contracts.BuiltinResourceGraphics, 1, true)
		if name == "GDRAWGWITHMASK" {
			add(contracts.BuiltinResourceGraphics, 2, true)
		}
	case "GDRAWSPRITE":
		add(contracts.BuiltinResourceGraphics, 0, true)
		add(contracts.BuiltinResourceSprite, 1, true)
	case "SPRITEANIMEADDFRAME":
		add(contracts.BuiltinResourceSprite, 0, true)
		add(contracts.BuiltinResourceGraphics, 1, true)
	case "SPRITEMOVE", "SPRITESETPOS", "SPRITEGETCOLOR", "CBGSETSPRITE":
		add(contracts.BuiltinResourceSprite, 0, true)
	case "XML_DOCUMENT":
		add(contracts.BuiltinResourceXML, 0, false)
	default:
		if family, ok := graphicsRuntimeResourceFamily(name); ok {
			add(family, 0, true)
		}
	}
	return targets
}

func runtimeCheckEarlierResourceMutation(
	cache *runtimeCheckExecutionCache,
	node flowcfg.Node,
	site uint32,
	state flowstate.Reader,
	runtimeProof *flowcertificate.SourceAuthorities,
	effects map[string]flowcall.Summary,
	family contracts.BuiltinResourceFamily,
	resource string,
) bool {
	if site == 0 || runtimeProof == nil {
		return false
	}
	result, ok := cache.Lookup(node, site, state, runtimeProof)
	if !ok {
		return false
	}
	target := result.execution[result.target]
	for index, call := range result.records {
		candidate := result.execution[index]
		if index == result.target || candidate.skipped || candidate.finishOrder == 0 || candidate.finishOrder >= target.startOrder ||
			runtimeCheckTextContains(call.Text, result.records[result.target].Text) ||
			!runtimeCheckGuardsCompatible(candidate.guards, target.guards) {
			continue
		}
		candidateArena := candidate.arena
		if candidateArena != nil && expressionResourcePrefixMutates(candidateArena, candidate.expression, family, resource, state, effects) {
			return true
		}
	}
	return false
}

func graphicsRuntimeResourceFamily(name string) (contracts.BuiltinResourceFamily, bool) {
	switch contracts.ExecutionFor(name).ResourceAccess {
	case contracts.AccessGraphics:
		return contracts.BuiltinResourceGraphics, true
	case contracts.AccessXML:
		return contracts.BuiltinResourceXML, true
	case contracts.AccessDataTable:
		return contracts.BuiltinResourceDataTable, true
	default:
		return contracts.BuiltinResourceNone, false
	}
}

func expressionResourcePrefixMutates(
	arena *flowir.Arena,
	id model.ExprID,
	family contracts.BuiltinResourceFamily,
	resource string,
	state flowstate.Reader,
	effects map[string]flowcall.Summary,
) bool {
	if arena == nil || !arena.Contains(id) {
		return false
	}
	node := arena.NodeAt(id)
	switch node.Kind {
	case model.ExprUnary:
		return expressionResourcePrefixMutates(arena, node.Left, family, resource, state, effects)
	case model.ExprBinary:
		if expressionResourcePrefixMutates(arena, node.Left, family, resource, state, effects) {
			return true
		}
		left := floweval.EvalAbstractReaderID(arena, node.Left, state)
		if _, short := floweval.AbstractShortCircuitValue(left, arena.SymbolValue(node.Symbol())); short {
			return false
		}
		return expressionResourcePrefixMutates(arena, node.Right, family, resource, state, effects)
	case model.ExprConditional:
		if expressionResourcePrefixMutates(arena, node.Left, family, resource, state, effects) {
			return true
		}
		condition := floweval.EvalAbstractReaderID(arena, node.Left, state)
		if condition.IsConstant() {
			selected := node.Third
			if condition.Min != 0 {
				selected = node.Right
			}
			return expressionResourcePrefixMutates(arena, selected, family, resource, state, effects)
		}
		return expressionResourcePrefixMutates(arena, node.Right, family, resource, state, effects) ||
			expressionResourcePrefixMutates(arena, node.Third, family, resource, state, effects)
	case model.ExprArray:
		for _, child := range arena.ArgSpan(node.Left, node.Count) {
			if expressionResourcePrefixMutates(arena, child, family, resource, state, effects) {
				return true
			}
		}
		return false
	case model.ExprCall:
		rawName := arena.SymbolValue(node.Symbol())
		name := flowir.FunctionReferenceName(flowstate.ReaderIdentifierPolicy(state), rawName)
		if name == "" && !flowstate.ReaderIdentifierPolicy(state).ForSourceNamesKnown() {
			name = flowir.Key(rawName)
		}
		spec, builtin := flowir.BuiltinSpecForPolicy(flowstate.ReaderIdentifierPolicy(state), name)
		builtin = builtin && spec.Kind&contracts.BuiltinMethod != 0 && floweval.BuiltinAvailableInState(name, state) && !flowcertificate.AbstractBuiltinShadowed(state, name)
		if builtin {
			callFamily, operation := floweval.ResourceOperation(name)
			if callFamily == family && flowcertificate.ResourceMutationOperation(operation) {
				if node.Count == 0 {
					return true
				}
				first := arena.ArgumentAt(int(node.Left))
				value := floweval.EvalAbstractReaderID(arena, first, state)
				key, known := floweval.ResourceStateKeyValueForProfile(family, value, flowcertificate.KernelProofProfile(state))
				if !known || resource == "" || key == resource {
					return true
				}
			} else if spec.Writes&resourceEffectMask(family) != 0 {
				return true
			}
		}
		if summary, found := effects[name]; found {
			if summaryResourcePrefixMutates(summary, family) {
				return true
			}
		} else if !builtin {
			return true
		}
		for _, child := range floweval.RuntimeEvaluatedCallArguments(arena, node, state) {
			if expressionResourcePrefixMutates(arena, child, family, resource, state, effects) {
				return true
			}
		}
	}
	return false
}

func summaryResourcePrefixMutates(summary flowcall.Summary, family contracts.BuiltinResourceFamily) bool {
	mask := resourceEffectMask(family)
	return mask != 0 && (summary.Effects|summary.UnknownEffects)&mask != 0
}

func resourceEffectMask(family contracts.BuiltinResourceFamily) contracts.EffectMask {
	switch family {
	case contracts.BuiltinResourceMap:
		return contracts.EffectMap
	case contracts.BuiltinResourceXML:
		return contracts.EffectXML
	case contracts.BuiltinResourceDataTable:
		return contracts.EffectDataTable
	case contracts.BuiltinResourceGraphics:
		return contracts.EffectGraphics
	case contracts.BuiltinResourceSprite:
		return contracts.EffectSprite
	default:
		return 0
	}
}

func provablyReadsBuiltinValidation(name string, args []flowvalue.Value, state flowstate.Reader) bool {
	name = floweval.BuiltinPreconditionName(name)
	if state == nil {
		return false
	}
	knownResource := func(family contracts.BuiltinResourceFamily, index int) (known, present bool) {
		if index < 0 || index >= len(args) {
			return false, false
		}
		key, ok := floweval.ResourceStateKeyValueForProfile(family, args[index], flowcertificate.KernelProofProfile(state))
		if !ok {
			return false, false
		}
		value, found := state.LookupFact(flowstate.NewFactKey(key))
		if !found || !value.IsConstant() || value.Min != 0 && value.Min != 1 {
			return false, false
		}
		return true, value.Min == 1
	}
	require := func(family contracts.BuiltinResourceFamily, index int, want bool) bool {
		known, present := knownResource(family, index)
		return known && present == want
	}
	requirePresent := func(family contracts.BuiltinResourceFamily, index int) bool {
		return require(family, index, true)
	}
	validInlineXML := func(index int) bool {
		return index >= 0 && index < len(args) && args[index].Kind == flowvalue.StringValue && xmlproof.ValidLiteralXMLDocument(args[index].Text)
	}
	xmlDocumentReady := func(byName bool) bool {
		if byName || len(args) == 0 || args[0].Kind != flowvalue.StringValue {
			return requirePresent(contracts.BuiltinResourceXML, 0)
		}
		return validInlineXML(0)
	}
	switch name {
	case "GCREATE", "GCREATEFROMFILE", "GLOAD", "SPRITEANIMECREATE", "SPRITECREATE", "GFILLRECTANGLE", "GDASHSTYLE", "GGETCOLOR", "GSETBRUSH", "GSETCOLOR", "GSETFONT", "GSETPEN", "GDRAWLINE", "GDRAWTEXT", "GSAVE", "GDRAWG", "GDRAWGWITHROTATE", "GDRAWGWITHMASK", "GDRAWSPRITE", "SPRITEANIMEADDFRAME", "SPRITEMOVE", "SPRITESETPOS", "SPRITEGETCOLOR", "CBGSETG", "CBGSETSPRITE":
		targets := graphicsRuntimeResourceTargets(name, args, state)
		if len(targets) == 0 {
			return false
		}
		for _, target := range targets {
			if !require(target.family, target.index, target.want) {
				return false
			}
		}
		return true
	case "GGETTEXTSIZE":
		return true
	case "XML_DOCUMENT":
		return require(contracts.BuiltinResourceXML, 0, false)
	case "XML_SET":
		return xmlDocumentReady(false)
	case "XML_GET", "XML_ADDNODE", "XML_ADDATTRIBUTE", "XML_REMOVENODE", "XML_REMOVEATTRIBUTE":
		return xmlDocumentReady(false)
	case "XML_GET_BYNAME", "XML_SET_BYNAME", "XML_ADDNODE_BYNAME", "XML_ADDATTRIBUTE_BYNAME",
		"XML_REMOVENODE_BYNAME", "XML_REMOVEATTRIBUTE_BYNAME":
		return xmlDocumentReady(true)
	case "XML_REPLACE":
		return len(args) >= 3 && validInlineXML(2) && xmlDocumentReady(false)
	case "XML_REPLACE_BYNAME":
		return len(args) >= 3 && validInlineXML(2) && xmlDocumentReady(true)
	case "XML_ADDNODE:PAYLOAD":
		return len(args) >= 3 && (len(args) < 4 || args[3].Known()) && (len(args) < 5 || args[4].Known()) && validInlineXML(0) && args[1].Kind == flowvalue.StringValue &&
			xmlproof.XMLXPathSelectsNodes(args[0].Text, args[1].Text)
	case "DT_CELL_GET", "DT_CELL_GETS", "DT_CELL_ISNULL", "DT_CELL_SET":
		return requirePresent(contracts.BuiltinResourceDataTable, 0)
	default:
		return false
	}
}

func graphicsRuntimeCall(node flowcfg.Node, site uint32) (string, []flowir.OperandIR, bool) {
	ir := flowcfg.CfgNodeIR(node)
	if site == 0 {
		operands := flowcfg.CfgNodeEvaluatedOperands(node, true)
		if len(operands) == 0 {
			operands = ir.CachedOperands().Slice()
		}
		return node.Command(), operands, true
	}
	if ir.Model == nil {
		return "", nil, false
	}
	record := ir.Model.Reader.StatementRef(model.StatementID(ir.Index()))
	if record == nil {
		return "", nil, false
	}
	detail, ok := ir.Model.Reader.StatementDetail(record.Detail)
	if !ok || site > uint32(detail.Calls.Count) || site == 0 {
		return "", nil, false
	}
	calls := ir.Model.Reader.ExpressionCalls(detail.Calls)
	call := calls[site-1]
	arguments := flowir.OperandView{Arena: ir.Model.Arena, Reader: ir.Model.Reader, Span: call.Arguments}.Slice()
	return ir.Model.Reader.Symbol(call.Target), arguments, true
}

func graphicsRuntimeArguments(operands []flowir.OperandIR, state flowstate.Reader, runtimeProof *flowcertificate.SourceAuthorities, statement model.StatementID) []flowvalue.Value {
	values := make([]flowvalue.Value, len(operands))
	for index, operand := range operands {
		if !operand.Parsed || operand.Arena == nil || !operand.Arena.Contains(operand.Expression) {
			values[index] = flowvalue.Unknown()
			continue
		}
		values[index] = floweval.EvalAbstractRuntimeReaderID(operand.Arena, operand.Expression, state, runtimeProof, statement)
	}
	return values
}
