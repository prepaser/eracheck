package proof

import (
	"strings"

	"github.com/prepaser/eracheck/internal/contracts"
	flowcertificate "github.com/prepaser/eracheck/internal/flow/internal/certificate"
	flowcfg "github.com/prepaser/eracheck/internal/flow/internal/cfg"
	floweval "github.com/prepaser/eracheck/internal/flow/internal/eval"
	"github.com/prepaser/eracheck/internal/flow/internal/execution"
	flowir "github.com/prepaser/eracheck/internal/flow/internal/ir"
	flowreport "github.com/prepaser/eracheck/internal/flow/internal/report"
	flowstate "github.com/prepaser/eracheck/internal/flow/internal/state"
	flowvalue "github.com/prepaser/eracheck/internal/flow/internal/value"
	"github.com/prepaser/eracheck/internal/model"
	pkclaims "github.com/prepaser/eracheck/internal/proofkernel/claims"
	pkexpr "github.com/prepaser/eracheck/internal/proofkernel/expr"
	pkresource "github.com/prepaser/eracheck/internal/proofkernel/resource"
	pksummary "github.com/prepaser/eracheck/internal/proofkernel/summary/engine"
	graph "github.com/prepaser/eracheck/internal/proofkernel/summary/graph"
	pksyntax "github.com/prepaser/eracheck/internal/proofkernel/syntax"
)

func (c abstractCheckContext) dataTableOptionsRuntimeAdmitted(node flowcfg.Node, state flowstate.Reader) bool {
	if contracts.ExecutionFor(node.Command()).Operation != contracts.OpDataTableOptions || floweval.ResourceContractEngine(state) != "emuera-em" {
		return true
	}
	operands := cfgNodeAllOperands(node)
	syntaxPolicy := flowcfg.CfgNodeSyntaxPolicy(node)
	sources := make([]string, len(operands))
	for i, operand := range operands {
		sources[i] = operand.Source()
		if pksyntax.TrimSpace(sources[i], syntaxPolicy) == "" {
			return false
		}
	}
	return pkresource.DataTableOptionsArguments(sources, syntaxPolicy)
}

type dataTableArgumentOutcome struct {
	operands  []flowir.OperandIR
	names     [2]flowvalue.Value
	nameKnown [2]bool
	failure   string
	supported bool
	admitted  bool
}

type domainFailure uint16

const (
	domainXMLDocument domainFailure = 1 << iota
	domainXMLXPath
	domainXMLContent
	domainXMLInsertion
	domainXMLSetNode
	domainXMLOperand
	domainXMLType
	domainDTColumnType
	domainGraphics
)

type domainOutcome struct {
	execution.Outcome
	failure domainFailure
	name    string
	message string
	runtime numericFailureProof
	arena   *flowir.Arena
	operand model.ExprID
}

func (c abstractCheckContext) dataTableOptionsRuntimeOutcome(at int, node flowcfg.Node, state flowstate.Reader) dataTableArgumentOutcome {
	if contracts.ExecutionFor(node.Command()).Operation != contracts.OpDataTableOptions || c.runtimeProof == nil || floweval.ResourceContractEngine(state) != "emuera-em" {
		return dataTableArgumentOutcome{}
	}
	args := cfgNodeAllOperands(node)
	if !c.dataTableOptionsRuntimeAdmitted(node, state) {
		return dataTableArgumentOutcome{supported: true}
	}
	outcome := dataTableArgumentOutcome{supported: true, admitted: true}
	statement := model.StatementID(flowcfg.CfgNodeIR(node).Index())
	sequential := cloneSequentialDiagnosticState(state)
	outcome.operands = make([]flowir.OperandIR, 0, len(args))
	steps, _ := contracts.OperandSteps(contracts.OpDataTableOptions, 2, true)
	for _, step := range steps {
		index := step.Index
		arg := args[index]
		isString, known := c.operandStringType(arg, sequential)
		if known && !isString {
			if c.dataTableOptionsLiteralNumericName(node, arg, sequential) {
				outcome.names[index], outcome.nameKnown[index] = flowvalue.StringConstant(""), true
				outcome.operands = append(outcome.operands, arg)
				continue
			}
			expression, parsed := arg.Node()
			for parsed && expression.Kind == model.ExprUnary && arg.Arena.SymbolValue(expression.Symbol()) == "+" {
				expression, parsed = arg.Subexpression(expression.Left).Node()
			}
			invalidAccessor := parsed && (expression.Kind == model.ExprBinary || expression.Kind == model.ExprUnary || expression.Kind == model.ExprConditional)
			if parsed && expression.Kind == model.ExprCall {
				name := arg.Arena.SymbolValue(expression.Symbol())
				spec, builtin := flowir.BuiltinSpecForPolicy(c.namePolicy, name)
				shadow := c.runtimeProof.FunctionShadowAuthority
				invalidAccessor = builtin && spec.Kind&contracts.BuiltinMethod != 0 && spec.Return == contracts.BuiltinNumeric &&
					floweval.BuiltinAvailableInState(name, sequential) && !flowcertificate.AbstractBuiltinShadowed(sequential, name) &&
					!flowcfg.CfgNodeIR(node).MetadataBuiltinShadowed(name) && shadow != nil && shadow.ValidFor(c.namePolicy) && !shadow.Shadows(name, c.namePolicy)
			}
			if !invalidAccessor {
				return outcome
			}
			name := "column"
			if index == 0 {
				name = "table"
			}
			outcome.failure = "DT_COLUMN_OPTIONS " + name + " name must be a string"
			return outcome
		}
		outcome.operands = append(outcome.operands, arg)
		if !known || c.ordinaryZeroOperand(at, node, arg, sequential) {
			return outcome
		}
		value, complete := c.verifiedSequentialOperand(at, statement, arg, sequential)
		outcome.names[index], outcome.nameKnown[index] = value, complete
		if !complete && !c.ordinaryOperandCompletes(at, node, arg, sequential) {
			return outcome
		}
	}
	outcome.operands = append(outcome.operands, args[2:]...)
	return outcome
}

func (c abstractCheckContext) dataTableOptionsLiteralNumericName(node flowcfg.Node, operand flowir.OperandIR, state flowstate.Reader) bool {
	if !operand.Parsed || c.runtimeProof == nil {
		return false
	}
	return pkclaims.DataTableOptionsLiteralNumericName(c.printOperandCertificate(node, operand, state), c.runtimeProof.Runtime.ReduceArgumentOnLoad == model.ArgumentReduction("YES"))
}

func (c abstractCheckContext) dataTableOptionsExecution(at int, node flowcfg.Node, state flowstate.Reader) domainOutcome {
	if operands, ok := c.dataTableOptionsConstructionOperands(node); ok && c.ordinaryConstructionZero(node, operands, state) {
		return domainOutcome{Outcome: execution.Failure(execution.Construction, 0)}
	}
	arguments := c.dataTableOptionsRuntimeOutcome(at, node, state)
	if !arguments.supported {
		return domainOutcome{}
	}
	if !arguments.admitted {
		return domainOutcome{Outcome: execution.Rejection(execution.Construction)}
	}
	if arguments.failure != "" {
		failure := c.dataTableOptionsFailureWithArguments(at, node, state, arguments)
		return domainOutcome{Outcome: execution.Failure(execution.Runtime, len(arguments.operands)+1), message: failure.message}
	}
	operands := arguments.operands
	if len(operands) > 2 {
		operands = operands[:2]
	}
	if result := c.evaluateOperands(at, node, operands, state, skipArrayReads); result.Failed() {
		return domainOutcome{Outcome: result}
	}
	failure := c.dataTableOptionsFailureWithArguments(at, node, state, arguments)
	if failure.runtime.outcome.Completion == pkexpr.CompletionFailed {
		return domainOutcome{Outcome: execution.Failure(execution.Runtime, 3+failure.runtime.outcome.Failure.Operand), runtime: failure.runtime}
	}
	if failure.message != "" || failure.operand.Parsed {
		return domainOutcome{Outcome: execution.Failure(execution.Runtime, failure.reached), message: failure.message}
	}
	return domainOutcome{}
}

func (c abstractCheckContext) dataTableColumnAddExecution(at int, node flowcfg.Node, state flowstate.Reader) domainOutcome {
	if node.Command() != "DT_COLUMN_ADD" || c.runtimeProof == nil ||
		!floweval.BuiltinAvailableInState("DT_COLUMN_ADD", state) ||
		flowcertificate.AbstractBuiltinShadowed(state, "DT_COLUMN_ADD") || flowcfg.CfgNodeIR(node).MetadataBuiltinShadowed("DT_COLUMN_ADD") {
		return domainOutcome{}
	}
	args := cfgNodeAllOperands(node)
	if len(args) < 2 || len(args) > 4 {
		return domainOutcome{}
	}
	statement := model.StatementID(flowcfg.CfgNodeIR(node).Index())
	potentialFault := false
	for _, operand := range args {
		if execution.Inspect(operand)&(execution.Division|execution.Call|execution.Index|execution.Mutation) != 0 {
			potentialFault = true
			break
		}
	}
	if !potentialFault {
		if len(args) < 3 || !args[2].Parsed {
			return domainOutcome{}
		}
		value := floweval.EvalAbstractRuntimeReaderID(args[2].Arena, args[2].Expression, state, c.runtimeProof, statement)
		if value.Kind != flowvalue.StringValue && !value.IsConstant() || pkexpr.DataTableColumnTypeValid(flowcertificate.KernelProofValue(value)) {
			return domainOutcome{}
		}
	}
	for _, arg := range args {
		if !arg.Parsed || !pkexpr.CertifiesExpressionConstruction(c.printOperandCertificate(node, arg, state)) {
			return domainOutcome{}
		}
	}
	if c.ordinaryZeroOperand(at, node, args[0], state) {
		return domainOutcome{Outcome: execution.Failure(execution.Runtime, 1)}
	}
	if len(args) >= 3 {
		value := floweval.EvalAbstractRuntimeReaderID(args[2].Arena, args[2].Expression, state, c.runtimeProof, statement)
		invalid := (value.Kind == flowvalue.StringValue || value.IsConstant()) && !pkexpr.DataTableColumnTypeValid(flowcertificate.KernelProofValue(value))
		zero := c.ordinaryZeroOperand(at, node, args[2], state)
		if invalid || zero {
			column, columnOK := c.verifiedRuntimeOperand(at, statement, args[1], state)
			table, tableOK := c.verifiedRuntimeOperand(at, statement, args[0], state)
			if columnOK && tableOK && column.Kind == flowvalue.StringValue && table.Kind == flowvalue.StringValue {
				certificate, sourceAt, ok := c.dataTableOptionsSourceCFG(node, state)
				if ok && c.dataTableOptionsVerifier(certificate).TypeValidationReached(sourceAt) {
					if zero {
						return domainOutcome{Outcome: execution.Failure(execution.Runtime, 3)}
					}
					verified, complete := c.verifiedRuntimeOperand(at, statement, args[2], state)
					if complete && !pkexpr.DataTableColumnTypeValid(flowcertificate.KernelProofValue(verified)) {
						return domainOutcome{Outcome: execution.Failure(execution.Runtime, 3), failure: domainDTColumnType}
					}
				}
			}
		}
	}
	table, known := c.verifiedRuntimeOperand(at, statement, args[0], state)
	if !known || table.Kind != flowvalue.StringValue {
		return domainOutcome{}
	}
	key, known := floweval.ResourceStateKeyValueForProfile(contracts.BuiltinResourceDataTable, table, flowcertificate.KernelProofProfile(state))
	present, found := state.LookupFact(flowstate.NewFactKey(key))
	if !known || !found || !present.IsConstant() || present.Min != 1 || !c.FactLineage().VerifyResourceOrigin(at, key, present) {
		return domainOutcome{}
	}
	if c.ordinaryZeroOperand(at, node, args[1], state) {
		return domainOutcome{Outcome: execution.Failure(execution.Runtime, 2)}
	}
	return domainOutcome{}
}

type dataTableOptionsFailure struct {
	message string
	runtime numericFailureProof
	operand flowir.OperandIR
	reached int
}

func (c abstractCheckContext) reportDataTableOptionsFailure(at int, node flowcfg.Node, state flowstate.Reader) bool {
	if !verifiedNodeReachable(c.verifyReachable, at) {
		return false
	}
	var failure dataTableOptionsFailure
	if c.outcomes != nil {
		if outcome, ok := evidenceAt[domainOutcome](c.outcomes, at); ok && outcome.Failed() {
			for _, index := range runtimeCheckIndexes(c.result, model.StatementID(flowcfg.CfgNodeIR(node).Index())) {
				check := c.result.RuntimeChecks[index]
				if check.OnConstruction && !check.Suppressed && !check.Unreachable {
					return false
				}
			}
			failure.message, failure.runtime = outcome.message, outcome.runtime
		} else {
			failure = c.dataTableOptionsFailure(at, node, state)
		}
	} else {
		failure = c.dataTableOptionsFailure(at, node, state)
	}
	if failure.runtime.outcome.Completion == pkexpr.CompletionFailed {
		return c.reportOrderedFailure(node, failure.runtime)
	}
	if failure.message == "" {
		return false
	}
	c.stopFormattedRuntimeChecks(model.StatementID(flowcfg.CfgNodeIR(node).Index()), -1)
	Add(c.result, node.Location(), flowreport.Error, "ERA178", failure.message)
	return true
}

func (c abstractCheckContext) dataTableOptionsFailure(at int, node flowcfg.Node, state flowstate.Reader) dataTableOptionsFailure {
	return c.dataTableOptionsFailureWithArguments(at, node, state, c.dataTableOptionsRuntimeOutcome(at, node, state))
}

func (c abstractCheckContext) dataTableOptionsFailureWithArguments(at int, node flowcfg.Node, state flowstate.Reader, arguments dataTableArgumentOutcome) dataTableOptionsFailure {
	if contracts.ExecutionFor(node.Command()).Operation != contracts.OpDataTableOptions || c.runtimeProof == nil || floweval.ResourceContractEngine(state) != "emuera-em" || !verifiedNodeReachable(c.verifyReachable, at) {
		return dataTableOptionsFailure{}
	}
	operands := cfgNodeAllOperands(node)
	if !arguments.supported || !arguments.admitted {
		return dataTableOptionsFailure{}
	}
	statement := model.StatementID(flowcfg.CfgNodeIR(node).Index())
	steps, _ := contracts.OperandSteps(contracts.OpDataTableOptions, len(operands), true)
	defaults := make([]flowir.OperandIR, 0, (len(operands)-2)/2)
	for _, step := range steps {
		if step.Index < 2 || step.Role != contracts.OperandValue {
			continue
		}
		value := operands[step.Index]
		if !value.Parsed {
			return dataTableOptionsFailure{}
		}
		defaults = append(defaults, value)
		ref := flowir.ExprRef{Arena: value.Arena, ID: value.Expression}
		certificate := floweval.BuildSourceProofCertificateWithSummaryDeclarationsOwner(ref, state, value.Source(),
			flowcertificate.SummaryDeclarationSource{Authority: c.runtimeProof, Owner: c.functionName, Statement: statement}, c.functionName)
		kernel := flowcertificate.KernelProofCertificate(certificate)
		if c.runtimeProof.Runtime.ReduceArgumentOnLoad == model.ArgumentReduction("NO") {
			if !pkexpr.CertifiesUnreducedExpressionConstruction(kernel) {
				return dataTableOptionsFailure{}
			}
		} else if !pkexpr.CertifiesExpressionConstruction(kernel) {
			return dataTableOptionsFailure{}
		}
	}
	for _, index := range runtimeCheckIndexes(c.result, statement) {
		check := c.result.RuntimeChecks[index]
		if check.OnConstruction && !check.Suppressed && !check.Unreachable {
			return dataTableOptionsFailure{}
		}
	}
	if arguments.failure != "" {
		return dataTableOptionsFailure{message: arguments.failure, reached: len(arguments.operands) + 1}
	}
	names, nameKnown := arguments.names, arguments.nameKnown
	if !nameKnown[0] || !nameKnown[1] {
		for _, operand := range operands[:2] {
			if !operand.Parsed || floweval.ExpressionHasStateMutation(operand.Arena, operand.Expression) || floweval.ExpressionHasUnsafeCall(operand.Arena, operand.Expression, state) {
				return dataTableOptionsFailure{}
			}
		}
		for index := range names {
			if nameKnown[index] {
				continue
			}
			names[index], nameKnown[index] = c.verifiedRuntimeOperand(at, statement, operands[index], state)
			if nameKnown[index] && names[index].Kind != flowvalue.StringValue && c.dataTableOptionsLiteralNumericName(node, operands[index], state) {
				names[index] = flowvalue.StringConstant("")
			}
		}
	}
	table, column := names[0], names[1]
	if !nameKnown[0] || !nameKnown[1] || table.Kind != flowvalue.StringValue || column.Kind != flowvalue.StringValue {
		return dataTableOptionsFailure{}
	}
	key, known := floweval.ResourceStateKeyValueForProfile(contracts.BuiltinResourceDataTable, table, flowcertificate.KernelProofProfile(state))
	if !known {
		return dataTableOptionsFailure{}
	}
	present, found := state.LookupFact(flowstate.NewFactKey(key))
	if found && present.IsConstant() && present.Min == 0 && c.FactLineage().VerifyResourceOrigin(at, key, present) {
		return dataTableOptionsFailure{message: "DT_COLUMN_OPTIONS references a missing table", reached: 2}
	}
	if c.dataTableOptionsMissingColumn(node, operands, state) {
		return dataTableOptionsFailure{message: "DT_COLUMN_OPTIONS references a missing column", reached: 2}
	}
	columnProof, columnBound := c.dataTableOptionsColumnProof(at, node, state)
	numericColumn := columnBound && columnProof.reached(statement, false)
	stringColumn := columnBound && !numericColumn && columnProof.reached(statement, true)
	ordered := false
	if numericColumn {
		for _, operand := range defaults {
			if execution.Inspect(operand)&(execution.Mutation|execution.Division|execution.Index|execution.Call) != 0 {
				ordered = true
				break
			}
		}
	}
	if ordered {
		if c.result == nil {
			frozen := detachedProofState(state)
			columnProof.table = c.printOperandCertificate(node, operands[0], frozen)
			columnProof.column = c.printOperandCertificate(node, operands[1], frozen)
			if !columnProof.reached(statement, false) {
				return dataTableOptionsFailure{}
			}
		}
		proof, failure := c.orderedNumericOperandFailure(at, node, state, defaults, numericFailureProof{defaults: &columnProof})
		if failure.Kind != pkexpr.OrderedNoFailure {
			return dataTableOptionsFailure{runtime: proof}
		}
	}
	sequential := cloneSequentialDiagnosticState(state)
	for index, operand := range defaults {
		if !numericColumn && !stringColumn {
			break
		}
		isString, known := c.operandStringType(operand, sequential)
		if !known {
			break
		}
		if numericColumn && isString || stringColumn && !isString {
			return dataTableOptionsFailure{message: "DT_COLUMN_OPTIONS default value has the wrong type for the column", reached: 3 + index}
		}
		if pkexpr.HasLiteralZeroDivision(c.printOperandCertificate(node, operand, sequential)) {
			return dataTableOptionsFailure{operand: operand, reached: 3 + index}
		}
		if c.evaluateOperands(at, node, []flowir.OperandIR{operand}, sequential, skipArrayReads).Failed() {
			return dataTableOptionsFailure{operand: operand, reached: 3 + index}
		}
		if index+1 < len(defaults) {
			if _, complete := c.verifiedSequentialOperand(at, statement, operand, sequential); !complete && !c.ordinaryOperandCompletes(at, node, operand, sequential) {
				break
			}
		}
	}
	return dataTableOptionsFailure{}
}

type dataTableColumnProof struct {
	certificate graph.CFGCertificate
	at          int
	owner       string
	table       pkexpr.ExprCertificate
	column      pkexpr.ExprCertificate
	reduced     bool
	verifier    *pkclaims.DataTableColumnOutputVerifier
}

func (p dataTableColumnProof) reached(statement model.StatementID, stringColumn bool) bool {
	if stringColumn {
		return pkclaims.DataTableOptionsStringColumnReached(p.certificate, p.at, p.owner, uint64(statement), p.table, p.column, p.reduced, p.verifier)
	}
	return p.verifier.OptionsNumericID(p.at, p.table, p.column, p.reduced) ||
		pkclaims.DataTableOptionsNumericColumnReached(p.certificate, p.at, p.owner, uint64(statement), p.table, p.column, p.reduced, p.verifier)
}

func (c abstractCheckContext) dataTableOptionsConstructionOperands(node flowcfg.Node) ([]flowir.OperandIR, bool) {
	if node.Command() != "DT_COLUMN_OPTIONS" || c.runtimeProof == nil || c.runtimeProof.Profile != pkclaims.EngineEmueraEM {
		return nil, false
	}
	if c.runtimeProof.Runtime.ReduceArgumentOnLoad == model.ArgumentReduction("NO") {
		return nil, true
	}
	operands := cfgNodeAllOperands(node)
	var reduced []flowir.OperandIR
	for index, operand := range operands {
		source := strings.TrimSpace(operand.Source())
		role := contracts.DataTableOptionRole(index)
		if source == "" || role == contracts.OperandMetadata && !strings.EqualFold(source, "DEFAULT") {
			break
		}
		if role == contracts.OperandValue {
			reduced = append(reduced, operand)
		}
	}
	return reduced, true
}

func (c abstractCheckContext) dataTableOptionsMissingColumn(node flowcfg.Node, operands []flowir.OperandIR, state flowstate.Reader) bool {
	certificate, at, ok := c.dataTableOptionsSourceCFG(node, state)
	return ok && len(operands) >= 2 && c.dataTableOptionsVerifier(certificate).OptionsMissingColumn(at,
		c.printOperandCertificate(node, operands[0], state), c.printOperandCertificate(node, operands[1], state), c.runtimeProof.Runtime.ReduceArgumentOnLoad == model.ArgumentReduction("YES"))
}

func (c abstractCheckContext) dataTableOptionsSourceCFG(node flowcfg.Node, state flowstate.Reader) (graph.CFGCertificate, int, bool) {
	statement := uint64(flowcfg.CfgNodeIR(node).Index())
	identity := flowir.StatementFunctionIdentity(flowcfg.CfgNodeIR(node))
	profile := flowcertificate.KernelProofProfile(state)
	cache := c.dataTableOptionsCache
	if cache != nil && cache.sourceAuthority == c.runtimeProof.CfgAuthority && cache.sourceIdentity == identity && cache.profile == profile &&
		cache.sourceAuthority != nil && cache.sourceAuthority.Valid() && cache.sourceAuthority.Catalog() != nil && cache.sourceAuthority.Catalog().HasPrivateSnapshot() {
		at, ok := cache.positions[statement]
		return cache.sourceCertificate, at, ok
	}
	function, ok := c.dataTableOptionsSourceFunction(node)
	if !ok {
		return graph.CFGCertificate{}, 0, false
	}
	at, index := -1, 0
	positions := make(map[uint64]int)
	for _, line := range function.SourceLines {
		if !line.Active {
			continue
		}
		if line.Ambiguous {
			if at >= 0 {
				break
			}
			return graph.CFGCertificate{}, 0, false
		}
		positions[line.ID] = index
		if line.ID == statement {
			at = index
		}
		index++
	}
	if at < 0 {
		return graph.CFGCertificate{}, 0, false
	}
	certificate := graph.CFGCertificate{Nodes: function.CFG.Nodes, FunctionIdentity: function.CFG.FunctionIdentity,
		NamePolicy: c.namePolicy, SyntaxPolicy: c.runtimeProof.SyntaxPolicy, Profile: flowcertificate.KernelProofProfile(state), Authority: function.CFG.Authority}
	if cache != nil && certificate.Authority != nil && certificate.Authority.Valid() && certificate.Authority.Catalog() != nil && certificate.Authority.Catalog().HasPrivateSnapshot() {
		cache.sourceAuthority = c.runtimeProof.CfgAuthority
		cache.sourceIdentity = identity
		cache.sourceCertificate = certificate
		cache.profile = profile
		cache.positions = positions
	}
	return certificate, at, true
}

func (c abstractCheckContext) dataTableOptionsSourceFunction(node flowcfg.Node) (pksummary.SummaryFunction, bool) {
	function, ok := c.runtimeProof.CertificateSourceFunction(c.functionName)
	if !ok {
		function, ok = pksummary.CurrentSourceEvent(c.runtimeProof.CfgAuthority, c.functionName, flowir.StatementFunctionIdentity(flowcfg.CfgNodeIR(node)))
	}
	return function, ok
}

type dataTableOptionsVerifierCache struct {
	authority         *graph.CFGAuthority
	identity          string
	verifier          *pkclaims.DataTableColumnOutputVerifier
	sourceAuthority   *graph.CFGAuthority
	sourceIdentity    string
	sourceCertificate graph.CFGCertificate
	profile           pkclaims.EngineProfile
	positions         map[uint64]int
	xmlAuthority      *graph.CFGAuthority
	xmlIdentity       string
	xmlVerifier       *pkclaims.XMLStoredDocumentVerifier
}

func (c abstractCheckContext) dataTableOptionsVerifier(certificate graph.CFGCertificate) *pkclaims.DataTableColumnOutputVerifier {
	cache := c.dataTableOptionsCache
	if cache == nil || certificate.Authority == nil || certificate.Authority.Catalog() == nil ||
		!certificate.Authority.Catalog().HasPrivateSnapshot() {
		return pkclaims.NewDataTableColumnOutputVerifier(certificate, c.functionName)
	}
	if cache.authority != certificate.Authority || cache.identity != certificate.FunctionIdentity {
		cache.authority = certificate.Authority
		cache.identity = certificate.FunctionIdentity
		cache.verifier = pkclaims.NewDataTableColumnOutputVerifier(certificate, c.functionName)
	}
	return cache.verifier
}
