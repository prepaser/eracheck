package proof

import (
	graph "github.com/prepaser/eracheck/internal/proofkernel/summary/graph"

	gate "github.com/prepaser/eracheck/internal/proofkernel/summary/gate"

	flowcall "github.com/prepaser/eracheck/internal/flow/internal/call"

	flowcertificate "github.com/prepaser/eracheck/internal/flow/internal/certificate"

	flowcfg "github.com/prepaser/eracheck/internal/flow/internal/cfg"

	floweval "github.com/prepaser/eracheck/internal/flow/internal/eval"

	flowgraph "github.com/prepaser/eracheck/internal/flow/internal/graph"

	flowir "github.com/prepaser/eracheck/internal/flow/internal/ir"

	flowreport "github.com/prepaser/eracheck/internal/flow/internal/report"

	flowstate "github.com/prepaser/eracheck/internal/flow/internal/state"

	"fmt"
	"maps"
	"math"
	"slices"
	"strings"

	"github.com/prepaser/eracheck/internal/contracts"
	"github.com/prepaser/eracheck/internal/flow/internal/execution"
	flowvalue "github.com/prepaser/eracheck/internal/flow/internal/value"
	"github.com/prepaser/eracheck/internal/model"

	pkform "github.com/prepaser/eracheck/internal/proofkernel/form"
	proofsource "github.com/prepaser/eracheck/internal/proofkernel/source"

	pkpolicy "github.com/prepaser/eracheck/internal/proofkernel/policy"
	pkvalue "github.com/prepaser/eracheck/internal/proofkernel/value"

	"github.com/prepaser/eracheck/internal/proofkernel/summary/application"
	pksummary "github.com/prepaser/eracheck/internal/proofkernel/summary/engine"
	"github.com/prepaser/eracheck/internal/runtimelex"
	"github.com/prepaser/eracheck/internal/stagemetrics"
)

type cfgAnalysis struct {
	scalarExcluded      []int
	nodes               []flowcfg.Node
	edges               []flowgraph.EdgeSet
	states              flowcfg.States
	reachable           []bool
	formCalls           []flowcall.Call
	terminalOutputs     []bool
	terminalCalls       []conditionalTerminalCall
	outcomes            *executionOutcomes
	displayConservative bool
	constants           flowvalue.Env
	invocations         map[flowir.Location][]flowcall.SummaryInvocation
	canFallThrough      bool
	available           map[string]bool
	closedProfile       bool
	engine              string
	syntaxPolicy        pkpolicy.SyntaxPolicy
	authority           *runtimeFactLineageVerifier
}

type functionCFGResult struct {
	analysis     cfgAnalysis
	at           flowir.Location
	displayName  string
	functionName string
	expression   bool
	dimensions   map[string][]int
	namedArrays  map[string][]int
}

func CheckCFGConfig(config CfgStreamConfig) {
	stream := newCFGStream(config)
	for index := 0; index < config.Source.LineCount(); index++ {
		stream.Consume(index, config.Source.Line(index))
	}
	stream.Finish()
	stream.Scratch.ReleaseMapStates()
}

type CfgStreamConfig struct {
	StageTimer              *stagemetrics.Collector                                    `json:"-"`
	Result                  *WorkResult                                                `json:"-"`
	Path                    string                                                     `json:"-"`
	Source                  *flowir.Source                                             `json:"-"`
	Dimensions, NamedArrays map[string][]int                                           `json:"-"`
	GlobalDecls             map[string]flowir.GlobalDecl                               `json:"-"`
	FunctionLocalDecls      map[string]map[string]flowir.LocalDecl                     `json:"-"`
	GlobalConstants         map[string]int                                             `json:"-"`
	Functions               map[string]flowir.Function                                 `json:"-"`
	InvalidFunctionHeaders  map[flowir.Location]bool                                   `json:"-"`
	Summaries, SymbolFacts  flowvalue.Env                                              `json:"-"`
	Available               map[string]bool                                            `json:"-"`
	Calls                   *[]flowcall.Call                                           `json:"-"`
	DeadLines               map[flowir.Location]bool                                   `json:"-"`
	ClosedProfile           bool                                                       `json:"-"`
	Engine                  string                                                     `json:"-"`
	Effects                 map[string]flowcall.Summary                                `json:"-"`
	Invocations             map[flowir.Location][]flowcall.SummaryInvocation           `json:"-"`
	Scratch                 *flowcfg.Frame                                             `json:"-"`
	Metrics                 *flowreport.Metrics                                        `json:"-"`
	Authority               *flowcall.Lookup                                           `json:"-"`
	FunctionFilter          map[string]bool                                            `json:"-"`
	FunctionLines           map[int]bool                                               `json:"-"`
	Report                  bool                                                       `json:"-"`
	ConfigBindings          map[model.StatementID]proofsource.ConstDeclarationEvidence `json:"-"`
	GlobalConfig            flowcertificate.ConfigConstants                            `json:"-"`
	ParameterizedGates      map[string]gate.ParameterizedReturnGate                    `json:"-"`
	NonReturningTargets     map[string]bool                                            `json:"-"`
	RuntimeProof            *flowcertificate.SourceAuthorities                         `json:"-"`
	NamePolicy              pkpolicy.NamePolicy                                        `json:"-"`
}

type cfgStream struct {
	CfgStreamConfig
	nodes                            []flowcfg.Node
	localDimensions                  map[string][]int
	consts                           map[string]int
	readonlyConsts                   map[string]int
	abstractConstants                flowvalue.Env
	readonly                         map[string]bool
	configConstants                  flowcertificate.ConfigConstantScope
	functionAt                       flowir.Location
	functionName, functionDisplay    string
	analyzeFunction, functionStarted bool
	skipDepth, flowDepth             int
	expressionFunction               bool
	hasStringReference               bool
}

func newCFGStream(config CfgStreamConfig) *cfgStream {
	consts, abstract, readonly := cfgConstantState(config.GlobalConstants)
	if config.Scratch == nil {
		config.Scratch = &flowcfg.Frame{}
	}
	config.Scratch.Engine = config.Engine
	config.Scratch.SyntaxPolicy = model.DefaultSyntaxPolicy()
	if config.Source != nil {
		config.Scratch.SyntaxPolicy = runtimeCheckModelSyntaxPolicy(config.Source.SyntaxPolicy)
	}
	config.Scratch.MapLeaseMetrics = config.Metrics
	config.Scratch.Reset()
	stream := &cfgStream{
		CfgStreamConfig: config, localDimensions: map[string][]int{},
		consts: consts, readonlyConsts: readonlyConstValues(consts, readonly),
		abstractConstants: abstract, readonly: readonly,
		configConstants: flowcertificate.NewConfigConstantScope(config.GlobalConfig),
		functionAt:      flowir.Location{File: config.Path, Line: 1, Column: 1},
		analyzeFunction: true,
	}
	setRuntimeAbstractFacts(stream.abstractConstants, config.RuntimeProof)
	return stream
}

func (s *cfgStream) Finish() {
	if s.functionStarted && s.InvalidFunctionHeaders[s.functionAt] {
		for _, node := range s.nodes {
			command := node.Command()
			forced := command == "IF" || command == "SIF" || command == "ELSEIF" || command == "SELECTCASE" || command == "CASE" || command == "LOOP"
			eager := command == "RETURNF" || command == "FOR" || command == "REPEAT" || command == "WHILE" || command == "VARSET" || command == "CVARSET" || strings.HasPrefix(command, "PRINT") && !strings.HasSuffix(command, "W")
			for _, index := range runtimeCheckIndexes(s.Result, model.StatementID(flowcfg.CfgNodeIR(node).Index())) {
				check := &s.Result.RuntimeChecks[index]
				if !s.expressionFunction || !check.OnConstruction || !forced && !(s.Result.LoadTimeReduction && eager) {
					check.Unreachable = true
				}
			}
		}
		return
	}
	if s.functionStarted && !s.analyzeFunction {
		return
	}
	finishFunctionCFG(cfgFinishConfig{
		result: s.Result, nodes: s.nodes, at: s.functionAt, name: s.functionName,
		function:    s.Functions[s.functionName],
		displayName: s.functionDisplay, expression: s.expressionFunction,
		dimensions: mergeDimensions(s.Dimensions, s.localDimensions), namedArrays: s.NamedArrays,
		constants: s.abstractConstants, summaries: s.Summaries, available: s.Available,
		calls: s.Calls, deadLines: s.DeadLines, closedProfile: s.ClosedProfile, engine: s.Engine,
		parameterizedGates:  s.ParameterizedGates,
		nonReturningTargets: s.NonReturningTargets,
		runtimeProof:        s.RuntimeProof,
		authority:           s.Authority,
		effects:             s.Effects, invocations: s.Invocations, report: s.Report,
		metrics: s.Metrics, scratch: s.Scratch, stageTimer: s.StageTimer,
		namePolicy: s.NamePolicy,
	})
}

func (s *cfgStream) StartFunction(line flowir.Statement) {
	s.Finish()
	s.nodes, s.flowDepth = recycleCFGNodeStorage(s.nodes), 0
	s.Scratch.Reset()
	resetCFGConstantState(s.consts, s.abstractConstants, s.readonly, s.GlobalConstants)
	setRuntimeAbstractFacts(s.abstractConstants, s.RuntimeProof)
	resetReadonlyConstValues(s.readonlyConsts, s.consts, s.readonly)
	s.configConstants.Reset(s.GlobalConfig)
	clear(s.localDimensions)
	st := line.Statement()
	s.functionAt, s.functionName = line.Location(), flowir.StateName(s.NamePolicy, pkpolicy.NameFunctions, st.Name)
	s.hasStringReference = s.HasStringReference()
	s.functionDisplay, s.expressionFunction = st.Name, false
	s.functionStarted = true
	s.analyzeFunction = (s.Report || s.FunctionFilter == nil || s.FunctionFilter[s.functionName]) && (s.FunctionLines == nil || s.FunctionLines[s.functionAt.Line])
	if f, ok := s.Functions[s.functionName]; ok && !f.Ambiguous {
		for _, parameter := range f.ParamNames {
			delete(s.consts, parameter)
			delete(s.readonlyConsts, parameter)
			delete(s.abstractConstants, parameter)
			delete(s.readonly, parameter)
			s.configConstants.Shadow(parameter)
		}
	} else {
		s.consts, s.readonlyConsts = map[string]int{}, map[string]int{}
		s.abstractConstants, s.readonly = flowvalue.Env{}, map[string]bool{}
	}
	if s.RuntimeProof != nil {
		if metadata, ok := s.RuntimeProof.CharacterArrayMetadata(s.functionName); ok {
			s.abstractConstants[flowvalue.AbstractCharacterArrayMetadataPrefix] = metadata
		}
	}
}

func setRuntimeAbstractFacts(values flowvalue.Env, proof *flowcertificate.SourceAuthorities) {
	if proof == nil {
		return
	}
	if proof.Runtime.Loaded {
		switch proof.Runtime.SPCharacters {
		case model.TriDisabled:
			values[flowvalue.AbstractSPCharacters] = flowvalue.Constant(0)
		case model.TriEnabled:
			values[flowvalue.AbstractSPCharacters] = flowvalue.Constant(1)
		}
	}
	switch proof.Runtime.SystemIgnoreTripleSymbol {
	case model.TriDisabled:
		values[flowvalue.AbstractIgnoreTripleSymbolFact] = flowvalue.Constant(0)
	case model.TriEnabled:
		values[flowvalue.AbstractIgnoreTripleSymbolFact] = flowvalue.Constant(1)
	}
}

func recycleCFGNodeStorage(nodes []flowcfg.Node) []flowcfg.Node {
	clearEnd := len(nodes)
	if clearEnd < cap(nodes) {
		clearEnd++
	}
	clear(nodes[:clearEnd])
	return nodes[:0]
}

func (s *cfgStream) Consume(sourceIndex int, line flowir.Statement) {
	st := line.Statement()
	switch st.Command {
	case "SKIPSTART":
		s.skipDepth++
		return
	case "SKIPEND":
		if s.skipDepth > 0 {
			s.skipDepth--
		}
		return
	}
	if s.skipDepth > 0 {
		return
	}
	if st.Kind == model.StatementFunction {
		s.StartFunction(line)
		return
	}
	if s.functionStarted && !s.analyzeFunction {
		return
	}
	if st.Command == "#FUNCTION" || st.Command == "#FUNCTIONS" {
		s.expressionFunction = true
	}
	s.ConsumeDeclaration(line)
	if st.Kind == model.StatementEmpty || st.Kind == model.StatementDirective {
		if st.Kind == model.StatementEmpty {
			if _, ok := floweval.IncrementTargetOperand(line); ok {
				node := s.BuildNode(sourceIndex, line)
				s.nodes = append(s.nodes, node)
				s.TransferConstants(line, node.Guarded)
			}
		}
		return
	}
	node := s.BuildNode(sourceIndex, line)
	s.nodes = append(s.nodes, node)
	s.TransferConstants(line, node.Guarded)
	s.UpdateFlowDepth(st.Command)
}

func (s *cfgStream) ConsumeDeclaration(line flowir.Statement) {
	if line.UncertainOperands() {
		return
	}
	declaration := line.CachedDeclaration()
	name, dims, isConst, ok := DimDecl(declaration, s.consts)
	if !ok {
		return
	}
	name = flowcertificate.ConfigConstantName(name, s.NamePolicy)
	delete(s.consts, name)
	delete(s.readonlyConsts, name)
	delete(s.readonly, name)
	delete(s.abstractConstants, name)
	s.configConstants.Shadow(name)
	if isConst {
		if value, ok := evaluatedConstLiteral(declaration, name, s.consts); ok {
			s.consts[name], s.readonly[name] = value, true
			s.readonlyConsts[name] = value
			s.abstractConstants[name] = flowvalue.Constant(value)
		}
	}
	if evidence, ok := s.ConfigBindings[model.StatementID(line.Index())]; ok {
		s.configConstants.Set(name, evidence)
	}
	if len(dims) > 0 && !DimHasOption(declaration, model.DeclarationRef) {
		s.localDimensions[name] = dims
	}
}

func (s *cfgStream) BuildNode(sourceIndex int, line flowir.Statement) flowcfg.Node {
	st := line.Statement()
	uncertain := line.UncertainOperands()
	var expression flowir.OperandIR
	if !uncertain {
		expression = line.CachedExpression()
		if expressionCommand(st.Command) && !expression.Parsed {
			expression = s.Scratch.Operand(st.Operands)
		}
	}
	constant, known := 0, false
	forEmpty, forKnown := false, false
	if st.Command == "FOR" {
		constants := s.consts
		if first, ok := line.CachedOperands().At(0); ok {
			function := s.Functions[s.functionName]
			for i, name := range function.ParamNames {
				if i < len(function.ParamRefs) && function.ParamRefs[i] && s.NamePolicy.Equal(pkpolicy.NameVariables, name, first.Name()) {
					constants = nil
					break
				}
			}
		}
		forEmpty, forKnown = flowcfg.ForRangeEmpty(line.CachedOperands(), constants)
	}
	var proofFacts flowcfg.ConditionProofFacts
	var configProof *flowcfg.ConfigConditionProof
	if flowir.ConditionCommand(st.Command) {
		constant, known = s.ConstantCondition(expression, line)
		if st.Command == "REPEAT" {
			known = false
			if expression.Parsed && !floweval.ExpressionHasStateMutation(expression.Arena, expression.Expression) {
				constant, known = floweval.EvalConstConditionID(expression.Arena, expression.Expression, nil)
			}
		}
		if known {
			proofFacts = captureConditionFacts(
				expression, floweval.MapStateView{Values: s.abstractConstants, NamePolicy: s.NamePolicy},
				integerFactReader(s.readonlyConsts), floweval.MapStateView{Values: s.SymbolFacts, NamePolicy: s.NamePolicy},
			)
			if evidence, ok := flowcertificate.ConfigConditionDeclarations(expression, s.configConstants, s.NamePolicy); ok {
				configProof = &flowcfg.ConfigConditionProof{Evidence: evidence}
			}
		}
	}
	guarded := len(s.nodes) > 0 && s.nodes[len(s.nodes)-1].Command() == "SIF"
	evaluated := flowir.OperandSpan{}
	rawStringAssignment := s.RawStringAssignment(line)
	if !uncertain {
		if rawStringAssignment {
			evaluated = s.Scratch.RawStringAssignmentOperands(line, true)
		} else {
			evaluated = s.Scratch.EvaluatedOperands(line, true)
			evaluated = s.Scratch.AppendAssignmentTargetOperands(line, evaluated)
		}
	}
	node := flowcfg.Node{
		Binding: execution.Resolve(line, st.Command), Source: s.Source, SourceIndex: uint32(sourceIndex), CommandName: st.Command,
		StatementKind: st.Kind, Target: st.Target, Expression: expression,
		Evaluated: evaluated, Scratch: s.Scratch,
		Constant: constant, ConstKnown: known, ForEmpty: forEmpty, ForKnown: forKnown,
		UncertainOperands: uncertain,
		Guarded:           guarded, ConditionTrue: -1, ProofFacts: proofFacts,
		ConfigProof:         configProof,
		RawStringAssignment: rawStringAssignment,
		StringMayAlias:      s.hasStringReference && (rawStringAssignment || s.StringAssignment(line)),
	}
	if !uncertain {
		if form, _, _, ok := line.CachedFormTarget(); ok && form.Complete && !form.Ambiguous && form.Operation != model.FormOperationNone {
			resolver := pkform.Resolver{
				Names: s.NamePolicy, Tokens: flowcfg.CfgNodeSyntaxPolicy(node),
				RuntimeCall: func(name string, arity int) bool {
					return s.RuntimeProof != nil && graph.CanFoldFormBuiltin(s.RuntimeProof.CfgAuthority, s.NamePolicy, flowcfg.CfgNodeSyntaxPolicy(node), s.RuntimeProof.Profile, name, arity)
				},
				IntegerCall: func(name string, args []int) (int, bool) {
					if s.RuntimeProof == nil {
						return 0, false
					}
					return graph.ConstantFormBuiltin(s.RuntimeProof.CfgAuthority, s.NamePolicy, flowcfg.CfgNodeSyntaxPolicy(node), s.RuntimeProof.Profile, name, args)
				},
				Variable: func(name string) (pkvalue.Value, bool) {
					shape, _ := s.RuntimeProof.CertificateVariableShape(s.functionName, name)
					return shape.ReadBinding()
				},
			}
			binding := resolver.Resolve(st.Operands)
			if form.Operation == model.FormOperationGoto {
				node.FormLabel = &binding
				node.Target = binding.Target
			} else if binding.Exact() {
				node.Target = binding.Target
			}
		}
		node.OptionalTargetAbsent = floweval.OptionalStaticTargetAbsent(st, s.ClosedProfile, s.Available, s.NamePolicy) || flowcfg.OptionalMethodTargetAbsent(node, s.RuntimeProof)
	}
	return node
}

func (s *cfgStream) RawStringAssignment(line flowir.Statement) bool {
	if line.Model != nil {
		if record := line.Model.Reader.StatementRef(model.StatementID(line.Index())); record != nil {
			if mode, hasAssignmentView := line.Model.Reader.AssignmentMode(record.Detail); hasAssignmentView {
				return mode == model.AssignmentText
			}
		}
	}
	assignment, ok := line.CachedAssignment()
	return ok && assignment.Operator == "=" && s.StringAssignment(line)
}

func (s *cfgStream) StringAssignment(line flowir.Statement) bool {
	assignment, ok := line.CachedAssignment()
	if !ok || assignment.Operator != "=" && assignment.Operator != "'=" || !assignment.Target.Parsed {
		return false
	}
	name := flowir.StateName(s.NamePolicy, pkpolicy.NameVariables, assignment.Target.Name())
	if name == "" {
		return false
	}
	if locals, authoritative := s.FunctionLocalDecls[s.functionName]; authoritative {
		if declaration, exists := locals[name]; exists {
			return declaration.TypeKnown && declaration.String
		}
	}
	if function, exists := s.Functions[s.functionName]; exists {
		for index, parameter := range function.ParamNames {
			if flowir.StateName(s.NamePolicy, pkpolicy.NameVariables, parameter) == name {
				typeKnown := len(function.ParamTypeKnown) == 0 || index < len(function.ParamTypeKnown) && function.ParamTypeKnown[index]
				return typeKnown && index < len(function.ParamStrings) && function.ParamStrings[index]
			}
		}
	}
	if global, ok := s.GlobalDecls[name]; ok {
		return global.Known && global.Decl.String
	}
	if base, _, qualified := flowir.SplitQualifiedLocalName(name); qualified {
		if !flowir.IsQualifiedLocalName(name) {
			return false
		}
		name = base
	}
	spec, ok := contracts.SystemVariable(name)
	return ok && spec.Writable && spec.Value == contracts.VariableString && spec.Available(s.Engine)
}

func (s *cfgStream) HasStringReference() bool {
	for _, declaration := range s.FunctionLocalDecls[s.functionName] {
		if !declaration.TypeKnown || declaration.Ref && declaration.String {
			return true
		}
	}
	if function, ok := s.Functions[s.functionName]; ok {
		for index := range function.ParamNames {
			unknown := len(function.ParamTypeKnown) != 0 && (index >= len(function.ParamTypeKnown) || !function.ParamTypeKnown[index])
			stringRef := index < len(function.ParamRefs) && function.ParamRefs[index] && (index >= len(function.ParamStrings) || function.ParamStrings[index])
			if unknown || stringRef {
				return true
			}
		}
	}
	return false
}

func captureConditionFacts(
	operand flowir.OperandIR,
	readers ...flowstate.Reader,
) flowcfg.ConditionProofFacts {
	if !operand.Parsed {
		return nil
	}
	reader := chainedStateReader{readers: readers}
	certificate := floweval.BuildProofCertificate(
		flowir.ExprRef{Arena: operand.Arena, ID: operand.Expression}, reader,
	)
	var facts flowcfg.ConditionProofFacts
	for _, node := range certificate.Nodes {
		if node.Kind == flowcertificate.ProofCertificateFact && node.Present {
			facts = append(facts, flowcfg.ConditionProofFact{Name: node.Symbol, Value: node.Value})
		}
	}
	slices.SortFunc(facts, func(left, right flowcfg.ConditionProofFact) int {
		return strings.Compare(left.Name, right.Name)
	})
	write := 0
	for read := range facts {
		if write > 0 && facts[write-1].Name == facts[read].Name {
			continue
		}
		facts[write] = facts[read]
		write++
	}
	return facts[:write]
}

func expressionCommand(command string) bool {
	switch command {
	case "SKIPDISP", "IF", "ELSEIF", "SELECTCASE", "WHILE", "REPEAT", "LOOP", "SIF":
		return true
	}
	return false
}

func (s *cfgStream) ConstantCondition(expression flowir.OperandIR, line flowir.Statement) (int, bool) {
	if line.UncertainOperands() || !expression.Parsed {
		return 0, false
	}
	if s.RuntimeProof != nil && s.RuntimeProof.SyntaxPolicy.Configured && strings.Contains(strings.ToUpper(expression.Source()), "__LINE__") {
		constants := maps.Clone(s.readonlyConsts)
		if constants == nil {
			constants = map[string]int{}
		}
		constants["__LINE__"] = 0
		if s.RuntimeProof.SyntaxPolicy.Debug {
			constants["__LINE__"] = line.Location().Line
		}
		if value, ok := floweval.EvalConstConditionID(expression.Arena, expression.Expression, constants); ok {
			return value, true
		}
	}
	if value, ok := floweval.EvalConstConditionID(
		expression.Arena, expression.Expression, s.readonlyConsts,
	); ok {
		return value, true
	}
	if value := floweval.EvalAbstractStateID(expression.Arena, expression.Expression, floweval.Context{
		Reader: floweval.MapTransferAccess(s.SymbolFacts, expression.Arena.ArenaPolicy()),
		Values: s.SymbolFacts, MapMode: true, RuntimeProof: s.RuntimeProof,
		Statement: model.StatementID(line.Index()),
	}); value.IsConstant() {
		return value.Min, true
	}
	return 0, false
}

func (s *cfgStream) TransferConstants(line flowir.Statement, guarded bool) {
	if line.UncertainOperands() {
		floweval.ClearMutable(s.consts, s.readonly)
		return
	}
	st := line.Statement()
	if s.flowDepth == 0 {
		switch {
		case !guarded:
			if name, value, ok := floweval.ConstantAssignment(st, s.consts); ok {
				s.consts[name] = value
			} else {
				s.TransferIncrementOrAssignment(st, guarded)
			}
		default:
			s.TransferIncrementOrAssignment(st, guarded)
		}
		floweval.ApplyBuiltinFlowIR(line, s.consts, s.readonly)
	} else {
		s.TransferIncrementOrAssignment(st, guarded)
		if invalidatesNestedConstants(st.Command) {
			floweval.ClearMutable(s.consts, s.readonly)
		}
	}
	callNames := line.MetadataEvaluatedCallNames()
	if floweval.InvalidatesEngineState(st.Command) || floweval.IsCallLike(st, callNames) {
		floweval.ClearMutable(s.consts, s.readonly)
	}
}

func invalidatesNestedConstants(command string) bool {
	if runtimelex.PrintDataCommand(command) {
		return true
	}
	switch command {
	case "VARSET", "CVARSET", "SETBIT", "CLEARBIT", "INVERTBIT", "SWAP", "TIMES",
		"ARRAYSHIFT", "ARRAYREMOVE", "ARRAYSORT", "ARRAYCOPY", "SPLIT", "HTML_TAGSPLIT",
		"STRDATA", "POWER", "PRINTCPERLINE", "SAVENOS", "SKIPDISP", "INPUT", "INPUTS",
		"TINPUT", "TINPUTS", "TONEINPUT", "TONEINPUTS", "ONEINPUT", "ONEINPUTS",
		"BINPUT", "BINPUTS", "ONEBINPUT", "ONEBINPUTS", "INPUTMOUSEKEY", "INPUTANY", "GETTIME",
		"GETMILLISECOND", "STRLEN", "STRLENFORM", "STRLENU", "STRLENFORMU", "DT_COLUMN_OPTIONS",
		"UPDATECHECK", "VARSIZE", "ENCODETOUNI":
		return true
	}
	return false
}

func (s *cfgStream) TransferIncrementOrAssignment(st flowir.SyntaxStatement, guarded bool) {
	if name, delta, ok := incrementOperation(st); ok {
		name = flowir.StateName(s.NamePolicy, pkpolicy.NameVariables, name)
		if value, known := s.consts[name]; known && !guarded && s.flowDepth == 0 {
			s.consts[name] = value + delta
		} else if !s.readonly[name] {
			delete(s.consts, name)
		}
	} else if name, ok := floweval.AssignmentName(st); ok {
		name = flowir.StateName(s.NamePolicy, pkpolicy.NameVariables, name)
		if s.readonly[name] {
			return
		}
		delete(s.consts, name)
	}
}

func (s *cfgStream) UpdateFlowDepth(command string) {
	switch command {
	case "IF", "SELECTCASE", "FOR", "REPEAT", "WHILE", "DO":
		s.flowDepth++
	case "ENDIF", "ENDSELECT", "NEXT", "REND", "WEND", "LOOP":
		if s.flowDepth > 0 {
			s.flowDepth--
		}
	}
}

func ReferencedGlobalConstants(source flowir.Source, globals map[string]int, policies ...pkpolicy.NamePolicy) map[string]int {
	referenced := map[string]int{}
	for i := 0; i < source.LineCount(); i++ {
		line := source.Line(i)
		visit := func(word string) {
			name := flowir.Key(word)
			if len(policies) > 0 {
				if normalized, ok := policies[0].Normalize(pkpolicy.NameVariables, word); ok {
					name = normalized
				}
			}
			if value, ok := globals[name]; ok {
				referenced[name] = value
			}
		}
		if expression := line.CachedExpression(); expression.Parsed {
			flowcfg.VisitOperandSymbols(expression, visit)
		}
		line.CachedOperands().Each(func(operand flowir.OperandIR) bool {
			flowcfg.VisitOperandSymbols(operand, visit)
			return true
		})
		line.CachedCallArguments().Each(func(operand flowir.OperandIR) bool {
			flowcfg.VisitOperandSymbols(operand, visit)
			return true
		})
		if assignment, ok := line.CachedAssignment(); ok {
			flowcfg.VisitOperandSymbols(assignment.Target, visit)
			flowcfg.VisitOperandSymbols(assignment.Value, visit)
		}
	}
	return referenced
}

func cfgConstantState(globals map[string]int) (map[string]int, flowvalue.Env, map[string]bool) {
	values := map[string]int{}
	abstract := flowvalue.Env{}
	readonly := map[string]bool{}
	resetCFGConstantState(values, abstract, readonly, globals)
	return values, abstract, readonly
}

func resetCFGConstantState(
	values map[string]int,
	abstract flowvalue.Env,
	readonly map[string]bool,
	globals map[string]int,
) {
	clear(values)
	clear(abstract)
	clear(readonly)
	values["__INT_MAX__"] = flowir.IntMax()
	values["__INT_MIN__"] = flowir.IntMin()
	readonly["__INT_MAX__"] = true
	readonly["__INT_MIN__"] = true
	for name, value := range globals {
		values[name] = value
		readonly[name] = true
	}
	abstract["__INT_MAX__"] = flowvalue.Constant(flowir.IntMax())
	abstract["__INT_MIN__"] = flowvalue.Constant(flowir.IntMin())
	abstract["__FUNCTION__"] = flowvalue.Unknown()
	abstract["CHARANUM"] = flowvalue.Interval(0, math.MaxInt32)
	abstract["ISTIMEOUT"] = flowvalue.Interval(0, 1)
}

func readonlyConstValues(values map[string]int, readonly map[string]bool) map[string]int {
	out := map[string]int{}
	resetReadonlyConstValues(out, values, readonly)
	return out
}

func resetReadonlyConstValues(
	out map[string]int,
	values map[string]int,
	readonly map[string]bool,
) {
	clear(out)
	for name := range readonly {
		if value, ok := values[name]; ok {
			out[name] = value
		}
	}
}

func incrementOperation(st flowir.SyntaxStatement) (string, int, bool) {
	text := strings.TrimSpace(st.Text)
	delta := 0
	switch {
	case strings.HasSuffix(text, "++"):
		delta = 1
		text = strings.TrimSpace(strings.TrimSuffix(text, "++"))
	case strings.HasSuffix(text, "--"):
		delta = -1
		text = strings.TrimSpace(strings.TrimSuffix(text, "--"))
	default:
		return "", 0, false
	}
	first, ok := st.LeadingToken()
	if !ok || first.Kind != model.TokenWord || text != first.Text {
		return "", 0, false
	}
	return flowir.Key(text), delta, true
}

func mergeDimensions(global, local map[string][]int) map[string][]int {
	if len(local) == 0 {
		return global
	}
	if len(global) == 0 {
		return local
	}
	out := make(map[string][]int, len(global)+len(local))
	for name, dims := range global {
		out[name] = dims
	}
	for name, dims := range local {
		out[name] = dims
	}
	return out
}

type cfgFinishConfig struct {
	function                flowir.Function
	stageTimer              *stagemetrics.Collector
	result                  *WorkResult
	nodes                   []flowcfg.Node
	at                      flowir.Location
	name, displayName       string
	expression              bool
	dimensions, namedArrays map[string][]int
	constants, summaries    flowvalue.Env
	available               map[string]bool
	calls                   *[]flowcall.Call
	deadLines               map[flowir.Location]bool
	closedProfile           bool
	engine                  string
	effects                 map[string]flowcall.Summary
	parameterizedGates      map[string]gate.ParameterizedReturnGate
	nonReturningTargets     map[string]bool
	invocations             map[flowir.Location][]flowcall.SummaryInvocation
	runtimeProof            *flowcertificate.SourceAuthorities
	namePolicy              pkpolicy.NamePolicy
	report                  bool
	metrics                 *flowreport.Metrics
	scratch                 *flowcfg.Frame
	authority               *flowcall.Lookup
}

func finishFunctionCFG(config cfgFinishConfig) {
	referenced := flowcfg.DirectReferencedFacts(config.nodes)
	floweval.ExpandReferencedFacts(referenced, config.summaries)
	authority := config.authority
	if authority != nil {
		authority = authority.SelectReferenced(referenced)
	}
	var constants flowvalue.Env
	if config.name != "" {
		functionName := flowvalue.StringConstant(config.displayName)
		facts := make(flowvalue.Env)
		facts["$CONTEXT:FUNCTION"] = functionName
		if config.runtimeProof != nil && config.runtimeProof.Runtime.SystemNoTarget != model.TriDisabled {
			facts["$CONTEXT:NO_IMPLICIT_TARGET"] = flowvalue.Constant(1)
		}
		for i, name := range config.function.ParamNames {
			if i < len(config.function.ParamRefs) && config.function.ParamRefs[i] {
				facts["$CONTEXT:HAS_REF"] = flowvalue.Constant(1)
				rank := -1
				if i < len(config.function.ParamDims) {
					rank = len(config.function.ParamDims[i])
				}
				facts["$CONTEXT:REF:"+flowir.StateName(config.namePolicy, pkpolicy.NameVariables, name)] = flowvalue.Constant(rank)
				if i < len(config.function.ParamTypeKnown) && config.function.ParamTypeKnown[i] && i < len(config.function.ParamStrings) && config.function.ParamStrings[i] {
					facts["$CONTEXT:REF_STRING:"+flowir.StateName(config.namePolicy, pkpolicy.NameVariables, name)] = flowvalue.Constant(1)
				}
			}
		}
		if _, builtin := config.constants["__FUNCTION__"]; builtin {
			facts["$CONTEXT:FUNCTION_VARIABLE"] = functionName
		}
		constants = flowcfg.ReferencedAbstractFactsView(referenced, config.constants, config.summaries, facts)
	} else {
		constants = flowcfg.ReferencedAbstractFactsForNames(referenced, config.constants, config.summaries)
	}
	analysis := cfgAnalysis{canFallThrough: true}
	if len(config.nodes) > 0 {
		finishFlow := config.stageTimer.Begin("cfg-propagate")
		analysis = analyzeFunctionCFGWithOwnershipMeasured(
			cfgAnalysisConfig{nodes: config.nodes, functionName: config.name, constants: constants,
				available: config.available, closedProfile: config.closedProfile, effects: config.effects,
				invocations: config.invocations, engine: config.engine, nonReturningTargets: config.nonReturningTargets, metrics: config.metrics, scratch: config.scratch,
				authority: authority, namePolicy: config.namePolicy, runtimeProof: config.runtimeProof},
		)
		finishFlow()
	}
	// A statically bound target may need local evidence for its selector,
	// but it already has a call edge in the project summary.
	for _, call := range analysis.formCalls {
		if index := analysis.authority.formNodeIndex(call.At); index >= 0 && analysis.nodes[index].TargetName() != "" {
			continue
		}
		*config.calls = append(*config.calls, call)
	}
	finished := functionCFGResult{
		analysis: analysis, at: config.at, displayName: config.displayName, functionName: config.name,
		expression: config.expression, dimensions: config.dimensions, namedArrays: config.namedArrays,
	}
	if !config.report {
		return
	}
	finishReport := config.stageTimer.Begin("proof-report")
	reportFinishedFunctionCFG(cfgFinishedReportConfig{
		result: config.result, finished: finished, deadLines: config.deadLines,
		effects: config.effects, parameterizedGates: config.parameterizedGates,
		nonReturningTargets: config.nonReturningTargets, invocations: config.invocations,
		runtimeProof: config.runtimeProof,
		namePolicy:   config.namePolicy,
	})
	finishReport()
}

type cfgFinishedReportConfig struct {
	result              *WorkResult
	finished            functionCFGResult
	deadLines           map[flowir.Location]bool
	effects             map[string]flowcall.Summary
	parameterizedGates  map[string]gate.ParameterizedReturnGate
	nonReturningTargets map[string]bool
	invocations         map[flowir.Location][]flowcall.SummaryInvocation
	runtimeProof        *flowcertificate.SourceAuthorities
	namePolicy          pkpolicy.NamePolicy
}

func reportFinishedFunctionCFG(config cfgFinishedReportConfig) {
	analysis := config.finished.analysis
	if len(analysis.nodes) > 0 {
		reportFunctionCFG(cfgReportConfig{
			result: config.result, analysis: analysis,
			dimensions: config.finished.dimensions, namedArrays: config.finished.namedArrays,
			effects: config.effects, parameterizedGates: config.parameterizedGates,
			nonReturningTargets: config.nonReturningTargets,
			invocations:         config.invocations, runtimeProof: config.runtimeProof,
			functionName: config.finished.functionName,
			namePolicy:   config.namePolicy,
		})
	}
	canFallThrough, reachable := analysis.canFallThrough, analysis.reachable
	hasReturnF := false
	for i, node := range analysis.nodes {
		if !reachable[i] {
			config.deadLines[node.Location()] = true
		}
		hasReturnF = hasReturnF || reachable[i] && node.Command() == "RETURNF"
	}
	if config.finished.expression && canFallThrough {
		if hasReturnF && config.runtimeProof != nil {
			for _, node := range analysis.nodes {
				if node.Command() == "SELECTCASE" || node.Command() == "ELSEIF" {
					if pksummary.ExhaustiveBranchReturns(config.runtimeProof.CfgAuthority, config.finished.functionName, fmt.Sprintf("%s:%d", config.finished.at.File, config.finished.at.Line)) {
						return
					}
					break
				}
			}
		}
		if hasReturnF {
			Add(config.result, config.finished.at, flowreport.Info, "ERA163", "expression function has a path that uses the implicit default return")
		} else {
			Add(config.result, config.finished.at, flowreport.Info, "ERA162", fmt.Sprintf("expression function %q uses the implicit default return on every returning path", config.finished.displayName))
		}
	}
}

func analyzeFunctionCFGWithOwnership(
	nodes []flowcfg.Node,
	functionName string,
	constants flowvalue.Env,
	available map[string]bool,
	closedProfile bool,
	effects map[string]flowcall.Summary,
	invocations map[flowir.Location][]flowcall.SummaryInvocation,
) cfgAnalysis {
	return analyzeFunctionCFGWithOwnershipMeasured(cfgAnalysisConfig{
		nodes: nodes, functionName: functionName, constants: constants, available: available,
		closedProfile: closedProfile, effects: effects, invocations: invocations,
	})
}

type cfgAnalysisConfig struct {
	nodes               []flowcfg.Node
	functionName        string
	constants           flowvalue.Env
	available           map[string]bool
	closedProfile       bool
	engine              string
	nonReturningTargets map[string]bool
	effects             map[string]flowcall.Summary
	invocations         map[flowir.Location][]flowcall.SummaryInvocation
	metrics             *flowreport.Metrics
	scratch             *flowcfg.Frame
	authority           *flowcall.Lookup
	namePolicy          pkpolicy.NamePolicy
	runtimeProof        *flowcertificate.SourceAuthorities
	hooks               flowcfg.Hooks
}

func analyzeFunctionCFGWithOwnershipMeasured(config cfgAnalysisConfig) cfgAnalysis {
	compiled := flowcfg.CompileFunctionWithOptions(config.nodes, config.available, config.nonReturningTargets, config.closedProfile, config.engine, config.namePolicy)
	nodes, edges, skipEdges := compiled.Nodes, compiled.Edges, compiled.SkipEdges
	terminalForms := make(map[int]graph.Node)
	for i, node := range nodes {
		if node.RawStringAssignment && config.runtimeProof != nil {
			target, ok := flowcertificate.RawFormattedCallTarget(flowcfg.CfgNodeIR(node))
			if summary, found := config.effects[target]; ok && found && flowcall.SummaryProvenNonReturning(summary) {
				invocation := flowcall.SummaryInvocation{Target: target}
				site, valid := flowcertificate.RuntimeFactCallSiteWitness(flowcfg.CfgNodeIR(node), node.Command(), invocation, flowcfg.CfgNodeSyntaxPolicy(node))
				if valid {
					site.Authority = config.runtimeProof.CfgAuthority
					site.Profile = config.runtimeProof.Profile
					site.BindProfile()
					if application.VerifyCallSite(site) {
						edges[i].Clear()
					}
				}
			}
		}
		all := config.invocations[node.Location()]
		for _, invocation := range all {
			if !flowcfg.PrintEvaluationIsCertain(nodes, i) {
				continue
			}
			if node.Command() == "DATAFORM" && !flowcfg.DataFormIsSoleEntry(nodes, i) {
				continue
			}
			if summary, ok := config.effects[invocation.Target]; ok && flowcall.SummaryProvenNonReturning(summary) && floweval.InvocationMustEvaluate(flowcfg.CfgNodeIR(node), invocation, all) {
				edges[i].Clear()
				if seed := AuthenticatedSummaryFormSeed(node, invocation); seed != nil {
					terminalForms[i] = graph.Node{Source: node.Text(), Target: invocation.Target, DynamicTarget: true, FormTarget: seed.Proof.Binding()}
				}
				break
			}
		}
	}
	flowcfg.ApplySIFEdges(nodes, edges, skipEdges)
	flowcfg.ApplyLoopTransfers(nodes, edges)
	loadTimeReduction := config.runtimeProof != nil && config.runtimeProof.Runtime.ReduceArgumentOnLoad == model.ArgumentReduction("YES")
	skipContext := flowcfg.SkipDisplayContext{
		Effects: config.effects, Invocations: config.invocations, Authority: config.runtimeProof, LoadTimeReduction: loadTimeReduction,
	}
	skipDisplay, _, displayReached := flowcfg.PropagateSkipDisplay(nodes, edges, config.constants, skipContext)
	terminalCalls, terminalReads := conditionalTerminalCalls(nodes, config.effects, config.invocations, config.runtimeProof)
	activeInvocations := config.invocations
	liveness := flowcfg.BuildAbstractLiveness(nodes, edges, config.constants)
	liveness.AddReads(terminalReads, edges)
	hooks := config.hooks
	if hooks == nil {
		hooks = newRuntimeCFGHooks(nodes, edges, config.constants, config.effects, config.invocations, config.runtimeProof, config.scratch)
	}
	propagation := flowcfg.AbstractCFGPropagationOptions{
		Liveness: liveness, FunctionName: config.functionName, Metrics: config.metrics,
		Scratch: config.scratch, Authority: config.authority, NamePolicy: config.namePolicy,
		RuntimeProof: config.runtimeProof, Hooks: hooks, SkipDisplay: skipDisplay,
	}
	states := flowcfg.PropagateAbstractCFGStateTableMeasuredWithOptions(nodes, edges, config.constants, config.effects, activeInvocations, propagation)
	verifier := &runtimeFactLineageVerifier{
		proof: config.runtimeProof, nodes: nodes, edges: edges, states: states, initial: config.constants,
		effects: config.effects, invocations: config.invocations, lineage: &runtimeLineageScratch{},
	}
	bindTerminalFormSources(verifier, terminalForms)
	var retained *flowir.Arena
	if config.scratch != nil {
		retained = config.scratch.RetainedExpressions
	}
	var valueSession *flowcfg.AbstractCFGSession
	var displaySession *flowcfg.SkipDisplaySession
	replay := config.hooks == nil
	if replay && config.runtimeProof != nil {
		authority := config.runtimeProof.CfgAuthority
		replay = authority != nil && authority.Valid() && authority.Catalog() != nil && authority.Catalog().HasPrivateSnapshot()
	}
	propagateDisplay := func(context flowcfg.SkipDisplayContext) ([]flowcfg.SkipDisplayState, []bool) {
		if displaySession != nil {
			display, _, reached := displaySession.Propagate(edges, context.TerminalOutputs, context.ProvenValue)
			return display, reached
		}
		display, _, reached := flowcfg.PropagateSkipDisplay(nodes, edges, config.constants, context)
		return display, reached
	}
	repropagate := func() {
		transferSkip := skipDisplay
		if len(skipContext.TerminalOutputs) != 0 {
			transferSkip = append([]flowcfg.SkipDisplayState(nil), skipDisplay...)
			for at, terminal := range skipContext.TerminalOutputs {
				if terminal {
					transferSkip[at] = flowcfg.SkipDisplayOn
				}
			}
		}
		if replay {
			if valueSession == nil {
				propagation.Scratch.ResetMapStateLeases()
				valueSession = flowcfg.NewAbstractCFGSession(nodes, edges, config.constants, config.effects, activeInvocations, propagation)
				displaySession = flowcfg.NewSkipDisplaySession(nodes, config.constants, skipContext)
			}
			states = valueSession.Propagate(transferSkip)
		} else {
			propagation.Scratch.ResetMapStateLeases()
			propagation.SkipDisplay = transferSkip
			states = flowcfg.PropagateAbstractCFGStateTableMeasuredWithOptions(nodes, edges, config.constants, config.effects, activeInvocations, propagation)
		}
		verifier.states = states
		verifier.lineage = &runtimeLineageScratch{sources: verifier.lineage.sources}
		bindTerminalFormSources(verifier, terminalForms)
	}
	displayConservative := false
	refineDisplay := func() {
		baseline := skipDisplay
		context := skipContext
		displayConservative = false
		for {
			context.ProvenValue = displayValueVerifier(verifier)
			refined, reached := propagateDisplay(context)
			if slices.Equal(refined, skipDisplay) {
				return
			}
			if !displayFlagsNarrowed(skipDisplay, refined, displayReached, reached) {
				displayConservative = true
				if !slices.Equal(skipDisplay, baseline) {
					skipDisplay = baseline
					repropagate()
				}
				return
			}
			skipDisplay, displayReached = refined, reached
			repropagate()
		}
	}
	refineDisplay()
	if refineSelectCFG(nodes, edges, states, verifier, config) {
		repropagate()
		refineDisplay()
	}
	var formCalls []flowcall.Call
	ordinaryTerminal := newOrdinaryTerminalPlan(config, verifier)
	checkBindings := true
	for {
		dirtyOrdinary := ordinaryTerminal.changed(verifier, skipDisplay, skipContext.TerminalOutputs)
		changed := false
		if checkBindings {
			changed = ordinaryTerminal.applyBindings(verifier)
			checkBindings = !replay
		}
		if changed {
			dirtyOrdinary = nil
		}
		candidates := abstractFormCalls(
			nodes, states, config.functionName, retained, formScratchArena(config.scratch), config.available, config.closedProfile,
			verifier, formScratchContext(config.scratch),
		)
		var ordinaryChanged bool
		skipContext.TerminalOutputs, ordinaryChanged = ordinaryTerminal.apply(config, verifier, skipDisplay, skipContext.TerminalOutputs, dirtyOrdinary, terminalCalls)
		changed = changed || ordinaryChanged
		if !changed && refineFormJumps(config, verifier, terminalForms) {
			valueSession, displaySession = nil, nil
			ordinaryTerminal.dirty = nil
			changed = true
		}
		if !changed {
			hadFormCalls := len(formCalls) > 0
			formCalls = candidates
			if hadFormCalls || len(formCalls) > 0 {
				resolved := functionInvocations(nodes, config.invocations, formCalls, config.effects, config.namePolicy)
				nextCalls, nextReads := conditionalTerminalCalls(nodes, config.effects, resolved, config.runtimeProof)
				nextCalls = retainTerminalCalls(terminalCalls, nextCalls, edges)
				if !sameConditionalTerminalCalls(terminalCalls, nextCalls) {
					liveness.AddReads(nextReads, edges)
					ordinaryTerminal.dirty = nil
					checkBindings = true
					activeInvocations = resolved
					verifier.invocations = resolved
					skipContext.Invocations = resolved
					if current, ok := hooks.(*runtimeCFGHooks); ok && current != nil {
						current.verifier.invocations = resolved
					}
					// Rebuild both sessions with the new bindings and read set.
					valueSession = nil
					displaySession = nil
					changed = true
				}
				terminalCalls = nextCalls

			}
			if bindAbsentOptionalFormCalls(nodes, formCalls, verifier, config, terminalForms) {
				changed = true
			}
			if applyDynamicNonReturningEdges(nodes, edges, formCalls, config.effects, terminalForms, config.namePolicy) {
				changed = true
			}
			if !changed {
				break
			}
		}
		skipDisplay, displayReached = propagateDisplay(skipContext)
		repropagate()
		refineDisplay()
	}
	reachable := flowgraph.ReachableCFGNodes(edges)
	for i := 0; i < states.Len(); i++ {
		if !reachable[i] {
			states.Clear(i)
		}
	}
	if current, ok := hooks.(*runtimeCFGHooks); ok && current != nil {
		current.verifier.states = states
		current.recordDynamicCalls(verifier, config.functionName)
	}
	localInvocations := functionInvocations(nodes, config.invocations, formCalls, config.effects, config.namePolicy)
	var scalarExcluded []int
	if config.runtimeProof != nil && hasScalarBranches(nodes) {
		scalarExcluded = states.RefineCorrelations(verifier.sourceCFG(0), nodes)
		for _, at := range scalarExcluded {
			states.Clear(at)
		}
		verifier.states = states
	}
	clear(verifier.lineage.facts[:])
	verifier.lineage.reads = nil
	verifier.lineage.stable = true
	var syntaxPolicy pkpolicy.SyntaxPolicy
	if config.runtimeProof != nil {
		syntaxPolicy = config.runtimeProof.SyntaxPolicy
	}
	return cfgAnalysis{
		nodes: nodes, edges: edges, states: states, reachable: reachable, scalarExcluded: scalarExcluded,
		formCalls: formCalls, terminalOutputs: skipContext.TerminalOutputs, displayConservative: displayConservative, constants: config.constants, invocations: localInvocations,
		outcomes:       &ordinaryTerminal.outcomes,
		terminalCalls:  terminalCalls,
		canFallThrough: reachable[len(nodes)-1],
		available:      config.available, closedProfile: config.closedProfile, engine: config.engine, syntaxPolicy: syntaxPolicy, authority: verifier,
	}
}

func hasScalarBranches(nodes []flowcfg.Node) bool {
	for _, node := range nodes {
		switch node.Command() {
		case "IF", "SIF", "ELSEIF":
			return true
		}
	}
	return false
}

func refineSelectCFG(nodes []flowcfg.Node, edges []flowgraph.EdgeSet, states flowcfg.States, verifier *runtimeFactLineageVerifier, config cfgAnalysisConfig) bool {
	if verifier.proof == nil {
		return false
	}
	candidates := make(map[int]bool)
	for at, node := range nodes {
		if node.Command() != "SELECTCASE" || node.ConstKnown || node.CaseConstructionMayMutate || edges[at].Len() < 2 {
			continue
		}
		operand := flowcfg.CfgNodeIR(node).CachedExpression()
		state, reached := states.Reader(at)
		if !reached || !operand.Parsed || floweval.ExpressionHasStateMutation(operand.Arena, operand.Expression) {
			continue
		}
		if !floweval.EvalAbstractReaderID(operand.Arena, operand.Expression, state).IsConstant() {
			continue
		}
		if !verifier.VerifyExpression(at, flowir.ExprRef{Arena: operand.Arena, ID: operand.Expression}) {
			continue
		}
		candidates[at] = true
	}
	if len(candidates) == 0 {
		return false
	}
	certificate := KernelCFGCertificate(ProofCFGCertificate{
		Nodes: nodes, states: states, lineage: verifier, Available: config.available,
		ClosedProfile: config.closedProfile, effects: config.effects, invocations: verifier.invocations,
		NamePolicy: config.namePolicy, SyntaxPolicy: verifier.proof.SyntaxPolicy,
		profile: flowcertificate.ProofEngineProfile(config.engine),
	}, false)
	for i := range certificate.Nodes {
		if !candidates[i] {
			certificate.Nodes[i].Condition = graph.ExprCertificate{}
		}
	}
	reachable := pksummary.Compile(certificate).Reachable(nil)
	changed := false
	for at := range candidates {
		if at >= len(reachable) || !reachable[at] {
			continue
		}
		for i := edges[at].Len() - 1; i >= 0; i-- {
			target := edges[at].At(i)
			if target < len(reachable) && !reachable[target] {
				edges[at].Remove(target)
				changed = true
			}
		}
	}
	return changed
}

// Both call lists are in statement order. Keep evidence for removed exits
// even when the next binding pass can no longer discover those invocations.
func retainTerminalCalls(previous, next []conditionalTerminalCall, edges []flowgraph.EdgeSet) []conditionalTerminalCall {
	pos := 0
	var merged []conditionalTerminalCall
	for _, old := range previous {
		if old.index < 0 || old.index >= len(edges) || edges[old.index].Len() != 0 {
			continue
		}
		for pos < len(next) && next[pos].index < old.index {
			if merged != nil {
				merged = append(merged, next[pos])
			}
			pos++
		}
		if pos < len(next) && next[pos].index == old.index {
			continue
		}
		if merged == nil {
			merged = make([]conditionalTerminalCall, 0, len(next)+1)
			merged = append(merged, next[:pos]...)
		}
		merged = append(merged, old)
	}
	if merged == nil {
		return next
	}
	return append(merged, next[pos:]...)
}

func sameConditionalTerminalCalls(left, right []conditionalTerminalCall) bool {
	if len(left) != len(right) {
		return false
	}
	for i := range left {
		a, b := left[i], right[i]
		if a.index != b.index || !sameTerminalInvocation(a.invocation, b.invocation) || (a.invocation.FormSeed == nil) != (b.invocation.FormSeed == nil) || !slices.EqualFunc(a.sequence, b.sequence, sameTerminalInvocation) {
			return false
		}
	}
	return true
}

func bindTerminalFormSources(verifier *runtimeFactLineageVerifier, bindings map[int]graph.Node) {
	if len(bindings) == 0 {
		return
	}
	verifier.lineage.sources = runtimeFactLineageNodes(verifier.nodes)
	for at, form := range bindings {
		verifier.lineage.sources[at] = form
	}
}

func formScratchArena(scratch *flowcfg.Frame) *flowir.Arena {
	if scratch == nil {
		return nil
	}
	return scratch.FormArena()
}

func formScratchContext(scratch *flowcfg.Frame) *flowcertificate.FormCache {
	if scratch == nil {
		return nil
	}
	return scratch.FormCache()
}

func functionInvocations(nodes []flowcfg.Node, base map[flowir.Location][]flowcall.SummaryInvocation, calls []flowcall.Call, effects map[string]flowcall.Summary, policies ...pkpolicy.NamePolicy) map[flowir.Location][]flowcall.SummaryInvocation {
	out := make(map[flowir.Location][]flowcall.SummaryInvocation)
	for _, node := range nodes {
		if values := base[node.Location()]; len(values) > 0 {
			out[node.Location()] = values
		}
	}
	for _, current := range calls {
		exact := floweval.InvocationForExactCall(current, effects, policies...)
		values := out[current.At]
		if len(values) == 0 {
			out[current.At] = []flowcall.SummaryInvocation{exact}
			continue
		}
		replaced := false
		merged := make([]flowcall.SummaryInvocation, 0, len(values))
		for _, value := range values {
			if !replaced && value.Site == 0 && value.Target != "" {
				merged = append(merged, exact)
				replaced = true
				continue
			}
			merged = append(merged, value)
		}
		if !replaced {
			merged = append(merged, exact)
		}
		out[current.At] = merged
	}
	return out
}

func applyDynamicNonReturningEdges(nodes []flowcfg.Node, edges []flowgraph.EdgeSet, calls []flowcall.Call, effects map[string]flowcall.Summary, bindings map[int]graph.Node, policies ...pkpolicy.NamePolicy) bool {
	var policy pkpolicy.NamePolicy
	if len(policies) > 0 {
		policy = policies[0]
	}
	nonReturning := make(map[flowir.Location]flowcall.Call, len(calls))
	for _, current := range calls {
		summary, ok := effects[flowir.FunctionReferenceName(policy, current.Target)]
		invocation := flowcall.InvocationForCall(current, flowir.FunctionReferenceName(policy, current.Target), policy)
		if ok && flowcall.SummaryProvenNonReturning(summary) && (!current.Optional || invocation.DefinitelyPresent) {
			nonReturning[current.At] = current
		}
	}
	changed := false
	for i, node := range nodes {
		if call, terminal := nonReturning[node.Location()]; terminal && edges[i].Len() != 0 {
			if seed := call.FormSeed; seed != nil && seed.Proof != nil && seed.Statement == model.StatementID(flowcfg.CfgNodeIR(node).Index()) {
				bindings[i] = graph.Node{Source: node.Text(), Target: call.Target, DynamicTarget: true, FormTarget: seed.Proof.Binding()}
			}
			edges[i].Clear()
			changed = true
		}
	}
	return changed
}

type cfgReportConfig struct {
	result              *WorkResult
	analysis            cfgAnalysis
	dimensions          map[string][]int
	namedArrays         map[string][]int
	effects             map[string]flowcall.Summary
	parameterizedGates  map[string]gate.ParameterizedReturnGate
	nonReturningTargets map[string]bool
	invocations         map[flowir.Location][]flowcall.SummaryInvocation
	runtimeProof        *flowcertificate.SourceAuthorities
	functionName        string
	namePolicy          pkpolicy.NamePolicy
}

func reportFunctionCFG(config cfgReportConfig) {
	r, analysis := config.result, config.analysis
	dimensions, namedArrays := config.dimensions, config.namedArrays
	effects, parameterizedGateCatalog := config.effects, config.parameterizedGates
	invocations, runtimeProof := config.invocations, config.runtimeProof
	nodes, edges := analysis.nodes, analysis.edges
	states, reachable := analysis.states, analysis.reachable
	r.Audit.trackCuts(analysis)
	if analysis.invocations != nil {
		invocations = analysis.invocations
	}
	var cfgProof ProofCFGCertificate
	var proofReachable []bool
	regions := collectUnreachableRegions(nodes, reachable)
	var kernelProof graph.CFGCertificate
	var gateRegions []gateDisabledVerification
	var nestedGateRegions []nestedParameterizedGateVerification
	var gateConditions []parameterizedGateConditionVerification
	suppressed := map[int]bool{}
	gates := certifiedLiteralGates(nodes, effects)
	parameterizedGates := certifiedParameterizedGates(nodes, parameterizedGateCatalog)
	gateCandidates := collectGateDisabledCandidates(nodes, reachable, gates)
	parameterizedPreflight := collectParameterizedGatePreflight(nodes, reachable, parameterizedGates)
	proofNeeded := len(regions) > 0 || len(gateCandidates) > 0 || parameterizedPreflight.HasCandidates() || hasRuntimeChecks(r, nodes)
	cfgProof, kernelProof, proofReachable = prepareReportCFGProof(
		analysis, effects, config.nonReturningTargets, invocations, proofNeeded, KernelCFGCertificate, config.namePolicy,
	)
	if parameterizedPreflight.HasCandidates() && bindParameterizedGateCertificates(analysis, &kernelProof, parameterizedGates) {
		proofReachable = analysis.proofReachable(kernelProof)
	}
	excludeRuntimeChecks(r, nodes, proofReachable)
	suppressGraphicsLazyRuntimeChecksWithEffects(r, nodes, analysis.states, config.runtimeProof, effects, config.functionName)
	suppressUnexecutedRuntimeChecks(r, nodes, analysis.states, config.runtimeProof)
	if proofNeeded {
		if len(gateCandidates) > 0 {
			proofRegions := collectUnreachableRegions(nodes, proofReachable)
			verified, gateSuppressed := verifyGateDisabledRegions(
				kernelProof, gates, gateCandidates, proofRegions,
			)
			regions, gateRegions = mergeGateDisabledRegions(regions, proofRegions, verified)
			suppressed = gateSuppressed
		}
		parameterized := collectParameterizedGateReports(nodes, proofReachable, kernelProof, parameterizedGates, parameterizedPreflight)
		if len(parameterized.regions) > 0 || len(parameterized.conditions) > 0 {
			gateConditions = append(gateConditions, parameterized.conditions...)
			nestedGateRegions = append(nestedGateRegions, parameterized.nested...)
			previousRegions, previousGates := regions, gateRegions
			regions, gateRegions = mergeGateDisabledRegions(regions, parameterized.regions, parameterized.verified)
			gateRegions = preserveGateDisabledRegions(regions, gateRegions, previousRegions, previousGates)
			for condition := range parameterized.suppressed {
				suppressed[condition] = true
			}
		}
	}
	if len(regions) > 0 {
		covered := reportUnreachableRegions(
			r, analysis, cfgProof, regions, unreachableRegionVerification{
				kernelProof: kernelProof, reachable: proofReachable, gates: gateRegions,
			},
		)
		maps.Copy(suppressed, covered)
	}
	verifyReachable := func(at int) bool {
		if proofReachable == nil {
			_, _, proofReachable = prepareReportCFGProof(
				analysis, effects, config.nonReturningTargets, invocations, true, KernelCFGCertificate, config.namePolicy,
			)
		}
		return at >= 0 && at < len(proofReachable) && proofReachable[at]
	}
	skipContext := flowcfg.SkipDisplayContext{Effects: effects, Invocations: invocations, Authority: runtimeProof, LoadTimeReduction: r.LoadTimeReduction, TerminalOutputs: analysis.terminalOutputs}
	if !analysis.displayConservative {
		skipContext.ProvenValue = displayValueVerifier(analysis.authority)
	}
	skipDisplay, skipDisplayUser, skipDisplayReached := flowcfg.PropagateSkipDisplay(nodes, edges, analysis.constants, skipContext)
	guardSkip := append([]flowcfg.SkipDisplayState(nil), skipDisplay...)
	guardUser := append([]flowcfg.SkipDisplayState(nil), skipDisplayUser...)
	uncertainInputGuard := make([]bool, len(nodes))
	suppressionSkip := append([]flowcfg.SkipDisplayState(nil), guardSkip...)
	for i, node := range nodes {
		guardSkip[i], guardUser[i], uncertainInputGuard[i] = flowcfg.InputGuardAfterConstruction(node, skipDisplay[i], skipDisplayUser[i], skipContext, runtimeProof, r.LoadTimeReduction)
		if state, reached := states.Reader(i); reached && inputConstructionFails(r, node, state) {
			var unknown flowcfg.SkipDisplayState
			guardSkip[i], guardUser[i], uncertainInputGuard[i] = unknown, unknown, true
		}
		suppressionSkip[i] = guardSkip[i]
		if uncertainInputGuard[i] {
			suppressionSkip[i] = flowcfg.SkipDisplayOn
		}
	}
	suppressSkippedOutputRuntimeChecks(r, nodes, suppressionSkip)
	reportConditionalTerminalCalls(r, analysis, guardSkip, verifyReachable)
	recordCycleCallExecution(r.CycleCallSites, nodes, states, skipDisplay, runtimeProof)
	compoundTargetReads := make(map[int]bool)
	reportedOrderedArrays := make(map[model.StatementID]bool)
	abstractCheckContext{
		result: r, nodes: nodes, edges: edges, states: states, effects: effects, invocations: invocations,
		namedArrays: namedArrays, suppressed: suppressed, runtimeProof: runtimeProof, initial: analysis.constants, functionName: config.functionName,
		namePolicy:        config.namePolicy,
		verifyReachable:   verifyReachable,
		loadTimeReduction: r.LoadTimeReduction,
		available:         analysis.available, closedProfile: analysis.closedProfile,
		skipDisplay: guardSkip, uncertainInputGuard: uncertainInputGuard,
		authority: analysis.authority, compoundTargetReads: compoundTargetReads,
		outcomes:              analysis.outcomes,
		reportedOrderedArrays: reportedOrderedArrays,
	}.CheckConditions()
	checkAbstractIndexes(abstractIndexCheckConfig{
		authority: analysis.authority,
		outcomes:  analysis.outcomes,
		result:    r, nodes: nodes, edges: edges, states: states, dimensions: dimensions,
		runtimeProof: runtimeProof, initial: analysis.constants, effects: effects, invocations: invocations,
		functionName: config.functionName, namePolicy: config.namePolicy, verifyReachable: verifyReachable,
		available:   analysis.available,
		skipDisplay: guardSkip, reportedOrderedArrays: reportedOrderedArrays,
	}, compoundTargetReads)
	checkSkipDisplayInputs(r, nodes, guardSkip, guardUser, skipDisplayReached, analysis.engine, verifyReachable)
	for _, nested := range nestedGateRegions {
		first := nodes[nested.region.indexes[0]].Location()
		last := nodes[nested.region.indexes[len(nested.region.indexes)-1]].Location()
		reportGateDisabledRegion(r, analysis, nested.region, regionLocations{first: first, last: last}, nested.verification)
	}
	for _, condition := range gateConditions {
		reportParameterizedGateCondition(r, analysis, condition)
	}
}

func prepareReportCFGProof(
	analysis cfgAnalysis,
	effects map[string]flowcall.Summary,
	nonReturningTargets map[string]bool,
	invocations map[flowir.Location][]flowcall.SummaryInvocation,
	required bool,
	certify func(ProofCFGCertificate, bool) graph.CFGCertificate,
	policies ...pkpolicy.NamePolicy,
) (ProofCFGCertificate, graph.CFGCertificate, []bool) {
	if !required {
		return ProofCFGCertificate{}, graph.CFGCertificate{}, nil
	}
	namePolicy := pkpolicy.NamePolicy{}
	if len(policies) > 0 {
		namePolicy = policies[0]
	}
	proof := ProofCFGCertificate{
		Nodes: analysis.nodes, states: analysis.states, lineage: analysis.authority, Available: analysis.available,
		ClosedProfile: analysis.closedProfile, effects: effects, nonReturningTargets: nonReturningTargets,
		invocations: invocations, NamePolicy: namePolicy, SyntaxPolicy: analysis.syntaxPolicy, profile: flowcertificate.ProofEngineProfile(analysis.engine),
	}
	kernelProof := certify(proof, true)
	return proof, kernelProof, analysis.proofReachable(kernelProof)
}

func (analysis cfgAnalysis) proofReachable(cfg graph.CFGCertificate) []bool {
	reachable := pksummary.Compile(cfg).Reachable(analysis.outcomes.graphicsExits().Overrides(cfg))
	for _, at := range analysis.scalarExcluded {
		if at < len(reachable) {
			reachable[at] = false
		}
	}
	return reachable
}
