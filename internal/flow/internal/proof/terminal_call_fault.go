package proof

import (
	"fmt"
	"slices"
	"strconv"
	"strings"

	"github.com/prepaser/eracheck/internal/contracts"
	flowcall "github.com/prepaser/eracheck/internal/flow/internal/call"
	flowcertificate "github.com/prepaser/eracheck/internal/flow/internal/certificate"
	flowcfg "github.com/prepaser/eracheck/internal/flow/internal/cfg"
	floweval "github.com/prepaser/eracheck/internal/flow/internal/eval"
	flowir "github.com/prepaser/eracheck/internal/flow/internal/ir"
	flowreport "github.com/prepaser/eracheck/internal/flow/internal/report"
	flowstate "github.com/prepaser/eracheck/internal/flow/internal/state"
	flowvalue "github.com/prepaser/eracheck/internal/flow/internal/value"
	"github.com/prepaser/eracheck/internal/model"
	pkcfg "github.com/prepaser/eracheck/internal/proofkernel/cfg"
	pkexpr "github.com/prepaser/eracheck/internal/proofkernel/expr"
	pklineage "github.com/prepaser/eracheck/internal/proofkernel/lineage"
	pkpolicy "github.com/prepaser/eracheck/internal/proofkernel/policy"
	proofsource "github.com/prepaser/eracheck/internal/proofkernel/source"
	"github.com/prepaser/eracheck/internal/proofkernel/summary/application"
	"github.com/prepaser/eracheck/internal/proofkernel/summary/engine"
	"github.com/prepaser/eracheck/internal/proofkernel/syntax"
)

type conditionalTerminalCall struct {
	index        int
	invocation   flowcall.SummaryInvocation
	plan         *engine.TerminalFaultPlan
	alternatives []*engine.TerminalFaultPlan
	actualReads  []string
	sequence     []flowcall.SummaryInvocation
}

func terminalExpressionReads(reads []string, expressions []string, names pkpolicy.NamePolicy, policy pkpolicy.SyntaxPolicy) []string {
	var visit func(syntax.Ref)
	visit = func(ref syntax.Ref) {
		node := ref.Node()
		switch node.Kind {
		case syntax.Identifier, syntax.Array:
			if name, ok := names.Normalize(pkpolicy.NameVariables, ref.Symbol()); ok && !slices.Contains(reads, name) {
				reads = append(reads, name)
			}
			if node.Kind != syntax.Array {
				return
			}
			fallthrough
		case syntax.Call:
			for i := range int(node.Count) {
				visit(ref.Arg(i))
			}
		case syntax.Unary:
			visit(ref.Child(node.Left))
		case syntax.Binary:
			visit(ref.Child(node.Left))
			visit(ref.Child(node.Right))
		case syntax.Conditional:
			visit(ref.Child(node.Left))
			visit(ref.Child(node.Right))
			visit(ref.Child(node.Third))
		}
	}
	for _, arg := range expressions {
		arena := syntax.NewArena()
		if ref, ok := syntax.Parse(arena, arg, names, policy); ok {
			visit(ref)
		}
	}
	return reads
}

func terminalExpressions(node flowcfg.Node, ir flowir.Statement) (expressions []string, direct bool) {
	plan := node.Plan()
	var operand flowir.OperandIR
	switch {
	case plan.Condition:
		operand = ir.CachedExpression()
		if !operand.Parsed {
			return nil, false
		}
		if node.Command() != "IF" {
			return []string{operand.Source()}, false
		}
	case plan.Operation == contracts.OpPrintValue && !plan.DebugOnly:
		operands := flowcfg.CfgNodeEvaluatedOperands(node, false)
		if len(operands) != 1 {
			for _, arg := range operands {
				expressions = append(expressions, arg.Source())
			}
			return expressions, false
		}
		operand = operands[0]
	case plan.Operation == contracts.OpPrintForm && !plan.DebugOnly:
		fragments, _ := syntax.GuardedFormatFragments(node.Operands())
		for _, fragment := range fragments {
			if parts, ok := syntax.SplitTopLevel(fragment.Source); ok && len(parts) > 0 {
				expressions = append(expressions, parts[0])
			}
		}
		return expressions, false
	default:
		assignment, ok := ir.CachedAssignment()
		if !ok || assignment.Operator != "=" || !assignment.Value.Parsed {
			return nil, false
		}
		if left, valid := assignment.Target.Node(); !valid || left.Kind != model.ExprName {
			return nil, false
		}
		operand = assignment.Value
	}
	root, ok := operand.Node()
	return []string{operand.Source()}, ok && root.Kind == model.ExprCall
}

func conditionalTerminalCalls(nodes []flowcfg.Node, effects map[string]flowcall.Summary, invocations map[flowir.Location][]flowcall.SummaryInvocation, proof *flowcertificate.SourceAuthorities) ([]conditionalTerminalCall, map[int][]string) {
	if proof == nil || proof.CfgAuthority == nil {
		return nil, nil
	}
	plans := make(map[string]*engine.TerminalFaultPlan)
	prepare := func(target string) *engine.TerminalFaultPlan {
		if plan, checked := plans[target]; checked {
			return plan
		}
		summary := effects[target]
		var plan *engine.TerminalFaultPlan
		if summary.Capability != nil && !flowcall.SummaryProvenNonReturning(summary) {
			plan, _ = engine.PrepareTerminalFault(proof.CfgAuthority, summary.Capability, summary.SourceRevision, target)
		}
		plans[target] = plan
		return plan
	}
	var calls []conditionalTerminalCall
	var reads map[int][]string
	for index, node := range nodes {
		current := invocations[node.Location()]
		ir := flowcfg.CfgNodeIR(node)
		if node.RawStringAssignment {
			target, ok := flowcertificate.RawFormattedCallTarget(ir)
			if !ok {
				continue
			}
			current = []flowcall.SummaryInvocation{{Target: target}}
		}
		if len(effects) != 0 && (len(current) == 0 || current[0].Target == "") && application.FormChoiceCall(node.Command()) && strings.Contains(node.Operands(), "%") && !ir.UncertainOperands() && !ir.ConditionalPresence() {
			owner := flowir.StatementFunctionOwner(ir)
			targets, args, valid := application.VerifyFormChoiceSet(proof.CfgAuthority, owner, ir.Statement().Text)
			if !valid {
				continue
			}
			call := conditionalTerminalCall{index: index, invocation: flowcall.SummaryInvocation{At: node.Location(), Alternatives: targets, Args: args}}
			for _, target := range targets {
				plan := prepare(target)
				if plan == nil {
					break
				}
				call.alternatives = append(call.alternatives, plan)
			}
			if len(call.alternatives) != len(targets) {
				continue
			}
			call.actualReads = terminalExpressionReads(engine.TerminalGlobals(proof.CfgAuthority, owner, targets...), args, ir.NamePolicy(), flowcfg.CfgNodeSyntaxPolicy(node))
			if reads == nil {
				reads = make(map[int][]string)
			}
			reads[index] = call.actualReads
			calls = append(calls, call)
			continue
		}
		if len(current) == 0 {
			continue
		}
		invocation := current[0]
		if invocation.Target == "" || invocation.Optional && !invocation.DefinitelyPresent {
			continue
		}
		call := conditionalTerminalCall{index: index, invocation: invocation}
		if len(current) == 1 {
			call.plan = prepare(invocation.Target)
		}
		expressions, direct := terminalExpressions(node, ir)
		formOutput := node.Plan().Operation == contracts.OpPrintForm && !node.Plan().DebugOnly
		if !node.RawStringAssignment && len(expressions) != 0 && (!direct || call.plan == nil || len(current) > 1) {
			targets := make([]string, 0, len(current))
			for _, site := range current {
				if site.Target == "" || site.Optional || site.Tail || site.SourceTarget != "" {
					break
				}
				targets = append(targets, site.Target)
			}
			if len(targets) != len(current) {
				continue
			}
			call.sequence = current
			// Only formatted output has a separate verifier for a single guarded fragment.
			if !formOutput {
				call.plan = nil
			}
			call.actualReads = engine.TerminalGlobals(proof.CfgAuthority, flowir.StatementFunctionOwner(ir), targets...)
			for _, target := range targets {
				call.actualReads = append(call.actualReads, engine.RefGlobalNames(proof.CfgAuthority, target)...)
			}
		} else {
			if call.plan == nil || len(current) != 1 {
				continue
			}
			if !node.RawStringAssignment && !flowir.IsStaticCall(node.Command()) && !flowir.IsFormCall(node.Command()) && !formOutput && !direct {
				if (node.Command() != "IF" && node.Command() != "RETURNF") || !floweval.InvocationMustEvaluate(ir, invocation, current) {
					continue
				}
			}
			expressions = invocation.Args
			if call.plan.HasRefs() {
				call.actualReads = engine.RefGlobalNames(proof.CfgAuthority, invocation.Target)
			}
		}
		call.actualReads = terminalExpressionReads(call.actualReads, expressions, ir.NamePolicy(), flowcfg.CfgNodeSyntaxPolicy(node))
		if reads == nil {
			reads = make(map[int][]string)
		}
		if call.plan != nil {
			reads[index] = call.plan.Inputs()
		}
		reads[index] = append(reads[index], call.actualReads...)
		calls = append(calls, call)
	}
	return calls, reads
}

type terminalCallFailureProof struct {
	position int
	operand  int
	call     conditionalTerminalCall
	node     flowcfg.Node
	state    flowstate.Reader
	verifier *runtimeFactLineageVerifier
	batch    *terminalFactBatch
	inputs   map[string]int
	actuals  map[string]engine.Value
	fault    engine.TerminalFault
}

// verifiedTerminalCall owns the source-bound outcome after its entry facts
// and call site have been independently verified.
type verifiedTerminalCall struct {
	position   int
	invocation flowcall.SummaryInvocation
	sequence   []flowcall.SummaryInvocation
	fault      engine.TerminalFault
}

func (call conditionalTerminalCall) occurrence(index int) flowcall.SummaryInvocation {
	if len(call.sequence) == 0 {
		return call.invocation
	}
	if index >= 0 && index < len(call.sequence) {
		return call.sequence[index]
	}
	return flowcall.SummaryInvocation{}
}

func (saved verifiedTerminalCall) matches(call conditionalTerminalCall) bool {
	return (saved.position < 0 || sameTerminalInvocation(saved.invocation, call.occurrence(saved.position))) && slices.EqualFunc(saved.sequence, call.sequence, sameTerminalInvocation)
}

func (p *terminalCallFailureProof) snapshot() verifiedTerminalCall {
	sequence := slices.Clone(p.call.sequence)
	for i := range sequence {
		sequence[i] = terminalInvocationSnapshot(sequence[i])
	}
	invocation := terminalInvocationSnapshot(p.call.invocation)
	if len(sequence) > 0 && p.position >= 0 {
		invocation = sequence[p.position]
	}
	return verifiedTerminalCall{position: p.position, invocation: invocation, sequence: sequence, fault: p.fault}
}

func terminalInvocationSnapshot(invocation flowcall.SummaryInvocation) flowcall.SummaryInvocation {
	invocation.Alternatives = slices.Clone(invocation.Alternatives)
	invocation.Args = slices.Clone(invocation.Args)
	invocation.SourceArgs = slices.Clone(invocation.SourceArgs)
	invocation.Actuals = slices.Clone(invocation.Actuals)
	invocation.SourceActuals = slices.Clone(invocation.SourceActuals)
	return invocation
}

func sameTerminalInvocation(a, b flowcall.SummaryInvocation) bool {
	return a.At == b.At && a.Statement == b.Statement && a.Site == b.Site && a.Target == b.Target &&
		slices.Equal(a.Alternatives, b.Alternatives) && a.SourceTarget == b.SourceTarget && a.Optional == b.Optional && a.Tail == b.Tail &&
		a.DefinitelyPresent == b.DefinitelyPresent && slices.Equal(a.Args, b.Args) &&
		slices.Equal(a.SourceArgs, b.SourceArgs) && slices.Equal(a.Actuals, b.Actuals) &&
		slices.Equal(a.SourceActuals, b.SourceActuals)
}

func (p *terminalCallFailureProof) resolve() (engine.TerminalFault, bool) {
	if p == nil || p.verifier == nil || p.verifier.proof == nil || p.verifier.proof.CfgAuthority == nil {
		return engine.TerminalFault{}, false
	}
	index, invocation, plan := p.call.index, p.call.invocation, p.call.plan
	if flowcfg.SkipDisplayOutputNode(p.verifier.nodes, index) && !p.batch.formatted.OutputEnabled(index) {
		return engine.TerminalFault{}, false
	}
	if len(p.call.sequence) != 0 {
		ir := flowcfg.CfgNodeIR(p.node)
		sites := make([]application.CallSiteWitness, len(p.call.sequence))
		for i, current := range p.call.sequence {
			site, valid := flowcertificate.RuntimeFactCallSiteWitness(ir, p.node.Command(), current, flowcfg.CfgNodeSyntaxPolicy(p.node))
			if !valid {
				return engine.TerminalFault{}, false
			}
			site.Authority = p.verifier.proof.CfgAuthority
			site.Profile = p.verifier.proof.Profile
			site.BindProfile()
			sites[i] = site
		}
		failure, ok := application.TerminalSequence(sites, p.actuals)
		if ok {
			for name := range p.actuals {
				if !p.batch.Verify(index, p.state, name) {
					return engine.TerminalFault{}, false
				}
			}
			p.position, p.operand = failure.Occurrence, failure.Operand
			return failure.Fault, true
		}
		if len(p.call.sequence) != 1 || plan == nil {
			return engine.TerminalFault{}, false
		}
	}
	var numbers map[string]int
	for name, value := range p.actuals {
		if value.Constant() {
			if numbers == nil {
				numbers = make(map[string]int)
			}
			numbers[name] = value.Min
		}
	}
	if len(p.call.alternatives) != 0 {
		return p.resolveFormChoices(numbers)
	}
	contract := p.node.Plan()
	var source string
	if !contract.DebugOnly && contract.Operation == contracts.OpPrintForm {
		call, valid := p.batch.formatted.TerminalCall(index, invocation.Target, numbers)
		if !valid {
			return engine.TerminalFault{}, false
		}
		source = "CALL " + call
	} else {
		ir := flowcfg.CfgNodeIR(p.node)
		site, valid := flowcertificate.RuntimeFactCallSiteWitness(ir, p.node.Command(), invocation, flowcfg.CfgNodeSyntaxPolicy(p.node))
		if !valid {
			return engine.TerminalFault{}, false
		}
		site.Authority = p.verifier.proof.CfgAuthority
		site.Profile = p.verifier.proof.Profile
		site.BindProfile()
		if !application.VerifyTerminalCallSite(site) {
			return engine.TerminalFault{}, false
		}
		source = site.Source
		if flowir.IsFormCall(p.node.Command()) {
			_, operands := pkcfg.CommandWithPolicy(syntax.TrimSpace(source, site.SyntaxPolicy), site.SyntaxPolicy)
			name := syntax.FormName(operands, pkpolicy.SyntaxPolicy{})
			if name == "" || !strings.HasPrefix(operands, name) {
				return engine.TerminalFault{}, false
			}
			source = "CALL " + invocation.Target + operands[len(name):]
		}
	}
	outcome := plan.OutcomeForCall(p.inputs, numbers, source)
	if outcome.Completion == pkexpr.CompletionUnknown && plan.HasRefs() {
		owner := flowir.StatementFunctionOwner(flowcfg.CfgNodeIR(p.node))
		outcome, _, _ = engine.RefCallForSource(p.verifier.proof.CfgAuthority, owner, source, p.actuals)
	}
	if outcome.Completion != pkexpr.CompletionFailed {
		return engine.TerminalFault{}, false
	}
	for name := range p.inputs {
		if !p.batch.Verify(index, p.state, name) {
			return engine.TerminalFault{}, false
		}
	}
	for name := range p.actuals {
		if !p.batch.Verify(index, p.state, name) {
			return engine.TerminalFault{}, false
		}
	}
	return outcome.Fault, true
}

func (p *terminalCallFailureProof) resolveFormChoices(numbers map[string]int) (engine.TerminalFault, bool) {
	ir := flowcfg.CfgNodeIR(p.node)
	owner, authority := flowir.StatementFunctionOwner(ir), p.verifier.proof.CfgAuthority
	invocation := p.call.invocation
	targets := invocation.Alternatives
	args, ok := application.VerifyFormChoiceArguments(authority, owner, ir.Statement().Text, targets)
	if !ok || !slices.Equal(args, invocation.Args) {
		return engine.TerminalFault{}, false
	}
	globals := make(map[string]int)
	for _, name := range engine.TerminalGlobals(authority, owner, targets...) {
		if v, ok := numbers[name]; ok {
			globals[name] = v
		}
	}
	var faults []engine.TerminalFault
	for i, plan := range p.call.alternatives {
		inputs := make(map[string]int)
		for _, name := range plan.Inputs() {
			if v, ok := globals[name]; ok {
				inputs[name] = v
			}
		}
		outcome := plan.OutcomeForTarget(inputs, numbers, targets[i], args)
		if outcome.Completion != pkexpr.CompletionFailed {
			return engine.TerminalFault{}, false
		}
		if len(outcome.Fault.Alternatives) > 0 {
			faults = append(faults, outcome.Fault.Alternatives...)
		} else {
			faults = append(faults, outcome.Fault)
		}
	}
	for name := range numbers {
		if !p.batch.Verify(p.call.index, p.state, name) {
			return engine.TerminalFault{}, false
		}
	}
	p.operand = len(args)
	return engine.MergeTerminalFaults(faults).Fault, authority.Valid()
}

func (batch *terminalFactBatch) failure(call conditionalTerminalCall, state flowstate.Reader) *terminalCallFailureProof {
	index, invocation, plan := call.index, call.invocation, call.plan
	verifier := batch.verifier
	node := verifier.nodes[index]
	ir := flowcfg.CfgNodeIR(node)
	formTarget := syntax.FormName(node.Operands(), flowcfg.CfgNodeSyntaxPolicy(node))
	if len(call.alternatives) == 0 && flowir.IsFormCall(node.Command()) && invocation.FormSeed == nil &&
		ir.NamePolicy().Equal(pkpolicy.NameFunctions, formTarget, invocation.Target) {
		proof := verifier.FormTargetProof(node, invocation.Target, nil)
		if operation, optional := flowir.FormOperationForCommand(node.Command()); operation != model.FormOperationNone && optional == invocation.Optional && proof != nil {
			invocation.FormSeed = &flowcall.FormTargetSeed{Operation: operation, Proof: proof}
			call.invocation = invocation
		}
	}
	owner := flowir.StatementFunctionOwner(ir)
	catalog := verifier.proof.CfgAuthority.Catalog()
	if catalog == nil {
		return nil
	}
	caller, ok := catalog.InspectFunctionSnapshot(owner)
	if !ok || !caller.Valid() {
		return nil
	}
	_, _, valid := syntax.SignatureHeader(caller.Header().Text)
	if !valid {
		return nil
	}
	inputs := make(map[string]int)
	var inputsRead []string
	if plan != nil {
		inputsRead = plan.Inputs()
	}
	var callerGlobals []string
	if len(inputsRead) != 0 {
		callerGlobals = engine.TerminalGlobals(verifier.proof.CfgAuthority, owner, invocation.Target)
	}
	for _, name := range inputsRead {
		if !slices.Contains(callerGlobals, name) {
			continue
		}
		if len(catalog.SourceDeclarations(proofsource.DeclarationArray, owner, name)) != 0 {
			continue
		}
		value, found := state.LookupFact(flowstate.NewFactKey(name))
		if found && value.IsConstant() {
			inputs[name] = value.Min
		}
	}
	actuals := make(map[string]engine.Value)
	collect := func(name string, value flowvalue.Value) {
		if value.IsConstant() {
			actuals[name] = engine.Constant(value.Min)
		} else if value.Kind == flowvalue.StringValue {
			actuals[name] = engine.String(value.Text)
		}
	}
	for _, name := range call.actualReads {
		if value, found := state.LookupFact(flowstate.NewFactKey(name)); found {
			collect(name, value)
		}
	}
	if len(call.actualReads) != 0 && (len(call.sequence) != 0 || plan != nil && plan.HasRefs()) {
		state.RangeFacts(func(key flowstate.FactKey, value flowvalue.Value) bool {
			if strings.HasPrefix(key.Name, "$ARRAY:") {
				base, _, _ := strings.Cut(key.Name[len("$ARRAY:"):], ":")
				if slices.Contains(call.actualReads, base) {
					collect(key.Name, value)
				}
			}
			return true
		})
	}
	p := &terminalCallFailureProof{call: call, node: node, state: state, verifier: verifier, batch: batch, inputs: inputs, actuals: actuals}
	p.fault, ok = p.resolve()
	if !ok {
		return nil
	}
	return p
}

func terminalFormattedVerifier(verifier *runtimeFactLineageVerifier, nodes []flowcfg.Node, calls []conditionalTerminalCall) *pklineage.FormattedCallVerifier {
	for _, call := range calls {
		if !flowcfg.SkipDisplayOutputNode(nodes, call.index) {
			continue
		}
		ir := flowcfg.CfgNodeIR(nodes[call.index])
		cfg := pklineage.CFGCertificate{Nodes: verifier.SourceNodes(), FunctionIdentity: flowir.StatementFunctionIdentity(ir), NamePolicy: verifier.proof.NamePolicy,
			SyntaxPolicy: verifier.proof.SyntaxPolicy, Profile: verifier.proof.Profile, Authority: verifier.proof.CfgAuthority}
		return pklineage.PrepareFormattedCallVerifier(cfg)
	}
	return nil
}

func reportConditionalTerminalCalls(result *WorkResult, analysis cfgAnalysis, skip []flowcfg.SkipDisplayState, verifyReachable func(int) bool) {
	verifier := analysis.authority
	if verifier == nil || verifier.proof == nil || verifier.proof.CfgAuthority == nil {
		return
	}
	calls := analysis.terminalCalls
	if len(calls) == 0 {
		return
	}
	for _, call := range calls {
		index := call.index
		if index >= len(analysis.reachable) || !analysis.reachable[index] || !verifyReachable(index) || flowcfg.SkipDisplayOutputNode(analysis.nodes, index) && (index >= len(skip) || !skip[index].IsOff()) {
			continue
		}
		var outcome verifiedTerminalCall
		var saved bool
		if analysis.outcomes != nil {
			outcome, saved = evidenceAt[verifiedTerminalCall](analysis.outcomes, index)
		}
		if !saved {
			continue
		}
		catalog := verifier.proof.CfgAuthority.Catalog()
		if !outcome.matches(call) ||
			catalog == nil || !verifier.proof.CfgAuthority.Valid() || !catalog.HasPrivateSnapshot() && !catalog.SnapshotCurrent() {
			continue
		}
		var kind flowreport.ProofClaimKind
		var code, message string
		severity := flowreport.Error
		switch outcome.fault.Kind {
		case "zero":
			kind, code, message = flowreport.ProofZeroDivisor, "ERA146", "division by a divisor proven to be zero"
		case "bounds":
			kind, code, message = flowreport.ProofOutOfBounds, "ERA138", "array index is out of bounds"
			severity = flowreport.Warn
		case "overflow":
			kind, code, message = flowreport.ProofRuntimeFailure, "ERA156", "arithmetic overflow"
		case "type", "domain":
			kind, code, message = flowreport.ProofRuntimeFailure, "ERA178", "invalid DataTable argument"
		case "multiple":
			kind, code, message = flowreport.ProofRuntimeFailure, "ERA156", "every path in the called function fails"
		default:
			continue
		}
		if outcome.position < 0 {
			node := analysis.nodes[index]
			location := node.Location()
			fact := "divisor is zero in the verified expression sequence"
			if outcome.fault.Kind == "bounds" {
				fact = "array selector is outside its declared dimension in the verified expression sequence"
			}
			result.Metrics.RecordProofSemanticCandidate(kind)
			deferTerminalReport(result, location, proofClaim{
				kind: kind, severity: severity, code: code, message: message, expressionSource: node.Operands(),
				proofKind: flowvalue.AbstractInterpretationProof, facts: []string{fact},
			}, []terminalReportOrigin{{location.File, location.Line, code}})
			continue
		}
		alternatives := outcome.fault.Alternatives
		if len(alternatives) == 0 {
			alternatives = []engine.TerminalFault{outcome.fault}
		}
		locations := make([]string, 0, len(alternatives))
		dependencies := make([]string, 0, len(alternatives)*3)
		facts := make([]string, 0, len(alternatives))
		origins := make([]terminalReportOrigin, 0, len(alternatives))
		for _, alternative := range alternatives {
			line := alternative.Line
			locations = append(locations, line.Identity)
			facts = append(facts, alternative.Kind+" at "+line.Identity+" ("+line.SHA256+")")
			identity := line.Identity
			separator := strings.LastIndexByte(line.Identity, ':')
			if separator >= 0 {
				file, number := line.Identity[:separator], line.Identity[separator+1:]
				lineNumber, err := strconv.Atoi(number)
				if err == nil && lineNumber > 0 {
					originCode := terminalFailureCode(alternative.Kind)
					if originCode != "" {
						origins = append(origins, terminalReportOrigin{file: file, line: lineNumber, code: originCode})
					}
					if result.Audit != nil {
						if scope, scopeErr := result.Audit.AuditScope(); scopeErr == nil {
							fields := model.AuditIdentityFields{File: file, Line: lineNumber, Column: 1,
								Kind: alternative.Kind, Code: originCode, Expression: line.Source}
							if sourceID, idErr := scope.AuditIdentity(fields); idErr == nil {
								identity = sourceID
							}
						}
					}
				}
			}
			dependencies = append(dependencies, identity, strconv.FormatUint(line.ID, 10), line.SHA256)
		}
		target := outcome.invocation.Target
		if len(outcome.invocation.Alternatives) > 0 {
			target = strings.Join(outcome.invocation.Alternatives, ", ")
		}
		message = fmt.Sprintf("%s in %s at %s", message, target, strings.Join(locations, ", "))
		claim := proofClaim{
			kind: kind, statement: model.StatementID(flowcfg.CfgNodeIR(analysis.nodes[index]).Index()),
			severity: severity, code: code, message: message,
			expressionSource: analysis.nodes[index].Text(),
			proofKind:        flowvalue.AbstractInterpretationProof,
			value:            flowvalue.Value{Dependencies: strings.Join(dependencies, "\x1f")},
			facts:            facts,
		}
		result.Metrics.RecordProofSemanticCandidate(kind)
		deferTerminalReport(result, analysis.nodes[index].Location(), claim, origins)
	}
}

func terminalFailureCode(kind string) string {
	switch kind {
	case "zero":
		return "ERA146"
	case "bounds":
		return "ERA138"
	case "overflow":
		return "ERA156"
	case "type", "domain":
		return "ERA178"
	default:
		return ""
	}
}
