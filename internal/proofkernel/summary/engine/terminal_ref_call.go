package engine

import (
	proofcfg "github.com/prepaser/eracheck/internal/proofkernel/cfg"
	"maps"
	"slices"
	"strconv"
	"strings"

	"github.com/prepaser/eracheck/internal/proofkernel/contracts"
	"github.com/prepaser/eracheck/internal/proofkernel/expr"
	"github.com/prepaser/eracheck/internal/proofkernel/policy"
	proofsource "github.com/prepaser/eracheck/internal/proofkernel/source"
	"github.com/prepaser/eracheck/internal/proofkernel/summary/graph"
	"github.com/prepaser/eracheck/internal/proofkernel/syntax"
	"github.com/prepaser/eracheck/internal/proofkernel/value"
)

type terminalRefStorage struct {
	base   string
	kind   value.ValueKind
	sizes  []int
	scalar bool
}

type terminalRefEvaluator struct {
	function   SummaryFunction
	authority  *graph.CFGAuthority
	active     *refEvaluation
	frame      uint64
	dynamic    map[string]bool
	methods    *methodEvaluation
	activeNode int
	external   bool
	shadow     map[string]bool
	nested     TerminalOutcome
	failedCall syntax.Ref
	faultKind  string
	refs       map[string]terminalRefStorage
	locals     map[string]value.ValueKind
	values     map[string]value.Value
	writes     map[string]value.Value
}

func terminalRefStorageFor(function SummaryFunction, source string, reference bool) (terminalRefStorage, bool) {
	parsed, ok := normalCompletionDeclarationWithPolicy(source, function.NamePolicy, function.Profile, function.SyntaxPolicy)
	if !ok || parsed.constant || parsed.ref != reference {
		return terminalRefStorage{}, false
	}
	_, rest, ok := summaryEffectiveDeclarationCommand(source, function.Profile, function.SyntaxPolicy)
	parts, valid := syntax.SplitTopLevel(rest)
	if !ok || !valid || len(parts) == 0 || len(parts) > 4 || strings.Contains(parts[0], "=") {
		return terminalRefStorage{}, false
	}
	storage := terminalRefStorage{base: parsed.name, kind: parsed.kind, scalar: len(parts) == 1}
	if len(parts) == 1 {
		storage.sizes = []int{1}
		return storage, true
	}
	total := 1
	for _, part := range parts[1:] {
		part = strings.TrimSpace(part)
		if reference && part == "" {
			part = "0"
		}
		n, err := strconv.Atoi(part)
		if err != nil || reference && n != 0 || !reference && (n <= 0 || n > 1000000/total) {
			return terminalRefStorage{}, false
		}
		if !reference {
			total *= n
		}
		storage.sizes = append(storage.sizes, n)
	}
	return storage, true
}

func terminalRefGlobal(function SummaryFunction, name string) (terminalRefStorage, bool) {
	if function.Context == nil {
		return terminalRefStorage{}, false
	}
	catalog := function.Context.SourceCatalog()
	if catalog == nil {
		return terminalRefStorage{}, false
	}
	ds := catalog.SourceDeclarations(proofsource.DeclarationGlobal, "", name)
	if len(ds) != 1 || ds[0].Ambiguous {
		return terminalRefStorage{}, false
	}
	storage, ok := terminalRefStorageFor(function, ds[0].Source, false)
	return storage, ok && storage.base == name
}

type refGlobalNamesKey struct {
	authority *graph.CFGAuthority
	target    string
}

// RefGlobalNames lists globals that a REF call or its callees can access.
func RefGlobalNames(authority *graph.CFGAuthority, target string) []string {
	if authority == nil || !authority.Valid() || authority.Context() == nil {
		return nil
	}
	key := refGlobalNamesKey{authority, target}
	cacheable := authority.Catalog() != nil && authority.Catalog().HasPrivateSnapshot()
	if cacheable {
		if cached, ok := authority.Context().LoadPrivateCache(key); ok {
			return slices.Clone(cached.([]string))
		}
	}
	seen := make(map[string]bool)
	added := make(map[string]bool)
	var names []string
	var walk func(string)
	walk = func(name string) {
		if seen[name] {
			return
		}
		seen[name] = true
		deps, ok := terminalInputs(authority, name)
		if !ok {
			return
		}
		for _, ref := range deps.refs {
			if !added[ref] {
				added[ref] = true
				names = append(names, ref)
			}
		}
		for _, callee := range deps.calls {
			walk(callee)
		}
	}
	walk(target)
	if cacheable {
		authority.Context().StorePrivateCache(key, slices.Clone(names))
	}
	return names
}

// RefCallForSource accepts the same authenticated direct call forms as the terminal plan.
func RefCallForSource(authority *graph.CFGAuthority, callerName, source string, facts map[string]value.Value) (TerminalOutcome, value.Value, map[string]value.Value) {
	if authority == nil || !authority.Valid() {
		return TerminalOutcome{}, value.Unknown(), nil
	}
	names, policies := authority.Context().NamePolicy(), authority.SyntaxPolicy()
	if command, operands := sourceCommandWithPolicy(source, policies); command != "" {
		switch command {
		case "CALL", "CALLF", "JUMP", "TRYCALL", "TRYCALLF", "TRYJUMP", "TRYCCALL", "TRYCJUMP":
			source = operands
		}
	}
	target, actualSource, ok := proofcfg.TargetPartsWithPolicy(source, names)
	if !ok {
		return TerminalOutcome{}, value.Unknown(), nil
	}
	parts, ok := CallSiteActualParts(actualSource, policies)
	if !ok {
		return TerminalOutcome{}, value.Unknown(), nil
	}
	arena := syntax.NewArena()
	call, ok := syntax.Parse(arena, target+"("+strings.Join(parts, ",")+")", names, policies)
	if !ok {
		return TerminalOutcome{}, value.Unknown(), nil
	}
	result := RefMethodCall(authority, callerName, call, facts)
	return result.TerminalOutcome, result.Value, result.Writes
}

type RefMethodResult struct {
	TerminalOutcome
	Value        value.Value
	Writes       map[string]value.Value
	FailedActual syntax.Ref
}

// RefMethodCall evaluates a method with source-declared REF actuals.
func RefMethodCall(authority *graph.CFGAuthority, callerName string, call syntax.Ref, facts map[string]value.Value) RefMethodResult {
	root, ok := terminalRefCaller(authority, callerName, facts)
	if !ok || call.Kind() != syntax.Call {
		return RefMethodResult{}
	}
	if _, valid := root.bindMethod(call, 0); !valid {
		return RefMethodResult{}
	}
	outcome, returned, writes := refMethodCall(authority, callerName, call, root.values, root, root.active)
	if outcome.Completion == expr.CompletionUnknown {
		return RefMethodResult{}
	}
	merged := maps.Clone(root.writes)
	if merged == nil && len(writes) != 0 {
		merged = make(map[string]value.Value, len(writes))
	}
	maps.Copy(merged, writes)
	return RefMethodResult{TerminalOutcome: outcome, Value: returned, Writes: merged, FailedActual: root.failedCall}
}

func terminalRefCaller(authority *graph.CFGAuthority, callerName string, facts map[string]value.Value) (*terminalRefEvaluator, bool) {
	if authority == nil || !authority.Valid() {
		return nil, false
	}
	caller, ok := CurrentSourceFunction(authority, callerName)
	if !ok {
		return nil, false
	}
	declarations, ok := summaryFunctionSourceDeclarations(caller)
	if !ok {
		return nil, false
	}
	e := &terminalRefEvaluator{function: caller, authority: authority, active: &refEvaluation{}, methods: &methodEvaluation{}, activeNode: -1, external: true, shadow: make(map[string]bool), refs: make(map[string]terminalRefStorage), locals: make(map[string]value.ValueKind), values: maps.Clone(facts), writes: make(map[string]value.Value)}
	if e.values == nil {
		e.values = make(map[string]value.Value)
	}
	counts := make(map[string]int)
	for _, d := range declarations {
		parsed, _ := normalCompletionDeclarationWithPolicy(d.Source, caller.NamePolicy, caller.Profile, caller.SyntaxPolicy)
		if parsed.name != "" {
			counts[parsed.name]++
			e.shadow[parsed.name] = true
		}
	}
	for _, d := range declarations {
		parsed, valid := normalCompletionDeclarationWithPolicy(d.Source, caller.NamePolicy, caller.Profile, caller.SyntaxPolicy)
		if !valid || counts[parsed.name] != 1 || parsed.ref || parsed.constant || parsed.global {
			continue
		}
		if !parsed.array {
			e.locals[parsed.name] = parsed.kind
			continue
		}
		if storage, valid := terminalRefStorageFor(caller, d.Source, false); valid {
			e.refs[parsed.name] = storage
		}
	}
	return e, true
}

func refMethodCall(authority *graph.CFGAuthority, callerName string, call syntax.Ref, facts map[string]value.Value, parent *terminalRefEvaluator, active *refEvaluation) (TerminalOutcome, value.Value, map[string]value.Value) {
	if authority == nil || !authority.Valid() || call.Kind() != syntax.Call {
		return TerminalOutcome{}, value.Unknown(), nil
	}
	if parent != nil {
		if _, known := parent.bindMethod(call, 0); !known {
			return TerminalOutcome{}, value.Unknown(), nil
		}
	}
	caller, ok := CurrentSourceFunction(authority, callerName)
	if !ok {
		return TerminalOutcome{}, value.Unknown(), nil
	}
	function, _, ok := CurrentCallee(authority, call.Symbol())
	if !ok || function.ReturnDirective != "#FUNCTION" && function.ReturnDirective != "#FUNCTIONS" || len(function.Parameters) < int(call.Node().Count) {
		return TerminalOutcome{}, value.Unknown(), nil
	}
	if _, builtin := verifierContractForCall(call.Symbol(), contracts.VerifierMethodKind, function.Profile, int(call.Node().Count)); builtin || active.calls >= 4096 {
		return TerminalOutcome{}, value.Unknown(), nil
	}
	active.calls++
	active.next++
	frameID := active.next
	function.RefParameters = summarySignatureRefs(function)
	function.ParameterDefaults, function.ParameterOptional = summarySourceParameterContracts(function)
	if !verifySummarySignature(function) {
		return TerminalOutcome{}, value.Unknown(), nil
	}
	info, ok := callAdmissionParameterInfoFor(function)
	if !ok {
		return TerminalOutcome{}, value.Unknown(), nil
	}
	callerDecls, ok := summaryFunctionSourceDeclarations(caller)
	if !ok {
		return TerminalOutcome{}, value.Unknown(), nil
	}
	declarations := make(map[string]terminalRefStorage)
	callerLocals := make(map[string]bool)
	callerCounts := make(map[string]int)
	for _, d := range callerDecls {
		parsed, _ := normalCompletionDeclarationWithPolicy(d.Source, caller.NamePolicy, caller.Profile, caller.SyntaxPolicy)
		callerLocals[parsed.name] = true
		callerCounts[parsed.name]++
	}
	for _, d := range callerDecls {
		parsed, valid := normalCompletionDeclarationWithPolicy(d.Source, caller.NamePolicy, caller.Profile, caller.SyntaxPolicy)
		if !valid || callerCounts[parsed.name] != 1 || parsed.ref || parsed.constant || parsed.global {
			continue
		}
		storage, valid := terminalRefStorageFor(caller, d.Source, false)
		if !valid {
			continue
		}
		if _, exists := declarations[parsed.name]; exists {
			return TerminalOutcome{}, value.Unknown(), nil
		}
		declarations[parsed.name] = storage
	}
	methods := &methodEvaluation{}
	if parent != nil {
		methods = parent.methods
	}
	decls, ok := summaryFunctionSourceDeclarations(function)
	if !ok {
		return TerminalOutcome{}, value.Unknown(), nil
	}
	dynamic := make(map[string]bool)
	for _, d := range decls {
		parsed, valid := normalCompletionDeclarationWithPolicy(d.Source, function.NamePolicy, function.Profile, function.SyntaxPolicy)
		if !valid || parsed.ref {
			continue
		}
		_, rest, _ := summaryEffectiveDeclarationCommand(d.Source, function.Profile, function.SyntaxPolicy)
		head, _, _ := strings.Cut(rest, ",")
		head, _, _ = strings.Cut(head, "=")
		fields := strings.Fields(head)
		for _, field := range fields[:max(0, len(fields)-1)] {
			if strings.EqualFold(field, "DYNAMIC") {
				dynamic[parsed.name] = true
			}
		}
	}
	e := terminalRefEvaluator{function: function, authority: authority, active: active, frame: frameID, dynamic: dynamic, methods: methods, refs: make(map[string]terminalRefStorage), locals: make(map[string]value.ValueKind), values: make(map[string]value.Value), writes: make(map[string]value.Value)}
	maps.Copy(e.values, facts)
	targets := normalizeParameterTargetsWithPolicy(summaryFunctionParameterTargets(function), function.NamePolicy)
	arguments := make([]value.Value, len(targets))
	parameterKeys := make(map[string]bool)
	hasRef := false
	for i, target := range targets {
		base, selector, indexed := strings.Cut(target, ":")
		if indexed && selector != "0" {
			return TerminalOutcome{}, value.Unknown(), nil
		}
		if i >= int(call.Node().Count) {
			if info.refs[i] || i >= len(function.ParameterOptional) || !function.ParameterOptional[i] || i >= len(function.ParameterDefaults) {
				return TerminalOutcome{}, value.Unknown(), nil
			}
			ref, parsed := syntax.Parse(syntax.NewArena(), function.ParameterDefaults[i], function.NamePolicy, function.SyntaxPolicy)
			if !parsed {
				return TerminalOutcome{}, value.Unknown(), nil
			}
			v, status := syntax.EvaluateConstant(ref, nil, function.NamePolicy)
			if status != syntax.ConstantKnown || v.Kind != info.kinds[i] || v.Kind == IntegerValue && !v.Constant() {
				return TerminalOutcome{}, value.Unknown(), nil
			}
			e.locals[base] = v.Kind
			key := e.localKey(base)
			e.values[key] = v
			arguments[i] = v
			parameterKeys[key] = true
			if e.visibleWrite(key) {
				e.writes[key] = v
			}
			continue
		}
		arg := call.Arg(i)
		if info.refs[i] {
			hasRef = true
			if arg.Kind() != syntax.Identifier {
				return TerminalOutcome{}, value.Unknown(), nil
			}
			name, valid := caller.NamePolicy.Normalize(policy.NameVariables, arg.Symbol())
			storage, found := declarations[name]
			if parent != nil {
				storage, found = parent.refs[name]
				if !found {
					if kind, local := parent.locals[name]; local {
						storage = terminalRefStorage{base: parent.localKey(name), kind: kind, sizes: []int{1}, scalar: true}
						found = true
					}
				}
			}
			if !found && !callerLocals[name] {
				storage, found = terminalRefGlobal(caller, name)
			}
			if !valid || !found || storage.kind != info.kinds[i] {
				return TerminalOutcome{}, value.Unknown(), nil
			}
			e.refs[base] = storage
		} else {
			var v value.Value
			if parent != nil {
				var status syntax.ConstantState
				var kind string
				v, status, kind = parent.evalRef(arg)
				if status == syntax.ConstantFault {
					if kind == "call" && parent.nested.Completion == expr.CompletionFailed {
						return parent.nested, value.Unknown(), nil
					}
					var fault TerminalFault
					if terminalFaultCurrent(parent.function, parent.activeNode, kind, &fault) {
						return TerminalOutcome{Completion: expr.CompletionFailed, Fault: fault}, value.Unknown(), nil
					}
				}
				if status != syntax.ConstantKnown {
					return TerminalOutcome{}, value.Unknown(), nil
				}
			} else {
				result := syntax.EvaluateResolved(arg, func(ref syntax.Ref) (value.Value, bool) {
					if ref.Kind() != syntax.Identifier {
						return value.Unknown(), false
					}
					name, known := caller.NamePolicy.Normalize(policy.NameVariables, ref.Symbol())
					v, found := facts[name]
					return v, known && found
				})
				if result.State != syntax.ConstantKnown {
					return TerminalOutcome{}, value.Unknown(), nil
				}
				v = result.Value
			}
			if v.Kind != info.kinds[i] || v.Kind == IntegerValue && !v.Constant() {
				return TerminalOutcome{}, value.Unknown(), nil
			}
			e.locals[base] = v.Kind
			key := e.localKey(base)
			e.values[key] = v
			arguments[i] = v
			parameterKeys[key] = true
			if e.visibleWrite(key) {
				e.writes[key] = v
			}
		}
	}
	if !hasRef {
		return TerminalOutcome{}, value.Unknown(), nil
	}
	if parent != nil {
		for key, v := range parent.values {
			if !parameterKeys[key] {
				e.values[key] = v
			}
		}
	}
	declared := make(map[string]bool)
	for _, d := range decls {
		parsed, valid := normalCompletionDeclarationWithPolicy(d.Source, function.NamePolicy, function.Profile, function.SyntaxPolicy)
		if !valid || parsed.constant || parsed.global || declared[parsed.name] {
			return TerminalOutcome{}, value.Unknown(), nil
		}
		declared[parsed.name] = true
		if parsed.ref {
			storage, found := e.refs[parsed.name]
			expected, valid := terminalRefStorageFor(function, d.Source, true)
			if !valid || len(expected.sizes) != len(storage.sizes) {
				return TerminalOutcome{}, value.Unknown(), nil
			}
			if !found {
				return TerminalOutcome{}, value.Unknown(), nil
			}
			continue
		}
		if parsed.array {
			return TerminalOutcome{}, value.Unknown(), nil
		}
		e.locals[parsed.name] = parsed.kind
	}

	globalNames := RefGlobalNames(authority, function.Name)
	for _, declaration := range function.GlobalDeclarations {
		name := summaryDeclarationName(declaration.Source, function.NamePolicy)
		if _, local := e.locals[name]; !slices.Contains(globalNames, name) || local {
			continue
		}
		if _, formal := e.refs[name]; formal {
			continue
		}
		if storage, valid := terminalRefGlobal(function, name); valid {
			if callerLocals[name] {
				return TerminalOutcome{}, value.Unknown(), nil
			}
			e.refs[name] = storage
		}
	}
	if !e.enter(arguments) {
		return TerminalOutcome{}, value.Unknown(), nil
	}
	defer func() { active.frames = active.frames[:len(active.frames)-1] }()
	nodes := make([]graph.Node, len(function.CFG.Nodes))
	for i, raw := range function.CFG.Nodes {
		nodes[i] = graph.AuthenticateNodeWithSyntax(raw, function.NamePolicy, function.SyntaxPolicy, function.Profile)
	}
	compiled := Compile(graph.CFGCertificate{Nodes: nodes, NamePolicy: function.NamePolicy, SyntaxPolicy: function.SyntaxPolicy, Profile: function.Profile})
	if compiled == nil || compiled.NodeCount() != len(nodes)+1 {
		return TerminalOutcome{}, value.Unknown(), nil
	}
	seen := make([]bool, len(nodes))
	for i := 0; i >= 0 && i < len(nodes); {
		if seen[i] {
			return TerminalOutcome{}, value.Unknown(), nil
		}
		seen[i] = true
		node := nodes[i]
		e.activeNode = i
		e.faultKind = ""
		e.nested = TerminalOutcome{}
		successors := compiled.Successors(i)
		switch node.Command {
		case "IF", "ELSEIF", "SIF":
			v, status, kind := e.eval(node.Operand())
			if status == syntax.ConstantFault {
				if kind == "call" && e.nested.Completion == expr.CompletionFailed {
					return e.nested, value.Unknown(), e.writes
				}
				var fault TerminalFault
				if terminalFaultCurrent(function, i, kind, &fault) {
					return TerminalOutcome{Completion: expr.CompletionFailed, Fault: fault}, value.Unknown(), e.writes
				}
				return TerminalOutcome{}, value.Unknown(), nil
			}
			if status != syntax.ConstantKnown || !v.Constant() || v.Kind != IntegerValue {
				return TerminalOutcome{}, value.Unknown(), nil
			}
			var valid bool
			successors, valid = terminalKnownBranch(nodes, i, successors, v.Min != 0)
			if !valid {
				return TerminalOutcome{}, value.Unknown(), nil
			}
		case "RETURNF":
			v, status, kind := e.eval(node.Operand())
			if status == syntax.ConstantFault {
				if kind == "call" && e.nested.Completion == expr.CompletionFailed {
					return e.nested, value.Unknown(), e.writes
				}
				var fault TerminalFault
				if terminalFaultCurrent(function, i, kind, &fault) {
					return TerminalOutcome{Completion: expr.CompletionFailed, Fault: fault}, value.Unknown(), e.writes
				}
				return TerminalOutcome{}, value.Unknown(), nil
			}
			if status == syntax.ConstantKnown && authority.Valid() && (function.ReturnDirective == "#FUNCTION" && v.Kind == IntegerValue && v.Constant() || function.ReturnDirective == "#FUNCTIONS" && v.Kind == StringValue) {
				return TerminalOutcome{Completion: expr.CompletionNormal}, v, e.writes
			}
			return TerminalOutcome{}, value.Unknown(), nil
		case "PRINTL", "ELSE", "ENDIF":
		default:
			if !strings.HasPrefix(node.Command, "#") {
				left, right, op, valid := syntax.StatementAssignmentParts(node.Source, function.SyntaxPolicy)
				if !valid || op != "=" && op != "'=" {
					return TerminalOutcome{}, value.Unknown(), nil
				}
				kind := e.targetKind(left)
				if kind == IntegerValue && op != "=" || kind == StringValue && op != "'=" {
					return TerminalOutcome{}, value.Unknown(), nil
				}
				target, targetParsed := syntax.Parse(syntax.NewArena(), left, function.NamePolicy, function.SyntaxPolicy)
				source, sourceParsed := syntax.Parse(syntax.NewArena(), right, function.NamePolicy, function.SyntaxPolicy)
				if !targetParsed || !sourceParsed {
					return TerminalOutcome{}, value.Unknown(), nil
				}
				if terminalRefHasCall(target) || terminalRefHasCall(source) {
					targetType, targetOK := e.bindExpression(target, 0)
					sourceType, sourceOK := e.bindExpression(source, 0)
					if !targetOK || !sourceOK || targetType != kind || sourceType != kind {
						return TerminalOutcome{}, value.Unknown(), nil
					}
				}
				key, valid := e.target(left)
				if !valid {
					if e.faultKind == "call" && e.nested.Completion == expr.CompletionFailed {
						return e.nested, value.Unknown(), e.writes
					}
					var fault TerminalFault
					if e.faultKind != "" && terminalFaultCurrent(function, i, e.faultKind, &fault) {
						return TerminalOutcome{Completion: expr.CompletionFailed, Fault: fault}, value.Unknown(), e.writes
					}
					return TerminalOutcome{}, value.Unknown(), nil
				}
				v, status, faultKind := e.eval(right)
				if status == syntax.ConstantFault {
					if faultKind == "call" && e.nested.Completion == expr.CompletionFailed {
						return e.nested, value.Unknown(), e.writes
					}
					var fault TerminalFault
					if terminalFaultCurrent(function, i, faultKind, &fault) {
						return TerminalOutcome{Completion: expr.CompletionFailed, Fault: fault}, value.Unknown(), e.writes
					}
					return TerminalOutcome{}, value.Unknown(), nil
				}
				if status != syntax.ConstantKnown || v.Kind != kind || v.Kind == IntegerValue && !v.Constant() {
					return TerminalOutcome{}, value.Unknown(), nil
				}
				e.values[key] = v
				if e.visibleWrite(key) {
					e.writes[key] = v
				}
			}
		}
		if len(successors) != 1 {
			return TerminalOutcome{}, value.Unknown(), nil
		}
		i = int(successors[0])
	}
	return TerminalOutcome{}, value.Unknown(), nil
}

func (e *terminalRefEvaluator) localPrefix() string {
	if e.external {
		return "\x00"
	}
	return "local:" + e.function.CFG.FunctionIdentity + ":"
}

func (e *terminalRefEvaluator) localKey(name string) string {
	if e.external {
		return name
	}
	if e.dynamic[name] {
		return e.localPrefix() + "dynamic:" + strconv.FormatUint(e.frame, 10) + ":" + name
	}
	return e.localPrefix() + name
}

func (e *terminalRefEvaluator) location(r syntax.Ref) (string, bool) {
	name, ok := e.function.NamePolicy.Normalize(policy.NameVariables, r.Symbol())
	if !ok {
		return "", false
	}
	if storage, found := e.refs[name]; found {
		rank := len(storage.sizes)
		if rank == 0 || r.Kind() != syntax.Identifier && r.Kind() != syntax.Array {
			return "", false
		}
		count := int(r.Node().Count)
		if r.Kind() == syntax.Identifier {
			count = 0
		}
		if count > rank || rank > 1 && count != rank {
			return "", false
		}
		indices := make([]int, rank)
		for i := 0; i < count; i++ {
			v, status, kind := e.evalRef(r.Arg(i))
			if status != syntax.ConstantKnown {
				if status == syntax.ConstantFault {
					e.faultKind = kind
				}
				return "", false
			}
			if !v.Constant() || v.Kind != IntegerValue {
				return "", false
			}
			indices[i] = v.Min
		}
		return storage.Element(indices)
	}
	if _, found := e.locals[name]; r.Kind() == syntax.Identifier && found {
		return e.localKey(name), true
	}
	if !e.shadow[name] {
		if storage, found := terminalRefGlobal(e.function, name); found {
			e.refs[name] = storage
			return e.location(r)
		}
	}
	return "", false
}

func (e *terminalRefEvaluator) target(source string) (string, bool) {
	arena := syntax.NewArena()
	r, ok := syntax.Parse(arena, source, e.function.NamePolicy, e.function.SyntaxPolicy)
	if !ok {
		return "", false
	}
	return e.location(r)
}

func (e *terminalRefEvaluator) targetKind(source string) value.ValueKind {
	ref, ok := syntax.Parse(syntax.NewArena(), source, e.function.NamePolicy, e.function.SyntaxPolicy)
	if !ok {
		return value.UnknownValue
	}
	name, ok := e.function.NamePolicy.Normalize(policy.NameVariables, ref.Symbol())
	if !ok {
		return value.UnknownValue
	}
	if storage, found := e.refs[name]; found {
		return storage.kind
	}
	return e.locals[name]
}

func (e *terminalRefEvaluator) eval(source string) (value.Value, syntax.ConstantState, string) {
	root, ok := syntax.Parse(syntax.NewArena(), source, e.function.NamePolicy, e.function.SyntaxPolicy)
	if !ok {
		return value.Unknown(), syntax.ConstantUnknown, ""
	}
	if terminalRefHasCall(root) {
		if _, ok := e.bindExpression(root, 0); !ok {
			return value.Unknown(), syntax.ConstantUnknown, ""
		}
	}
	return e.evalRef(root)
}

func (e *terminalRefEvaluator) evalRef(root syntax.Ref) (value.Value, syntax.ConstantState, string) {
	result := syntax.EvaluateResolved(root, func(ref syntax.Ref) (value.Value, bool) {
		if ref.Kind() == syntax.Call && e.authority != nil {
			signature, valid := SourceCallAdmissionSignature(e.authority, ref.Symbol())
			if !valid {
				return value.Unknown(), false
			}
			if !slices.Contains(signature.Refs, true) {
				actuals := make([]value.Value, ref.Node().Count)
				for i := range actuals {
					v, status, kind := e.evalRef(ref.Arg(i))
					if status != syntax.ConstantKnown {
						if status == syntax.ConstantFault {
							e.faultKind = kind
						}
						return value.Unknown(), false
					}
					actuals[i] = v
				}
				globals := make(map[string]int)
				for _, name := range TerminalGlobals(e.authority, e.function.Name, ref.Symbol()) {
					if v, found := e.values[name]; found && v.Constant() {
						globals[name] = v.Min
					}
				}
				result := callMethod(e.authority, ref.Symbol(), actuals, globals, e.methods)
				if result.Completion == expr.CompletionFailed {
					e.nested = result.TerminalOutcome
					e.failedCall = ref
					return value.Unknown(), false
				}
				if result.Completion != expr.CompletionNormal {
					return value.Unknown(), false
				}
				for name, v := range result.Writes {
					if _, local := e.locals[name]; local {
						return value.Unknown(), false
					}
					if storage, found := e.refs[name]; found && storage.base != name {
						return value.Unknown(), false
					}
					e.values[name] = value.Constant(v)
					e.writes[name] = value.Constant(v)
				}
				return result.Value, true
			}
			outcome, returned, writes := refMethodCall(e.authority, e.function.Name, ref, e.values, e, e.active)
			if outcome.Completion == expr.CompletionFailed {
				e.nested = outcome
				e.failedCall = ref
				return value.Unknown(), false
			}
			if outcome.Completion != expr.CompletionNormal {
				return value.Unknown(), false
			}
			for key, v := range writes {
				e.values[key] = v
				if e.visibleWrite(key) {
					e.writes[key] = v
				}
			}
			return returned, true
		}
		key, valid := e.location(ref)
		v, found := e.values[key]
		return v, valid && found
	})
	if e.nested.Completion == expr.CompletionFailed {
		return value.Unknown(), syntax.ConstantFault, "call"
	}
	if e.faultKind != "" {
		return value.Unknown(), syntax.ConstantFault, e.faultKind
	}
	if result.ZeroDivision() {
		return value.Unknown(), syntax.ConstantFault, "zero"
	}
	if result.State == syntax.ConstantFault {
		return value.Unknown(), syntax.ConstantFault, "overflow"
	}
	if result.State != syntax.ConstantKnown || !result.Value.Tracked() || result.Value.Kind == IntegerValue && !result.Value.Constant() {
		return value.Unknown(), syntax.ConstantUnknown, ""
	}
	return result.Value, syntax.ConstantKnown, ""
}
