package engine

import (
	"crypto/sha256"
	stdbinary "encoding/binary"
	"maps"
	"slices"
	"strings"

	"github.com/prepaser/eracheck/internal/proofkernel/contracts"
	"github.com/prepaser/eracheck/internal/proofkernel/expr"
	"github.com/prepaser/eracheck/internal/proofkernel/policy"
	"github.com/prepaser/eracheck/internal/proofkernel/summary/graph"
	"github.com/prepaser/eracheck/internal/proofkernel/syntax"
)

// MethodResult holds the value and caller-visible writes of one authenticated
// method. A failed or unknown evaluation cannot supply a return value.
type MethodResult struct {
	TerminalOutcome
	Value  Value
	Writes map[string]int
}

func CallMethod(authority *graph.CFGAuthority, target string, actuals []Value, globals map[string]int) MethodResult {
	return callMethod(authority, target, actuals, globals, &methodEvaluation{})
}

type methodFrame struct {
	function string
	actuals  []Value
	globals  map[string]int
	locals   map[string]map[string]Value
}

type methodEvaluation struct {
	frames []methodFrame
	locals map[string]map[string]Value
	cache  []methodCacheEntry
	calls  int
	tails  int
}

type methodCacheEntry struct {
	input  methodFrame
	result MethodResult
	locals map[string]map[string]Value
}

func callMethod(authority *graph.CFGAuthority, target string, actuals []Value, globals map[string]int, evaluation *methodEvaluation) (result MethodResult) {
	function, _, ok := CurrentCallee(authority, target)
	if !ok || function.ReturnDirective != "#FUNCTION" && function.ReturnDirective != "#FUNCTIONS" || len(actuals) > len(function.Parameters) {
		return MethodResult{}
	}
	if _, builtin := verifierContractForCall(target, contracts.VerifierMethodKind, function.Profile, len(actuals)); builtin {
		return MethodResult{}
	}
	if len(actuals) < len(function.Parameters) {
		defaults, optional := summarySourceParameterContracts(function)
		for i := len(actuals); i < len(function.Parameters); i++ {
			if i >= len(defaults) || i >= len(optional) || !optional[i] {
				return MethodResult{}
			}
			ref, parsed := syntax.Parse(syntax.NewArena(), defaults[i], function.NamePolicy, function.SyntaxPolicy)
			if !parsed {
				return MethodResult{}
			}
			v, status := syntax.EvaluateConstant(ref, nil, function.NamePolicy)
			if status != syntax.ConstantKnown {
				return MethodResult{}
			}
			actuals = append(actuals, v)
		}
	}
	if len(evaluation.frames) >= 128 || evaluation.calls >= 4096 {
		return MethodResult{}
	}
	matches := func(frame methodFrame) bool {
		return frame.function == function.CFG.FunctionIdentity && slices.Equal(frame.actuals, actuals) && maps.Equal(frame.globals, globals) && sameMethodLocals(frame.locals, evaluation.locals)
	}
	for _, cached := range evaluation.cache {
		if matches(cached.input) && authority.Valid() {
			evaluation.locals = cloneMethodLocals(cached.locals)
			result := cached.result
			result.Writes = maps.Clone(result.Writes)
			return result
		}
	}
	if slices.ContainsFunc(evaluation.frames, matches) {
		return MethodResult{}
	}
	evaluation.calls++
	input := methodFrame{function.CFG.FunctionIdentity, slices.Clone(actuals), maps.Clone(globals), cloneMethodLocals(evaluation.locals)}
	evaluation.frames = append(evaluation.frames, input)
	defer func() {
		evaluation.frames = evaluation.frames[:len(evaluation.frames)-1]
		if result.Completion != expr.CompletionUnknown && authority.Valid() && len(evaluation.cache) < 256 {
			cached := result
			cached.Writes = maps.Clone(result.Writes)
			evaluation.cache = append(evaluation.cache, methodCacheEntry{input, cached, cloneMethodLocals(evaluation.locals)})
		}
	}()
	integers := make([]int, len(actuals))
	var text map[int]string
	for i, v := range actuals {
		switch {
		case v.Kind == IntegerValue && v.Constant():
			integers[i] = v.Min
		case v.Kind == StringValue:
			if text == nil {
				text = make(map[int]string)
			}
			text[i] = v.Text
		default:
			return MethodResult{}
		}
	}
	state, ok := terminalInitialStateWithStrings(function, nil, integers, text)
	if !ok {
		return MethodResult{}
	}
	// A shadowed global must never supply an initial value for a local.
	for name, v := range globals {
		if !state.declared[name] && summaryTerminalGlobalScalar(state.catalog, name, function) {
			state.values[name] = v
		}
	}
	parameters := normalizeParameterTargetsWithPolicy(summaryFunctionParameterTargets(function), function.NamePolicy)
	stringsByName := make(map[string]string, len(text))
	for i, s := range text {
		base, _, _ := strings.Cut(parameters[i], ":")
		stringsByName[base] = s
	}
	staticNames, ok := terminalStaticLocals(function)
	if !ok {
		return MethodResult{}
	}
	parameterNames := make(map[string]bool, len(parameters))
	for _, parameter := range parameters {
		base, _, _ := strings.Cut(parameter, ":")
		parameterNames[base] = true
	}
	stored := evaluation.locals[function.CFG.FunctionIdentity]
	for _, name := range staticNames {
		if parameterNames[name] {
			continue
		}
		if value, found := stored[name]; found {
			if value.Kind == StringValue {
				stringsByName[name] = value.Text
			} else if value.Kind == IntegerValue && value.Constant() {
				state.values[name] = value.Min
			}
		}
	}
	saveLocals := func() {
		if len(staticNames) == 0 {
			return
		}
		if evaluation.locals == nil {
			evaluation.locals = make(map[string]map[string]Value)
		}
		values := make(map[string]Value, len(staticNames))
		for _, name := range staticNames {
			if text, found := stringsByName[name]; found {
				values[name] = String(text)
			} else if value, found := state.values[name]; found {
				values[name] = Constant(value)
			}
		}
		evaluation.locals[function.CFG.FunctionIdentity] = values
	}
	restoreLocals := func() {
		for _, name := range staticNames {
			value, found := evaluation.locals[function.CFG.FunctionIdentity][name]
			if !found {
				delete(state.values, name)
				delete(stringsByName, name)
			} else if value.Kind == StringValue {
				stringsByName[name] = value.Text
			} else {
				state.values[name] = value.Min
			}
		}
	}
	defer saveLocals()
	var nested MethodResult
	var called bool
	var resolve func(syntax.Ref) (Value, bool)
	resolve = func(ref syntax.Ref) (Value, bool) {
		switch ref.Kind() {
		case syntax.Identifier:
			name, known := function.NamePolicy.Normalize(policy.NameVariables, ref.Symbol())
			if !known {
				return Unknown(), false
			}
			if s, found := stringsByName[name]; found {
				return String(s), true
			}
			v, ok := state.values[name]
			return Constant(v), ok
		case syntax.Call:
			called = true
			args := make([]Value, ref.Node().Count)
			for i := range args {
				arg := syntax.EvaluateResolved(ref.Arg(i), resolve)
				if arg.State != syntax.ConstantKnown {
					return Unknown(), false
				}
				args[i] = arg.Value
			}
			inputs := make(map[string]int)
			for name, v := range state.values {
				if !state.declared[name] {
					inputs[name] = v
				}
			}
			saveLocals()
			nested = callMethod(authority, ref.Symbol(), args, inputs, evaluation)
			if nested.Completion != expr.CompletionNormal {
				return Unknown(), false
			}
			restoreLocals()
			for name, v := range nested.Writes {
				if state.declared[name] {
					return Unknown(), false
				}
				state.values[name] = v
			}
			return nested.Value, true
		}
		return Unknown(), false
	}
	nodes := make([]graph.Node, len(function.CFG.Nodes))
	for i, n := range function.CFG.Nodes {
		nodes[i] = graph.AuthenticateNodeWithSyntax(graph.Node{Source: n.Source}, function.NamePolicy, function.SyntaxPolicy, function.Profile)
	}
	compiled := Compile(graph.CFGCertificate{Nodes: nodes, NamePolicy: function.NamePolicy, SyntaxPolicy: function.SyntaxPolicy, Profile: function.Profile})
	if compiled == nil || compiled.NodeCount() != len(nodes)+1 {
		return MethodResult{}
	}
	var tailStates map[[sha256.Size]byte]bool
	for i := 0; i < len(nodes); {
		node := nodes[i]
		next := compiled.Successors(i)
		switch {
		case strings.HasPrefix(node.Command, "#"), node.Command == "ELSE", node.Command == "ENDIF", node.Command == "PRINTL":
		case node.Command == "IF" || node.Command == "ELSEIF" || node.Command == "SIF":
			called = false
			nested = MethodResult{}
			ref, parsed := syntax.Parse(syntax.NewArena(), node.Operand(), function.NamePolicy, function.SyntaxPolicy)
			if !parsed {
				return MethodResult{}
			}
			condition := syntax.EvaluateResolved(ref, resolve)
			if nested.Completion == expr.CompletionFailed {
				return nested
			}
			var known, truth bool
			if called {
				if condition.State == syntax.ConstantFault && condition.ZeroDivision() {
					var fault TerminalFault
					if terminalFaultCurrent(function, i, "zero", &fault) {
						return MethodResult{TerminalOutcome: TerminalOutcome{Completion: expr.CompletionFailed, Fault: fault}}
					}
				}
				known = condition.State == syntax.ConstantKnown && condition.Value.Kind == IntegerValue && condition.Value.Constant()
				truth = known && condition.Value.Min != 0
			} else {
				fault, status, branchKnown, branchTruth := terminalBranchCondition(function, i, node, state)
				if status == terminalFailure {
					return MethodResult{TerminalOutcome: TerminalOutcome{Completion: expr.CompletionFailed, Fault: fault}}
				}
				known, truth = branchKnown && status == terminalContinue, branchTruth
			}
			if !known {
				return MethodResult{}
			}
			next, ok = terminalKnownBranch(nodes, i, next, truth)
			if !ok {
				return MethodResult{}
			}
		default:
			source := node.Operand()
			target := ""
			if node.Command != "RETURNF" {
				left, right, op, assigned := syntax.AssignmentParts(node.Source, function.SyntaxPolicy)
				if !assigned || op != "=" {
					return MethodResult{}
				}
				dst, valid := syntax.Parse(syntax.NewArena(), left, function.NamePolicy, function.SyntaxPolicy)
				if !valid || dst.Kind() != syntax.Identifier {
					return MethodResult{}
				}
				target, ok = function.NamePolicy.Normalize(policy.NameVariables, dst.Symbol())
				if !ok || target == "" || !state.scalars[target] && (state.declared[target] || !summaryTerminalGlobalScalar(state.catalog, target, function)) {
					return MethodResult{}
				}
				source = right
			}
			ref, parsed := syntax.Parse(syntax.NewArena(), source, function.NamePolicy, function.SyntaxPolicy)
			if !parsed {
				return MethodResult{}
			}
			if node.Command == "RETURNF" && ref.Kind() == syntax.Call && function.NamePolicy.Equal(policy.NameFunctions, ref.Symbol(), function.Name) && int(ref.Node().Count) == len(parameters) {
				if _, builtin := verifierContractForCall(ref.Symbol(), contracts.VerifierMethodKind, function.Profile, int(ref.Node().Count)); builtin {
					return MethodResult{}
				}
				args := make([]Value, ref.Node().Count)
				valid := true
				for i := range args {
					arg := syntax.EvaluateResolved(ref.Arg(i), func(r syntax.Ref) (Value, bool) {
						if r.Kind() != syntax.Identifier {
							return Unknown(), false
						}
						return resolve(r)
					})
					if arg.State != syntax.ConstantKnown {
						valid = false
						break
					}
					args[i] = arg.Value
				}
				if valid {
					if evaluation.tails >= 4096 {
						return MethodResult{}
					}
					ints := make([]int, len(args))
					var texts map[int]string
					for i, value := range args {
						switch {
						case value.Kind == IntegerValue && value.Constant():
							ints[i] = value.Min
						case value.Kind == StringValue:
							if texts == nil {
								texts = make(map[int]string)
							}
							texts[i] = value.Text
						default:
							return MethodResult{}
						}
					}
					nextState, valid := terminalInitialStateWithStrings(function, nil, ints, texts)
					if !valid {
						return MethodResult{}
					}
					inputs := make(map[string]int)
					for name, value := range state.values {
						if !state.declared[name] {
							inputs[name] = value
							nextState.values[name] = value
						}
					}
					saveLocals()
					context := methodFrame{function.CFG.FunctionIdentity, args, inputs, evaluation.locals}
					digest := methodFrameDigest(context)
					if tailStates[digest] {
						return MethodResult{}
					}
					if tailStates == nil {
						tailStates = make(map[[sha256.Size]byte]bool)
					}
					tailStates[digest] = true
					evaluation.tails++
					state = nextState
					stringsByName = make(map[string]string, len(texts))
					for index, text := range texts {
						base, _, _ := strings.Cut(parameters[index], ":")
						stringsByName[base] = text
					}
					for _, name := range staticNames {
						if parameterNames[name] {
							continue
						}
						if value, found := evaluation.locals[function.CFG.FunctionIdentity][name]; found {
							if value.Kind == StringValue {
								stringsByName[name] = value.Text
							} else if value.Kind == IntegerValue && value.Constant() {
								state.values[name] = value.Min
							}
						}
					}
					i = 0
					continue
				}
			}
			v := syntax.EvaluateResolved(ref, resolve)
			if nested.Completion == expr.CompletionFailed {
				return nested
			}
			if v.State != syntax.ConstantKnown {
				if v.State == syntax.ConstantFault && v.ZeroDivision() {
					var fault TerminalFault
					if terminalFaultCurrent(function, i, "zero", &fault) {
						return MethodResult{TerminalOutcome: TerminalOutcome{Completion: expr.CompletionFailed, Fault: fault}}
					}
				}
				if fault, status := terminalStep(function, i, state); status == terminalFailure {
					return MethodResult{TerminalOutcome: TerminalOutcome{Completion: expr.CompletionFailed, Fault: fault}}
				}
				return MethodResult{}
			}
			if target != "" {
				if v.Value.Kind != IntegerValue || !v.Value.Constant() {
					return MethodResult{}
				}
				state.values[target] = v.Value.Min
				break
			}
			if !authority.Valid() || function.ReturnDirective == "#FUNCTIONS" && v.Value.Kind != StringValue || function.ReturnDirective == "#FUNCTION" && (v.Value.Kind != IntegerValue || !v.Value.Constant()) {
				return MethodResult{}
			}
			writes := make(map[string]int)
			for name, n := range state.values {
				if !state.declared[name] {
					if old, found := globals[name]; !found || old != n {
						writes[name] = n
					}
				}
			}
			return MethodResult{TerminalOutcome: TerminalOutcome{Completion: expr.CompletionNormal}, Value: v.Value, Writes: writes}
		}
		if len(next) != 1 || int(next[0]) <= i {
			return MethodResult{}
		}
		i = int(next[0])
	}
	return MethodResult{}
}

func methodFrameDigest(frame methodFrame) [sha256.Size]byte {
	var data []byte
	writeString := func(text string) {
		data = stdbinary.AppendUvarint(data, uint64(len(text)))
		data = append(data, text...)
	}
	writeValue := func(value Value) {
		data = append(data, byte(value.Kind))
		data = stdbinary.AppendVarint(data, int64(value.Min))
		data = stdbinary.AppendVarint(data, int64(value.Max))
		writeString(value.Text)
	}
	writeString(frame.function)
	data = stdbinary.AppendUvarint(data, uint64(len(frame.actuals)))
	for _, value := range frame.actuals {
		writeValue(value)
	}
	data = stdbinary.AppendUvarint(data, uint64(len(frame.globals)))
	for _, name := range slices.Sorted(maps.Keys(frame.globals)) {
		writeString(name)
		data = stdbinary.AppendVarint(data, int64(frame.globals[name]))
	}
	data = stdbinary.AppendUvarint(data, uint64(len(frame.locals)))
	for _, function := range slices.Sorted(maps.Keys(frame.locals)) {
		writeString(function)
		values := frame.locals[function]
		data = stdbinary.AppendUvarint(data, uint64(len(values)))
		for _, name := range slices.Sorted(maps.Keys(values)) {
			writeString(name)
			writeValue(values[name])
		}
	}
	return sha256.Sum256(data)
}

func cloneMethodLocals(locals map[string]map[string]Value) map[string]map[string]Value {
	if len(locals) == 0 {
		return nil
	}
	copy := make(map[string]map[string]Value, len(locals))
	for function, values := range locals {
		copy[function] = maps.Clone(values)
	}
	return copy
}

func sameMethodLocals(a, b map[string]map[string]Value) bool {
	if len(a) != len(b) {
		return false
	}
	for function, values := range a {
		if other, found := b[function]; !found || !maps.Equal(values, other) {
			return false
		}
	}
	return true
}

func terminalStaticLocals(function SummaryFunction) ([]string, bool) {
	declarations, ok := summaryFunctionSourceDeclarations(function)
	if !ok {
		return nil, false
	}
	var names []string
	for _, declaration := range declarations {
		command, rest, known := summaryEffectiveDeclarationCommand(declaration.Source, function.Profile, function.SyntaxPolicy)
		parts, split := syntax.SplitTopLevel(rest)
		if !known || command != "#DIM" && command != "#DIMS" || !split || len(parts) == 0 {
			return nil, false
		}
		fields := strings.Fields(parts[0])
		if len(fields) == 2 && key(fields[0]) == "DYNAMIC" {
			continue
		}
		if len(fields) != 1 {
			return nil, false
		}
		name, valid := function.NamePolicy.Normalize(policy.NameVariables, fields[0])
		if !valid {
			return nil, false
		}
		names = append(names, name)
	}
	return names, true
}

func collectTerminalNames(function SummaryFunction, mentioned map[string]bool, call func(string)) {
	var visit func(syntax.Ref)
	visit = func(ref syntax.Ref) {
		node := ref.Node()
		if node.Kind == syntax.Identifier || node.Kind == syntax.Array {
			if name, valid := function.NamePolicy.Normalize(policy.NameVariables, ref.Symbol()); valid {
				mentioned[name] = true
			}
		}
		if node.Kind == syntax.Call {
			call(ref.Symbol())
		}
		switch node.Kind {
		case syntax.Unary:
			visit(ref.Child(node.Left))
		case syntax.Binary:
			visit(ref.Child(node.Left))
			visit(ref.Child(node.Right))
		case syntax.Conditional:
			visit(ref.Child(node.Left))
			visit(ref.Child(node.Right))
			visit(ref.Child(node.Third))
		case syntax.Array, syntax.Call:
			for i := range int(node.Count) {
				visit(ref.Arg(i))
			}
		}
	}
	for _, raw := range function.CFG.Nodes {
		node := graph.AuthenticateNodeWithSyntax(raw, function.NamePolicy, function.SyntaxPolicy, function.Profile)
		parse := func(source string) {
			if ref, ok := syntax.Parse(syntax.NewArena(), source, function.NamePolicy, function.SyntaxPolicy); ok {
				visit(ref)
			}
		}
		switch node.Command {
		case "RETURNF", "IF", "ELSEIF", "SIF":
			parse(node.Operand())
		case "DT_COLUMN_OPTIONS":
			if parts, ok := syntax.SplitTopLevel(node.Operand()); ok {
				steps, _ := contracts.OperandSteps(contracts.OpDataTableOptions, len(parts), true)
				for _, step := range steps {
					if step.Index >= 2 && step.Role == contracts.OperandValue {
						parse(parts[step.Index])
					}
				}
			}
		default:
			if left, right, _, ok := syntax.AssignmentParts(node.Source, function.SyntaxPolicy); ok {
				parse(left)
				parse(right)
			} else {
				parse(node.Operand())
			}
		}
	}
}

type terminalDependenciesKey struct {
	authority *graph.CFGAuthority
	name      string
}

type terminalDependencies struct {
	locals               map[string]bool
	globals, refs, calls []string
}

// Cache direct dependencies only. A transitive closure computed inside a cycle
// would depend on the call that started the walk.
func terminalInputs(authority *graph.CFGAuthority, target string) (terminalDependencies, bool) {
	if authority == nil || !authority.Valid() || authority.Context() == nil {
		return terminalDependencies{}, false
	}
	key := terminalDependenciesKey{authority, target}
	cacheable := authority.Catalog().HasPrivateSnapshot()
	if cacheable {
		if cached, ok := authority.Context().LoadPrivateCache(key); ok {
			return cached.(terminalDependencies), true
		}
	}
	function, ok := CurrentSourceFunction(authority, target)
	if !ok {
		return terminalDependencies{}, false
	}
	declarations, ok := summaryFunctionSourceDeclarations(function)
	if !ok {
		return terminalDependencies{}, false
	}
	deps := terminalDependencies{locals: make(map[string]bool, len(declarations))}
	for _, declaration := range declarations {
		deps.locals[summaryDeclarationName(declaration.Source, function.NamePolicy)] = true
	}
	mentioned := make(map[string]bool)
	collectTerminalNames(function, mentioned, func(name string) {
		deps.calls = append(deps.calls, name)
	})
	hasRef := slices.Contains(summarySignatureRefs(function), true)
	for _, declaration := range function.GlobalDeclarations {
		name := summaryDeclarationName(declaration.Source, function.NamePolicy)
		if !mentioned[name] || deps.locals[name] {
			continue
		}
		if summaryTerminalGlobalScalar(authority.Catalog(), name, function) {
			deps.globals = append(deps.globals, name)
		}
		if hasRef {
			if _, ok := terminalRefGlobal(function, name); ok {
				deps.refs = append(deps.refs, name)
			}
		}
	}
	if cacheable {
		authority.Context().StorePrivateCache(key, deps)
	}
	return deps, true
}

// TerminalGlobals lists caller-visible global scalars used by the named methods.
func TerminalGlobals(authority *graph.CFGAuthority, owner string, targets ...string) []string {
	seen := make(map[string]bool)
	var names []string
	var walk func(string)
	walk = func(target string) {
		if seen[target] {
			return
		}
		seen[target] = true
		deps, ok := terminalInputs(authority, target)
		if !ok {
			return
		}
		for _, name := range deps.globals {
			if !slices.Contains(names, name) {
				names = append(names, name)
			}
		}
		for _, call := range deps.calls {
			walk(call)
		}
	}
	for _, target := range targets {
		walk(target)
	}
	if len(names) == 0 {
		return nil
	}
	caller, ok := terminalInputs(authority, owner)
	if !ok {
		return nil
	}
	return slices.DeleteFunc(names, func(name string) bool { return caller.locals[name] })
}

// TerminalActualKind derives a pure actual's type from the caller's declarations.
func TerminalActualKind(authority *graph.CFGAuthority, owner string, ref syntax.Ref) (ValueKind, bool) {
	function, ok := CurrentSourceFunction(authority, owner)
	if !ok {
		return 0, false
	}
	declarations, ok := summaryFunctionSourceDeclarations(function)
	if !ok {
		return 0, false
	}
	var kind func(syntax.Ref) (ValueKind, bool)
	kind = func(ref syntax.Ref) (ValueKind, bool) {
		node := ref.Node()
		switch ref.Kind() {
		case syntax.Integer:
			return IntegerValue, true
		case syntax.String:
			return StringValue, true
		case syntax.Identifier:
			name, valid := function.NamePolicy.Normalize(policy.NameVariables, ref.Symbol())
			if !valid {
				return 0, false
			}
			var found ValueKind
			for _, declaration := range declarations {
				if summaryDeclarationName(declaration.Source, function.NamePolicy) != name {
					continue
				}
				command, rest, known := summaryEffectiveDeclarationCommand(declaration.Source, function.Profile, function.SyntaxPolicy)
				parts, valid := syntax.SplitTopLevel(rest)
				if !known || !valid || len(parts) != 1 || found != 0 {
					return 0, false
				}
				switch command {
				case "#DIM":
					found = IntegerValue
				case "#DIMS":
					found = StringValue
				default:
					return 0, false
				}
			}
			if found != 0 {
				return found, true
			}
			if summaryTerminalGlobalScalar(authority.Catalog(), name, function) {
				return IntegerValue, true
			}
			return 0, false
		case syntax.Unary:
			value, ok := kind(ref.Child(node.Left))
			return IntegerValue, ok && value == IntegerValue
		case syntax.Binary:
			left, a := kind(ref.Child(node.Left))
			right, b := kind(ref.Child(node.Right))
			return IntegerValue, a && b && left == IntegerValue && right == IntegerValue
		}
		return 0, false
	}
	return kind(ref)
}
