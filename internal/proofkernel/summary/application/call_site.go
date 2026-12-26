package application

import (
	cfg "github.com/prepaser/eracheck/internal/proofkernel/cfg"

	expr "github.com/prepaser/eracheck/internal/proofkernel/expr"

	policy2 "github.com/prepaser/eracheck/internal/proofkernel/policy"

	"github.com/prepaser/eracheck/internal/proofkernel/contracts"
	graph "github.com/prepaser/eracheck/internal/proofkernel/summary/graph"

	"strconv"
	"strings"

	value2 "github.com/prepaser/eracheck/internal/proofkernel/value"

	proofsource "github.com/prepaser/eracheck/internal/proofkernel/source"
	"github.com/prepaser/eracheck/internal/proofkernel/summary/engine"
	"github.com/prepaser/eracheck/internal/proofkernel/syntax"
)

// CallSiteActualKind is the independently parsed shape of a call actual.
type CallSiteActualKind uint8

const (
	CallSiteActualUnknown CallSiteActualKind = iota
	CallSiteActualName
	CallSiteActualElement
	CallSiteActualWholeArray
	CallSiteActualInvalid
)

// CallSiteActual describes an actual argument without exposing parser state.
type CallSiteActual struct {
	Kind   CallSiteActualKind
	Name   string
	Suffix string
	Exact  bool
}

// CallSiteWitness binds an exact direct or FORM call to its expanded source.
// FORM calls require their independently authenticated target proof.
type CallSiteWitness struct {
	Source           string
	FunctionIdentity string
	FunctionOwner    string
	NamePolicy       policy2.NamePolicy
	SyntaxPolicy     policy2.SyntaxPolicy
	Profile          value2.EngineProfile
	Authority        *graph.CFGAuthority
	profileBound     bool
	// Statement binds expression calls embedded in an assignment to the
	// original source statement. Source remains the normalized CALL witness
	// used by the existing call parser.
	Statement   string
	StatementID uint64
	Command     string
	Target      string
	Optional    bool
	Tail        bool
	Form        *FormTargetProof
	Actuals     []CallSiteActual
}

func (w *CallSiteWitness) BindProfile() {
	if w != nil {
		w.profileBound = true
	}
}

func (w CallSiteWitness) ProfileBound() bool { return w.profileBound }

// SummaryActualWitness binds a REF actual to the source call, its declaration,
// and the authenticated array facts used by the callee's return expression.
// It is intentionally separate from CallSiteWitness: a call shape alone does
// not prove that an identifier denotes a numeric array at the requested rank.
type SummaryActualWitness struct {
	// Expression is the canonical source expression for the call node. It is
	// checked against Site.Source and, for a root certificate, the certificate
	// source itself.
	Expression   string
	Site         CallSiteWitness
	Declarations map[int]proofsource.ArrayDeclarationWitness
	Facts        map[string]expr.Fact
	Evaluation   *expr.StatementEvaluationWitness
}

// VerifySummaryActualWitness authenticates the restricted REF application
// shape. Only direct whole-array names are accepted; dynamic aliases and
// element actuals remain unknown.
func VerifySummaryActualWitness(w SummaryActualWitness, function string, parameter int) bool {
	if !w.Site.NamePolicy.Equal(policy2.NameFunctions, w.Site.Target, function) || w.Site.Optional || w.Site.Tail ||
		strings.TrimSpace(w.Expression) == "" ||
		strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(w.Site.Source), "CALL ")) != strings.TrimSpace(w.Expression) ||
		!VerifyCallSite(w.Site) || parameter < 0 || parameter >= len(w.Site.Actuals) {
		return false
	}
	actual := w.Site.Actuals[parameter]
	if actual.Kind != CallSiteActualName && actual.Kind != CallSiteActualWholeArray || actual.Name == "" {
		return false
	}
	declaration, ok := w.Declarations[parameter]
	return ok && w.Site.NamePolicy.Equal(policy2.NameVariables, declaration.Name, actual.Name) && concreteSummaryArrayDeclaration(declaration) &&
		callSiteWithExpression(w.Expression, callSiteExpressionPolicy(w.Site.NamePolicy), w.Site.SyntaxPolicy, func(call syntax.Ref) bool {
			if call.Kind() != syntax.Call {
				return false
			}
			for i := range int(call.Node().Count) {
				if !readOnlyRefActualExpression(call.Arg(i)) {
					return false
				}
			}
			return true
		})
}

func ReadOnlyExpression(source string, names policy2.NamePolicy, tokens policy2.SyntaxPolicy) bool {
	return !strings.Contains(source, `@"`) && callSiteWithExpression(source, callSiteExpressionPolicy(names), tokens, readOnlyRefActualExpression)
}

func readOnlyRefActualExpression(expression syntax.Ref) bool {
	return readOnlyCallExpression(expression, nil)
}

func readOnlyCallExpression(expression syntax.Ref, site *CallSiteWitness) bool {
	switch expression.Kind() {
	case syntax.Integer, syntax.String, syntax.Identifier:
		return true
	case syntax.Array:
		return callSiteRefArrayAllowed(expression)
	case syntax.Call:
		if site == nil || !graph.CanFoldFormBuiltin(site.Authority, site.NamePolicy, site.SyntaxPolicy, site.Profile, expression.Symbol(), int(expression.Node().Count)) {
			return false
		}
		for i := range int(expression.Node().Count) {
			if !readOnlyCallExpression(expression.Arg(i), site) {
				return false
			}
		}
		return true
	case syntax.Unary, syntax.Binary, syntax.Conditional:
		if expression.Kind() == syntax.Unary {
			switch expression.Symbol() {
			case "+", "-", "!", "~":
			default:
				return false
			}
		}
		node := expression.Node()
		children := []syntax.ID{node.Left, node.Right, node.Third}
		for _, id := range children {
			if id == 0 {
				continue
			}
			child := expression.Child(id)
			if !readOnlyCallExpression(child, site) {
				return false
			}
		}
		return true
	default:
		return false
	}
}

func concreteSummaryArrayDeclaration(w proofsource.ArrayDeclarationWitness) bool {
	if !proofsource.CertifiesSummaryArrayDeclarationWithPolicy(w) {
		return false
	}
	command, operands := cfg.CommandWithPolicy(strings.TrimSpace(w.Source), policy2.SyntaxPolicy{})
	if command == "#LOCALSIZE" {
		return true
	}
	if _, builtin := engine.SummarySystemVariableWithPolicy(w.Name, policy2.NamePolicy{}); builtin {
		return false
	}
	parts, ok := syntax.SplitTopLevel(operands)
	if command != "#DIM" || !ok || len(parts) < 2 || len(parts) > 3 {
		return false
	}
	fields := strings.Fields(parts[0])
	for _, modifier := range fields[:len(fields)-1] {
		if callSiteKey(modifier) == "REF" || callSiteKey(modifier) == "CHARADATA" || callSiteKey(modifier) == "CONST" {
			return false
		}
	}
	return true
}

func summaryActualFact(c expr.ExprCertificate, witness SummaryActualWitness, parameter int, suffix string) (value2.Value, bool) {
	if c.Facts == nil || !VerifySummaryActualWitness(witness, witness.Site.Target, parameter) {
		return engine.Unknown(), false
	}
	declaration := witness.Declarations[parameter]
	if !validSummaryArraySuffix(suffix, proofsource.DeclarationDimensions(declaration)) {
		return engine.Unknown(), false
	}
	actual := witness.Site.Actuals[parameter]
	name := engine.CanonicalRuntimeFactLineage("$ARRAY:"+actual.Name+suffix, c.NamePolicy)
	if name == "" {
		return engine.Unknown(), false
	}
	fact, factOK := c.Facts.Lookup(name)
	if !factOK || fact.Auth == "" || fact.Value.Kind != value2.IntegerValue || fact.Value.Min > fact.Value.Max {
		return engine.Unknown(), false
	}
	if expected, expectedOK := witness.Facts[name]; !expectedOK || expected.Auth == "" || expected != fact {
		return engine.Unknown(), false
	}
	return fact.Value, true
}

func validSummaryArraySuffix(suffix string, dimensions []int) bool {
	if len(dimensions) == 0 || len(dimensions) > 2 || suffix == "" || !strings.HasPrefix(suffix, ":") {
		return false
	}
	parts := strings.Split(strings.TrimPrefix(suffix, ":"), ":")
	if len(parts) != len(dimensions) {
		return false
	}
	for dimension, part := range parts {
		if part == "" {
			return false
		}
		index, err := strconv.Atoi(part)
		if err != nil || index < 0 || index >= dimensions[dimension] {
			return false
		}
	}
	return true
}

// VerifyCallSite independently re-parses a call target and every actual.
func VerifyCallSite(w CallSiteWitness) bool {
	return verifyCallSite(w, false)
}

func VerifyTerminalCallSite(w CallSiteWitness) bool {
	return verifyCallSite(w, true)
}

func verifyCallSite(w CallSiteWitness, pureArguments bool) bool {
	fullWidth := w.SyntaxPolicy.Effective().AllowFullWidthSpace
	if !runtimeFactSourceFullWidthAllowed(w.Source, fullWidth) || !runtimeFactSourceFullWidthAllowed(w.Statement, fullWidth) {
		return false
	}
	command, operands := cfg.CommandWithPolicy(syntax.TrimSpace(w.Source, w.SyntaxPolicy), w.SyntaxPolicy)
	if command == "" || command != callSiteKey(w.Command) || !callSiteCommand(command) ||
		callSiteOptional(command) != w.Optional || callSiteTail(command) != w.Tail {
		return false
	}
	if w.FunctionOwner != "" {
		owner, ok := callSiteFunctionOwner(w.FunctionIdentity, w.NamePolicy)
		if !ok || !w.NamePolicy.Equal(policy2.NameFunctions, owner, w.FunctionOwner) {
			return false
		}
	}
	var actualSource string
	if callSiteForm(command) {
		if w.Form == nil || len(w.Form.Facts) > 0 && w.Form.FunctionIdentity() != w.FunctionIdentity || !VerifyFormTargetProofWithProfile(operands, w.Target, w.Form, w.Profile, w.NamePolicy) {
			return false
		}
		name := syntax.FormName(operands, policy2.SyntaxPolicy{})
		if name == "" || !strings.HasPrefix(operands, name) {
			return false
		}
		actualSource = operands[len(name):]
	} else {
		target, remainder, known := cfg.TargetPartsWithPolicy(operands, w.NamePolicy)
		if !known || !w.NamePolicy.Equal(policy2.NameFunctions, target, w.Target) {
			return false
		}
		actualSource = remainder
	}
	actuals, ok := parseCallSiteActualsWithPolicy(actualSource, w.NamePolicy, w.SyntaxPolicy)
	if !ok || !sameCallSiteActuals(actuals, w.Actuals) {
		return false
	}
	return verifyCallSiteStatement(w, pureArguments)
}

func callSiteFunctionOwner(identity string, policy policy2.NamePolicy) (string, bool) {
	separator := strings.LastIndex(identity, ":@")
	if separator < 0 {
		return "", false
	}
	lineSeparator := strings.LastIndexByte(identity[:separator], ':')
	if lineSeparator < 0 {
		return "", false
	}
	if _, err := strconv.Atoi(identity[lineSeparator+1 : separator]); err != nil {
		return "", false
	}
	header := strings.TrimSpace(identity[separator+1:])
	name, _, ok := syntax.SignatureHeader(header)
	if !ok {
		return "", false
	}
	return policy.Normalize(policy2.NameFunctions, name)
}

func CallSiteFunctionOwner(identity string, policy policy2.NamePolicy) (string, bool) {
	return callSiteFunctionOwner(identity, policy)
}

func verifyCallSiteStatement(w CallSiteWitness, pureArguments bool) bool {
	if strings.TrimSpace(w.Statement) == "" {
		return true
	}
	if nestedNumericCall(w, pureArguments) {
		return true
	}
	_, right, _, ok := syntax.StatementAssignmentParts(w.Statement, policy2.SyntaxPolicy{})
	if !ok || strings.TrimSpace(right) == "" {
		return false
	}
	verified := false
	callSiteWithExpression(right, callSiteExpressionPolicy(w.NamePolicy), w.SyntaxPolicy, func(expression syntax.Ref) bool {
		node := expression.Node()
		if node.Kind != syntax.Call || !w.NamePolicy.Equal(policy2.NameFunctions, expression.Symbol(), w.Target) {
			return false
		}
		actuals := make([]CallSiteActual, node.Count)
		for index := range int(node.Count) {
			actuals[index] = classifyCallSiteExpressionWithPolicy(expression.Arg(index), w.NamePolicy)
		}
		verified = sameCallSiteActuals(actuals, w.Actuals) && sourceCallMatches(w, expression)
		return true
	})
	if verified {
		return true
	}
	_, verified = RawFormattedCallDestination(w)
	return verified
}

// NestedNumericCall authenticates one unconditionally evaluated call in a numeric expression.
func NestedNumericCall(w CallSiteWitness) bool {
	return nestedNumericCall(w, false)
}

func nestedNumericCall(w CallSiteWitness, pureArguments bool) bool {
	if w.Authority == nil || !w.Authority.Valid() || w.Authority.Profile() != w.Profile ||
		w.Authority.PolicyRevision() != w.NamePolicy.Revision() || !w.Authority.SyntaxMatches(w.SyntaxPolicy) ||
		w.StatementID == 0 || w.Optional || w.Tail {
		return false
	}
	owner, ok := callSiteFunctionOwner(w.FunctionIdentity, w.NamePolicy)
	if !ok {
		return false
	}
	function, ok := rawFormattedCaller(w.Authority, owner, w.FunctionIdentity)
	if !ok || function.statements[w.StatementID] != strings.TrimSpace(w.Statement) {
		return false
	}
	_, source, operator, assignment := syntax.StatementAssignmentParts(w.Statement, w.SyntaxPolicy)
	condition := false
	printValues := false
	if !assignment || operator != "=" {
		command, operands := cfg.CommandWithPolicy(strings.TrimSpace(w.Statement), w.SyntaxPolicy)
		contract := contracts.ExecutionFor(command)
		if (contract.DebugOnly || contract.Operation != contracts.OpPrintValue) && command != "IF" && command != "RETURNF" {
			return false
		}
		source = operands
		condition = command == "IF" || command == "RETURNF"
		printValues = !condition
	}
	calls := 0
	validExpression := func(expression syntax.Ref) bool {
		if condition && (expression.Kind() != syntax.Call || !w.NamePolicy.Equal(policy2.NameFunctions, expression.Symbol(), w.Target)) {
			return false
		}
		var visit func(syntax.Ref) bool
		visit = func(current syntax.Ref) bool {
			node := current.Node()
			switch current.Kind() {
			case syntax.Integer:
				return true
			case syntax.Call:
				if w.NamePolicy.Equal(policy2.NameFunctions, current.Symbol(), w.Target) {
					calls++
					if !sourceCallMatches(w, current) {
						return false
					}
					if int(node.Count) != len(w.Actuals) {
						return false
					}
					for i := range int(node.Count) {
						actual := current.Arg(i)
						if pureArguments {
							if !terminalActualMatches(w, actual, i) {
								return false
							}
						} else if !constantIntegerActual(actual) || w.Actuals[i].Kind != CallSiteActualInvalid {
							return false
						}
					}
					return true
				}
				name, known := w.NamePolicy.Normalize(policy2.NameFunctions, current.Symbol())
				catalog := w.Authority.Catalog()
				if !known || catalog == nil || node.Count != 1 {
					return false
				}
				shadow, known := catalog.IssueFunctionShadowAuthority()
				if !known || !shadow.ValidFor(w.NamePolicy) || shadow.Shadows(name, w.NamePolicy) {
					return false
				}
				summary, known := contracts.LookupVerifierSummaryPolicy(name)
				if !known || !summary.Known || summary.EvaluatesSource || !summary.ArgumentsOnly || summary.Writes != "none" {
					return false
				}
				if contracts.MethodReturnTypes[name] != contracts.StateResultInteger ||
					len(contracts.ApplicableVerifierContracts(name, contracts.VerifierMethodKind, w.Profile, 1, []string{"integer"})) == 0 {
					return false
				}
				return visit(current.Arg(0))
			case syntax.Unary:
				return (current.Symbol() == "+" || current.Symbol() == "-") && visit(current.Child(node.Left))
			case syntax.Binary:
				return (current.Symbol() == "+" || current.Symbol() == "-" || current.Symbol() == "*") && visit(current.Child(node.Left)) && visit(current.Child(node.Right))
			}
			return false
		}
		return visit(expression)
	}
	operands := []string{source}
	if printValues {
		var parsed bool
		operands, parsed = syntax.SplitTopLevel(source)
		if !parsed || len(operands) == 0 {
			return false
		}
	}
	for _, operand := range operands {
		prior := calls
		valid := callSiteWithExpression(operand, callSiteExpressionPolicy(w.NamePolicy), w.SyntaxPolicy, validExpression)
		if !valid {
			return false
		}
		if calls == prior {
			constant := callSiteWithExpression(operand, callSiteExpressionPolicy(w.NamePolicy), w.SyntaxPolicy, func(expression syntax.Ref) bool {
				_, exact := callSiteConstant(expression)
				return exact
			})
			if !constant {
				return false
			}
		}
	}
	return calls == 1 && w.Authority.Valid()
}

func terminalActualMatches(w CallSiteWitness, actual syntax.Ref, at int) bool {
	if !pureTerminalActual(actual) {
		return false
	}
	parsed := classifyCallSiteExpressionWithPolicy(actual, w.NamePolicy)
	return sameCallSiteActuals([]CallSiteActual{parsed}, w.Actuals[at:at+1])
}

func pureTerminalActual(ref syntax.Ref) bool {
	node := ref.Node()
	switch node.Kind {
	case syntax.Integer, syntax.String, syntax.Identifier:
		return true
	case syntax.Unary:
		switch ref.Symbol() {
		case "+", "-", "!", "~":
			return pureTerminalActual(ref.Child(node.Left))
		}
	case syntax.Binary:
		return pureTerminalActual(ref.Child(node.Left)) && pureTerminalActual(ref.Child(node.Right))
	case syntax.Conditional:
		return pureTerminalActual(ref.Child(node.Left)) && pureTerminalActual(ref.Child(node.Right)) && pureTerminalActual(ref.Child(node.Third))
	}
	return false
}

// sourceCallMatches binds normalized call evidence to actual source arguments.
func sourceCallMatches(w CallSiteWitness, original syntax.Ref) bool {
	command, raw := cfg.CommandWithPolicy(syntax.TrimSpace(w.Source, w.SyntaxPolicy), w.SyntaxPolicy)
	if command != "CALL" || original.Kind() != syntax.Call {
		return false
	}
	candidate, ok := syntax.Parse(syntax.NewArena(), raw, callSiteExpressionPolicy(w.NamePolicy), w.SyntaxPolicy)
	if !ok || candidate.Kind() != syntax.Call || !w.NamePolicy.Equal(policy2.NameFunctions, candidate.Symbol(), original.Symbol()) || candidate.Node().Count != original.Node().Count {
		return false
	}
	for i := range int(original.Node().Count) {
		if !sameSourceActual(original.Arg(i), candidate.Arg(i), w.NamePolicy) {
			return false
		}
	}
	return true
}

func sameSourceActual(left, right syntax.Ref, names policy2.NamePolicy) bool {
	if constantIntegerActual(left) && constantIntegerActual(right) {
		lv, lk := callSiteConstant(left)
		rv, rk := callSiteConstant(right)
		return lk && rk && lv == rv
	}
	if left.Kind() != right.Kind() {
		return false
	}
	ln, rn := left.Node(), right.Node()
	switch left.Kind() {
	case syntax.Integer:
		return left.Value() == right.Value()
	case syntax.String:
		return left.Symbol() == right.Symbol()
	case syntax.Identifier:
		return names.Equal(policy2.NameVariables, left.Symbol(), right.Symbol())
	case syntax.Array, syntax.Call:
		namespace := policy2.NameVariables
		if left.Kind() == syntax.Call {
			namespace = policy2.NameFunctions
		}
		if !names.Equal(namespace, left.Symbol(), right.Symbol()) || ln.Count != rn.Count {
			return false
		}
		for i := range int(ln.Count) {
			if !sameSourceActual(left.Arg(i), right.Arg(i), names) {
				return false
			}
		}
		return true
	case syntax.Unary:
		return left.Symbol() == right.Symbol() && sameSourceActual(left.Child(ln.Left), right.Child(rn.Left), names)
	case syntax.Binary:
		return left.Symbol() == right.Symbol() && sameSourceActual(left.Child(ln.Left), right.Child(rn.Left), names) && sameSourceActual(left.Child(ln.Right), right.Child(rn.Right), names)
	case syntax.Conditional:
		return sameSourceActual(left.Child(ln.Left), right.Child(rn.Left), names) && sameSourceActual(left.Child(ln.Right), right.Child(rn.Right), names) && sameSourceActual(left.Child(ln.Third), right.Child(rn.Third), names)
	}
	return false
}

func callSiteCommand(command string) bool {
	switch command {
	case "CALL", "CALLF", "JUMP", "TRYCALL", "TRYCALLF", "TRYJUMP", "TRYCCALL", "TRYCJUMP",
		"CALLFORM", "CALLFORMF", "JUMPFORM", "TRYCALLFORM", "TRYCALLFORMF", "TRYCCALLFORM", "TRYCCALLFORMF", "TRYJUMPFORM", "TRYCJUMPFORM":
		return true
	default:
		return false
	}
}

func callSiteForm(command string) bool     { return strings.Contains(command, "FORM") }
func callSiteOptional(command string) bool { return strings.HasPrefix(command, "TRY") }
func callSiteTail(command string) bool     { return strings.Contains(command, "JUMP") }

func runtimeFactSourceFullWidthAllowed(source string, allow bool) bool {
	if allow {
		return true
	}
	quoted, escaped := false, false
	for _, character := range source {
		if quoted {
			if escaped {
				escaped = false
			} else if character == '\\' {
				escaped = true
			} else if character == '"' {
				quoted = false
			}
			continue
		}
		if character == '"' {
			quoted = true
		} else if character == '\u3000' {
			return false
		}
	}
	return true
}

func parseCallSiteActualsWithPolicy(source string, policy policy2.NamePolicy, syntaxPolicy policy2.SyntaxPolicy) ([]CallSiteActual, bool) {
	parts, ok := engine.CallSiteActualParts(source, syntaxPolicy)
	if !ok {
		return nil, false
	}
	actuals := make([]CallSiteActual, len(parts))
	for i, part := range parts {
		actuals[i] = classifyCallSiteActualWithPolicy(part, policy, syntaxPolicy)
	}
	return actuals, true
}

func classifyCallSiteActualWithPolicy(source string, policy policy2.NamePolicy, syntaxPolicy policy2.SyntaxPolicy) CallSiteActual {
	actual := CallSiteActual{Kind: CallSiteActualUnknown}
	callSiteWithExpression(strings.TrimSpace(source), callSiteExpressionPolicy(policy), syntaxPolicy, func(expression syntax.Ref) bool {
		actual = classifyCallSiteExpressionWithPolicy(expression, policy)
		return true
	})
	return actual
}

func callSiteExpressionPolicy(policy policy2.NamePolicy) policy2.NamePolicy {
	// Preserve qualifier spelling until each namespace is normalized separately.
	policy = policy.Effective()
	policy.Variables = policy2.NameMatchExact
	return policy
}

func classifyCallSiteExpressionWithPolicy(expression syntax.Ref, policy policy2.NamePolicy) CallSiteActual {
	node := expression.Node()
	switch node.Kind {
	case syntax.Identifier:
		name, ok := callSiteVariableName(expression.Symbol(), policy)
		if !ok {
			return CallSiteActual{Kind: CallSiteActualUnknown}
		}
		return CallSiteActual{Kind: CallSiteActualName, Name: name}
	case syntax.Array:
		return classifyCallSiteArrayWithPolicy(expression, policy)
	default:
		return CallSiteActual{Kind: CallSiteActualInvalid}
	}
}

func classifyCallSiteArrayWithPolicy(expression syntax.Ref, policy policy2.NamePolicy) CallSiteActual {
	node := expression.Node()
	name, ok := callSiteVariableName(expression.Symbol(), policy)
	if !ok {
		return CallSiteActual{Kind: CallSiteActualUnknown}
	}
	actual := CallSiteActual{Kind: CallSiteActualElement, Name: name}
	if node.Count == 0 {
		actual.Kind = CallSiteActualWholeArray
		return actual
	}
	actual.Suffix, actual.Exact = callSiteArraySuffix(expression)
	return actual
}

func callSiteVariableName(raw string, policy policy2.NamePolicy) (string, bool) {
	if base, _, qualified := strings.Cut(raw, "@"); qualified && engine.ScopedLocalBase(callSiteKey(base)) {
		return engine.LineageScopedLocalFactKey(raw, policy)
	}
	return policy.Normalize(policy2.NameVariables, raw)
}

func callSiteArraySuffix(expression syntax.Ref) (string, bool) {
	var suffix strings.Builder
	for i := range int(expression.Node().Count) {
		value, ok := callSiteConstant(expression.Arg(i))
		if !ok || !value.Constant() {
			return "", false
		}
		suffix.WriteByte(':')
		suffix.WriteString(strconv.Itoa(value.Min))
	}
	return suffix.String(), true
}

func sameCallSiteActuals(left, right []CallSiteActual) bool {
	if len(left) != len(right) {
		return false
	}
	for i := range left {
		if left[i] != right[i] {
			return false
		}
	}
	return true
}

func callSiteKey(s string) string { return strings.ToUpper(strings.TrimSpace(s)) }

func callSiteWithExpression(source string, names policy2.NamePolicy, policy policy2.SyntaxPolicy, use func(syntax.Ref) bool) bool {
	ref, ok := syntax.Parse(syntax.NewArena(), source, names, policy)
	return ok && use(ref)
}

func callSiteConstant(ref syntax.Ref) (value2.Value, bool) {
	value, state := syntax.EvaluateConstant(ref, nil, ref.Policy())
	return value, state == syntax.ConstantKnown
}

func callSiteRefArrayAllowed(ref syntax.Ref) bool {
	node := ref.Node()
	if node.Count < 1 || node.Count > 2 {
		return false
	}
	names := ref.Policy()
	name, ok := names.Normalize(policy2.NameVariables, ref.Symbol())
	if !ok || name == "" || strings.HasPrefix(name, "$") {
		return false
	}
	function, ok := names.Normalize(policy2.NameFunctions, ref.Symbol())
	if !ok {
		return false
	}
	if _, ok := contracts.VerifierMethodContractAnyRuntime(function, int(node.Count)); ok {
		return false
	}
	for i := range int(node.Count) {
		coordinate := ref.Arg(i)
		if coordinate.Kind() != syntax.Integer || coordinate.Value() < 0 {
			return false
		}
	}
	return true
}

// VerifyReadOnlyCall checks a resolved call and its actuals against the source.
func VerifyReadOnlyCall(site CallSiteWitness) bool {
	_, args := cfg.CommandWithPolicy(site.Source, site.SyntaxPolicy)
	var rest string
	var ok bool
	if callSiteForm(site.Command) {
		name := syntax.FormName(args, site.SyntaxPolicy)
		rest, ok = strings.CutPrefix(args, name)
		if site.Form == nil || name == "" || strings.Contains(name, "++") || strings.Contains(name, "--") {
			return false
		}
	} else {
		_, rest, ok = cfg.TargetPartsWithPolicy(args, site.NamePolicy)
	}
	if !ok || strings.Contains(rest, `@"`) {
		return false
	}
	parts, ok := engine.CallSiteActualParts(rest, site.SyntaxPolicy)
	if !ok {
		return false
	}
	site.Actuals = make([]CallSiteActual, len(parts))
	for i, part := range parts {
		if !callSiteWithExpression(part, callSiteExpressionPolicy(site.NamePolicy), site.SyntaxPolicy, func(ref syntax.Ref) bool {
			if !readOnlyCallExpression(ref, &site) {
				return false
			}
			site.Actuals[i] = classifyCallSiteExpressionWithPolicy(ref, site.NamePolicy)
			return true
		}) {
			return false
		}
	}
	return VerifyCallSite(site)
}

func GraphicsReturnGuard(site CallSiteWitness) engine.GraphicsReturnGuard {
	if site.Authority == nil || site.Profile != site.Authority.Profile() || !site.ProfileBound() || site.Optional || site.Tail || len(site.Actuals) != 0 || !VerifyCallSite(site) {
		return engine.GraphicsReturnGuard{}
	}
	left, right, op, ok := syntax.StatementAssignmentParts(site.Statement, site.SyntaxPolicy)
	if !ok || op != "=" || !callSiteWithExpression(left, site.NamePolicy, site.SyntaxPolicy, func(ref syntax.Ref) bool {
		return ref.Node().Kind == syntax.Identifier
	}) || !callSiteWithExpression(right, site.NamePolicy, site.SyntaxPolicy, func(ref syntax.Ref) bool {
		return ref.Node().Kind == syntax.Call && ref.Node().Count == 0 && site.NamePolicy.Equal(policy2.NameFunctions, ref.Symbol(), site.Target)
	}) {
		return engine.GraphicsReturnGuard{}
	}
	return engine.GraphicsReturn(site.Authority, site.Target)
}
