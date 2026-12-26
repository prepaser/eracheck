package lineage

import (
	"strconv"
	"strings"
	"sync"

	"github.com/prepaser/eracheck/internal/proofkernel/contracts"
	proofsource "github.com/prepaser/eracheck/internal/proofkernel/source"
	"github.com/prepaser/eracheck/internal/proofkernel/summary/engine"
	"github.com/prepaser/eracheck/internal/proofkernel/syntax"

	"github.com/prepaser/eracheck/internal/proofkernel/summary/application"
)

// StaticPrivateNames returns source-authenticated mutable static private names.
func StaticPrivateNames(authority *CFGAuthority, identity string, policy NamePolicy, syntax SyntaxPolicy) ([]string, bool) {
	owner, ok := application.CallSiteFunctionOwner(identity, policy)
	if !ok || authority == nil || !authority.Valid() || authority.PolicyRevision() != policy.Revision() || !authority.SyntaxMatches(syntax) {
		return nil, false
	}
	view, ok := sourceFunctionView(authority, owner)
	if !ok || !view.complete || view.function.CFG.FunctionIdentity != identity {
		return nil, false
	}
	var names []string
	seen := make(map[string]bool)
	for _, declaration := range view.function.Declarations {
		cmd, rest := sourceCommandWithPolicy(trimSyntaxSpace(declaration, syntax), syntax)
		if cmd != "#DIM" && cmd != "#DIMS" {
			continue
		}
		head, _, _ := strings.Cut(rest, ",")
		head, _, _ = strings.Cut(head, "=")
		fields := sourceSyntaxFields(head)
		if len(fields) == 0 {
			return nil, false
		}
		name, ok := policy.Normalize(NameVariables, fields[len(fields)-1])
		if !ok || name == "" || seen[name] {
			return nil, false
		}
		seen[name] = true
		excluded := false
		for _, field := range fields[:len(fields)-1] {
			switch key(field) {
			case "DYNAMIC", "REF", "CONST", "GLOBAL", "CHARADATA":
				excluded = true
			case "STATIC", "SAVEDATA":
			default:
				return nil, false
			}
		}
		if !excluded {
			names = append(names, name)
		}
	}
	return names, authority.Valid()
}

func staticPrivateFact(names []string, fact string) bool {
	fact = strings.TrimPrefix(fact, runtimeFactArrayPrefix)
	name, _, _ := strings.Cut(fact, ":")
	for _, candidate := range names {
		if candidate == name {
			return true
		}
	}
	return false
}

// StaticPrivateCallPost recognizes straight-line literal assignments selected by a
// literal ARG comparison. Other bodies remain unknown.
func StaticPrivateCallPost(site CallSiteWitness, capability *SummaryCapability, revision SummarySourceRevision, fact string) (Value, bool) {
	if site.Optional || site.Tail || site.Authority == nil || !site.Authority.Valid() || site.Profile != site.Authority.Profile() ||
		capability == nil || !capability.ValidForRevision(revision) || !capability.MatchesName(site.Target) ||
		capability.Profile() != site.Profile || capability.NamePolicyRevision() != site.NamePolicy.Revision() ||
		capability.SyntaxPolicy().Revision() != site.SyntaxPolicy.Revision() || !VerifyCallSite(site) || key(site.Command) != "CALL" {
		return Value{}, false
	}
	owner, ok := application.CallSiteFunctionOwner(site.FunctionIdentity, site.NamePolicy)
	if !ok || !site.NamePolicy.Equal(NameFunctions, owner, site.Target) {
		return Value{}, false
	}
	view, ok := sourceFunctionView(site.Authority, owner)
	if !ok || !view.complete || view.function.CFG.FunctionIdentity != site.FunctionIdentity {
		return Value{}, false
	}
	current, currentRevision, ok := engine.CurrentCallee(site.Authority, site.Target)
	if !ok || !revision.Matches(currentRevision) || !capability.ValidForSource(current) {
		return Value{}, false
	}
	names, ok := StaticPrivateNames(site.Authority, site.FunctionIdentity, site.NamePolicy, site.SyntaxPolicy)
	normalized := canonicalRuntimeFactLineageWithPolicy(fact, site.NamePolicy)
	if !ok || !staticPrivateFact(names, normalized) {
		return Value{}, false
	}
	base := strings.TrimPrefix(normalized, runtimeFactArrayPrefix)
	if strings.Contains(base, ":") {
		if !strings.HasSuffix(base, ":0") || strings.Count(base, ":") != 1 {
			return Value{}, false
		}
		base = strings.TrimSuffix(base, ":0")
	}
	if !staticNumericScalar(current.Declarations, base, site.NamePolicy, site.SyntaxPolicy) {
		return Value{}, false
	}
	name, parameters, valid := syntax.SignatureHeader(strings.TrimSpace(current.Header))
	if !valid || !site.NamePolicy.Equal(NameFunctions, name, owner) || !site.NamePolicy.Equal(NameVariables, strings.TrimSpace(parameters), "ARG") {
		return Value{}, false
	}
	_, operands := sourceCommandWithPolicy(trimSyntaxSpace(site.Source, site.SyntaxPolicy), site.SyntaxPolicy)
	target := sourceTargetWithPolicy(operands, site.NamePolicy)
	rest := strings.TrimLeft(operands, " \t,:")
	if target == "" || !strings.HasPrefix(rest, target) {
		return Value{}, false
	}
	parts, ok := engine.CallSiteActualParts(rest[len(target):], site.SyntaxPolicy)
	if !ok || len(parts) != 1 {
		return Value{}, false
	}
	argument, err := strconv.Atoi(strings.TrimSpace(parts[0]))
	if err != nil {
		return Value{}, false
	}
	var active = true
	var inIf, wasTrue, sawElse, ended, assigned bool
	var result int
	for _, line := range current.SourceLines {
		if !line.Active {
			continue
		}
		text := strings.TrimSpace(line.Source)
		if text == "" || strings.HasPrefix(text, ";") || strings.HasPrefix(text, "#") || strings.HasPrefix(text, "@") {
			continue
		}
		command, operands := sourceCommandWithPolicy(text, site.SyntaxPolicy)
		switch command {
		case "IF":
			if inIf {
				return Value{}, false
			}
			inIf = true
			cond := strings.ReplaceAll(strings.ReplaceAll(operands, " ", ""), "\t", "")
			op := "=="
			left, right, found := strings.Cut(cond, op)
			if !found {
				op = "!="
				left, right, found = strings.Cut(cond, op)
			}
			constant, err := strconv.Atoi(right)
			if !found || err != nil || !site.NamePolicy.Equal(NameVariables, left, "ARG") {
				return Value{}, false
			}
			wasTrue = argument == constant
			if op == "!=" {
				wasTrue = !wasTrue
			}
			active = wasTrue && !ended
		case "ELSE":
			if !inIf || sawElse || strings.TrimSpace(operands) != "" {
				return Value{}, false
			}
			sawElse = true
			active = !wasTrue && !ended
		case "ENDIF":
			if !inIf || strings.TrimSpace(operands) != "" {
				return Value{}, false
			}
			inIf, sawElse = false, false
			active = !ended
		default:
			left, right, operator, assignment := syntax.StatementAssignmentParts(text, site.SyntaxPolicy)
			if !active || ended {
				if assignment || command == "RETURN" || command == "CALL" || valueOutput(command) {
					continue
				}
				return Value{}, false
			}
			if command == "RETURN" && strings.TrimSpace(operands) == "" {
				ended = true
				active = false
				continue
			}
			if !assignment || operator != "=" || !site.NamePolicy.Equal(NameVariables, strings.TrimSpace(left), base) {
				return Value{}, false
			}
			value, err := strconv.Atoi(strings.TrimSpace(right))
			if err != nil {
				return Value{}, false
			}
			result, assigned = value, true
		}
	}
	if inIf || !assigned || !site.Authority.Valid() {
		return Value{}, false
	}
	return Constant(result), true
}

func staticNumericScalar(declarations []string, name string, policy NamePolicy, syntaxPolicy SyntaxPolicy) bool {
	found := false
	for _, declaration := range declarations {
		cmd, rest := sourceCommandWithPolicy(trimSyntaxSpace(declaration, syntaxPolicy), syntaxPolicy)
		if cmd != "#DIM" && cmd != "#DIMS" {
			continue
		}
		head, _, _ := strings.Cut(rest, ",")
		head, _, _ = strings.Cut(head, "=")
		fields := sourceSyntaxFields(head)
		if len(fields) == 0 {
			return false
		}
		if policy.Equal(NameVariables, fields[len(fields)-1], "ARG") {
			return false
		}
		if !policy.Equal(NameVariables, fields[len(fields)-1], name) {
			continue
		}
		if found || cmd != "#DIM" || strings.ContainsAny(rest, ",=") {
			return false
		}
		for _, modifier := range fields[:len(fields)-1] {
			if key(modifier) != "STATIC" {
				return false
			}
		}
		found = true
	}
	return found
}

func StaticPrivateOwnerNames(authority *CFGAuthority, owner string, policy NamePolicy, syntaxPolicy SyntaxPolicy) ([]string, bool) {
	view, ok := sourceFunctionView(authority, owner)
	if !ok {
		return nil, false
	}
	return StaticPrivateNames(authority, view.function.CFG.FunctionIdentity, policy, syntaxPolicy)
}

type staticReentryKey struct{ authority *CFGAuthority }
type staticReentryPair struct{ target, owner string }

type staticReentryCache struct {
	mu        sync.Mutex
	answers   map[staticReentryPair]bool
	postorder map[string]int
}

// StaticCallMayReenter checks whether the target can re-enter the owner.
func StaticCallMayReenter(authority *CFGAuthority, target, owner string, policy NamePolicy, syntaxPolicy SyntaxPolicy) bool {
	if !authority.Valid() || authority.PolicyRevision() != policy.Revision() || !authority.SyntaxMatches(syntaxPolicy) {
		return true
	}
	name, ok := policy.Normalize(NameFunctions, target)
	if !ok || name == "" || policy.Equal(NameFunctions, name, owner) {
		return true
	}
	pair := staticReentryPair{name, owner}
	var cache *staticReentryCache
	var postorder map[string]int
	if ctx := authority.Context(); ctx != nil && authority.Catalog().HasPrivateSnapshot() {
		key := staticReentryKey{authority}
		item, found := ctx.LoadPrivateCache(key)
		if !found {
			item, found = ctx.StorePrivateCache(key, &staticReentryCache{
				answers:   make(map[staticReentryPair]bool),
				postorder: make(map[string]int),
			})
			if !found {
				return true
			}
		}
		cache = item.(*staticReentryCache)
		cache.mu.Lock()
		defer cache.mu.Unlock()
		if result, found := cache.answers[pair]; found {
			return result || !authority.Valid()
		}
		postorder = cache.postorder
	}
	result := staticCallMayReenter(authority, name, owner, policy, syntaxPolicy, make(map[string]bool), postorder) &&
		!staticExpressionCallsCannotReenter(authority, name, owner, policy, syntaxPolicy, make(map[string]bool))
	if cache != nil {
		cache.answers[pair] = result
	}
	return result || !authority.Valid()
}

// The source-bound fallback accepts straight-line methods with explicit calls.
func staticExpressionCallsCannotReenter(authority *CFGAuthority, target, owner string, policy NamePolicy, syntaxPolicy SyntaxPolicy, visited map[string]bool) bool {
	name, ok := policy.Normalize(NameFunctions, target)
	if !ok || name == "" || policy.Equal(NameFunctions, name, owner) {
		return false
	}
	if visited[name] {
		return true
	}
	header, ok := engine.CurrentCalleeHeader(authority, name)
	if !ok {
		return false
	}
	view, ok := sourceFunctionView(authority, name)
	if !ok || !view.complete || header.FunctionIdentity != view.function.CFG.FunctionIdentity {
		return false
	}
	visited[name] = true
	var check func(syntax.Ref) bool
	check = func(ref syntax.Ref) bool {
		node := ref.Node()
		switch ref.Kind() {
		case syntax.Integer, syntax.String:
			return true
		case syntax.Identifier:
			return !strings.Contains(ref.Symbol(), "@")
		case syntax.Unary:
			return check(ref.Child(node.Left))
		case syntax.Binary:
			return check(ref.Child(node.Left)) && check(ref.Child(node.Right))
		case syntax.Conditional:
			return check(ref.Child(node.Left)) && check(ref.Child(node.Right)) && check(ref.Child(node.Third))
		case syntax.Array, syntax.Call:
			if strings.Contains(ref.Symbol(), "@") {
				return false
			}
			if ref.Kind() == syntax.Call && !staticExpressionCallsCannotReenter(authority, ref.Symbol(), owner, policy, syntaxPolicy, visited) {
				return false
			}
			for i := 0; i < int(node.Count); i++ {
				if !check(ref.Arg(i)) {
					return false
				}
			}
			return true
		}
		return false
	}
	parse := func(source string) bool {
		ref, ok := syntax.Parse(syntax.NewArena(), source, policy, syntaxPolicy)
		return ok && check(ref)
	}
	for _, line := range view.function.SourceLines {
		if line.Ambiguous {
			return false
		}
		if !line.Active {
			continue
		}
		text := strings.TrimSpace(line.Source)
		if text == "" || strings.HasPrefix(text, ";") {
			continue
		}
		command, operands := sourceCommandWithPolicy(text, syntaxPolicy)
		switch command {
		case "#FUNCTION", "#FUNCTIONS":
			if strings.TrimSpace(operands) != "" {
				return false
			}
		case "#DIM", "#DIMS":
			if strings.Contains(operands, "=") {
				return false
			}
		case "RETURNF":
			if !parse(operands) {
				return false
			}
		case "RETURN":
			if strings.TrimSpace(operands) != "" {
				return false
			}
		default:
			left, right, op, assigned := syntax.StatementAssignmentParts(text, syntaxPolicy)
			if !assigned || (op != "=" && op != "'=") || !parse(left) || !parse(right) {
				return false
			}
		}
	}
	return authority.Valid()
}

func staticCallMayReenter(authority *CFGAuthority, target, owner string, policy NamePolicy, syntaxPolicy SyntaxPolicy, visiting map[string]bool, postorder map[string]int) bool {
	name, valid := policy.Normalize(NameFunctions, target)
	if !valid || name == "" || policy.Equal(NameFunctions, target, owner) {
		return true
	}
	if active, seen := visiting[name]; seen {
		return active
	}
	// Every descendant of a completed target has an earlier number in this snapshot.
	if rank := postorder[name]; rank != 0 {
		if key, ok := policy.Normalize(NameFunctions, owner); ok && key != "" {
			if ownerRank := postorder[key]; ownerRank == 0 || rank < ownerRank {
				return false
			}
		}
	}
	visiting[name] = true
	view, ok := sourceFunctionView(authority, target)
	if !ok || !view.complete || !staticCallLocalDeclarations(view.function.Declarations, policy, syntaxPolicy) {
		return true
	}
	_, parameters, valid := syntax.SignatureHeader(strings.TrimSpace(view.function.Header))
	if !valid || strings.TrimSpace(parameters) != "" {
		return true
	}
	for _, line := range view.function.SourceLines {
		if !line.Active {
			continue
		}
		text := strings.TrimSpace(line.Source)
		if text == "" || strings.HasPrefix(text, ";") || strings.HasPrefix(text, "#") {
			continue
		}
		command, operands := sourceCommandWithPolicy(text, syntaxPolicy)
		switch command {
		case "PRINTL":
			if strings.ContainsAny(operands, "{}%\\") {
				return true
			}
		case "IF", "SIF", "REPEAT":
			if _, err := strconv.ParseInt(strings.TrimSpace(operands), 10, 64); err != nil {
				return true
			}
		case "ELSE", "ENDIF", "REND":
			if strings.TrimSpace(operands) != "" {
				return true
			}
		case "RETURN":
			if strings.TrimSpace(operands) != "" {
				return true
			}
		case "RETURNF":
			if !staticCallReturnCannotReenter(authority, operands, policy, syntaxPolicy) {
				return true
			}
		case "SWAPCHARA", "DELCHARA":
			parts := strings.Split(operands, ",")
			if len(parts) == 0 || command == "SWAPCHARA" && len(parts) != 2 {
				return true
			}
			for _, part := range parts {
				if _, err := strconv.Atoi(strings.TrimSpace(part)); err != nil {
					return true
				}
			}
		case "CALL":
			callee := strings.TrimSpace(operands)
			if callee == "" || staticCallMayReenter(authority, callee, owner, policy, syntaxPolicy, visiting, postorder) {
				return true
			}
		default:
			left, right, operator, assignment := syntax.StatementAssignmentParts(text, syntaxPolicy)
			if !assignment || operator != "=" {
				return true
			}
			if callee, ok := staticCallRawFormattedTarget(authority, view.function.CFG.FunctionIdentity, target, line.ID, text, right, policy, syntaxPolicy); ok {
				if staticCallMayReenter(authority, callee, owner, policy, syntaxPolicy, visiting, postorder) {
					return true
				}
				continue
			}
			if staticCallNumericLocal(view.function.Declarations, left, policy, syntaxPolicy) {
				if callee, ok := staticCallExpressionTarget(right, policy, syntaxPolicy); ok {
					if staticCallMayReenter(authority, callee, owner, policy, syntaxPolicy, visiting, postorder) {
						return true
					}
					continue
				}
			}
			if staticCallDeclaresName(view.function.Declarations, left, policy, syntaxPolicy) || !staticCallGlobalLiteralAssignment(authority, left, right, policy, syntaxPolicy) {
				return true
			}
		}
	}
	if !authority.Valid() {
		return true
	}
	visiting[name] = false
	if postorder != nil && postorder[name] == 0 {
		postorder[name] = len(postorder) + 1
	}
	return false
}

func staticCallReturnCannotReenter(authority *CFGAuthority, source string, policy NamePolicy, syntaxPolicy SyntaxPolicy) bool {
	if _, err := strconv.ParseInt(strings.TrimSpace(source), 10, 64); err == nil {
		return true
	}
	return withSourceExpressionNamePolicy(source, policy, syntaxPolicy, func(expression summaryExprRef) bool {
		if expression.node().kind == sourceCall {
			name, ok := policy.Normalize(NameFunctions, expression.symbol())
			if !ok || authority.Catalog() == nil {
				return false
			}
			shadow, ok := authority.Catalog().IssueFunctionShadowAuthority()
			if !ok || !shadow.ValidFor(policy) || shadow.Shadows(name, policy) {
				return false
			}
			contract, ok := contracts.LookupVerifierSummaryPolicy(name)
			if !ok || !contract.Known || contract.EvaluatesSource || !contract.ArgumentsOnly || contract.Writes != "none" {
				return false
			}
			if _, ok := verifierMethodContractAnyRuntime(name, int(expression.node().count)); !ok {
				return false
			}
			for i := range int(expression.node().count) {
				if _, ok := evalCompactSourceConstant(expression.arg(i)); !ok {
					return false
				}
			}
			return true
		}
		if expression.node().kind != sourceArray || !policy.Equal(NameVariables, expression.symbol(), "RAND") || expression.node().count != 1 {
			return false
		}
		argument := expression.arg(0)
		return argument.node().kind == sourceInteger && argument.node().value > 0
	})
}

func staticCallLocalDeclarations(declarations []string, policy NamePolicy, syntaxPolicy SyntaxPolicy) bool {
	seen := make(map[string]bool)
	for _, declaration := range declarations {
		command, rest := sourceCommandWithPolicy(declaration, syntaxPolicy)
		if command == "#FUNCTION" && strings.TrimSpace(rest) == "" {
			continue
		}
		if command != "#DIM" && command != "#DIMS" || len(strings.Fields(rest)) != 1 || strings.ContainsAny(rest, ",=@") {
			return false
		}
		if !withSourceExpressionNamePolicy(rest, policy, syntaxPolicy, func(expression summaryExprRef) bool {
			if expression.node().kind != sourceIdentifier {
				return false
			}
			name, ok := policy.Normalize(NameVariables, expression.symbol())
			if !ok || name == "" || seen[name] {
				return false
			}
			seen[name] = true
			return true
		}) {
			return false
		}
	}
	return true
}

func staticCallNumericLocal(declarations []string, name string, policy NamePolicy, syntaxPolicy SyntaxPolicy) bool {
	for _, declaration := range declarations {
		command, rest := sourceCommandWithPolicy(declaration, syntaxPolicy)
		if command == "#DIM" && policy.Equal(NameVariables, strings.TrimSpace(rest), strings.TrimSpace(name)) {
			return true
		}
	}
	return false
}

func staticCallExpressionTarget(call string, policy NamePolicy, syntaxPolicy SyntaxPolicy) (string, bool) {
	var target string
	ok := withSourceExpressionNamePolicy(call, policy, syntaxPolicy, func(expression summaryExprRef) bool {
		if expression.node().kind != sourceCall || expression.node().count != 0 {
			return false
		}
		var valid bool
		target, valid = policy.Normalize(NameFunctions, expression.symbol())
		return valid && target != ""
	})
	return target, ok
}

func staticCallDeclaresName(declarations []string, name string, policy NamePolicy, syntaxPolicy SyntaxPolicy) bool {
	for _, declaration := range declarations {
		command, rest := sourceCommandWithPolicy(declaration, syntaxPolicy)
		if command != "#DIM" && command != "#DIMS" {
			continue
		}
		head, _, _ := strings.Cut(rest, ",")
		head, _, _ = strings.Cut(head, "=")
		fields := strings.Fields(head)
		if len(fields) != 0 && policy.Equal(NameVariables, fields[len(fields)-1], strings.TrimSpace(name)) {
			return true
		}
	}
	return false
}

func staticCallRawFormattedTarget(authority *CFGAuthority, identity, owner string, statement uint64, text, right string, policy NamePolicy, syntaxPolicy SyntaxPolicy) (string, bool) {
	right = strings.TrimSpace(right)
	if len(right) < 3 || right[0] != '{' || right[len(right)-1] != '}' {
		return "", false
	}
	call := strings.TrimSpace(right[1 : len(right)-1])
	target, ok := staticCallExpressionTarget(call, policy, syntaxPolicy)
	if !ok {
		return "", false
	}
	site := application.CallSiteWitness{
		Source: "CALL " + call, Statement: text, StatementID: statement, Command: "CALL", Target: target,
		FunctionIdentity: identity, FunctionOwner: owner, Authority: authority,
		NamePolicy: policy, SyntaxPolicy: syntaxPolicy, Profile: authority.Profile(),
	}
	_, ok = application.RawFormattedCallDestination(site)
	return target, ok
}

func staticCallGlobalLiteralAssignment(authority *CFGAuthority, left, right string, policy NamePolicy, syntaxPolicy SyntaxPolicy) bool {
	if _, err := strconv.ParseInt(strings.TrimSpace(right), 10, 64); err != nil {
		return false
	}
	var name string
	if !withSourceExpressionNamePolicy(left, policy, syntaxPolicy, func(expression summaryExprRef) bool {
		if expression.node().kind != sourceIdentifier {
			return false
		}
		var ok bool
		name, ok = policy.Normalize(NameVariables, expression.symbol())
		return ok && name != "" && !strings.ContainsAny(name, ":@")
	}) {
		return false
	}
	catalog := authority.Catalog()
	if catalog == nil || !catalog.HasPrivateSnapshot() && !catalog.SnapshotCurrent() {
		return false
	}
	declarations := catalog.SourceDeclarations(proofsource.DeclarationGlobal, "", name)
	if len(declarations) != 1 || declarations[0].Ambiguous {
		return false
	}
	command, rest := sourceCommandWithPolicy(declarations[0].Source, syntaxPolicy)
	if command != "#DIM" || strings.Contains(rest, ",") {
		return false
	}
	head, _, _ := strings.Cut(rest, "=")
	fields := strings.Fields(head)
	if len(fields) == 0 || !policy.Equal(NameVariables, fields[len(fields)-1], name) {
		return false
	}
	for _, modifier := range fields[:len(fields)-1] {
		if key(modifier) != "GLOBAL" && key(modifier) != "SAVEDATA" {
			return false
		}
	}
	return authority.Valid() && authority.Catalog() == catalog && (catalog.HasPrivateSnapshot() || catalog.SnapshotCurrent())
}
