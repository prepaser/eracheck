package lineage

import (
	"strconv"
	"strings"

	proofsource "github.com/prepaser/eracheck/internal/proofkernel/source"
	"github.com/prepaser/eracheck/internal/proofkernel/summary/application"
	"github.com/prepaser/eracheck/internal/proofkernel/summary/engine"
	"github.com/prepaser/eracheck/internal/proofkernel/syntax"
)

func GlobalIncrementCallPost(site CallSiteWitness, capability *SummaryCapability, revision SummarySourceRevision, fact string, previous Value) (Value, bool) {
	return globalIncrementCallPost(site, capability, revision, fact, previous, false, false, nil)
}

func GlobalIncrementCallCompletes(site CallSiteWitness, capability *SummaryCapability, revision SummarySourceRevision, fact string, shape proofsource.VariableShapeCapability) bool {
	owner, ok := application.CallSiteFunctionOwner(site.FunctionIdentity, site.NamePolicy)
	if !ok || site.Authority == nil || site.Authority.Catalog() == nil || site.Authority.Catalog().SourceIndex() == nil ||
		shape.CatalogDigest() == "" || shape.CatalogDigest() != site.Authority.Catalog().SourceIndex().SourceDigest() ||
		shape.FunctionIdentity() != "" && shape.FunctionIdentity() != site.FunctionIdentity {
		return false
	}
	_, operands := sourceCommandWithPolicy(site.Source, site.SyntaxPolicy)
	target := sourceTargetWithPolicy(operands, site.NamePolicy)
	rest := strings.TrimLeft(operands, " \t,:")
	if target == "" || !strings.HasPrefix(rest, target) {
		return false
	}
	actuals, ok := engine.CallSiteActualParts(rest[len(target):], site.SyntaxPolicy)
	if !ok || len(actuals) != 1 || !withSourceExpressionNamePolicy(actuals[0], site.NamePolicy, site.SyntaxPolicy, func(expression summaryExprRef) bool {
		if expression.node().kind != sourceUnary {
			return false
		}
		switch expression.symbol() {
		case "++", "--", "++post", "--post":
		default:
			return false
		}
		name := expression.child(expression.node().left)
		return name.node().kind == sourceIdentifier && shape.IsNumericScalar() && !shape.IsConstant() &&
			shape.ValidFor(owner, name.symbol(), site.NamePolicy.Revision(), site.SyntaxPolicy.Revision(), site.Profile)
	}) {
		return false
	}
	_, ok = globalIncrementCallPost(site, capability, revision, fact, Constant(0), false, true, nil)
	return ok
}

func GlobalIncrementCallPostMutating(site CallSiteWitness, capability *SummaryCapability, revision SummarySourceRevision, fact string, previous Value, shape proofsource.VariableShapeCapability) (Value, bool) {
	if !previous.Constant() || previous.Kind != IntegerValue || !GlobalIncrementCallCompletes(site, capability, revision, fact, shape) {
		return Value{}, false
	}
	_, operands := sourceCommandWithPolicy(site.Source, site.SyntaxPolicy)
	target := sourceTargetWithPolicy(operands, site.NamePolicy)
	rest := strings.TrimLeft(operands, " \t,:")
	actuals, ok := engine.CallSiteActualParts(rest[len(target):], site.SyntaxPolicy)
	if !ok || len(actuals) != 1 || !withSourceExpressionNamePolicy(actuals[0], site.NamePolicy, site.SyntaxPolicy, func(expression summaryExprRef) bool {
		name := expression.child(expression.node().left)
		if site.NamePolicy.Equal(NameVariables, name.symbol(), fact) {
			switch expression.symbol() {
			case "++", "++post":
				previous = Constant(previous.Min + 1)
			case "--", "--post":
				previous = Constant(previous.Min - 1)
			}
		}
		return true
	}) {
		return Value{}, false
	}
	return globalIncrementCallPost(site, capability, revision, fact, previous, false, true, nil)
}

func GlobalIncrementCallReturn(site CallSiteWitness, capability *SummaryCapability, revision SummarySourceRevision, fact string, previous Value) (Value, bool) {
	if site.Authority == nil || !site.Authority.Valid() || site.StatementID == 0 {
		return Value{}, false
	}
	owner, ok := application.CallSiteFunctionOwner(site.FunctionIdentity, site.NamePolicy)
	if !ok {
		return Value{}, false
	}
	view, ok := sourceFunctionView(site.Authority, owner)
	if !ok || view.function.CFG.FunctionIdentity != site.FunctionIdentity {
		return Value{}, false
	}
	index, found := view.statements[site.StatementID]
	if !found || index < 0 || index >= len(view.lineAmbiguous) || view.lineAmbiguous[index] || index >= len(view.function.CFG.Nodes) ||
		trimSyntaxSpace(view.function.CFG.Nodes[index].Source, site.SyntaxPolicy) != trimSyntaxSpace(site.Statement, site.SyntaxPolicy) {
		return Value{}, false
	}
	_, right, operator, ok := syntax.StatementAssignmentParts(site.Statement, site.SyntaxPolicy)
	if !ok || operator != "=" || !withSourceExpressionNamePolicy(right, site.NamePolicy, site.SyntaxPolicy, func(expression summaryExprRef) bool {
		return expression.node().kind == sourceCall && site.NamePolicy.Equal(NameFunctions, expression.symbol(), site.Target)
	}) {
		return Value{}, false
	}
	var result Value
	_, ok = globalIncrementCallPost(site, capability, revision, fact, previous, false, false, &result)
	return result, ok && result.Constant()
}

func globalIncrementCallPost(site CallSiteWitness, capability *SummaryCapability, revision SummarySourceRevision, fact string, previous Value, conditional, mutatingActual bool, returnedValue *Value) (Value, bool) {
	callSite := site
	if conditional {
		callSite.Statement = ""
	}
	if site.Optional || site.Tail || site.Authority == nil || !site.Authority.Valid() ||
		capability == nil || !capability.ValidForRevision(revision) || !capability.MatchesName(site.Target) ||
		capability.Profile() != site.Profile || capability.NamePolicyRevision() != site.NamePolicy.Revision() ||
		capability.SyntaxPolicy().Revision() != site.SyntaxPolicy.Revision() || !previous.Constant() || previous.Kind != IntegerValue ||
		!VerifyCallSite(callSite) {
		return Value{}, false
	}
	fact, ok := site.NamePolicy.Normalize(NameVariables, fact)
	if !ok || fact == "" || strings.ContainsAny(fact, ":@$") ||
		!staticCallGlobalLiteralAssignment(site.Authority, fact, "0", site.NamePolicy, site.SyntaxPolicy) {
		return Value{}, false
	}
	owner, ok := application.CallSiteFunctionOwner(site.FunctionIdentity, site.NamePolicy)
	catalog := site.Authority.Catalog()
	if !ok || catalog == nil || len(catalog.SourceDeclarations(proofsource.DeclarationArray, owner, fact)) != 0 {
		return Value{}, false
	}
	if strings.TrimSpace(site.Statement) != "" {
		command, _ := sourceCommandWithPolicy(strings.TrimSpace(site.Statement), site.SyntaxPolicy)
		output := valueOutput(command) && application.NestedNumericCall(site)
		if _, raw := application.RawFormattedCallDestination(site); !conditional && !raw && !output && !globalIncrementLocalDestination(site, owner, fact) {
			return Value{}, false
		}
	}
	current, currentRevision, ok := engine.CurrentCallee(site.Authority, site.Target)
	if !ok || !revision.Matches(currentRevision) || !capability.ValidForSource(current) || !globalIncrementArguments(site, current, mutatingActual) ||
		staticCallDeclaresName(current.Declarations, fact, site.NamePolicy, site.SyntaxPolicy) {
		return Value{}, false
	}
	if strings.TrimSpace(site.Statement) == "" && current.ReturnDirective != "" ||
		strings.TrimSpace(site.Statement) != "" && current.ReturnDirective != "#FUNCTION" {
		return Value{}, false
	}
	value := previous.Min
	changed := false
	returned := false
	active := true
	type condition struct{ parent, selected bool }
	var conditions []condition
	skipNext := false
	for _, line := range current.SourceLines {
		if !line.Active {
			continue
		}
		if line.Ambiguous {
			return Value{}, false
		}
		text := strings.TrimSpace(line.Source)
		if text == "" || strings.HasPrefix(text, ";") || strings.HasPrefix(text, "#") {
			continue
		}
		if returned {
			return Value{}, false
		}
		command, operands := sourceCommandWithPolicy(text, site.SyntaxPolicy)
		if command == "IF" || command == "SIF" {
			if skipNext {
				return Value{}, false
			}
			conditionValue, err := strconv.ParseInt(strings.TrimSpace(operands), 10, 64)
			if err != nil {
				return Value{}, false
			}
			if command == "IF" {
				conditions = append(conditions, condition{active, conditionValue != 0})
				active = active && conditionValue != 0
			} else {
				skipNext = conditionValue == 0
			}
			continue
		}
		if command == "ELSE" || command == "ENDIF" {
			if len(conditions) == 0 || skipNext || strings.TrimSpace(operands) != "" {
				return Value{}, false
			}
			last := &conditions[len(conditions)-1]
			if command == "ELSE" {
				active = last.parent && !last.selected
				last.selected = true
			} else {
				active = last.parent
				conditions = conditions[:len(conditions)-1]
			}
			continue
		}
		reached := active && !skipNext
		skipNext = false
		switch command {
		case "RETURN":
			if current.ReturnDirective != "" || strings.TrimSpace(operands) != "" {
				return Value{}, false
			}
			returned = reached
		case "RETURNF":
			if current.ReturnDirective != "#FUNCTION" {
				return Value{}, false
			}
			if !reached {
				return Value{}, false
			}
			if !withSourceExpressionNamePolicy(operands, site.NamePolicy, site.SyntaxPolicy, func(expression summaryExprRef) bool {
				result, ok := evalGlobalIncrementReturn(expression, fact, site.NamePolicy, &value, &changed)
				if ok && returnedValue != nil {
					*returnedValue = Constant(result)
				}
				return ok
			}) {
				return Value{}, false
			}
			returned = true
		default:
			left, right, operator, assignment := syntax.StatementAssignmentParts(text, site.SyntaxPolicy)
			if !assignment || !site.NamePolicy.Equal(NameVariables, strings.TrimSpace(left), fact) {
				return Value{}, false
			}
			switch operator {
			case "++":
				if reached {
					value++
					changed = true
				}
			case "--":
				if reached {
					value--
					changed = true
				}
			case "=", "+=", "-=":
				next := value
				mutated := false
				var result int
				if !withSourceExpressionNamePolicy(right, site.NamePolicy, site.SyntaxPolicy, func(expression summaryExprRef) bool {
					var valid bool
					result, valid = evalGlobalIncrementReturn(expression, fact, site.NamePolicy, &next, &mutated)
					return valid && !mutated
				}) {
					return Value{}, false
				}
				if reached {
					switch operator {
					case "=":
						value = result
					case "+=":
						value += result
					case "-=":
						value -= result
					}
					changed = true
				}
			default:
				return Value{}, false
			}
		}
	}
	if !returned || !changed || len(conditions) != 0 || skipNext || !site.Authority.Valid() || site.Authority.Catalog() != catalog {
		return Value{}, false
	}
	return Constant(value), true
}

func globalIncrementArguments(site CallSiteWitness, current engine.SummaryFunction, mutatingActual bool) bool {
	if len(current.Parameters) == 0 {
		return len(site.Actuals) == 0
	}
	if len(site.Actuals) > len(current.Parameters) {
		return false
	}
	_, signature, valid := syntax.SignatureHeader(strings.TrimSpace(current.Header))
	formals, validParts := syntax.SplitTopLevel(signature)
	if !valid || !validParts || len(formals) != len(current.Parameters) {
		return false
	}
	_, operands := sourceCommandWithPolicy(site.Source, site.SyntaxPolicy)
	target := sourceTargetWithPolicy(operands, site.NamePolicy)
	rest := strings.TrimLeft(operands, " \t,:")
	if target == "" || !strings.HasPrefix(rest, target) {
		return false
	}
	parts, ok := engine.CallSiteActualParts(rest[len(target):], site.SyntaxPolicy)
	if !ok || len(parts) != len(site.Actuals) {
		return false
	}
	seen := make(map[string]bool, len(formals))
	for i, entry := range formals {
		formal, defaultValue, hasDefault := strings.Cut(entry, "=")
		formal = strings.TrimSpace(formal)
		name, ok := site.NamePolicy.Normalize(NameVariables, formal)
		if !ok || name == "" || seen[name] || i < len(current.RefParameters) && current.RefParameters[i] {
			return false
		}
		seen[name] = true
		base, suffix, indexed := strings.Cut(name, ":")
		if site.NamePolicy.Equal(NameVariables, base, "ARG") {
			if indexed {
				index, err := strconv.Atoi(suffix)
				if err != nil || index < 0 || strconv.Itoa(index) != suffix {
					return false
				}
			}
		} else if indexed || !staticNumericScalar(current.Declarations, name, site.NamePolicy, site.SyntaxPolicy) ||
			len(site.Authority.Catalog().SourceDeclarations(proofsource.DeclarationGlobal, "", name)) != 0 {
			return false
		}
		actual := defaultValue
		if i < len(parts) {
			actual = parts[i]
		} else if !hasDefault {
			return false
		}
		if !application.ConstantIntegerActual(actual, site.NamePolicy, site.SyntaxPolicy) &&
			!(mutatingActual && withSourceExpressionNamePolicy(actual, site.NamePolicy, site.SyntaxPolicy, func(expression summaryExprRef) bool {
				if expression.node().kind != sourceUnary {
					return false
				}
				switch expression.symbol() {
				case "++", "--", "++post", "--post":
				default:
					return false
				}
				return expression.child(expression.node().left).node().kind == sourceIdentifier
			})) {
			return false
		}
	}
	return true
}

func evalGlobalIncrementReturn(expr summaryExprRef, fact string, policy NamePolicy, value *int, changed *bool) (int, bool) {
	if !expr.valid() {
		return 0, false
	}
	node := expr.node()
	switch node.kind {
	case sourceInteger:
		return node.value, true
	case sourceIdentifier:
		if policy.Equal(NameVariables, expr.symbol(), fact) {
			return *value, true
		}
	case sourceUnary:
		operator := expr.symbol()
		target := expr.child(node.left)
		if operator == "++" || operator == "--" || operator == "++post" || operator == "--post" {
			if !target.valid() || target.node().kind != sourceIdentifier || !policy.Equal(NameVariables, target.symbol(), fact) {
				return 0, false
			}
			old := *value
			if operator == "++" || operator == "++post" {
				*value++
			} else {
				*value--
			}
			*changed = true
			if operator == "++post" || operator == "--post" {
				return old, true
			}
			return *value, true
		}
		v, ok := evalGlobalIncrementReturn(target, fact, policy, value, changed)
		if !ok {
			return 0, false
		}
		if operator == "+" {
			return v, true
		}
		if operator == "-" {
			return -v, true
		}
	case sourceBinary:
		left, ok := evalGlobalIncrementReturn(expr.child(node.left), fact, policy, value, changed)
		if !ok {
			return 0, false
		}
		right, ok := evalGlobalIncrementReturn(expr.child(node.right), fact, policy, value, changed)
		if !ok {
			return 0, false
		}
		switch expr.symbol() {
		case "+":
			return left + right, true
		case "-":
			return left - right, true
		case "*":
			return left * right, true
		}
	case sourceConditional:
		condition, ok := evalGlobalIncrementReturn(expr.child(node.left), fact, policy, value, changed)
		if !ok {
			return 0, false
		}
		if condition != 0 {
			return evalGlobalIncrementReturn(expr.child(node.right), fact, policy, value, changed)
		}
		return evalGlobalIncrementReturn(expr.child(node.third), fact, policy, value, changed)
	}
	return 0, false
}

func globalIncrementLocalDestination(site CallSiteWitness, owner, fact string) bool {
	left, _, operator, ok := syntax.StatementAssignmentParts(site.Statement, site.SyntaxPolicy)
	if !ok || operator != "=" {
		return false
	}
	var name string
	if !withSourceExpressionNamePolicy(left, site.NamePolicy, site.SyntaxPolicy, func(expression summaryExprRef) bool {
		if expression.node().kind != sourceIdentifier {
			return false
		}
		var valid bool
		name, valid = site.NamePolicy.Normalize(NameVariables, expression.symbol())
		return valid && name != "" && !site.NamePolicy.Equal(NameVariables, name, fact)
	}) {
		return false
	}
	catalog := site.Authority.Catalog()
	if len(catalog.SourceDeclarations(proofsource.DeclarationGlobal, "", name)) != 0 {
		return staticCallGlobalLiteralAssignment(site.Authority, name, "0", site.NamePolicy, site.SyntaxPolicy) &&
			len(catalog.SourceDeclarations(proofsource.DeclarationArray, owner, name)) == 0
	}
	declarations := catalog.SourceDeclarations(proofsource.DeclarationArray, owner, name)
	if len(declarations) != 1 || declarations[0].Ambiguous || declarations[0].StringType || declarations[0].CharacterData {
		return false
	}
	command, rest := sourceCommandWithPolicy(declarations[0].Source, site.SyntaxPolicy)
	return command == "#DIM" && site.NamePolicy.Equal(NameVariables, strings.TrimSpace(rest), name)
}
