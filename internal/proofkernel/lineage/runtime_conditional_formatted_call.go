package lineage

import (
	"strings"

	"github.com/prepaser/eracheck/internal/proofkernel/summary/application"
)

func ConditionalFormattedCall(site CallSiteWitness) (string, bool, bool) {
	if site.Authority == nil || !site.Authority.Valid() || site.StatementID == 0 || site.Optional || site.Tail {
		return "", false, false
	}
	if _, builtin := verifierContractForCall(site.Target, VerifierMethodKind, site.Profile, len(site.Actuals)); builtin {
		return "", false, false
	}
	if !application.ConditionalFormattedArguments(site) {
		return "", false, false
	}
	owner, ok := callSiteFunctionOwner(site.FunctionIdentity, site.NamePolicy)
	if !ok {
		return "", false, false
	}
	view, ok := sourceFunctionView(site.Authority, owner)
	if !ok || view.function.CFG.FunctionIdentity != site.FunctionIdentity {
		return "", false, false
	}
	index, found := view.statements[site.StatementID]
	if !found || index < 0 || index >= len(view.lineAmbiguous) || view.lineAmbiguous[index] || index >= len(view.function.CFG.Nodes) ||
		trimSyntaxSpace(view.function.CFG.Nodes[index].Source, site.SyntaxPolicy) != trimSyntaxSpace(site.Statement, site.SyntaxPolicy) {
		return "", false, false
	}
	command, body := sourceCommandWithPolicy(site.Statement, site.SyntaxPolicy)
	if formattedOutput(command) {
		if runtimeSourceSkipStateForFunction(view.function, site.Statement, site.NamePolicy, site.SyntaxPolicy) != runtimeSkipOff {
			return "", false, false
		}
	} else {
		var valid bool
		body, valid = application.ConditionalFormattedAssignment(site)
		if !valid {
			return "", false, false
		}
	}
	body = trimSyntaxSpace(body, site.SyntaxPolicy)
	if len(body) < 4 || !strings.HasPrefix(body, `\@`) || !strings.HasSuffix(body, `\@`) {
		return "", false, false
	}
	body = body[2 : len(body)-2]
	condition, branches, ok := strings.Cut(body, "?")
	if !ok {
		return "", false, false
	}
	left, right, ok := strings.Cut(branches, "#")
	if !ok || strings.Contains(right, "#") {
		return "", false, false
	}
	var predicate string
	if !withSourceExpressionNamePolicy(condition, site.NamePolicy, site.SyntaxPolicy, func(expression summaryExprRef) bool {
		if expression.node().kind != sourceIdentifier {
			return false
		}
		predicate = expression.symbol()
		return true
	}) {
		return "", false, false
	}
	call := func(part string) bool {
		part = trimSyntaxSpace(part, site.SyntaxPolicy)
		return len(part) >= 3 && part[0] == '{' && part[len(part)-1] == '}' &&
			withSourceExpressionNamePolicy(part[1:len(part)-1], site.NamePolicy, site.SyntaxPolicy, func(expression summaryExprRef) bool {
				if expression.node().kind != sourceCall || int(expression.node().count) != len(site.Actuals) || !site.NamePolicy.Equal(NameFunctions, expression.symbol(), site.Target) {
					return false
				}
				for i := range len(site.Actuals) {
					if site.Actuals[i].Kind != CallSiteActualInvalid || !application.ConstantIntegerActualRef(expression.arg(i).ref) {
						return false
					}
				}
				return strings.TrimSpace(site.Source) == "CALL "+trimSyntaxSpace(part[1:len(part)-1], site.SyntaxPolicy)
			})
	}
	literal := func(part string) bool { return !strings.ContainsAny(part, `{}%\@`) }
	if call(left) && literal(right) {
		return predicate, true, true
	}
	if literal(left) && call(right) {
		return predicate, false, true
	}
	return "", false, false
}

func GlobalIncrementCallPostConditional(site CallSiteWitness, capability *SummaryCapability, revision SummarySourceRevision, fact string, previous Value, predicate *RuntimeFactLineageWitness) (Value, bool) {
	if !verifyConditionalFormattedPredicate(site, predicate) {
		return Value{}, false
	}
	return globalIncrementCallPost(site, capability, revision, fact, previous, true, false, nil)
}

func verifyConditionalFormattedPredicate(site CallSiteWitness, predicate *RuntimeFactLineageWitness) bool {
	return verifyConditionalFormattedPredicatePhase(site, predicate, true)
}

func verifyConditionalFormattedPredicatePhase(site CallSiteWitness, predicate *RuntimeFactLineageWitness, reached bool) bool {
	name, nonzero, ok := ConditionalFormattedCall(site)
	if !ok || predicate == nil || predicate.Node < 0 || predicate.Node >= len(predicate.CFG.Nodes) ||
		predicate.CFG.FunctionIdentity != site.FunctionIdentity || !runtimeFactCallContextCompatible(site, predicate.CFG) ||
		!runtimeCFGStatementMatches(predicate.CFG, predicate.Node) || trimSyntaxSpace(predicate.CFG.Nodes[predicate.Node].Source, site.SyntaxPolicy) != trimSyntaxSpace(site.Statement, site.SyntaxPolicy) ||
		!site.NamePolicy.Equal(NameVariables, predicate.Fact, name) || !predicate.Value.Constant() || predicate.Value.Kind != IntegerValue || ((predicate.Value.Min != 0) == nonzero) != reached {
		return false
	}
	for _, transition := range predicate.Transitions {
		if transition.Call != nil && (transition.Call.Conditional != nil || transition.Call.Input != nil) ||
			transition.PreserveCall != nil && transition.PreserveCall.Conditional != nil {
			return false
		}
	}
	return VerifyRuntimeFactLineage(*predicate)
}

func TentativeGlobalIncrementCallPostConditional(site CallSiteWitness, capability *SummaryCapability, revision SummarySourceRevision, fact string, previous, predicate Value) (Value, bool) {
	_, nonzero, ok := ConditionalFormattedCall(site)
	if !ok || !predicate.Constant() || predicate.Kind != IntegerValue || (predicate.Min != 0) != nonzero {
		return Value{}, false
	}
	return globalIncrementCallPost(site, capability, revision, fact, previous, true, false, nil)
}
