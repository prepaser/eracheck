package certificate

import (
	application "github.com/prepaser/eracheck/internal/proofkernel/summary/application"
	"strings"

	flowcall "github.com/prepaser/eracheck/internal/flow/internal/call"

	flowir "github.com/prepaser/eracheck/internal/flow/internal/ir"
	"github.com/prepaser/eracheck/internal/model"

	pkpolicy "github.com/prepaser/eracheck/internal/proofkernel/policy"

	pkvalue "github.com/prepaser/eracheck/internal/proofkernel/value"
)

func RuntimeFactAuthenticatedCallIR(ir flowir.Statement, command string, invocation flowcall.SummaryInvocation, syntax ...pkpolicy.SyntaxPolicy) bool {
	witness, ok := RuntimeFactCallSiteWitness(ir, command, invocation, syntax...)
	return ok && application.VerifyCallSite(witness)
}

func RuntimeFactCallSiteWitness(ir flowir.Statement, command string, invocation flowcall.SummaryInvocation, syntax ...pkpolicy.SyntaxPolicy) (application.CallSiteWitness, bool) {
	var syntaxPolicy pkpolicy.SyntaxPolicy
	if len(syntax) != 0 {
		syntaxPolicy = syntax[0]
	}
	witness := application.CallSiteWitness{
		Source: ir.Statement().Text, Command: command, Target: invocation.Target,
		FunctionIdentity: flowir.StatementFunctionIdentity(ir), NamePolicy: ir.NamePolicy(),
		SyntaxPolicy: syntaxPolicy, Profile: StatementEngineProfile(ir),
		Optional: invocation.Optional, Tail: invocation.Tail,
		Actuals: RuntimeFactCallActuals(invocation, ir.NamePolicy()),
	}
	owner := flowir.StatementFunctionOwner(ir)
	for _, actual := range witness.Actuals {
		if flowir.IsQualifiedLocalName(actual.Name) && flowir.ScopedVariableNameWithOwner(ir.NamePolicy(), actual.Name, owner) != actual.Name {
			witness.FunctionOwner = owner
			break
		}
	}
	if flowir.IsFormCall(command) {
		if !ir.NamePolicy().ForSourceNamesKnown() {
			return application.CallSiteWitness{}, false
		}
		seed := authenticatedSummaryFormSeedIR(ir, command, invocation)
		if seed == nil {
			target, parts, _, ok := ir.CachedFormTarget()
			if !ok || !target.Complete || target.Ambiguous {
				return application.CallSiteWitness{}, false
			}
			if target.Structured {
				if !ir.ConstantConditionalForm(target, syntaxPolicy) {
					return application.CallSiteWitness{}, false
				}
			} else {
				for _, part := range parts {
					if part.Expression != 0 {
						return application.CallSiteWitness{}, false
					}
				}
			}
			proof := application.NewFormTargetProofInWithProfile(application.FormTargetNamespace(command), ir.Statement().Operands, invocation.Target, nil, witness.Profile, ir.NamePolicy())
			if !application.VerifyFormTargetProofInWithProfile(application.FormTargetNamespace(command), ir.Statement().Operands, invocation.Target, proof, witness.Profile, ir.NamePolicy()) {
				return application.CallSiteWitness{}, false
			}
			witness.Form = proof
		} else {
			witness.Form = seed.Proof
		}
		for i, arg := range invocation.Args {
			if i < len(witness.Actuals) && witness.Actuals[i].Kind == application.CallSiteActualUnknown && application.ConstantIntegerActual(arg, ir.NamePolicy(), syntaxPolicy) {
				witness.Actuals[i] = application.CallSiteActual{Kind: application.CallSiteActualInvalid}
			}
		}
	} else if !flowir.IsStaticCall(command) {
		assignment, ok := ir.CachedAssignment()
		var expression flowir.OperandIR
		raw := false
		if ok && assignment.Value.Parsed {
			expression = assignment.Value
		}
		node, parsed := expression.Node()
		if !parsed || node.Kind != model.ExprCall {
			if invocation.Optional || invocation.Tail {
				return application.CallSiteWitness{}, false
			}
			expression, ok = rawFormattedCall(ir)
			conditionalSource := ""
			if !ok {
				expression, conditionalSource, ok = conditionalRawFormattedCall(ir)
			}
			if !ok {
				if flowir.PrintValueCommand(command) && len(witness.Actuals) == 0 {
					for _, arg := range invocation.Args {
						if !application.ConstantIntegerActual(arg, ir.NamePolicy(), syntaxPolicy) {
							return application.CallSiteWitness{}, false
						}
						witness.Actuals = append(witness.Actuals, application.CallSiteActual{Kind: application.CallSiteActualInvalid})
					}
				}
				witness.Source = "CALL " + invocation.Target + "(" + strings.Join(invocation.Args, ",") + ")"
				witness.Statement = ir.Statement().Text
				witness.StatementID = uint64(ir.Index())
				witness.Command = "CALL"
				return witness, true
			}
			raw = conditionalSource == ""
			node, parsed = expression.Node()
			if !parsed || node.Kind != model.ExprCall {
				return application.CallSiteWitness{}, false
			}
			if len(witness.Actuals) == 0 && node.Count > 0 {
				for _, id := range expression.Arena.ArgSpan(node.Left, node.Count) {
					if !ConstantCallActual(expression.Arena, id) {
						return application.CallSiteWitness{}, false
					}
					witness.Actuals = append(witness.Actuals, application.CallSiteActual{Kind: application.CallSiteActualInvalid})
				}
			}
			witness.FunctionOwner = owner
			witness.StatementID = uint64(ir.Index())
			if conditionalSource != "" {
				witness.Source = "CALL " + conditionalSource
				witness.Statement = ir.Statement().Text
				witness.Command = "CALL"
				return witness, true
			}
		}
		if flowir.FunctionReferenceName(expression.Arena.ArenaPolicy(), expression.Arena.SymbolValue(node.Symbol())) != invocation.Target {
			if invocation.Optional || invocation.Tail {
				return application.CallSiteWitness{}, false
			}
			nested, found := nestedCall(expression.Arena, expression.Expression, invocation.Target)
			if !found {
				return application.CallSiteWitness{}, false
			}
			witness.Source = "CALL " + flowir.ExpressionSourceID(expression.Arena, nested)
			witness.Statement = ir.Statement().Text
			witness.StatementID = uint64(ir.Index())
			witness.Command = "CALL"
			return witness, true
		}
		source := flowir.ExpressionSourceID(expression.Arena, expression.Expression)
		if raw {
			assignment, ok := ir.CachedAssignment()
			if !ok {
				return application.CallSiteWitness{}, false
			}
			body := strings.TrimSpace(assignment.Value.Source())
			source = strings.TrimSpace(body[1 : len(body)-1])
		}
		witness.Source = "CALL " + source
		witness.Statement = ir.Statement().Text
		witness.StatementID = uint64(ir.Index())
		witness.Command = "CALL"
	}
	return witness, true
}

func nestedCall(arena *flowir.Arena, id model.ExprID, target string) (model.ExprID, bool) {
	var found model.ExprID
	count := 0
	var visit func(model.ExprID)
	visit = func(id model.ExprID) {
		if !arena.Contains(id) {
			return
		}
		node := arena.NodeAt(id)
		if node.Kind == model.ExprCall && flowir.FunctionReferenceName(arena.ArenaPolicy(), arena.SymbolValue(node.Symbol())) == target {
			found = id
			count++
		}
		switch node.Kind {
		case model.ExprUnary:
			visit(node.Left)
		case model.ExprBinary:
			visit(node.Left)
			visit(node.Right)
		case model.ExprConditional:
			visit(node.Left)
			visit(node.Right)
			visit(node.Third)
		case model.ExprCall, model.ExprArray:
			for _, arg := range arena.ArgSpan(node.Left, node.Count) {
				visit(arg)
			}
		}
	}
	visit(id)
	return found, count == 1
}

func RawFormattedCallTarget(ir flowir.Statement) (string, bool) {
	expression, ok := rawFormattedCall(ir)
	if !ok {
		return "", false
	}
	node, _ := expression.Node()
	return flowir.FunctionReferenceName(ir.NamePolicy(), expression.Arena.SymbolValue(node.Symbol())), true
}

func ConditionalRawFormattedCallTarget(ir flowir.Statement) (string, bool) {
	expression, _, ok := conditionalRawFormattedCall(ir)
	if !ok {
		return "", false
	}
	node, _ := expression.Node()
	return flowir.FunctionReferenceName(ir.NamePolicy(), expression.Arena.SymbolValue(node.Symbol())), true
}

func conditionalRawFormattedCall(ir flowir.Statement) (flowir.OperandIR, string, bool) {
	var body string
	if assignment, ok := ir.CachedAssignment(); ok {
		body = strings.TrimSpace(assignment.Value.Source())
	} else if flowir.Key(ir.Statement().Command) == "PRINTFORM" {
		body = strings.TrimSpace(ir.Statement().Operands)
	} else {
		return flowir.OperandIR{}, "", false
	}
	if !strings.HasPrefix(body, `\@`) || !strings.HasSuffix(body, `\@`) || len(body) < 4 {
		return flowir.OperandIR{}, "", false
	}
	_, branches, ok := strings.Cut(body[2:len(body)-2], "?")
	left, right, split := strings.Cut(branches, "#")
	if !ok || !split {
		return flowir.OperandIR{}, "", false
	}
	var result flowir.OperandIR
	var source string
	for _, part := range []string{left, right} {
		part = strings.TrimSpace(part)
		if len(part) < 3 || part[0] != '{' || part[len(part)-1] != '}' {
			continue
		}
		arena := flowir.NewExprArena()
		arena.NamePolicy = ir.NamePolicy()
		expression := flowir.NewOperandIRIn(arena, strings.TrimSpace(part[1:len(part)-1]))
		node, parsed := expression.Node()
		if !parsed || node.Kind != model.ExprCall || source != "" {
			return flowir.OperandIR{}, "", false
		}
		for _, arg := range arena.ArgSpan(node.Left, node.Count) {
			if !ConstantCallActual(arena, arg) {
				return flowir.OperandIR{}, "", false
			}
		}
		result, source = expression, strings.TrimSpace(part[1:len(part)-1])
	}
	return result, source, source != ""
}

func rawFormattedCall(ir flowir.Statement) (flowir.OperandIR, bool) {
	assignment, ok := ir.CachedAssignment()
	if !ok || assignment.Operator == "'=" {
		return flowir.OperandIR{}, false
	}
	body := strings.TrimSpace(assignment.Value.Source())
	if !strings.HasSuffix(body, "}") {
		return flowir.OperandIR{}, false
	}
	if len(body) < 3 || body[0] != '{' {
		return flowir.OperandIR{}, false
	}
	arena := flowir.NewExprArena()
	arena.NamePolicy = ir.NamePolicy()
	expression := flowir.NewOperandIRIn(arena, strings.TrimSpace(body[1:len(body)-1]))
	node, ok := expression.Node()
	if !ok || node.Kind != model.ExprCall {
		return flowir.OperandIR{}, false
	}
	for _, id := range arena.ArgSpan(node.Left, node.Count) {
		if !ConstantCallActual(arena, id) {
			return flowir.OperandIR{}, false
		}
	}
	return expression, true
}

func ConstantCallActual(arena *flowir.Arena, id model.ExprID) bool {
	if !arena.Contains(id) {
		return false
	}
	node := arena.NodeAt(id)
	switch node.Kind {
	case model.ExprInteger:
		return true
	case model.ExprUnary:
		op := arena.SymbolValue(node.Symbol())
		return (op == "+" || op == "-") && ConstantCallActual(arena, node.Left)
	case model.ExprBinary:
		op := arena.SymbolValue(node.Symbol())
		return (op == "+" || op == "-" || op == "*") && ConstantCallActual(arena, node.Left) && ConstantCallActual(arena, node.Right)
	}
	return false
}

func StatementEngineProfile(ir flowir.Statement) pkvalue.EngineProfile {
	if ir.Model != nil && ir.Model.Arena != nil && ir.Model.Arena.ConstantBindings != nil {
		return ProofEngineProfile(ir.Model.Arena.ConstantBindings.Engine)
	}
	return pkvalue.EngineCommon
}

func authenticatedSummaryFormSeedIR(ir flowir.Statement, command string, invocation flowcall.SummaryInvocation) *flowcall.FormTargetSeed {
	seed := invocation.FormSeed
	if seed == nil || seed.Proof == nil {
		return nil
	}
	operation, _ := flowir.FormOperationForCommand(command)
	if operation == model.FormOperationNone || operation != seed.Operation {
		return nil
	}
	if seed.Statement == 0 && seed.TargetID == 0 {
		return seed
	}
	id, target, _, _, ok := ir.CachedFormTargetIdentity()
	if !ok || seed.Statement != model.StatementID(ir.Index()) || seed.TargetID != id || !target.Complete || target.Ambiguous || target.Operation != seed.Operation || target.Optional != invocation.Optional {
		return nil
	}
	return seed
}

func RuntimeFactCallActuals(invocation flowcall.SummaryInvocation, policies ...pkpolicy.NamePolicy) []application.CallSiteActual {
	var policy pkpolicy.NamePolicy
	if len(policies) > 0 {
		policy = policies[0]
	}
	if len(invocation.Actuals) == 0 {
		return nil
	}
	sourceActuals := invocation.Actuals
	if len(invocation.SourceActuals) == len(sourceActuals) {
		sourceActuals = invocation.SourceActuals
	}
	actuals := make([]application.CallSiteActual, len(sourceActuals))
	for index, current := range sourceActuals {
		actuals[index] = runtimeFactCallActual(current, policy)
	}
	return actuals
}

func runtimeFactCallActual(current flowir.ActualIR, policies ...pkpolicy.NamePolicy) application.CallSiteActual {
	var policy pkpolicy.NamePolicy
	if len(policies) > 0 {
		policy = policies[0]
	}
	return runtimeFactCallActualWithOwner(current, policy, "")
}

func runtimeFactCallActualWithOwner(current flowir.ActualIR, policy pkpolicy.NamePolicy, owner string) application.CallSiteActual {
	if !current.Parsed {
		if current.Value.Kind == model.ActualInvalid {
			return application.CallSiteActual{Kind: application.CallSiteActualInvalid}
		}
		return application.CallSiteActual{Kind: application.CallSiteActualUnknown}
	}
	if current.Value.Kind == model.ActualInvalid {
		return application.CallSiteActual{Kind: application.CallSiteActualInvalid}
	}
	name := current.Value.Name
	if flowir.IsQualifiedLocalName(name) {
		name = flowir.ScopedVariableNameWithOwner(policy, name, owner)
	} else {
		var ok bool
		name, ok = policy.Normalize(pkpolicy.NameVariables, name)
		if !ok {
			return application.CallSiteActual{Kind: application.CallSiteActualUnknown}
		}
	}
	if name == "" {
		return application.CallSiteActual{Kind: application.CallSiteActualUnknown}
	}
	actual := application.CallSiteActual{Name: name, Suffix: current.Value.Suffix, Exact: current.Value.Exact}
	switch current.Value.Kind {
	case model.ActualName:
		actual.Kind = application.CallSiteActualName
	case model.ActualElement:
		actual.Kind = application.CallSiteActualElement
	case model.ActualWholeArray:
		actual.Kind = application.CallSiteActualWholeArray
	case model.ActualInvalid:
		actual.Kind = application.CallSiteActualInvalid
	default:
		actual.Kind = application.CallSiteActualUnknown
	}
	return actual
}
