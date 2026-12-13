package cfg

import (
	"maps"
	"strings"

	contracts "github.com/prepaser/eracheck/internal/contracts"

	floweval "github.com/prepaser/eracheck/internal/flow/internal/eval"
	flowir "github.com/prepaser/eracheck/internal/flow/internal/ir"
	flowvalue "github.com/prepaser/eracheck/internal/flow/internal/value"
)

func ReferencedAbstractFacts(nodes []Node, local, facts flowvalue.Env) flowvalue.Env {
	referenced := DirectReferencedFacts(nodes)
	floweval.ExpandReferencedFacts(referenced, facts)
	return ReferencedAbstractFactsForNames(referenced, local, facts)
}

func ReferencedAbstractFactsForNames(referenced map[string]bool, local, facts flowvalue.Env) flowvalue.Env {
	out := flowvalue.CloneEnv(local)
	selected := floweval.SelectedReferencedFacts(referenced, facts)
	for name, value := range out {
		if strings.HasPrefix(name, flowvalue.AbstractCharacterArrayMetadataPrefix) {
			selected[name] = value
			delete(out, name)
		}
	}
	return flowvalue.WithAbstractFacts(out, selected)
}

func ReferencedAbstractFactsView(referenced map[string]bool, local, facts, context flowvalue.Env) flowvalue.Env {
	out := flowvalue.CloneEnv(local)
	characterMetadata := false
	for name, value := range out {
		if strings.HasPrefix(name, flowvalue.AbstractCharacterArrayMetadataPrefix) {
			context[name] = value
			delete(out, name)
			characterMetadata = true
		}
	}
	if _, ok := out[flowvalue.AbstractFactsKey]; ok && !characterMetadata && len(floweval.SelectedReferencedFacts(referenced, facts)) == 0 {
		previous := flowvalue.CloneEnv(flowvalue.AbstractFacts(out))
		maps.Copy(previous, context)
		return flowvalue.WithAbstractFacts(out, previous)
	}
	return flowvalue.WithReferencedAbstractFacts(out, context, facts, referenced)
}

func DirectReferencedFacts(nodes []Node) map[string]bool {
	referenced := map[string]bool{}
	for _, node := range nodes {
		recordSpecialReferencedFacts(node, referenced)
		if node.RawStringAssignment {
			ir := CfgNodeIR(node)
			text := ir.Statement().Text
			if equal := flowir.AssignmentEqual(text); equal >= 0 && (strings.ContainsAny(text[equal+1:], "{%") || strings.Contains(text[equal+1:], `\@`)) {
				arena := flowir.AcquireExpressionScratch()
				arena.NamePolicy = ir.NamePolicy()
				for _, field := range floweval.FormattedExpressionEffectSources(text[equal+1:]) {
					for i, part := range flowir.SplitArguments(field) {
						if i >= 2 {
							break
						}
						operand := flowir.NewOperandIRIn(arena, part)
						if operand.Parsed {
							for _, name := range floweval.AbstractExpressionCallsID(arena, operand.Expression, nil) {
								referenced[name] = true
							}
						}
					}
				}
				flowir.ReleaseExpressionScratch(arena)
			}
		}
		if spec, ok := flowir.LookupBuiltinSpec(node.Command()); ok && spec.Kind&contracts.BuiltinMethod != 0 {
			referenced[node.Command()] = true
		}
		for _, name := range node.EffectCalls() {
			referenced[name] = true
		}
		for _, operand := range CfgNodeEvaluatedOperands(node, false) {
			for _, name := range floweval.AbstractExpressionCallsID(operand.Arena, operand.Expression, nil) {
				referenced[name] = true
			}
		}
	}
	return referenced
}

func recordSpecialReferencedFacts(node Node, referenced map[string]bool) {
	ir := CfgNodeIR(node)
	if ir.UncertainOperands() {
		return
	}
	visit := func(operand flowir.OperandIR) {
		if operand.Parsed {
			floweval.AbstractExpressionSpecialFacts(operand.Arena, operand.Expression, referenced)
		}
	}
	if assignment, ok := ir.CachedAssignment(); ok {
		visit(assignment.Target)
		visit(assignment.Value)
	}
	visit(ir.CachedExpression())
	increment, _ := ir.CachedIncrement()
	visit(increment)
	operands := ir.CachedOperands()
	for i := range operands.Len() {
		operand, ok := operands.At(i)
		if ok {
			visit(operand)
		}
	}
}
