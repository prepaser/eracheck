package graph

import (
	proofcfg "github.com/prepaser/eracheck/internal/proofkernel/cfg"
	"github.com/prepaser/eracheck/internal/proofkernel/policy"
	"github.com/prepaser/eracheck/internal/proofkernel/syntax"
	"github.com/prepaser/eracheck/internal/proofkernel/value"
)

func AuthenticateNode(node Node, names policy.NamePolicy, profiles ...value.EngineProfile) Node {
	return AuthenticateNodeWithSyntax(node, names, policy.DefaultSyntaxPolicy(), profiles...)
}

func AuthenticateNodeWithSyntax(node Node, names policy.NamePolicy, tokens policy.SyntaxPolicy, profiles ...value.EngineProfile) Node {
	profile := value.EngineCommon
	if len(profiles) > 0 {
		profile = profiles[0]
	}
	return AuthenticateNodeWithOptions(node, proofcfg.AuthOptions{NamePolicy: names, SyntaxPolicy: tokens, Profile: profile})
}

func AuthenticateNodeWithOptions(node Node, options proofcfg.AuthOptions) Node {
	names, profile := options.NamePolicy, options.Profile
	result := ApplySourceNode(node, proofcfg.AuthenticateNode(proofcfg.Node{
		Source: node.Source, Target: node.Target, DynamicTarget: node.DynamicTarget,
	}, options))
	if result.Command != "" && proofcfg.FormTargetCommand(result.Command) && node.DynamicTarget && node.FormTarget != nil {
		namespace := syntax.FormTargetNamespace(result.Command)
		if node.FormTarget.Verify(uint8(namespace), uint8(profile), result.Operand(), node.Target, names.Revision()) {
			if target, ok := names.NormalizeLiteral(namespace, node.Target); ok {
				result.Target, result.DynamicTarget, result.FormTarget = target, true, node.FormTarget
			}
		}
	}
	return result
}

func ApplySourceNode(original Node, node proofcfg.Node) Node {
	if node.Source == "" {
		return Node{}
	}
	result := original
	result.Source, result.Command, result.Name, result.Target = node.Source, node.Command, node.Name, node.Target
	result.DynamicTarget, result.Label = node.DynamicTarget, node.Label
	result.SetOperand(node.Operand)
	result.SetConstant(node.Constant, node.ConstantKnown)
	result.SetCase(CaseMatch(node.CaseMatch), node.CaseEmpty)
	result.SetForBounds(node.ForEmpty, node.ForKnown)
	if !node.FormTarget.Valid() {
		result.FormTarget = nil
	}
	return result
}
