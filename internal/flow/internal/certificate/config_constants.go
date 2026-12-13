package certificate

import (
	flowir "github.com/prepaser/eracheck/internal/flow/internal/ir"
	proofsource "github.com/prepaser/eracheck/internal/proofkernel/source"

	"crypto/sha256"
	"fmt"

	"github.com/prepaser/eracheck/internal/model"

	pkclaims "github.com/prepaser/eracheck/internal/proofkernel/claims"
	pkpolicy "github.com/prepaser/eracheck/internal/proofkernel/policy"
)

type ConfigConstants map[string]proofsource.ConstDeclarationEvidence

func (c ConfigConstants) Lookup(name string) (proofsource.ConstDeclarationEvidence, bool) {
	evidence, ok := c[name]
	return evidence, ok
}

type configConstantEntry struct {
	evidence proofsource.ConstDeclarationEvidence
	valid    bool
}

type ConfigConstantScope struct {
	global ConfigConstants
	local  map[string]configConstantEntry
}

func NewConfigConstantScope(global ConfigConstants) ConfigConstantScope {
	return ConfigConstantScope{global: global, local: map[string]configConstantEntry{}}
}

func (c *ConfigConstantScope) Reset(global ConfigConstants) {
	c.global = global
	clear(c.local)
}

func (c *ConfigConstantScope) Shadow(name string) {
	c.local[name] = configConstantEntry{}
}

func (c *ConfigConstantScope) Set(name string, evidence proofsource.ConstDeclarationEvidence) {
	c.local[name] = configConstantEntry{evidence: evidence, valid: true}
}

func (c ConfigConstantScope) Lookup(name string) (proofsource.ConstDeclarationEvidence, bool) {
	if entry, exists := c.local[name]; exists {
		return entry.evidence, entry.valid
	}
	return c.global.Lookup(name)
}

func GlobalConfigConstants(globals map[string]flowir.GlobalDecl, policies ...pkpolicy.NamePolicy) ConfigConstants {
	out := ConfigConstants{}
	for name, global := range globals {
		if global.Count != 1 || !global.Known || !global.Decl.Constant || !global.ConstKnown || len(global.Evidence) != 1 {
			continue
		}
		evidence := configConstantEvidence(name, global.ConstValue, global.Evidence[0].At, global.Evidence[0].Source, policies...)
		if pkclaims.VerifyConstDeclaration(evidence, policies...) {
			out[name] = evidence
		}
	}
	return out
}

func BindingConfigConstant(binding model.VariableSymbol, policies ...pkpolicy.NamePolicy) (proofsource.ConstDeclarationEvidence, bool) {
	if binding.Count != 1 || !binding.Constant || !binding.ConstKnown || len(binding.Evidence) != 1 {
		return proofsource.ConstDeclarationEvidence{}, false
	}
	evidence := binding.Evidence[0]
	out := configConstantEvidence(binding.Name, binding.ConstValue, flowir.Location{
		File: evidence.At.File, Line: evidence.At.Line, Column: evidence.At.Column,
	}, evidence.Source, policies...)
	return out, pkclaims.VerifyConstDeclaration(out, policies...)
}

func ConfigBindingsFromSemantic(result model.SemanticResult, policies ...pkpolicy.NamePolicy) map[model.StatementID]proofsource.ConstDeclarationEvidence {
	out := map[model.StatementID]proofsource.ConstDeclarationEvidence{}
	for _, declaration := range result.Declarations {
		if declaration.Variable < 0 || int(declaration.Variable) >= len(result.Variables) {
			continue
		}
		binding := result.Variables[declaration.Variable]
		if evidence, ok := BindingConfigConstant(binding, policies...); ok {
			out[declaration.Statement] = evidence
		}
	}
	return out
}

func configConstantEvidence(name string, value int, at flowir.Location, source string, policies ...pkpolicy.NamePolicy) proofsource.ConstDeclarationEvidence {
	digest := sha256.Sum256([]byte(source))
	name = ConfigConstantName(name, policies...)
	return proofsource.ConstDeclarationEvidence{
		Identity: fmt.Sprintf("%s:%d:%d", at.File, at.Line, at.Column),
		Source:   source, SHA256: fmt.Sprintf("%x", digest), Name: name, Value: value,
	}
}

func ConfigConstantName(name string, policies ...pkpolicy.NamePolicy) string {
	if len(policies) > 0 {
		if normalized, ok := policies[0].Normalize(pkpolicy.NameVariables, name); ok {
			return normalized
		}
	}
	return flowir.Key(name)
}

func ReferencedConfigConstants(referenced map[string]int, source ConfigConstants) ConfigConstants {
	out := make(ConfigConstants, min(len(referenced), len(source)))
	for name := range referenced {
		if evidence, ok := source[name]; ok {
			out[name] = evidence
		}
	}
	return out
}

type ConfigConstantReader interface {
	Lookup(string) (proofsource.ConstDeclarationEvidence, bool)
}

func ConfigConditionDeclarations(operand flowir.OperandIR, constants ConfigConstantReader, policies ...pkpolicy.NamePolicy) ([]proofsource.ConstDeclarationEvidence, bool) {
	if !operand.Parsed {
		return nil, false
	}
	var evidence []proofsource.ConstDeclarationEvidence
	if !collectConfigConditionEvidence(operand.Arena, operand.Expression, constants, &evidence, policies...) || len(evidence) == 0 {
		return nil, false
	}
	return evidence, true
}

func collectConfigConditionEvidence(
	arena *flowir.Arena,
	id model.ExprID,
	constants ConfigConstantReader,
	evidence *[]proofsource.ConstDeclarationEvidence,
	policies ...pkpolicy.NamePolicy,
) bool {
	if arena == nil || !arena.Contains(id) {
		return false
	}
	node := arena.NodeAt(id)
	switch node.Kind {
	case model.ExprInteger:
		return true
	case model.ExprName:
		name := ConfigConstantName(arena.SymbolValue(node.Symbol()), policies...)
		declaration, ok := constants.Lookup(name)
		if !ok {
			return false
		}
		appendConfigEvidence(evidence, declaration)
		return true
	case model.ExprUnary:
		return collectConfigConditionEvidence(arena, node.Left, constants, evidence, policies...)
	case model.ExprBinary:
		return collectConfigConditionEvidence(arena, node.Left, constants, evidence, policies...) &&
			collectConfigConditionEvidence(arena, node.Right, constants, evidence, policies...)
	case model.ExprConditional:
		return collectConfigConditionEvidence(arena, node.Left, constants, evidence, policies...) &&
			collectConfigConditionEvidence(arena, node.Right, constants, evidence, policies...) &&
			collectConfigConditionEvidence(arena, node.Third, constants, evidence, policies...)
	default:
		return false
	}
}

func appendConfigEvidence(dst *[]proofsource.ConstDeclarationEvidence, evidence proofsource.ConstDeclarationEvidence) {
	for _, current := range *dst {
		if current.Name == evidence.Name {
			return
		}
	}
	*dst = append(*dst, evidence)
}
