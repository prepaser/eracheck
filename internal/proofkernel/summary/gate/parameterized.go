// Package gate compiles and evaluates authenticated function-return proofs.
package gate

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"sort"
	"strconv"
	"strings"

	"github.com/prepaser/eracheck/internal/proofkernel/contracts"
	"github.com/prepaser/eracheck/internal/proofkernel/expr"
	"github.com/prepaser/eracheck/internal/proofkernel/policy"
	"github.com/prepaser/eracheck/internal/proofkernel/source"
	summaryauth "github.com/prepaser/eracheck/internal/proofkernel/summary/internal/authorization"
	"github.com/prepaser/eracheck/internal/proofkernel/syntax"
	"github.com/prepaser/eracheck/internal/proofkernel/value"
)

type ParameterizedGateEvidence struct {
	Target, DefinitionIdentity, DefinitionSHA256 string
	Helpers                                      []ParameterizedGateHelperEvidence
}
type ParameterizedGateHelperEvidence struct{ Target, Identity, SHA256 string }
type ParameterizedInput struct {
	Name, Expression string
	Parameters       []string
	Profile          value.EngineProfile
	Policy           policy.NamePolicy
	Syntax           policy.SyntaxPolicy
	Evidence         ParameterizedGateEvidence
	Revision         source.Revision
}
type parameterizedProgram struct {
	root       syntax.Ref
	name       string
	profile    value.EngineProfile
	policy     policy.NamePolicy
	syntax     policy.SyntaxPolicy
	parameters []string
	helpers    map[string]PureFunctionToken
}
type PureFunctionToken struct {
	name     string
	evidence ParameterizedGateHelperEvidence
	program  *parameterizedProgram
	revision source.Revision
}
type ParameterizedReturnGate struct {
	name     string
	evidence ParameterizedGateEvidence
	program  *parameterizedProgram
	revision source.Revision
}

func (t PureFunctionToken) Name() string                              { return t.name }
func (t PureFunctionToken) Evidence() ParameterizedGateHelperEvidence { return t.evidence }
func (t PureFunctionToken) Revision() source.Revision                 { return t.revision }
func (t PureFunctionToken) Valid() bool {
	if t.name == "" || t.program == nil || !t.program.root.Valid() || !t.revision.Valid() || t.evidence.Identity == "" || len(t.evidence.SHA256) != 64 {
		return false
	}
	names := t.program.policy
	name, ok := names.NormalizeDefinition(policy.NameFunctions, t.name)
	programName, programOK := names.NormalizeDefinition(policy.NameFunctions, t.program.name)
	target, targetOK := names.NormalizeDefinition(policy.NameFunctions, t.evidence.Target)
	return ok && programOK && targetOK && name != "" && name == programName && name == target
}
func (t PureFunctionToken) CloneForImport() (PureFunctionToken, bool) {
	if !t.Valid() {
		return PureFunctionToken{}, false
	}
	return t, true
}
func (t PureFunctionToken) ReferenceName(names policy.NamePolicy) (string, bool) {
	if !t.Valid() || t.program.policy.Revision() != names.Revision() {
		return "", false
	}
	name, ok := names.Normalize(policy.NameFunctions, t.name)
	return name, ok && name != ""
}
func (t PureFunctionToken) Same(other PureFunctionToken) bool {
	return t.name == other.name && t.evidence == other.evidence && t.program == other.program && t.revision == other.revision
}
func (g ParameterizedReturnGate) Name() string { return g.name }
func (g ParameterizedReturnGate) Evidence() ParameterizedGateEvidence {
	e := g.evidence
	e.Helpers = append([]ParameterizedGateHelperEvidence(nil), e.Helpers...)
	return e
}
func (g ParameterizedReturnGate) Valid() bool {
	return g.name != "" && g.program != nil && g.name == g.program.name && g.program.root.Valid()
}
func (g ParameterizedReturnGate) Policy() policy.NamePolicy {
	if g.program == nil {
		return policy.NamePolicy{}
	}
	return g.program.policy
}
func (g ParameterizedReturnGate) Syntax() policy.SyntaxPolicy {
	if g.program == nil {
		return policy.SyntaxPolicy{}
	}
	return g.program.syntax
}
func (g ParameterizedReturnGate) Profile() value.EngineProfile {
	if g.program == nil {
		return 0
	}
	return g.program.profile
}
func (g ParameterizedReturnGate) Revision() source.Revision { return g.revision }
func (g ParameterizedReturnGate) EvaluateLiteralZero() (int, bool) {
	if g.name == "" || g.program == nil {
		return 0, false
	}
	result, ok := g.program.evaluate(g.program.root, g.program.parameters, []value.Value{value.Constant(0)}, nil)
	return result.Min, ok && result.Constant()
}
func ParameterizedAuthorizationInput(input ParameterizedInput) summaryauth.GateAuthorizationInput {
	encoded, _ := json.Marshal(input)
	digest := sha256.Sum256(encoded)
	identity, digestSource := input.Evidence.DefinitionIdentity, input.Evidence.DefinitionSHA256
	if input.Revision.Valid() {
		identity, digestSource = input.Revision.Identity, input.Revision.SHA256
	}
	return summaryauth.GateAuthorizationInput{Name: input.Name, Identity: identity, SourceSHA256: digestSource, PolicyRevision: input.Policy.Revision(), SyntaxRevision: input.Syntax.Revision(), Profile: uint8(input.Profile), Fingerprint: hex.EncodeToString(digest[:])}
}
func newParameterizedProgram(input ParameterizedInput) (*parameterizedProgram, bool) {
	arena := syntax.NewArena()
	root, ok := syntax.Parse(arena, input.Expression, input.Policy, input.Syntax)
	if !ok {
		return nil, false
	}
	return &parameterizedProgram{root: root, name: input.Name, profile: input.Profile, policy: input.Policy, syntax: input.Syntax, parameters: append([]string(nil), input.Parameters...), helpers: map[string]PureFunctionToken{}}, true
}
func CompilePure(input ParameterizedInput, authorization summaryauth.GateAuthorization) PureFunctionToken {
	if !authorization.Matches(ParameterizedAuthorizationInput(input)) {
		return PureFunctionToken{}
	}
	p, ok := newParameterizedProgram(input)
	if !ok || !p.check(p.root, p.parameters, nil, true) {
		return PureFunctionToken{}
	}
	return PureFunctionToken{name: input.Name, evidence: ParameterizedGateHelperEvidence{Target: input.Evidence.Target, Identity: input.Evidence.DefinitionIdentity, SHA256: input.Evidence.DefinitionSHA256}, program: p, revision: input.Revision}
}
func CompileParameterized(input ParameterizedInput, authorization summaryauth.GateAuthorization, resolve func(string) (PureFunctionToken, bool)) ParameterizedReturnGate {
	if !authorization.Matches(ParameterizedAuthorizationInput(input)) || len(input.Parameters) != 1 {
		return ParameterizedReturnGate{}
	}
	p, ok := newParameterizedProgram(input)
	if !ok || !usesFormal(p.root, input.Parameters[0], input.Policy) || !p.check(p.root, p.parameters, resolve, false) {
		return ParameterizedReturnGate{}
	}
	result, ok := p.evaluate(p.root, p.parameters, []value.Value{value.Constant(0)}, nil)
	if !ok || !result.Constant() || result.Min != 0 {
		return ParameterizedReturnGate{}
	}
	e := input.Evidence
	e.Helpers = nil
	for _, token := range p.helpers {
		e.Helpers = append(e.Helpers, token.evidence)
	}
	sort.Slice(e.Helpers, func(i, j int) bool { return e.Helpers[i].Target < e.Helpers[j].Target })
	return ParameterizedReturnGate{name: input.Name, evidence: e, program: p, revision: input.Revision}
}
func usesFormal(r syntax.Ref, formal string, names policy.NamePolicy) bool {
	if !r.Valid() {
		return false
	}
	n := r.Node()
	if n.Kind == syntax.Identifier && names.Equal(policy.NameVariables, r.Symbol(), formal) {
		return true
	}
	if usesFormal(r.Child(n.Left), formal, names) || usesFormal(r.Child(n.Right), formal, names) || usesFormal(r.Child(n.Third), formal, names) {
		return true
	}
	for i := range int(n.Count) {
		if usesFormal(r.Arg(i), formal, names) {
			return true
		}
	}
	return false
}
func (p *parameterizedProgram) check(r syntax.Ref, parameters []string, resolve func(string) (PureFunctionToken, bool), pure bool) bool {
	if !r.Valid() {
		return false
	}
	n := r.Node()
	switch n.Kind {
	case syntax.Integer, syntax.String:
		return true
	case syntax.Identifier:
		return parameterIndex(parameters, r.Symbol(), p.policy) >= 0
	case syntax.Unary:
		return p.check(r.Child(n.Left), parameters, resolve, pure)
	case syntax.Binary:
		return p.check(r.Child(n.Left), parameters, resolve, pure) && p.check(r.Child(n.Right), parameters, resolve, pure)
	case syntax.Conditional:
		return p.check(r.Child(n.Left), parameters, resolve, pure) && p.check(r.Child(n.Right), parameters, resolve, pure) && p.check(r.Child(n.Third), parameters, resolve, pure)
	case syntax.Array, syntax.Call:
		name, ok := p.policy.Normalize(policy.NameFunctions, r.Symbol())
		if !ok || name == "" {
			return false
		}
		_, builtin := contracts.VerifierMethodContractAnyRuntime(name, int(n.Count))
		if builtin || n.Kind == syntax.Array {
			if !p.builtinAllowed(r) {
				return false
			}
		} else {
			if pure || resolve == nil {
				return false
			}
			token, found := p.helpers[name]
			if !found {
				token, found = resolve(name)
				tokenName, nameOK := token.ReferenceName(p.policy)
				if !found || !nameOK || tokenName != name || token.program.profile != p.profile || token.program.syntax.Revision() != p.syntax.Revision() {
					return false
				}
				if !p.check(token.program.root, token.program.parameters, nil, false) {
					return false
				}
				p.helpers[name] = token
			}
			if len(token.program.parameters) != int(n.Count) {
				return false
			}
		}
		for i := range int(n.Count) {
			if !p.check(r.Arg(i), parameters, resolve, pure) {
				return false
			}
		}
		return true
	}
	return false
}
func (p *parameterizedProgram) builtinAllowed(r syntax.Ref) bool {
	n := r.Node()
	name, ok := p.policy.Normalize(policy.NameFunctions, r.Symbol())
	if !ok || name == "" {
		return false
	}
	contract, ok := contracts.VerifierMethodContractAnyRuntime(name, int(n.Count))
	if !ok || contract.Disposition != "modeled" {
		return false
	}
	audit, audited := contracts.LookupVerifierSummaryPolicy(name)
	meta, known := contracts.VerifierMethodMetadata(name)
	if audited && audit.Known && audit.ArgumentsOnly && known && meta.Disposition == "modeled" && meta.Effect == "pure-or-read" && !audit.EvaluatesSource && name != "STRFORM" && !strings.HasPrefix(name, "PRINTFORMS") && meta.NamedVariable != "read-int" && meta.NamedVariable != "read-string" {
		return true
	}
	if name != "RAND" || n.Count != 1 {
		return false
	}
	contract, ok = contracts.VerifierContractForCall(name, contracts.VerifierMethodKind, p.profile, 1)
	arg := r.Arg(0)
	return ok && contract.Disposition == "modeled" && contract.Effect == "pure-or-read" && contract.ArgumentPolicy == "eager" && arg.Valid() && arg.Kind() == syntax.Integer && arg.Value() > 0
}

func (p *parameterizedProgram) evaluate(r syntax.Ref, parameters []string, arguments []value.Value, visiting map[string]bool) (value.Value, bool) {
	if !r.Valid() {
		return value.Unknown(), false
	}
	n := r.Node()
	switch n.Kind {
	case syntax.Integer:
		return value.Constant(n.Value), true
	case syntax.String:
		return value.String(r.Symbol()), true
	case syntax.Identifier:
		index := parameterIndex(parameters, r.Symbol(), p.policy)
		if index < 0 || index >= len(arguments) || !arguments[index].Tracked() {
			return value.Unknown(), false
		}
		return arguments[index], true
	case syntax.Unary:
		operand, ok := p.evaluate(r.Child(n.Left), parameters, arguments, visiting)
		return expr.ReplayUnaryValue(r.Symbol(), operand, ok)
	case syntax.Binary:
		left, ok := p.evaluate(r.Child(n.Left), parameters, arguments, visiting)
		if !ok {
			return value.Unknown(), false
		}
		if v, short := syntax.ShortCircuit(r.Symbol(), left); short {
			return v, true
		}
		right, ok := p.evaluate(r.Child(n.Right), parameters, arguments, visiting)
		return expr.ReplayBinaryValues(r.Symbol(), left, true, right, ok)
	case syntax.Conditional:
		condition, ok := p.evaluate(r.Child(n.Left), parameters, arguments, visiting)
		if ok && condition.Constant() {
			if condition.Min != 0 {
				return p.evaluate(r.Child(n.Right), parameters, arguments, visiting)
			}
			return p.evaluate(r.Child(n.Third), parameters, arguments, visiting)
		}
		left, leftOK := p.evaluate(r.Child(n.Right), parameters, arguments, visiting)
		right, rightOK := p.evaluate(r.Child(n.Third), parameters, arguments, visiting)
		return expr.JoinValues(left, right), leftOK && rightOK
	case syntax.Array, syntax.Call:
		name, ok := p.policy.Normalize(policy.NameFunctions, r.Symbol())
		if !ok || name == "" {
			return value.Unknown(), false
		}
		args := make([]value.Value, int(n.Count))
		for i := range args {
			args[i], ok = p.evaluate(r.Arg(i), parameters, arguments, visiting)
			if !ok {
				return value.Unknown(), false
			}
		}
		if _, builtin := contracts.VerifierMethodContractAnyRuntime(name, int(n.Count)); builtin {
			if !p.builtinAllowed(r) {
				return value.Unknown(), false
			}
			if v, ok := gateBuiltinResult(p.profile, name, args); ok {
				return v, true
			}
			contract, ok := contracts.VerifierMethodContractAnyRuntime(name, len(args))
			if !ok || len(args) < contract.ResultMinArity || contract.ResultMaxArity >= 0 && len(args) > contract.ResultMaxArity {
				return value.Unknown(), false
			}
			switch contract.Result {
			case contracts.ResultExact:
				if contract.Minimum == contract.Maximum {
					return value.Constant(contract.Minimum), true
				}
			case contracts.ResultBounded:
				return value.Interval(contract.Minimum, contract.Maximum), true
			}
			return value.Unknown(), false
		}
		token, ok := p.helpers[name]
		if !ok || len(args) != len(token.program.parameters) {
			return value.Unknown(), false
		}
		if visiting == nil {
			visiting = map[string]bool{}
		}
		if visiting[name] {
			return value.Unknown(), false
		}
		visiting[name] = true
		defer delete(visiting, name)
		return token.program.evaluate(token.program.root, token.program.parameters, args, visiting)
	}
	return value.Unknown(), false
}
func gateBuiltinResult(profile value.EngineProfile, name string, args []value.Value) (value.Value, bool) {
	if name == "RAND" && len(args) == 1 && args[0].Constant() && args[0].Min > 0 {
		return value.Interval(0, args[0].Min-1), true
	}
	if name == "TOUPPER" || name == "TOLOWER" {
		if len(args) != 1 || args[0].Kind != value.StringValue || !expr.VerifierASCII(args[0].Text) {
			return value.Unknown(), false
		}
		if profile != value.EngineEmueraEM && (name == "TOUPPER" && strings.Contains(args[0].Text, "i") || name == "TOLOWER" && strings.Contains(args[0].Text, "I")) {
			return value.Unknown(), false
		}
		if name == "TOUPPER" {
			return value.String(strings.ToUpper(args[0].Text)), true
		}
		return value.String(strings.ToLower(args[0].Text)), true
	}
	if name == "TOSTR" && (len(args) != 1 || !args[0].Constant() || profile != value.EngineEmueraEM && args[0].Min < 0) {
		return value.Unknown(), false
	}
	if name == "ABS" && len(args) == 1 && args[0].Constant() && args[0].Min != value.MinInt() {
		if args[0].Min < 0 {
			return value.Constant(-args[0].Min), true
		}
		return args[0], true
	}
	if name == "SIGN" && len(args) == 1 && args[0].Constant() {
		v := 0
		if args[0].Min > 0 {
			v = 1
		}
		if args[0].Min < 0 {
			v = -1
		}
		return value.Constant(v), true
	}
	if name == "TOSTR" && len(args) == 1 && args[0].Constant() {
		return value.String(strconv.Itoa(args[0].Min)), true
	}
	return value.Unknown(), false
}
