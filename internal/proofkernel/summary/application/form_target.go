package application

import (
	"crypto/sha256"
	encodingbinary "encoding/binary"
	"encoding/hex"
	"strconv"
	"strings"

	"github.com/prepaser/eracheck/internal/proofkernel/cfg"
	"github.com/prepaser/eracheck/internal/proofkernel/contracts"
	"github.com/prepaser/eracheck/internal/proofkernel/form"
	"github.com/prepaser/eracheck/internal/proofkernel/internal/evidence"
	"github.com/prepaser/eracheck/internal/proofkernel/policy"
	"github.com/prepaser/eracheck/internal/proofkernel/storage"
	"github.com/prepaser/eracheck/internal/proofkernel/summary/engine"
	pksyntax "github.com/prepaser/eracheck/internal/proofkernel/syntax"
	pkvalue "github.com/prepaser/eracheck/internal/proofkernel/value"
)

type FormFact struct {
	Name    string
	Value   pkvalue.Value
	Auth    string
	Present bool
}

type FormTargetProof struct {
	Facts            []FormFact
	policy           policy.NamePolicy
	profile          pkvalue.EngineProfile
	namespace        policy.NameNamespace
	authorized       bool
	sourceHash       [sha256.Size]byte
	node             int
	boundSource      string
	rawSource        string
	rawTarget        string
	functionIdentity string
	summaries        map[string]engine.SummaryCallCapability
	source           string
	target           string
	seal             [sha256.Size]byte
}

type FormTargetVerifier struct {
	expressions *pksyntax.Arena
}

func (v *FormTargetVerifier) Reset() {
	v.expressions = pksyntax.NewArena()
}

func (v *FormTargetVerifier) VerifyCanonical(source, target string, facts []FormFact, policies ...policy.NamePolicy) bool {
	return v.VerifyCanonicalWithProfile(source, target, facts, pkvalue.EngineCommon, policies...)
}

func (v *FormTargetVerifier) VerifyCanonicalIn(namespace policy.NameNamespace, source, target string, facts []FormFact, policies ...policy.NamePolicy) bool {
	return v.VerifyCanonicalInWithProfile(namespace, source, target, facts, pkvalue.EngineCommon, policies...)
}

func (v *FormTargetVerifier) VerifyCanonicalWithProfile(source, target string, facts []FormFact, profile pkvalue.EngineProfile, policies ...policy.NamePolicy) bool {
	return v.VerifyCanonicalInWithProfile(policy.NameFunctions, source, target, facts, profile, policies...)
}

func (v *FormTargetVerifier) VerifyCanonicalInWithProfile(namespace policy.NameNamespace, source, target string, facts []FormFact, profile pkvalue.EngineProfile, policies ...policy.NamePolicy) bool {
	if v == nil || !validFormFacts(facts) {
		return false
	}
	if !validEngineProfile(profile) {
		return false
	}
	policy := formTargetPolicy(policies...)
	v.expressions = pksyntax.NewArena()
	return verifyFormTargetFactsInNamespace(namespace, source, target, facts, v.expressions, policy, profile)
}

func NewFormTargetProof(source, target string, facts []FormFact, policies ...policy.NamePolicy) *FormTargetProof {
	return NewFormTargetProofIn(policy.NameFunctions, source, target, facts, policies...)
}

func NewFormTargetProofIn(namespace policy.NameNamespace, source, target string, facts []FormFact, policies ...policy.NamePolicy) *FormTargetProof {
	return NewFormTargetProofInWithProfile(namespace, source, target, facts, pkvalue.EngineCommon, policies...)
}

func NewFormTargetProofInWithProfile(namespace policy.NameNamespace, source, target string, facts []FormFact, profile pkvalue.EngineProfile, policies ...policy.NamePolicy) *FormTargetProof {
	policy := formTargetPolicy(policies...)
	normalized, _ := policy.NormalizeLiteral(namespace, target)
	proof := &FormTargetProof{
		Facts:  append([]FormFact(nil), facts...),
		policy: policy, profile: profile, namespace: namespace, source: strings.TrimSpace(source), target: normalized, rawSource: source, rawTarget: target,
	}
	sortFormFacts(proof.Facts)
	proof.seal = proof.computedSeal()
	return proof
}

func (p *FormTargetProof) Fingerprint() [sha256.Size]byte {
	if p == nil {
		return [sha256.Size]byte{}
	}
	return p.seal
}

func VerifyFormTargetProof(source, target string, proof *FormTargetProof, policies ...policy.NamePolicy) bool {
	return VerifyFormTargetProofWithProfile(source, target, proof, pkvalue.EngineCommon, policies...)
}

func VerifyFormTargetProofIn(namespace policy.NameNamespace, source, target string, proof *FormTargetProof, policies ...policy.NamePolicy) bool {
	return VerifyFormTargetProofInWithProfile(namespace, source, target, proof, pkvalue.EngineCommon, policies...)
}

// VerifyFormTargetProofWithProfile verifies an authorized FORM proof against
// the runtime profile that will consume it.
func VerifyFormTargetProofWithProfile(source, target string, proof *FormTargetProof, profile pkvalue.EngineProfile, policies ...policy.NamePolicy) bool {
	return VerifyFormTargetProofInWithProfile(policy.NameFunctions, source, target, proof, profile, policies...)
}

// VerifyFormTargetProofInWithProfile is the namespace-aware profile-bound
// verifier used by engine-specific CFG and call-site consumers.
func VerifyFormTargetProofInWithProfile(namespace policy.NameNamespace, source, target string, proof *FormTargetProof, profile pkvalue.EngineProfile, policies ...policy.NamePolicy) bool {
	if proof == nil || proof.namespace != namespace || len(proof.Facts) > 0 && !proof.authorized {
		return false
	}
	if !validEngineProfile(profile) || proof.profile != profile {
		return false
	}
	policy := proof.policy
	if len(policies) > 0 {
		if policy.Revision() != policies[0].Revision() {
			return false
		}
		policy = policies[0]
	}
	normalized, ok := policy.NormalizeLiteral(namespace, target)
	if !ok || proof.source != strings.TrimSpace(source) || proof.target != normalized ||
		proof.seal != proof.computedSeal() || !validFormFacts(proof.Facts) {
		return false
	}
	expressions := pksyntax.NewArena()
	return verifyFormTargetFactsInNamespace(namespace, source, target, proof.Facts, expressions, policy, profile, proof.summaries)
}

func FormTargetNamespace(command string) policy.NameNamespace {
	switch strings.ToUpper(strings.TrimSpace(command)) {
	case "GOTOFORM", "TRYGOTOFORM", "TRYCGOTOFORM":
		return policy.NameLabels
	default:
		return policy.NameFunctions
	}
}

func VerifyFormTargetFacts(source, target string, facts []FormFact, policies ...policy.NamePolicy) ([sha256.Size]byte, bool) {
	fingerprint, valid := FormTargetFactsFingerprint(facts, policies...)
	return fingerprint, valid && verifyFormTargetFacts(source, target, facts, formTargetPolicy(policies...))
}

func FormTargetFactsFingerprint(facts []FormFact, policies ...policy.NamePolicy) ([sha256.Size]byte, bool) {
	sortFormFacts(facts)
	fingerprint := formTargetProofSeal("", "", facts, formTargetPolicy(policies...))
	return fingerprint, validFormFacts(facts)
}

func VerifyCanonicalFormTargetFacts(source, target string, facts []FormFact, policies ...policy.NamePolicy) bool {
	var verifier FormTargetVerifier
	return verifier.VerifyCanonical(source, target, facts, policies...)
}

func VerifyCanonicalFormTargetFactsWithProfile(source, target string, facts []FormFact, profile pkvalue.EngineProfile, policies ...policy.NamePolicy) bool {
	var verifier FormTargetVerifier
	return verifier.VerifyCanonicalWithProfile(source, target, facts, profile, policies...)
}

func verifyFormTargetFacts(source, target string, values []FormFact, policies ...policy.NamePolicy) bool {
	var verifier FormTargetVerifier
	return verifier.VerifyCanonical(source, target, values, policies...)
}

func verifyFormTargetFactsInNamespace(namespace policy.NameNamespace, source, target string, values []FormFact, expressions *pksyntax.Arena, names policy.NamePolicy, profile pkvalue.EngineProfile, summaries ...map[string]engine.SummaryCallCapability) bool {
	var summaryMap map[string]engine.SummaryCallCapability
	if len(summaries) != 0 {
		summaryMap = summaries[0]
	}
	facts := formFactReader{facts: values, policy: names, profile: profile, summaries: summaryMap}
	name := pksyntax.FormName(source, policyDefaultSyntax())
	if namespace == policy.NameLabels || strings.Contains(name, `\@`) {
		resolver := form.Resolver{Names: names, Tokens: policyDefaultSyntax(), IntegerCall: facts.integerCall, Variable: facts.labelVariable, Element: facts.labelElement}
		binding := resolver.Resolve(source)
		actual, ok := names.NormalizeLiteral(namespace, binding.Target)
		expected, known := names.NormalizeLiteral(namespace, target)
		return binding.Exact() && ok && known && actual == expected
	}
	var out strings.Builder
	for i := 0; i < len(name); {
		open, close := byte(0), byte(0)
		switch name[i] {
		case '{':
			open, close = '{', '}'
		case '%':
			open, close = '%', '%'
		default:
			out.WriteByte(name[i])
			i++
			continue
		}
		end := pksyntax.FormDelimiter(name, i+1, open, close)
		if end < 0 {
			return false
		}
		if !appendVerifiedFormPart(&out, name[i+1:end], facts, expressions) {
			return false
		}
		i = end + 1
	}
	resolvedSource := ""
	if strings.ContainsAny(name, "%{}") {
		resolvedSource = out.String()
		if resolvedSource == "" || pksyntax.TrimSpace(resolvedSource, policyDefaultSyntax()) != resolvedSource {
			return false
		}
	} else {
		resolved := strings.TrimSpace(out.String())
		if strings.HasPrefix(resolved, `@"`) && strings.HasSuffix(resolved, `"`) {
			resolved = resolved[2 : len(resolved)-1]
		} else {
			resolved = strings.Trim(resolved, `"`)
		}
		resolvedSource = cfg.NameWithPolicy(resolved, names, namespace)
	}
	resolvedName, resolvedOK := names.Normalize(namespace, resolvedSource)
	targetName, targetOK := names.Normalize(namespace, target)
	return resolvedOK && targetOK && resolvedName != "" && resolvedName == targetName
}

func appendVerifiedFormPart(
	out *strings.Builder,
	source string,
	facts formFactReader,
	expressions *pksyntax.Arena,
) bool {
	names := policy.DefaultNamePolicy()
	if facts.policy.Configured {
		names = facts.policy
	}
	expression, ok := pksyntax.Parse(expressions, source, names, policyDefaultSyntax())
	if !ok {
		return false
	}
	value, ok := evalFormTargetExpression(expression, facts)
	if !ok || value.Kind != pkvalue.StringValue && !value.Constant() {
		return false
	}
	if value.Kind == pkvalue.StringValue {
		out.WriteString(value.Text)
	} else {
		out.WriteString(strconv.Itoa(value.Min))
	}
	return true
}

type formFactReader struct {
	facts     []FormFact
	policy    policy.NamePolicy
	profile   pkvalue.EngineProfile
	summaries map[string]engine.SummaryCallCapability
}

func (r formFactReader) labelVariable(name string) (pkvalue.Value, bool) {
	name, _ = r.scopedName(name)
	if spec, known := contracts.SystemVariable(name); known && spec.Storage == contracts.VariableCharacter && spec.Rank == 0 {
		target, ok := r.lookup("TARGET")
		if !ok || !target.Constant() || target.Min < 0 {
			return pkvalue.Unknown(), true
		}
		return r.labelElement(name, []int{target.Min})
	}
	v, _ := r.lookup(name)
	return v, true
}

func (r formFactReader) labelElement(name string, indexes []int) (pkvalue.Value, bool) {
	name, _ = r.scopedName(name)
	v, _ := r.lookup(storage.ArrayFact(name, indexes))
	return v, true
}

func (r formFactReader) scopedName(name string) (string, bool) {
	owner, _ := r.lookup("$CONTEXT:FUNCTION")
	return storage.ScopedName(r.policy, name, owner.Text)
}

func (r formFactReader) integerCall(name string, args []int) (int, bool) {
	fact, ok := r.find("$DISABLED:" + name)
	if !ok || fact.Present || !contracts.ConstantIntegerBuiltin(name, r.profile, len(args)) {
		return 0, false
	}
	return pkvalue.IntegerBuiltin(name, args)
}

func (r formFactReader) lookup(name string) (pkvalue.Value, bool) {
	fact, ok := r.find(name)
	return fact.Value, ok && fact.Present
}

func (r formFactReader) find(name string) (FormFact, bool) {
	low, high := 0, len(r.facts)
	for low < high {
		middle := int(uint(low+high) >> 1)
		if r.facts[middle].Name < name {
			low = middle + 1
		} else {
			high = middle
		}
	}
	i := low
	if i >= len(r.facts) || r.facts[i].Name != name {
		return FormFact{}, false
	}
	return r.facts[i], true
}

func evalFormTargetExpression(expression pksyntax.Ref, facts formFactReader) (pkvalue.Value, bool) {
	if !expression.Valid() {
		return engine.Unknown(), false
	}
	node := expression.Node()
	switch node.Kind {
	case pksyntax.Integer:
		return engine.Constant(node.Value), true
	case pksyntax.String:
		return engine.String(expression.Symbol()), true
	case pksyntax.Identifier:
		return evalFormTargetIdentifier(expression.Symbol(), facts)
	case pksyntax.Array:
		return evalFormTargetArray(expression, facts)
	case pksyntax.Unary:
		return evalFormTargetUnary(expression, facts)
	case pksyntax.Binary:
		return evalFormTargetBinary(expression, facts)
	case pksyntax.Conditional:
		return evalFormTargetConditional(expression, facts)
	case pksyntax.Call:
		return evalFormTargetCall(expression, facts)
	}
	return engine.Unknown(), false
}

func evalFormTargetIdentifier(name string, facts formFactReader) (pkvalue.Value, bool) {
	var ok bool
	name, ok = facts.scopedName(name)
	if !ok {
		return engine.Unknown(), false
	}
	if value, ok := facts.lookup(name); ok && value.Tracked() {
		return value, true
	}
	if spec, known := contracts.SystemVariable(name); known && spec.Storage == contracts.VariableCharacter && spec.Rank == 0 {
		value, _ := facts.labelVariable(name)
		return value, value.Tracked()
	}
	if name != "__FUNCTION__" {
		return engine.Unknown(), false
	}
	value, ok := facts.lookup("$CONTEXT:FUNCTION_VARIABLE")
	return value, ok && value.Tracked()
}

func evalFormTargetArray(expression pksyntax.Ref, facts formFactReader) (pkvalue.Value, bool) {
	node := expression.Node()
	base, ok := facts.scopedName(expression.Symbol())
	if !ok || base == "" {
		return engine.Unknown(), false
	}
	indexes := make([]int, node.Count)
	for i := range int(node.Count) {
		index, ok := evalFormTargetExpression(expression.Arg(i), facts)
		if !ok || !index.Constant() {
			return engine.Unknown(), false
		}
		indexes[i] = index.Min
	}
	value, ok := facts.lookup(storage.ArrayFact(base, indexes))
	return value, ok && value.Tracked()
}

func evalFormTargetUnary(expression pksyntax.Ref, facts formFactReader) (pkvalue.Value, bool) {
	value, ok := evalFormTargetExpression(expression.Child(expression.Node().Left), facts)
	if !ok {
		return engine.Unknown(), false
	}
	value = valuepkgUnary(expression.Symbol(), value)
	return value, value.Tracked()
}

func evalFormTargetBinary(expression pksyntax.Ref, facts formFactReader) (pkvalue.Value, bool) {
	node := expression.Node()
	left, ok := evalFormTargetExpression(expression.Child(node.Left), facts)
	if !ok {
		return engine.Unknown(), false
	}
	if value, exact := pksyntax.ShortCircuit(expression.Symbol(), left); exact {
		return value, true
	}
	right, ok := evalFormTargetExpression(expression.Child(node.Right), facts)
	if !ok {
		return engine.Unknown(), false
	}
	value := pkvalue.Binary(expression.Symbol(), left, right)
	return value, value.Tracked()
}

func evalFormTargetConditional(expression pksyntax.Ref, facts formFactReader) (pkvalue.Value, bool) {
	node := expression.Node()
	condition, ok := evalFormTargetExpression(expression.Child(node.Left), facts)
	if !ok || !condition.Known() {
		return engine.Unknown(), false
	}
	if condition.Constant() {
		if condition.Min != 0 {
			return evalFormTargetExpression(expression.Child(node.Right), facts)
		}
		return evalFormTargetExpression(expression.Child(node.Third), facts)
	}
	left, right := expression.Child(node.Right), expression.Child(node.Third)
	if left.Kind() != right.Kind() || left.Kind() != pksyntax.Integer && left.Kind() != pksyntax.String {
		return engine.Unknown(), false
	}
	canFalse, canTrue := formTruth(condition)
	if canTrue && !canFalse {
		return evalFormTargetExpression(left, facts)
	}
	if canFalse && !canTrue {
		return evalFormTargetExpression(right, facts)
	}
	first, _ := evalFormTargetExpression(left, facts)
	second, _ := evalFormTargetExpression(right, facts)
	if first != second {
		return engine.Unknown(), false
	}
	return first, true
}

func evalFormTargetCall(expression pksyntax.Ref, facts formFactReader) (pkvalue.Value, bool) {
	name, ok := facts.policy.Normalize(policy.NameFunctions, expression.Symbol())
	if !ok || name == "" {
		return engine.Unknown(), false
	}
	if disabled, ok := facts.lookup("$DISABLED:" + name); ok && disabled.Constant() {
		return engine.Unknown(), false
	}
	if name == "GETDOINGFUNCTION" && expression.Node().Count == 0 {
		if value, ok := facts.lookup("$CONTEXT:FUNCTION"); ok && value.Tracked() {
			return value, true
		}
	}
	var local [8]pkvalue.Value
	args := local[:min(int(expression.Node().Count), len(local))]
	if int(expression.Node().Count) > len(local) {
		args = make([]pkvalue.Value, int(expression.Node().Count))
	}
	for i := range args {
		var argOK bool
		args[i], argOK = evalFormTargetExpression(expression.Arg(i), facts)
		if !argOK {
			return engine.Unknown(), false
		}
	}
	if value, ok := facts.lookup("$FUNC:" + name); ok && value.Tracked() {
		if facts.summaries != nil {
			bundle, present := facts.summaries[name]
			if !present || !bundle.ValidForProfile(facts.profile) || bundle.Capability == nil ||
				bundle.ParameterCount() != len(args) || !bundle.Completes(name, args) {
				return engine.Unknown(), false
			}
		}
		return value, true
	}
	if value, ok := engine.BuiltinResultForProfile(facts.profile, name, args); ok {
		return value, true
	}
	return engine.SummaryBuiltinResultWithPolicy(name, len(args), facts.policy)
}

func validFormFacts(facts []FormFact) bool {
	for i, fact := range facts {
		if fact.Name == "" || i > 0 && facts[i-1].Name >= fact.Name ||
			fact.Present && (!fact.Value.Tracked() || fact.Auth == "") ||
			!fact.Present && fact.Value.Tracked() {
			return false
		}
	}
	return true
}

func sortFormFacts(facts []FormFact) {
	for i := 1; i < len(facts); i++ {
		for current := i; current > 0 && facts[current].Name < facts[current-1].Name; current-- {
			facts[current], facts[current-1] = facts[current-1], facts[current]
		}
	}
}

func formTargetProofSeal(source, target string, facts []FormFact, policies ...policy.NamePolicy) [sha256.Size]byte {
	policy := formTargetPolicy(policies...)
	hash := sha256.New()
	hash.Write([]byte(policy.Revision()))
	var data [25]byte
	for _, identity := range []string{source, target} {
		encodingbinary.LittleEndian.PutUint64(data[:8], uint64(len(identity)))
		hash.Write(data[:8])
		hash.Write([]byte(identity))
	}
	for _, fact := range facts {
		encodingbinary.LittleEndian.PutUint64(data[:8], uint64(len(fact.Name)))
		hash.Write(data[:8])
		hash.Write([]byte(fact.Name))
		data[0] = byte(fact.Value.Kind)
		encodingbinary.LittleEndian.PutUint64(data[1:9], uint64(fact.Value.Min))
		encodingbinary.LittleEndian.PutUint64(data[9:17], uint64(fact.Value.Max))
		encodingbinary.LittleEndian.PutUint64(data[17:25], uint64(len(fact.Value.Text)))
		hash.Write(data[:])
		hash.Write([]byte(fact.Value.Text))
		encodingbinary.LittleEndian.PutUint64(data[:8], uint64(len(fact.Auth)))
		hash.Write(data[:8])
		hash.Write([]byte(fact.Auth))
		if fact.Present {
			hash.Write([]byte{1})
		} else {
			hash.Write([]byte{0})
		}
	}
	var out [sha256.Size]byte
	copy(out[:], hash.Sum(nil))
	return out
}

func formTargetNamespaceSeal(namespace policy.NameNamespace, source, target string, facts []FormFact, policy policy.NamePolicy) [sha256.Size]byte {
	seal := formTargetProofSeal(source, target, facts, policy)
	return sha256.Sum256(append(seal[:], byte(namespace)))
}

func (p *FormTargetProof) computedSeal() [sha256.Size]byte {
	base := formTargetNamespaceSeal(p.namespace, p.source, p.target, p.Facts, p.policy)
	if !p.authorized {
		return base
	}
	h := sha256.New()
	h.Write(base[:])
	h.Write([]byte{byte(p.profile)})
	h.Write(p.sourceHash[:])
	h.Write([]byte(p.functionIdentity))
	var node [8]byte
	encodingbinary.LittleEndian.PutUint64(node[:], uint64(p.node))
	h.Write(node[:])
	h.Write([]byte(p.boundSource))
	var seal [sha256.Size]byte
	copy(seal[:], h.Sum(nil))
	return seal
}

func formTargetPolicy(policies ...policy.NamePolicy) policy.NamePolicy {
	if len(policies) > 0 {
		return policies[0]
	}
	return policy.NamePolicy{}
}

func validEngineProfile(profile pkvalue.EngineProfile) bool {
	return profile == pkvalue.EngineCommon || profile == pkvalue.EngineEmueraEM || profile == pkvalue.EngineEmuera1824
}

func policyDefaultSyntax() policy.SyntaxPolicy { return policy.DefaultSyntaxPolicy() }

func valuepkgUnary(op string, v pkvalue.Value) pkvalue.Value { return pkvalue.Unary(op, v) }

func formTruth(v pkvalue.Value) (bool, bool) {
	if !v.Known() {
		return true, true
	}
	return v.Min <= 0 && v.Max >= 0, v.Min < 0 || v.Max > 0
}

func (p *FormTargetProof) Projection() evidence.FormTargetProof {
	if p == nil || !p.authorized {
		return evidence.FormTargetProof{}
	}
	return p.ProjectionFor(p.sourceHash, p.node, p.functionIdentity)
}

func (p *FormTargetProof) ProjectionFor(sourceHash [sha256.Size]byte, node int, functionID string) evidence.FormTargetProof {
	if p == nil || node < 0 || p.authorized && (p.sourceHash != sourceHash || p.node != node || p.functionIdentity != functionID) || !VerifyFormTargetProofInWithProfile(p.namespace, p.rawSource, p.rawTarget, p, p.profile, p.policy) {
		return evidence.FormTargetProof{}
	}
	proof, ok := evidence.IssueFormTargetProof(evidence.FormTargetProofInput{Source: p.rawSource, Target: p.rawTarget, Namespace: uint8(p.namespace), Profile: uint8(p.profile), SourceSHA256: hex.EncodeToString(sourceHash[:]), Node: node, FunctionID: functionID, Fingerprint: hex.EncodeToString(p.seal[:])})
	if !ok {
		return evidence.FormTargetProof{}
	}
	return proof
}

func (p *FormTargetProof) FunctionIdentity() string {
	if p == nil {
		return ""
	}
	return p.functionIdentity
}

func (p *FormTargetProof) Binding() *evidence.FormTargetBinding {
	if p == nil {
		return nil
	}
	matches := func(identity [32]byte, source string, node int) bool {
		return len(p.Facts) == 0 || p.authorized && p.node == node && p.boundSource == source && p.sourceHash == identity
	}
	return evidence.BindFormTarget(
		func(namespace, profile uint8, source, target, revision string) bool {
			return p.policy.Revision() == revision && VerifyFormTargetProofInWithProfile(policy.NameNamespace(namespace), source, target, p, pkvalue.EngineProfile(profile), p.policy)
		},
		func() bool { return len(p.Facts) != 0 },
		matches,
		p.Fingerprint,
		func(identity [32]byte, node int, functionID, boundSource string) evidence.FormTargetProof {
			if !matches(identity, boundSource, node) {
				return evidence.FormTargetProof{}
			}
			return p.ProjectionFor(identity, node, functionID)
		},
	)
}
