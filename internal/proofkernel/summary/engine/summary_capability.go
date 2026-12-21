package engine

import (
	policy2 "github.com/prepaser/eracheck/internal/proofkernel/policy"
	graph "github.com/prepaser/eracheck/internal/proofkernel/summary/graph"

	"crypto/sha256"
	"encoding/hex"

	value2 "github.com/prepaser/eracheck/internal/proofkernel/value"

	"sort"

	"github.com/prepaser/eracheck/internal/proofkernel/internal/evidence"
	mutation "github.com/prepaser/eracheck/internal/proofkernel/mutation"
	"github.com/prepaser/eracheck/internal/proofkernel/summary/completion"
	"github.com/prepaser/eracheck/internal/proofkernel/summary/gate"

	proofsource "github.com/prepaser/eracheck/internal/proofkernel/source"
)

// SummaryCapability is an opaque, source-bound summary accepted across SCCs.
type SummaryCapability struct {
	guardedCalls      bool
	fields            SummaryField
	name              string
	policy            policy2.NamePolicy
	policyRevision    string
	syntax            policy2.SyntaxPolicy
	syntaxRevision    string
	identity          string
	sourceHash        [sha256.Size]byte
	definitionHash    [sha256.Size]byte
	contextRevision   string
	cfgIdentity       string
	dependencies      map[string]*SummaryCapability
	batchDependencies *summaryBatchDependencySnapshot
	batchRoot         string
	contextHash       [sha256.Size]byte
	contextCatalog    bool
	seal              [sha256.Size]byte
	expression        string
	state             summaryState
	stateSeal         [sha256.Size]byte
	branchReturn      gate.BranchReturnGate
	completionPlan    *completion.Plan
	completionSeal    [sha256.Size]byte
	proof             evidence.SummaryCallProof
}

func (c *SummaryCapability) Profile() value2.EngineProfile {
	if c == nil {
		return value2.EngineCommon
	}
	return c.state.profile
}

func (c *SummaryCapability) ValidForProfile(profile value2.EngineProfile) bool {
	return c != nil && c.Valid() && c.Profile() == profile
}

func (c *SummaryCapability) CertifiesNonReturning(name string) bool {
	return c.MatchesName(name) && c.fields&SummaryMayReturn != 0 && !c.state.mayReturn
}

func (c *SummaryCapability) Debug() bool {
	return c != nil && c.state.debug
}

// Name returns the normalized function name bound into this capability.
func (c *SummaryCapability) Name() string {
	if c == nil {
		return ""
	}
	return c.name
}

// ContextRevision identifies the dependency context authenticated when the
// capability was issued. Source-only importers may leave their candidate
// context unbound, but live callers with a context must match it.
func (c *SummaryCapability) ContextRevision() string {
	if c == nil {
		return ""
	}
	return c.contextRevision
}

func (c *SummaryCapability) NamePolicyRevision() string {
	if c == nil {
		return ""
	}
	return c.policyRevision
}

// SyntaxPolicy returns the source tokenization context authenticated by the
// capability. Callers must still validate the capability before using it.
func (c *SummaryCapability) SyntaxPolicy() policy2.SyntaxPolicy {
	if c == nil {
		return policy2.SyntaxPolicy{}
	}
	return c.syntax
}

func (c *SummaryCapability) Valid() bool {
	if c == nil || c.name == "" || c.identity == "" || c.sourceHash == [sha256.Size]byte{} || c.contextHash == [sha256.Size]byte{} || c.contextRevision == "" {
		return false
	}
	completionValid := c.completionPlan == nil && c.completionSeal == [sha256.Size]byte{}
	if c.completionPlan != nil {
		completionValid = c.completionPlan.Matches(c.name, c.sourceHash) &&
			c.completionPlan.Digest() == c.completionSeal
	}
	batchRootPresent := false
	if c.batchDependencies != nil {
		_, batchRootPresent = c.batchDependencies.functions[c.batchRoot]
	}
	batchValid := c.batchDependencies == nil || c.batchDependencies.valid() && c.batchRoot != "" && batchRootPresent
	return completionValid && batchValid &&
		c.policyRevision == c.policy.Revision() && c.syntaxRevision == c.syntax.Revision() &&
		c.stateSeal == summaryCapabilityStateSeal(c.state) &&
		c.definitionHash != [sha256.Size]byte{} &&
		c.seal == summaryCapabilitySeal(c.name, c.policyRevision, c.syntaxRevision, c.identity, c.sourceHash, c.definitionHash, c.contextRevision, c.cfgIdentity, c.dependencies, c.batchDependencies, c.batchRoot, c.contextHash, c.contextCatalog, c.fields, c.expression, c.stateSeal, c.branchReturn, c.completionSeal)
}

func issueSummaryCapability(
	function SummaryFunction,
	state summaryState,
	verification SummaryVerification,
	revision proofsource.Revision,
	program summaryProgram,
	compiled *graph.CompiledCFG,
	expressions *summaryExpressionCache,
) *SummaryCapability {
	if !function.RequestCapability || !verifySummarySignature(function) {
		return nil
	}
	if !verification.CallClaims {
		verification = SummaryVerification{}
	}
	capability := SummaryCapability{
		guardedCalls: len(program.guardedTargets) != 0,
		fields:       verification.Fields,
		name:         summaryFunctionDefinitionKey(function), policy: function.NamePolicy, policyRevision: function.NamePolicy.Revision(), identity: revision.Identity,
		syntax: function.SyntaxPolicy, syntaxRevision: function.SyntaxPolicy.Revision(), contextRevision: function.ContextRevision, cfgIdentity: function.CFG.FunctionIdentity,
		dependencies: cloneSummaryCapabilities(verification.dependencies), batchDependencies: verification.batchDependencies, batchRoot: verification.batchRoot,
		sourceHash: summarySourceRevisionHash(revision), definitionHash: summaryDefinitionSourceDigest(function),
		contextHash: summaryFunctionContextHash(function), contextCatalog: summaryFunctionCatalog(function) != nil, state: certifiedExternalState(state, verification),
	}
	if verification.Fields&SummaryReturnExpression != 0 {
		capability.expression = function.ClaimExpression
	}
	if verification.ParameterizedReturn.Name() == summaryFunctionDefinitionKey(function) {
		value, ok := verification.ParameterizedReturn.EvaluateLiteralZero()
		capability.state.literalZeroReturn = ok && value == 0
	}
	if verification.BranchReturn.Name() == summaryFunctionDefinitionKey(function) {
		capability.branchReturn = verification.BranchReturn
	}
	if verification.CallClaims && !verification.NormalCompletion && state.mayReturn &&
		verification.Fields&SummaryCallSafetyFields == SummaryCallSafetyFields {
		capability.completionPlan = makeNormalCompletionBoundPlanWithKernel(function, revision, program, compiled, expressions)
		if capability.completionPlan != nil {
			capability.completionSeal = capability.completionPlan.Digest()
		}
	}
	capability.stateSeal = summaryCapabilityStateSeal(capability.state)
	capability.seal = summaryCapabilitySeal(capability.name, capability.policyRevision, capability.syntaxRevision, capability.identity, capability.sourceHash, capability.definitionHash, capability.contextRevision, capability.cfgIdentity, capability.dependencies, capability.batchDependencies, capability.batchRoot, capability.contextHash, capability.contextCatalog, capability.fields, capability.expression, capability.stateSeal, capability.branchReturn, capability.completionSeal)
	proof, ok := evidence.IssueSummaryCallProof(summaryCapabilityProofInput(&capability))
	if ok {
		capability.proof = proof
	}
	return &capability
}

// CallProof returns the source-bound projection consumed by proofkernel
// layers that must not depend on summary implementation types.
func (c *SummaryCapability) CallProof() evidence.SummaryCallProof {
	if c == nil {
		return evidence.SummaryCallProof{}
	}
	return c.proof
}

// CallProof returns the capability's authenticated projection.
func (c SummaryCallCapability) CallProof() evidence.SummaryCallProof {
	if c.Capability == nil {
		return evidence.SummaryCallProof{}
	}
	return c.Capability.CallProof()
}

func (c SummaryCallCapability) Name() string {
	if c.Capability == nil {
		return ""
	}
	return c.Capability.Name()
}

func (c SummaryCallCapability) ReturnProgram() evidence.ReturnExpressionProgram {
	return c.CallProof().ReturnProgram()
}

func (c SummaryCallCapability) Parameters() []evidence.SummaryParameter {
	return c.CallProof().Parameters()
}

func summaryCapabilityProofInput(c *SummaryCapability) evidence.SummaryCallProofInput {
	if c == nil {
		return evidence.SummaryCallProofInput{}
	}
	dependencies := make([]evidence.SummaryDependency, 0, len(c.dependencies))
	for name, dependency := range c.dependencies {
		if dependency == nil {
			continue
		}
		dependencies = append(dependencies, evidence.SummaryDependency{
			Name: name, Identity: dependency.identity, SourceSHA256: hex.EncodeToString(dependency.sourceHash[:]),
			PolicyRevision: dependency.policyRevision, ProofSeal: hex.EncodeToString(dependency.seal[:]),
		})
	}
	var batch evidence.SummaryBatchProjection
	if c.batchDependencies != nil {
		batch = c.batchDependencies.projection
	}
	parameters := make([]evidence.SummaryParameter, len(c.state.parameters))
	readOnlyRefs := make([]bool, len(c.state.parameters))
	for index, name := range c.state.parameters {
		parameterDefault := ""
		if index < len(c.state.parameterDefaults) {
			parameterDefault = c.state.parameterDefaults[index]
		}
		parameter := evidence.SummaryParameter{Name: name, Ref: index < len(c.state.refParameters) && c.state.refParameters[index],
			Optional: index < len(c.state.parameterOptional) && c.state.parameterOptional[index],
			Default:  parameterDefault}
		if index < len(c.state.parameterTargets) {
			parameter.Target = c.state.parameterTargets[index]
		} else {
			parameter.Target = name
		}
		if index < len(c.state.parameterKinds) {
			parameter.Kind = uint8(c.state.parameterKinds[index])
		}
		if index < len(c.state.refDimensions) {
			parameter.Dimensions = append([]int(nil), c.state.refDimensions[index]...)
		}
		readOnlyRefs[index] = summaryReadOnlyRef(c.state, index)
		parameters[index] = parameter
	}
	return evidence.SummaryCallProofInput{
		Name: c.name, PolicyRevision: c.policyRevision, SyntaxRevision: c.syntaxRevision, Profile: uint8(c.state.profile), Debug: c.state.debug,
		Identity: c.identity, SourceSHA256: hex.EncodeToString(c.sourceHash[:]), DefinitionSHA256: hex.EncodeToString(c.definitionHash[:]),
		ContextRevision: c.contextRevision, CFGIdentity: c.cfgIdentity, ContextSHA256: hex.EncodeToString(c.contextHash[:]),
		Fields: uint16(c.fields), Expression: c.expression, ReturnExpressionProgram: []byte(c.expression), Parameters: parameters, Dependencies: dependencies, Batch: batch, BatchRoot: c.batchRoot,
		StateSeal: hex.EncodeToString(c.stateSeal[:]), BranchFingerprint: c.branchReturn.Fingerprint(),
		CompletionSeal: hex.EncodeToString(c.completionSeal[:]), NormalCompletion: c.state.normalCompletion, PostFingerprint: hex.EncodeToString(c.stateSeal[:]),
		State: evidence.SummaryStateProjection{
			Effects: c.state.effects, Unknown: c.state.unknown, Writes: c.state.writes, MayReturn: c.state.mayReturn,
			ReturnKnown: c.state.returnKnown, ReturnValue: evidence.ValueProjection{Kind: uint8(c.state.returnValue.Kind), Min: c.state.returnValue.Min, Max: c.state.returnValue.Max, Text: c.state.returnValue.Text},
			Pure: c.state.pure, NormalCompletion: c.state.normalCompletion, ReadGlobal: len(c.state.globalDependencies) != 0,
			ReadGlobalElement: len(c.state.globalElementDependencies) != 0,
			LiteralZeroReturn: c.state.literalZeroReturn, DirectRefReturn: c.state.directRefReturn,
			GlobalDependencies:        append([]string(nil), c.state.globalDependencies...),
			GlobalElementDependencies: append([]string(nil), c.state.globalElementDependencies...),
			Mutations:                 summaryMutationProjections(c.state.mutations),
			ReadOnlyRef:               readOnlyRefs,
		},
		Branch: branchReturnProjection(c.branchReturn),
	}
}

func summaryMutationProjections(values []mutation.MutationTarget) []evidence.SummaryMutationProjection {
	result := make([]evidence.SummaryMutationProjection, len(values))
	for index, value := range values {
		result[index] = evidence.SummaryMutationProjection{Kind: uint8(value.Kind), Name: value.Name, Parameter: value.Parameter, Suffix: value.Suffix}
	}
	return result
}

func branchReturnProjection(g gate.BranchReturnGate) evidence.BranchReturnProjection {
	return g.Projection()
}

func summaryCapabilitySeal(name, policyRevision, syntaxRevision, identity string, sourceHash, definitionHash [sha256.Size]byte, contextRevision, cfgIdentity string, dependencies map[string]*SummaryCapability, batch *summaryBatchDependencySnapshot, batchRoot string, contextHash [sha256.Size]byte, contextCatalog bool, fields SummaryField, expression string, stateSeal [sha256.Size]byte, branch gate.BranchReturnGate, completionSeal [sha256.Size]byte) [sha256.Size]byte {
	h := evidence.NewDigest()
	h.WriteString(name)
	h.WriteString(policyRevision)
	h.WriteString(syntaxRevision)
	h.WriteString(identity)
	_, _ = h.Write(sourceHash[:])
	_, _ = h.Write(definitionHash[:])
	h.WriteString(contextRevision)
	h.WriteString(cfgIdentity)
	writeSummaryHashCapabilityDependencies(h, dependencies)
	h.WriteString(batchRoot)
	if batch == nil {
		h.WriteString("no-batch")
	} else {
		_, _ = h.Write(batch.fingerprint[:])
	}
	_, _ = h.Write(contextHash[:])
	h.WriteUint64(uint64(boolByte(contextCatalog)))
	h.WriteUint64(uint64(fields))
	h.WriteString(expression)
	_, _ = h.Write(stateSeal[:])
	h.WriteString(branch.Fingerprint())
	_, _ = h.Write(completionSeal[:])
	var out [sha256.Size]byte
	copy(out[:], h.Sum(nil))
	return out
}

func cloneSummaryCapabilities(capabilities map[string]*SummaryCapability) map[string]*SummaryCapability {
	if len(capabilities) == 0 {
		return nil
	}
	out := make(map[string]*SummaryCapability, len(capabilities))
	for name, capability := range capabilities {
		out[name] = capability
	}
	return out
}

func writeSummaryHashCapabilityDependencies(h *evidence.Digest, dependencies map[string]*SummaryCapability) {
	names := make([]string, 0, len(dependencies))
	for name := range dependencies {
		names = append(names, name)
	}
	sort.Strings(names)
	h.WriteUint64(uint64(len(names)))
	for _, name := range names {
		h.WriteString(name)
		capability := dependencies[name]
		if capability == nil {
			h.WriteString("nil")
			continue
		}
		h.WriteString(capability.NamePolicyRevision())
		h.WriteUint64(uint64(capability.Profile()))
		h.WriteUint64(uint64(boolByte(capability.Debug())))
		_, _ = h.Write(capability.sourceHash[:])
		_, _ = h.Write(capability.seal[:])
	}
}

func summaryDefinitionSourceDigest(function SummaryFunction) [sha256.Size]byte {
	h := evidence.NewDigest()
	h.WriteString(function.DefinitionIdentity)
	h.WriteUint64(uint64(boolByte(function.Debug)))
	h.WriteString(function.Header)
	h.WriteUint64(uint64(int64(function.DefinitionEndLine)))
	h.WriteUint64(uint64(function.SourceLineCount))
	for _, line := range function.SourceLines {
		h.WriteUint64(uint64(int64(line.Index)))
		h.WriteString(line.Identity)
		h.WriteUint64(uint64(int64(line.EndLine)))
		h.WriteString(line.Source)
		h.WriteString(line.SHA256)
		h.WriteUint64(uint64(boolByte(line.Active)))
		h.WriteUint64(uint64(boolByte(line.Ambiguous)))
	}
	var out [sha256.Size]byte
	copy(out[:], h.Sum(nil))
	return out
}

func (c *SummaryCapability) ValidForSource(function SummaryFunction) bool {
	if c == nil || !c.Valid() || c.definitionHash != summaryDefinitionSourceDigest(function) ||
		c.contextCatalog != (summaryFunctionCatalog(function) != nil) || c.contextHash != summaryFunctionContextHash(function) || function.Profile != c.Profile() || function.Debug != c.Debug() ||
		function.ContextRevision != "" && function.ContextRevision != c.contextRevision ||
		c.cfgIdentity != "" && function.CFG.FunctionIdentity != "" && function.CFG.FunctionIdentity != c.cfgIdentity ||
		function.NamePolicy.Revision() != c.policyRevision || function.SyntaxPolicy.Revision() != c.syntaxRevision ||
		function.CFG.NamePolicy.Revision() != function.NamePolicy.Revision() || function.CFG.SyntaxPolicy.Revision() != function.SyntaxPolicy.Revision() ||
		function.CFG.Profile != function.Profile || function.CFG.Authority != nil && !function.CFG.Authority.SyntaxMatches(function.SyntaxPolicy) {
		return false
	}
	name, ok := summaryFunctionDefinitionName(function)
	return ok && name == c.name
}

func certifiedExternalState(state summaryState, verification SummaryVerification) summaryState {
	fields := verification.Fields
	out := summaryState{
		summaryParameterMetadata: summaryParameterMetadata{
			parameters: append([]string(nil), state.parameters...), parameterTargets: append([]string(nil), state.parameterTargets...),
			parameterKinds: append([]value2.ValueKind(nil), state.parameterKinds...), refParameters: append([]bool(nil), state.refParameters...),
			refDimensions: cloneSummaryDimensions(state.refDimensions), directRefReturn: state.directRefReturn,
			parameterDefaults: append([]string(nil), state.parameterDefaults...), parameterOptional: append([]bool(nil), state.parameterOptional...),
			globalBindings: append([]string(nil), state.globalBindings...),
		},
		namePolicy: state.namePolicy, profile: state.profile, debug: state.debug,
		returnWidened:     state.returnWidened,
		returnInvariant:   state.returnInvariant && fields&SummaryReturnValue != 0,
		expressionWidened: state.expressionWidened,
		normalCompletion:  fields&SummaryNormalCompletion != 0 && state.normalCompletion,
		mayReturn:         true, unknown: summaryUnknownEffects, writes: summaryUnknownAllWrites,
		mutations: append([]mutation.MutationTarget(nil), unknownMutableMutations...),
	}
	if fields&SummaryEffects != 0 {
		out.effects = state.effects
	}
	if fields&SummaryUnknownEffects != 0 {
		out.unknown = state.unknown
	}
	if fields&SummaryWrites != 0 {
		out.writes = state.writes
	}
	if fields&SummaryMutationFootprint != 0 {
		out.mutations = append([]mutation.MutationTarget(nil), state.mutations...)
	}
	if fields&SummaryMayReturn != 0 {
		out.mayReturn = state.mayReturn
	}
	if fields&SummaryReturnValue != 0 {
		out.returnValue, out.returnKnown = state.returnValue, state.returnKnown
	}
	if fields&SummaryDependencies != 0 {
		out.dependencies = append([]uint64(nil), state.dependencies...)
		out.globalDependencies = append([]string(nil), state.globalDependencies...)
		out.globalElementDependencies = append([]string(nil), state.globalElementDependencies...)
	}
	if fields&SummaryPurity != 0 {
		out.pure = state.pure
	}
	copyCertifiedExternalPosts(&out, state, verification)
	return out
}

// CertifiesNormalCompletion proves that every authenticated path through the
// function reaches normal completion without an unverified call or fault.
func (c *SummaryCapability) CertifiesNormalCompletion(name string) bool {
	return c != nil && c.Valid() && c.name == keyWithPolicy(name, c.policy, policy2.NameFunctions) &&
		c.fields&SummaryNormalCompletion != 0 && c.state.normalCompletion
}

func (c *SummaryCapability) certifiesNormalCompletionFor(name string, actuals []value2.Value) bool {
	if c == nil || !c.Valid() || c.name != keyWithPolicy(name, c.policy, policy2.NameFunctions) {
		return false
	}
	if c.CertifiesNormalCompletion(name) {
		if !validZeroDivisionSummaryArity(len(actuals), c.state) {
			return false
		}
		for index, actual := range actuals {
			if index < len(c.state.parameterKinds) && c.state.parameterKinds[index] != value2.UnknownValue &&
				actual.Kind != c.state.parameterKinds[index] {
				return false
			}
		}
		return true
	}
	return c.completionPlan != nil && c.completionPlan.Certifies(actuals)
}

func copyCertifiedExternalPosts(out *summaryState, state summaryState, verification SummaryVerification) {
	out.refValues, out.refKnown = certifiedCapabilityValues(state.refValues, verification.RefValues)
	out.refElements, out.refElementKnown = certifiedCapabilityNestedValues(state.refElements, verification.RefElements)
	out.globalValues, out.globalKnown = certifiedCapabilityStringValues(state.globalValues, verification.Globals)
	if verification.Fields&SummaryCharacterCountPost != 0 {
		out.characterCount = state.characterCount
		out.characterCountKnown, out.characterCountCertified = state.characterCountKnown, state.characterCountCertified
	}
	if verification.Fields&SummaryResourcePost != 0 {
		out.resources, out.resourcesKnown = certifiedCapabilityStringValues(state.resources, verification.Resources)
		out.resourcesCertified = cloneStringSummaryKnown(out.resourcesKnown)
	}
}

func certifiedCapabilityValues(values map[int]value2.Value, certified map[int]bool) (map[int]value2.Value, map[int]bool) {
	if len(certified) == 0 {
		return nil, nil
	}
	out, known := map[int]value2.Value{}, map[int]bool{}
	for index, ok := range certified {
		if value, found := values[index]; ok && found && value.Tracked() {
			out[index], known[index] = value, true
		}
	}
	return out, known
}

func certifiedCapabilityNestedValues(values map[int]map[string]value2.Value, certified map[int]map[string]bool) (map[int]map[string]value2.Value, map[int]map[string]bool) {
	if len(certified) == 0 {
		return nil, nil
	}
	out, known := map[int]map[string]value2.Value{}, map[int]map[string]bool{}
	for index, suffixes := range certified {
		for suffix, ok := range suffixes {
			value, found := values[index][suffix]
			if !ok || !found || !value.Tracked() {
				continue
			}
			if out[index] == nil {
				out[index], known[index] = map[string]value2.Value{}, map[string]bool{}
			}
			out[index][suffix], known[index][suffix] = value, true
		}
	}
	return out, known
}

func certifiedCapabilityStringValues(values map[string]value2.Value, certified map[string]bool) (map[string]value2.Value, map[string]bool) {
	if len(certified) == 0 {
		return nil, nil
	}
	out, known := map[string]value2.Value{}, map[string]bool{}
	for name, ok := range certified {
		if value, found := values[name]; ok && found && value.Tracked() {
			out[name], known[name] = value, true
		}
	}
	return out, known
}

func summaryFunctionSourceHash(function SummaryFunction) [sha256.Size]byte {
	return graph.FunctionSourceHash(graphFunctionSource(function))
}

func summaryFunctionContextHash(function SummaryFunction) [sha256.Size]byte {
	return graph.FunctionContextHash(graphFunctionContext(function))
}

func summaryFunctionContext(function SummaryFunction) *graph.Context {
	if function.Context != nil {
		return function.Context
	}
	if function.CFG.Authority != nil {
		return function.CFG.Authority.Context()
	}
	return nil
}

func summaryFunctionCatalog(function SummaryFunction) *proofsource.DeclarationCatalog {
	if context := summaryFunctionContext(function); context != nil {
		return context.SourceCatalog()
	}
	for _, declaration := range function.GlobalDeclarations {
		if declaration.SourceAuthority != nil && declaration.SourceAuthority.Catalog() != nil {
			return declaration.SourceAuthority.Catalog()
		}
	}
	return nil
}

func summarySourceCatalogUsable(catalog *proofsource.DeclarationCatalog) bool {
	return catalog == nil || catalog.Usable()
}

func externalCapabilityState(name string, capability *SummaryCapability, expressions *summaryExpressionCache) (summaryState, bool) {
	if !capability.Valid() || capability.name != keyWithPolicy(name, capability.policy, policy2.NameFunctions) ||
		expressions == nil || capability.policyRevision != expressions.policy.Revision() || capability.syntaxRevision != expressions.syntax.Revision() {
		return summaryState{}, false
	}
	state := capability.state
	if capability.expression != "" {
		state = withSummaryExpression(state, capability.expression, expressions)
	}
	return state, true
}

// HasGuardedCalls is a discovery hint only. The call site must verify the guard against current source.
func (c *SummaryCapability) HasGuardedCalls() bool { return c != nil && c.guardedCalls }
