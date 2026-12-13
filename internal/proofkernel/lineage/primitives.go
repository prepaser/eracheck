package lineage

import (
	summary "github.com/prepaser/eracheck/internal/proofkernel/summary"

	graph2 "github.com/prepaser/eracheck/internal/proofkernel/summary/graph"

	mutation "github.com/prepaser/eracheck/internal/proofkernel/mutation"

	"strings"

	"github.com/prepaser/eracheck/internal/proofkernel/cfg"
	"github.com/prepaser/eracheck/internal/proofkernel/contracts"
	resource "github.com/prepaser/eracheck/internal/proofkernel/resource"

	application "github.com/prepaser/eracheck/internal/proofkernel/summary/application"

	proofsource "github.com/prepaser/eracheck/internal/proofkernel/source"

	pkexpr "github.com/prepaser/eracheck/internal/proofkernel/expr"
	"github.com/prepaser/eracheck/internal/proofkernel/policy"
	"github.com/prepaser/eracheck/internal/proofkernel/summary/engine"
	"github.com/prepaser/eracheck/internal/proofkernel/syntax"
	"github.com/prepaser/eracheck/internal/proofkernel/value"
)

type Value = value.Value
type ValueKind = value.ValueKind
type EngineProfile = value.EngineProfile
type NamePolicy = policy.NamePolicy
type NameNamespace = policy.NameNamespace
type NameMatch = policy.NameMatch
type SyntaxPolicy = policy.SyntaxPolicy
type Contract = contracts.Contract
type VerifierContractKind = contracts.VerifierContractKind
type ExprCertificate = pkexpr.ExprCertificate
type ExprNode = pkexpr.ExprNode
type ExprNodeKind = pkexpr.ExprNodeKind
type Provenance = pkexpr.Provenance
type ArgumentEvaluationContext = pkexpr.ArgumentEvaluationContext
type Node = graph2.Node
type CFGCertificate = graph2.CFGCertificate
type CFGAuthority = graph2.CFGAuthority
type CompiledCFG = graph2.CompiledCFG
type CallSiteWitness = application.CallSiteWitness
type CallSiteActual = application.CallSiteActual
type SummaryActualWitness = application.SummaryActualWitness
type EvaluationSourceReader = pkexpr.EvaluationSourceReader
type CharacterCatalog = proofsource.CharacterCatalog
type CharacterCatalogSource = proofsource.CharacterCatalogSource
type CharacterSPMode = proofsource.CharacterSPMode
type GameBaseDefaultCharacterWitness = proofsource.GameBaseDefaultCharacterWitness
type ResourceStateWitness = resource.ResourceStateWitness
type RuntimeFactCallPreserveWitness struct {
	Site        CallSiteWitness
	Fact        string
	Token       SummaryPreservationToken
	Revision    SummarySourceRevision
	Conditional *RuntimeFactLineageWitness
}
type MutationTarget = mutation.MutationTarget
type SummaryCapability = engine.SummaryCapability
type SummaryCallCapability = engine.SummaryCallCapability
type SummaryPostToken = engine.SummaryPostToken
type SummaryPreservationToken = engine.SummaryPreservationToken
type SummarySourceRevision = proofsource.Revision
type SummaryCall = engine.SummaryCall
type SummaryFunction = engine.SummaryFunction
type SummaryVerification = engine.SummaryVerification
type VerifierContractVariant = contracts.VerifierContractVariant

const (
	UnknownValue = value.UnknownValue
	IntegerValue = value.IntegerValue
	StringValue  = value.StringValue

	EngineCommon     = value.EngineCommon
	EngineEmueraEM   = value.EngineEmueraEM
	EngineEmuera1824 = value.EngineEmuera1824

	NameVariables  = policy.NameVariables
	NameFunctions  = policy.NameFunctions
	NameLabels     = policy.NameLabels
	NameMatchFold  = policy.NameMatchFold
	NameMatchExact = policy.NameMatchExact

	VerifierMethodKind  = contracts.VerifierMethodKind
	VerifierCommandKind = contracts.VerifierCommandKind

	MutationGlobalWhole      = mutation.MutationGlobalWhole
	MutationGlobalElement    = mutation.MutationGlobalElement
	MutationRefWhole         = mutation.MutationRefWhole
	MutationRefElement       = mutation.MutationRefElement
	MutationUnknownGlobals   = mutation.MutationUnknownGlobals
	MutationUnknownRefs      = mutation.MutationUnknownRefs
	MutationUnknownElements  = mutation.MutationUnknownElements
	CallSiteActualUnknown    = application.CallSiteActualUnknown
	CallSiteActualName       = application.CallSiteActualName
	CallSiteActualElement    = application.CallSiteActualElement
	CallSiteActualWholeArray = application.CallSiteActualWholeArray
	CallSiteActualInvalid    = application.CallSiteActualInvalid
	SummaryCallSafetyFields  = engine.SummaryCallSafetyFields
	ArgumentSkipped          = pkexpr.ArgumentSkipped
	ExprInvalid              = pkexpr.ExprInvalid
	ExprInteger              = pkexpr.ExprInteger
	ExprString               = pkexpr.ExprString
	ExprFact                 = pkexpr.ExprFact
	ExprArray                = pkexpr.ExprArray
	ExprUnary                = pkexpr.ExprUnary
	ExprBinary               = pkexpr.ExprBinary
	ExprConditional          = pkexpr.ExprConditional
	ExprCall                 = pkexpr.ExprCall
	LiteralProvenance        = pkexpr.LiteralProvenance
	MutableFactProvenance    = pkexpr.MutableFactProvenance
	ImmutableFactProvenance  = pkexpr.ImmutableFactProvenance
	SummaryProvenance        = pkexpr.SummaryProvenance
	BuiltinProvenance        = pkexpr.BuiltinProvenance
	ResultVoid               = contracts.ResultVoid
	CharacterSPUnknown       = proofsource.CharacterSPUnknown
	CharacterSPEnabled       = proofsource.CharacterSPEnabled
	CharacterSPDisabled      = proofsource.CharacterSPDisabled
)

func Unknown() Value                            { return value.Unknown() }
func Constant(v int) Value                      { return value.Constant(v) }
func Interval(min, max int) Value               { return value.Interval(min, max) }
func String(v string) Value                     { return value.String(v) }
func binary(op string, left, right Value) Value { return value.Binary(op, left, right) }
func BuiltinArgumentEvaluation(name string, index, count int, context ArgumentEvaluationContext) pkexpr.ArgumentEvaluation {
	return pkexpr.BuiltinArgumentEvaluation(name, index, count, context)
}

func Verify(certificate ExprCertificate) (Value, bool) { return pkexpr.Verify(certificate) }

func VerifySourceExpression(source string, certificate ExprCertificate) bool {
	return pkexpr.VerifySourceExpression(source, certificate)
}

func VerifySummaryActualWitness(w SummaryActualWitness, function string, parameter int) bool {
	return application.VerifySummaryActualWitness(w, function, parameter)
}

func VerifySummaryClaims(functions []SummaryFunction, external map[string]*SummaryCapability) map[string]SummaryVerification {
	return summary.VerifySummaryClaims(functions, external)
}

func defaultNamePolicy() NamePolicy     { return policy.DefaultNamePolicy() }
func defaultSyntaxPolicy() SyntaxPolicy { return policy.DefaultSyntaxPolicy() }

func key(input string) string { return strings.ToUpper(strings.TrimSpace(input)) }

func trimSyntaxSpace(input string, syntaxPolicy SyntaxPolicy) string {
	return syntax.TrimSpace(input, syntaxPolicy)
}

func sourceCommand(input string) (string, string) {
	return cfg.CommandWithPolicy(input, defaultSyntaxPolicy())
}

func sourceCommandWithPolicy(input string, syntaxPolicy SyntaxPolicy) (string, string) {
	return cfg.CommandWithPolicy(input, syntaxPolicy)
}

func summarySourceAssignmentParts(source string) (string, string, string, bool) {
	return syntax.AssignmentParts(source, defaultSyntaxPolicy())
}

func sourceSyntaxFields(source string) []string {
	return syntax.Fields(source, defaultSyntaxPolicy())
}

func sourceTopLevelEqual(source string) int { return syntax.TopLevelEqual(source) }

func sourceSplitTopLevel(source string) ([]string, bool) {
	return syntax.SplitTopLevel(source)
}

func splitSourceTopLevel(source string, _ byte) []string {
	return syntax.SplitSourceTopLevel(source, ',')
}

func sourceForHeader(source string) ([4]string, bool) {
	return syntax.ForHeader(source, defaultSyntaxPolicy())
}

func sourceNext(source string) bool {
	return syntax.IsNext(source, defaultSyntaxPolicy())
}

func sourceCallNamesRaw(source string) []string {
	return syntax.CallNamesRaw(source, defaultSyntaxPolicy())
}

func sourceCallNames(source string) []string {
	return syntax.CallNames(source, defaultNamePolicy(), defaultSyntaxPolicy())
}

func sourceFormName(source string) string {
	return syntax.FormName(source, defaultSyntaxPolicy())
}

func sourceQuotedEnd(source string, at int) (int, bool) {
	return syntax.QuotedEnd(source, at)
}

func sourceTargetWithPolicy(source string, policy NamePolicy) string {
	return cfg.TargetWithPolicy(source, policy)
}

func verifierCommandContractAnyRuntime(name string, arity int) (Contract, bool) {
	return contracts.VerifierCommandContractAnyRuntime(name, arity)
}

func Compile(certificate CFGCertificate) *CompiledCFG { return engine.Compile(certificate) }
func Reachable(certificate CFGCertificate) []bool     { return engine.Reachable(certificate) }
func VerifyResourceState(witness ResourceStateWitness) bool {
	return resource.VerifyResourceState(witness)
}

func VerifyCallSite(witness CallSiteWitness) bool { return application.VerifyCallSite(witness) }
func callSiteFunctionOwner(identity string, names NamePolicy) (string, bool) {
	return application.CallSiteFunctionOwner(identity, names)
}

func proofContextCompatible(outer CFGCertificate, profile EngineProfile, policy NamePolicy, syntaxPolicy SyntaxPolicy, authority *CFGAuthority) bool {
	return outer.Profile == profile && outer.NamePolicy.Revision() == policy.Revision() && outer.SyntaxPolicy.Revision() == syntaxPolicy.Revision() && engine.AuthoritiesCompatible(outer.Authority, authority)
}

func resourceProofContextCompatible(outer CFGCertificate, profile EngineProfile, policy NamePolicy, syntaxPolicy SyntaxPolicy, authority *proofsource.FunctionAvailability) bool {
	return outer.Profile == profile && outer.NamePolicy.Revision() == policy.Revision() && outer.SyntaxPolicy.Revision() == syntaxPolicy.Revision() && outer.Authority.FunctionAvailability().Compatible(authority)
}

func proofFunctionShadowCompatible(outer CFGCertificate, shadow *proofsource.FunctionShadowAuthority) bool {
	return engine.ProofFunctionShadowCompatible(outer, shadow)
}

func proofAuthorityCompatible(left, right *CFGAuthority) bool {
	return engine.LineageProofAuthorityCompatible(left, right)
}

func proofCFGContextCompatible(outer, nested CFGCertificate) bool {
	return engine.LineageProofCFGContextCompatible(outer, nested)
}

func sameRuntimeCFGSource(left, right CFGCertificate) bool {
	if !sameRuntimeCFGContext(left, right) || len(left.Nodes) == 0 || len(left.Nodes) != len(right.Nodes) {
		return false
	}
	for index := range left.Nodes {
		if left.Nodes[index].Source != right.Nodes[index].Source {
			return false
		}
	}
	return true
}

func runtimeFactCallContextCompatible(site CallSiteWitness, outer CFGCertificate) bool {
	return site.Profile == outer.Profile && site.NamePolicy.Revision() == outer.NamePolicy.Revision() && site.SyntaxPolicy.Revision() == outer.SyntaxPolicy.Revision() && engine.AuthoritiesCompatible(site.Authority, outer.Authority)
}

func compiledHasEdge(graph *CompiledCFG, source, target int) bool {
	offsets, targets, _ := graph.CSR()
	if graph == nil || source < 0 || source+1 >= len(offsets) {
		return false
	}
	for _, candidate := range targets[offsets[source]:offsets[source+1]] {
		if int(candidate) == target {
			return true
		}
	}
	return false
}

func resourceBuiltinName(name string, names NamePolicy, authority *CFGAuthority) (string, bool) {
	return resource.ResourceBuiltinName(name, names, authority.FunctionAvailability())
}

func verifierMethodContractAnyRuntime(name string, arity int) (Contract, bool) {
	return engine.VerifierMethodContractAnyRuntime(name, arity)
}

func verifierCommandMetadata(name string) (Contract, bool) {
	return contracts.VerifierCommandMetadata(name)
}

func verifierMethodMetadata(name string) (Contract, bool) {
	return contracts.VerifierMethodMetadata(name)
}

func verifierContractForCall(name string, kind VerifierContractKind, profile EngineProfile, arity int) (Contract, bool) {
	return contracts.VerifierContractForCall(name, kind, profile, arity)
}

func LookupVerifierContracts(name string, kind VerifierContractKind) []contracts.VerifierContractVariant {
	return contracts.LookupVerifierContracts(name, kind)
}

func LookupVerifierSummaryPolicy(name string) (contracts.VerifierSummaryPolicy, bool) {
	return contracts.LookupVerifierSummaryPolicy(name)
}

func verifierBuiltinName(name string, names NamePolicy, authority *CFGAuthority) (string, bool) {
	return resource.VerifierBuiltinName(name, names, authority.FunctionAvailability())
}

func runtimeNamedVariableReadString(target string, declarations []MutationDeclaration, names NamePolicy) (bool, bool) {
	match, found := runtimeExactMutationTargetWithPolicy(target, declarations, names)
	return match.stringValue, found
}

const (
	summaryEffectEngine    = engine.SummaryEffectEngine
	summaryEffectCharacter = engine.SummaryEffectCharacter
)

func summaryPreservationEffectOverlap(effects uint64, fact string) bool {
	return runtimeEffectOverlap(effects, fact, effectScope{})
}

func summaryEngineVariable(name string) bool { return engine.SummaryEngineVariable(name) }
func summaryEffectMask(effect string) uint64 { return engine.SummaryEffectMask(effect) }
func summaryPureBuiltinWithPolicy(name string, policy NamePolicy) bool {
	return engine.PureBuiltinWithPolicy(name, policy)
}

func SpriteResourceKey(input string, profile EngineProfile) (string, bool) {
	return pkexpr.SpriteResourceKey(input, profile)
}

type cfgPredecessorIndex struct {
	graph *CompiledCFG
	index cfg.PredecessorIndex
}

var CommandVerifierContractOverloads = contracts.CommandVerifierContractOverloads

func (reverse *cfgPredecessorIndex) list(compiled *CompiledCFG, node int, reachable []bool) []uint32 {
	if compiled == nil {
		return nil
	}
	if reverse.graph != compiled {
		offsets, targets, _ := compiled.CSR()
		reverse.index.Build(&cfg.Graph{Offsets: offsets, Targets: targets})
		reverse.graph = compiled
	}
	return reverse.index.ListBuilt(node, reachable)
}

var ExplicitAlignment = pkexpr.ExplicitAlignment

type systemVariableContract struct {
	constant, writable, stringValue bool
	rank                            uint8
	storage                         contracts.VariableStorage
}

const systemVariableCharacter = contracts.VariableCharacter

func summarySystemVariable(name string) (systemVariableContract, bool) {
	spec, ok := contracts.SystemVariable(name)
	if !ok {
		return systemVariableContract{}, false
	}
	return systemVariableContract{
		constant: spec.Constant, writable: spec.Writable, stringValue: spec.Value == contracts.VariableString,
		rank: spec.Rank, storage: spec.Storage,
	}, true
}

func summarySystemVariableWithPolicy(name string, names NamePolicy) (systemVariableContract, bool) {
	view, ok := engine.SummarySystemVariableWithPolicy(name, names)
	if !ok {
		return systemVariableContract{}, false
	}
	return systemVariableContract{storage: contracts.VariableStorage(view.Storage), rank: view.Rank, stringValue: view.StringValue, writable: view.Writable, constant: view.Constant}, true
}
