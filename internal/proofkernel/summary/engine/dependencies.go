package engine

import (
	pkcontracts "github.com/prepaser/eracheck/internal/proofkernel/contracts"
	pkexpr "github.com/prepaser/eracheck/internal/proofkernel/expr"
	pkpolicy "github.com/prepaser/eracheck/internal/proofkernel/policy"
	proofsource "github.com/prepaser/eracheck/internal/proofkernel/source"
	pkvalue "github.com/prepaser/eracheck/internal/proofkernel/value"
	proofxml "github.com/prepaser/eracheck/internal/proofkernel/xmlproof"
)

type GameBaseDefaultCharacterWitness = proofsource.GameBaseDefaultCharacterWitness

func VerifyGameBaseDefaultCharacter(witness GameBaseDefaultCharacterWitness) (int64, bool) {
	return proofsource.VerifyGameBaseDefaultCharacter(witness)
}

type DataTableXMLValidation = proofxml.DataTableXMLValidation

const DataTableXMLValid = proofxml.DataTableXMLValid

func ValidateDataTableFromXML(key, schema, data string) DataTableXMLValidation {
	return proofxml.ValidateDataTableFromXML(key, schema, data)
}

type SourceMarkerMode = pkpolicy.SourceMarkerMode

type Value = pkvalue.Value
type ValueKind = pkvalue.ValueKind
type EngineProfile = pkvalue.EngineProfile
type NamePolicy = pkpolicy.NamePolicy
type NameNamespace = pkpolicy.NameNamespace
type NameMatch = pkpolicy.NameMatch

const (
	NameMatchUnknown = pkpolicy.NameMatchUnknown
	NameMatchFold    = pkpolicy.NameMatchFold
	NameMatchExact   = pkpolicy.NameMatchExact
)

type SyntaxPolicy = pkpolicy.SyntaxPolicy
type Contract = pkcontracts.Contract
type ResultKind = pkcontracts.ResultKind
type ContractArgument = pkcontracts.ContractArgument
type VerifierContractVariant = pkcontracts.VerifierContractVariant

var VerifierContracts = pkcontracts.VerifierContracts

type VerifierContractKind = pkcontracts.VerifierContractKind

const (
	UnknownValue = pkvalue.UnknownValue
	IntegerValue = pkvalue.IntegerValue
	StringValue  = pkvalue.StringValue

	EngineCommon     = pkvalue.EngineCommon
	EngineEmueraEM   = pkvalue.EngineEmueraEM
	EngineEmuera1824 = pkvalue.EngineEmuera1824

	NameVariables = pkpolicy.NameVariables
	NameFunctions = pkpolicy.NameFunctions
	NameLabels    = pkpolicy.NameLabels

	VerifierMethodKind  = pkcontracts.VerifierMethodKind
	VerifierCommandKind = pkcontracts.VerifierCommandKind
	ResultUnknown       = pkcontracts.ResultUnknown
	ResultExact         = pkcontracts.ResultExact
	ResultBounded       = pkcontracts.ResultBounded
	ResultVoid          = pkcontracts.ResultVoid
)

type systemVariableStorage uint8

const (
	systemVariableGlobal systemVariableStorage = iota + 1
	systemVariableCharacter
	systemVariableLocal
	systemVariableEngine
)

type systemVariableContract struct {
	storage                                  systemVariableStorage
	rank                                     uint8
	stringValue, writable, constant, modeled bool
}

func summarySystemVariable(name string) (systemVariableContract, bool) {
	return summarySystemVariableForKey(key(name))
}

func summarySystemVariableForKey(name string) (systemVariableContract, bool) {
	spec, ok := pkcontracts.SystemVariable(name)
	if !ok || !spec.Modeled {
		return systemVariableContract{}, false
	}
	return systemVariableContract{storage: systemVariableStorage(spec.Storage), rank: spec.Rank, stringValue: spec.Value == pkcontracts.VariableString, writable: spec.Writable, constant: spec.Constant, modeled: spec.Modeled}, true
}
func summarySystemVariableWithPolicy(name string, policy NamePolicy) (systemVariableContract, bool) {
	policy = policy.Effective()
	if policy.Match(NameVariables) == NameMatchUnknown {
		return summarySystemVariable(name)
	}
	canonical, ok := policy.Normalize(NameVariables, name)
	if !ok {
		return systemVariableContract{}, false
	}
	return summarySystemVariableForKey(canonical)
}

func SummarySystemVariableWithPolicy(name string, policy NamePolicy) (VariableContractView, bool) {
	contract, ok := summarySystemVariableWithPolicy(name, policy)
	if !ok {
		return VariableContractView{}, false
	}
	return VariableContractView{Storage: uint8(contract.storage), Rank: contract.rank, StringValue: contract.stringValue, Writable: contract.writable, Constant: contract.constant, Modeled: contract.modeled}, true
}

type VariableContractView struct {
	Storage                                  uint8
	Rank                                     uint8
	StringValue, Writable, Constant, Modeled bool
}

func summaryWritableSystemVariable(name string) (systemVariableContract, bool) {
	value, ok := summarySystemVariable(name)
	return value, ok && value.writable
}
func summarySystemArray(name string) (systemVariableContract, bool) {
	value, ok := summarySystemVariable(name)
	return value, ok && value.rank > 0
}
func summarySystemEngineVariable(name string) bool {
	value, ok := summarySystemVariable(name)
	return ok && value.storage == systemVariableEngine
}

func Unknown() Value                            { return pkvalue.Unknown() }
func Constant(value int) Value                  { return pkvalue.Constant(value) }
func Interval(minimum, maximum int) Value       { return pkvalue.Interval(minimum, maximum) }
func String(value string) Value                 { return pkvalue.String(value) }
func maxInt() int                               { return pkvalue.MaxInt() }
func minInt() int                               { return pkvalue.MinInt() }
func unary(op string, value Value) Value        { return pkvalue.Unary(op, value) }
func binary(op string, left, right Value) Value { return pkvalue.Binary(op, left, right) }
func checkedAdd(left, right int) (int, bool)    { return pkvalue.CheckedAdd(left, right) }
func defaultNamePolicy() NamePolicy             { return pkpolicy.DefaultNamePolicy() }
func defaultSyntaxPolicy() SyntaxPolicy         { return pkpolicy.DefaultSyntaxPolicy() }
func keyWithPolicy(input string, policy NamePolicy, namespace NameNamespace) string {
	return pkpolicy.KeyWithPolicy(input, policy, namespace)
}
func OrdinalIgnoreCaseFold(input string) string { return pkpolicy.OrdinalIgnoreCaseFold(input) }
func InvariantUpper(input string) string        { return pkpolicy.InvariantUpper(input) }

type sourceExprKind uint8

const (
	sourceInvalid sourceExprKind = iota
	sourceInteger
	sourceString
	sourceIdentifier
	sourceArray
	sourceUnary
	sourceBinary
	sourceConditional
	sourceCall
)

func verifierMethodContractAnyRuntime(name string, arity int) (Contract, bool) {
	return pkcontracts.VerifierMethodContractAnyRuntime(name, arity)
}

func VerifierMethodContractAnyRuntime(name string, arity int) (Contract, bool) {
	return verifierMethodContractAnyRuntime(name, arity)
}

func verifierCommandContractAnyRuntime(name string, arity int) (Contract, bool) {
	return pkcontracts.VerifierCommandContractAnyRuntime(name, arity)
}

func verifierCommandMetadata(name string) (Contract, bool) {
	return pkcontracts.VerifierCommandMetadata(name)
}
func verifierMethodMetadata(name string) (Contract, bool) {
	return pkcontracts.VerifierMethodMetadata(name)
}

var systemVariableContracts = func() map[string]systemVariableContract {
	specs := pkcontracts.SystemVariableSpecs()
	result := make(map[string]systemVariableContract, len(specs))
	for _, spec := range specs {
		result[spec.Name] = systemVariableContract{storage: systemVariableStorage(spec.Storage), rank: spec.Rank, stringValue: spec.Value == pkcontracts.VariableString, writable: spec.Writable, constant: spec.Constant, modeled: spec.Modeled}
	}
	return result
}()

func LookupVerifierSummaryPolicy(name string) (pkcontracts.VerifierSummaryPolicy, bool) {
	return pkcontracts.LookupVerifierSummaryPolicy(name)
}
func LookupVerifierContracts(name string, kind VerifierContractKind) []VerifierContractVariant {
	return pkcontracts.LookupVerifierContracts(name, kind)
}
func JoinVerifierContracts(variants []VerifierContractVariant) (Contract, bool) {
	return pkcontracts.JoinVerifierContracts(variants)
}

func ApplicableVerifierContracts(name string, kind VerifierContractKind, profile EngineProfile, arity int, actualTypes []string) []VerifierContractVariant {
	return pkcontracts.ApplicableVerifierContracts(name, kind, profile, arity, actualTypes)
}
func variantAvailable(availability pkcontracts.ContractAvailability, profile EngineProfile) bool {
	return pkcontracts.VariantAvailable(availability, profile)
}
func SpriteResourceKey(input string, profile EngineProfile) (string, bool) {
	return pkpolicy.SpriteResourceKey(input, profile)
}

func SummaryMethodContract(c pkexpr.ExprCertificate, node pkexpr.ExprNode, args []Value) (Contract, bool) {
	if !c.UseVerifierContracts {
		contract, ok := c.Contracts[node.Symbol]
		return contract, ok
	}
	types := make([]string, len(args))
	for index, value := range args {
		types[index] = "integer"
		if value.Kind == StringValue {
			types[index] = "string"
		}
		if index < len(c.Nodes) && (c.Nodes[index].Kind == pkexpr.ExprFact || c.Nodes[index].Kind == pkexpr.ExprArray) {
			types[index] += "|variable"
		}
	}
	variants := pkcontracts.ApplicableVerifierContracts(node.Symbol, pkcontracts.VerifierMethodKind, c.Profile, len(args), types)
	return pkcontracts.JoinVerifierContracts(variants)
}
