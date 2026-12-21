package main

import (
	"encoding/json"
	"fmt"
	"go/format"
	"math"
	"strconv"
	"strings"
)

type normalizedManifest struct {
	SchemaVersion int                  `json:"schemaVersion"`
	Entries       []normalizedContract `json:"entries"`
}

type graphicsGuard struct {
	Index   int   `json:"index"`
	Min     int64 `json:"min,omitempty"`
	Max     int64 `json:"max"`
	Nonzero bool  `json:"nonzero,omitempty"`
}

type normalizedContract struct {
	Name               string                   `json:"name"`
	Kind               string                   `json:"kind"`
	Operation          string                   `json:"operation"`
	InputKind          string                   `json:"inputKind,omitempty"`
	Numeric            string                   `json:"numeric,omitempty"`
	CallKind           string                   `json:"callKind,omitempty"`
	TargetExpression   bool                     `json:"targetExpression,omitempty"`
	TailCall           bool                     `json:"tailCall,omitempty"`
	OptionalCall       bool                     `json:"optionalCall,omitempty"`
	ConditionalCall    bool                     `json:"conditionalCall,omitempty"`
	Condition          bool                     `json:"condition,omitempty"`
	Partial            bool                     `json:"partial,omitempty"`
	ForceConstruction  bool                     `json:"forceConstruction,omitempty"`
	ReduceConstruction bool                     `json:"reduceConstruction,omitempty"`
	RawText            bool                     `json:"rawText,omitempty"`
	RawForm            bool                     `json:"rawForm,omitempty"`
	SummaryStructural  bool                     `json:"summaryStructural,omitempty"`
	MethodOrder        []int                    `json:"methodOrder,omitempty"`
	MethodOrderEM      bool                     `json:"methodOrderEM,omitempty"`
	TwoArgOrder        []int                    `json:"twoArgOrder,omitempty"`
	DisplayGuard       bool                     `json:"displayGuard,omitempty"`
	ResourceAccess     string                   `json:"resourceAccess,omitempty"`
	Wait               bool                     `json:"wait,omitempty"`
	Newline            bool                     `json:"newline,omitempty"`
	Signature          string                   `json:"signature"`
	Omission           string                   `json:"omission"`
	Runtime            runtimeAvailability      `json:"runtime"`
	Input              *runtimeAvailability     `json:"input,omitempty"`
	Overloads          []normalizedOverload     `json:"overloads"`
	ArgumentPolicy     string                   `json:"argumentPolicy"`
	GraphicsGuards     []graphicsGuard          `json:"graphicsGuards,omitempty"`
	BufferFrom         int                      `json:"bufferFrom,omitempty"`
	ActivationGuarded  bool                     `json:"activationGuarded,omitempty"`
	CountedTypes       bool                     `json:"countedTypes,omitempty"`
	MutationTargets    []int                    `json:"mutationTargets,omitempty"`
	Result             normalizedResult         `json:"result"`
	ResultVariants     []normalizedResult       `json:"resultVariants,omitempty"`
	Effect             string                   `json:"effect"`
	ResourceFamily     string                   `json:"resourceFamily"`
	Transfer           string                   `json:"transfer"`
	StateResults       *normalizedStateResults  `json:"stateResults,omitempty"`
	SummaryPolicy      *normalizedSummaryPolicy `json:"summaryPolicy,omitempty"`
	NamedVariable      string                   `json:"namedVariable,omitempty"`
	Disposition        string                   `json:"disposition"`
}

type runtimeAvailability struct {
	EmueraEM   string `json:"emueraEM"`
	Emuera1824 string `json:"emuera1824"`
}

type normalizedOverload struct {
	Kind      string               `json:"kind"`
	Runtime   *runtimeAvailability `json:"runtime,omitempty"`
	Min       int                  `json:"min"`
	Max       int                  `json:"max"`
	Arguments []normalizedArgument `json:"arguments"`
	Result    string               `json:"result,omitempty"`
	Semantics *overloadSemantics   `json:"semantics,omitempty"`
}

type overloadSemantics struct {
	ArgumentPolicy  string `json:"argumentPolicy"`
	Effect          string `json:"effect"`
	Transfer        string `json:"transfer"`
	MutationTargets []int  `json:"mutationTargets,omitempty"`
}

type normalizedArgument struct {
	Type     string `json:"type"`
	Optional bool   `json:"optional,omitempty"`
}

type normalizedResult struct {
	Kind     string `json:"kind"`
	Min      int    `json:"min,omitempty"`
	Max      int    `json:"max,omitempty"`
	MinArity int    `json:"minArity,omitempty"`
	MaxArity int    `json:"maxArity,omitempty"`
}

type normalizedStateResults struct {
	Absent  *normalizedStateResult `json:"absent,omitempty"`
	Present *normalizedStateResult `json:"present,omitempty"`
}

type normalizedStateResult struct {
	Kind    string  `json:"kind"`
	Integer *int    `json:"integer,omitempty"`
	String  *string `json:"string,omitempty"`
}

const generatedHeader = "// Code generated by contractmanifestgen; DO NOT EDIT."

func normalizedManifestBytes(contracts []normalizedContract) []byte {
	var out strings.Builder
	encoder := json.NewEncoder(&out)
	encoder.SetIndent("", "  ")
	check(encoder.Encode(normalizedManifest{
		SchemaVersion: 9,
		Entries:       contracts,
	}))
	return []byte(out.String())
}

func summaryPoliciesBytes(contracts []normalizedContract) []byte {
	var out strings.Builder
	fmt.Fprintln(&out, generatedHeader)
	fmt.Fprintln(&out)
	fmt.Fprintln(&out, "package contracts")
	fmt.Fprintln(&out)
	fmt.Fprintln(&out, "var auditedSummaryPolicies = map[string]SummaryPolicy{")
	for _, contract := range contracts {
		if contract.SummaryPolicy == nil {
			continue
		}
		policy := contract.SummaryPolicy
		fmt.Fprintf(&out, "\t%q: {Known: %t, Nondeterministic: %t, EvaluatesSource: %t, Reads: %s, Writes: %s},\n",
			contract.Name, policy.Known, policy.Nondeterministic, policy.EvaluatesSource,
			summaryEffectConstant(policy.Reads), summaryEffectConstant(policy.Writes))
	}
	fmt.Fprintln(&out, "}")
	fmt.Fprintln(&out)
	fmt.Fprintln(&out, "func AuditedSummaryPolicy(name string) (SummaryPolicy, bool) {")
	fmt.Fprintln(&out, "\tpolicy, ok := auditedSummaryPolicies[name]")
	fmt.Fprintln(&out, "\treturn policy, ok")
	fmt.Fprintln(&out, "}")
	data, err := format.Source([]byte(out.String()))
	check(err)
	return data
}

func kernelSummaryPoliciesBytes(contracts []normalizedContract) []byte {
	var out strings.Builder
	fmt.Fprintln(&out, generatedHeader)
	fmt.Fprintln(&out)
	fmt.Fprintln(&out, "package contracts")
	fmt.Fprintln(&out)
	fmt.Fprintln(&out, "type VerifierSummaryPolicy struct {")
	fmt.Fprintln(&out, "\tKnown, Nondeterministic, EvaluatesSource, ArgumentsOnly bool")
	fmt.Fprintln(&out, "\tReads, Writes string")
	fmt.Fprintln(&out, "}")
	fmt.Fprintln(&out)
	fmt.Fprintln(&out, "var verifierSummaryPolicies = map[string]VerifierSummaryPolicy{")
	for _, contract := range contracts {
		if contract.SummaryPolicy == nil {
			continue
		}
		policy := contract.SummaryPolicy
		fmt.Fprintf(&out, "\t%q: {Known: %t, Nondeterministic: %t, EvaluatesSource: %t, ArgumentsOnly: %t, Reads: %q, Writes: %q},\n",
			contract.Name, policy.Known, policy.Nondeterministic, policy.EvaluatesSource, policy.ArgumentsOnly, policy.Reads, policy.Writes)
	}
	fmt.Fprintln(&out, "}")
	fmt.Fprintln(&out)
	fmt.Fprintln(&out, "func LookupVerifierSummaryPolicy(name string) (VerifierSummaryPolicy, bool) {")
	fmt.Fprintln(&out, "\tpolicy, ok := verifierSummaryPolicies[name]")
	fmt.Fprintln(&out, "\treturn policy, ok")
	fmt.Fprintln(&out, "}")
	data, err := format.Source([]byte(out.String()))
	check(err)
	return data
}

func summaryEffectConstant(effect string) string {
	switch effect {
	case "none":
		return "0"
	case "engine":
		return "EffectEngine"
	case "graphics":
		return "EffectGraphics"
	case "all":
		return "EffectAll"
	default:
		panic("invalid summary effect " + effect)
	}
}

func inputCommandsBytes(contracts []normalizedContract) []byte {
	var out strings.Builder
	fmt.Fprintln(&out, generatedHeader)
	fmt.Fprintln(&out)
	fmt.Fprintln(&out, "package contracts")
	fmt.Fprintln(&out)
	fmt.Fprintln(&out, "var inputCommands = map[string]runtimeCommandAvailability{")
	for _, contract := range contracts {
		if contract.Input == nil {
			continue
		}
		fmt.Fprintf(&out, "\t%q: {emueraEM: %t, emuera1824: %t},\n", contract.Name,
			contract.Input.EmueraEM != "-", contract.Input.Emuera1824 != "-")
	}
	fmt.Fprintln(&out, "}")
	fmt.Fprintln(&out)
	fmt.Fprintln(&out, "var mutationTargetArguments = map[string][]int{")
	for _, contract := range contracts {
		if len(contract.MutationTargets) == 0 {
			continue
		}
		fmt.Fprintf(&out, "\t%q: %#v,\n", contract.Name, contract.MutationTargets)
	}
	fmt.Fprintln(&out, "}")
	data, err := format.Source([]byte(out.String()))
	check(err)
	return data
}

func kernelContractsBytes(contracts []normalizedContract) []byte {
	var out strings.Builder
	fmt.Fprintln(&out, generatedHeader)
	fmt.Fprintln(&out)
	fmt.Fprintln(&out, "package contracts")
	fmt.Fprintln(&out)
	fmt.Fprintln(&out, "var VerifierContracts = map[string]Contract{")
	for _, contract := range contracts {
		result := contract.Result
		minArity, maxArity := 0, -1
		if len(contract.Overloads) > 0 {
			minArity, maxArity = contract.Overloads[0].Min, contract.Overloads[0].Max
		}
		mutationTargets := ""
		if len(contract.MutationTargets) != 0 {
			mutationTargets = fmt.Sprintf(", MutationTargets: %#v", contract.MutationTargets)
		}
		namedVariable := ""
		if contract.NamedVariable != "" {
			namedVariable = fmt.Sprintf(", NamedVariable: %q", contract.NamedVariable)
		}
		stateResults := ""
		if contract.StateResults != nil {
			stateResults = fmt.Sprintf(", StateResults: %s", kernelStateResults(*contract.StateResults, contract.Runtime))
		}
		fmt.Fprintf(&out, "\t%q: {Result: %s, Minimum: %s, Maximum: %s, MinArity: %d, MaxArity: %d, ResultMinArity: %d, ResultMaxArity: %d, ArgumentPolicy: %q, Effect: %q, ResourceFamily: %q, Transfer: %q%s%s, Disposition: %q%s%s},\n",
			contract.Name, kernelResultConstant(result.Kind),
			goInt(result.Min), goInt(result.Max), minArity, maxArity,
			result.MinArity, result.MaxArity, contract.ArgumentPolicy, contract.Effect, contract.ResourceFamily, contract.Transfer,
			namedVariable, stateResults, contract.Disposition, mutationTargets, kernelResultVariants(contract.ResultVariants),
		)
	}
	fmt.Fprintln(&out, "}")
	data, err := format.Source([]byte(out.String()))
	check(err)
	return data
}

func kernelContractsByKindBytes(contracts []normalizedContract) []byte {
	var out strings.Builder
	fmt.Fprintln(&out, generatedHeader)
	fmt.Fprintln(&out)
	fmt.Fprintln(&out, "package contracts")
	fmt.Fprintln(&out)
	fmt.Fprintln(&out, "var MethodVerifierContracts = uniqueVerifierContracts(MethodVerifierContractOverloads)")
	fmt.Fprintln(&out, "var CommandVerifierContracts = uniqueVerifierContracts(CommandVerifierContractOverloads)")
	fmt.Fprintln(&out)
	fmt.Fprintln(&out, "func LookupVerifierContracts(name string, kind VerifierContractKind) []VerifierContractVariant {")
	fmt.Fprintln(&out, "\tif kind == VerifierCommandKind {")
	fmt.Fprintln(&out, "\t\treturn CommandVerifierContractOverloads[name]")
	fmt.Fprintln(&out, "\t}")
	fmt.Fprintln(&out, "\tif kind == VerifierMethodKind {")
	fmt.Fprintln(&out, "\t\treturn MethodVerifierContractOverloads[name]")
	fmt.Fprintln(&out, "\t}")
	fmt.Fprintln(&out, "\treturn nil")
	fmt.Fprintln(&out, "}")
	fmt.Fprintln(&out)
	fmt.Fprintln(&out, "func LookupVerifierContract(name string, kind VerifierContractKind) (Contract, bool) {")
	fmt.Fprintln(&out, "\tvariants := LookupVerifierContracts(name, kind)")
	fmt.Fprintln(&out, "\tif len(variants) != 1 {")
	fmt.Fprintln(&out, "\t\treturn Contract{}, false")
	fmt.Fprintln(&out, "\t}")
	fmt.Fprintln(&out, "\treturn variants[0].Contract, true")
	fmt.Fprintln(&out, "}")
	fmt.Fprintln(&out)
	fmt.Fprintln(&out, "func uniqueVerifierContracts(variants map[string][]VerifierContractVariant) map[string]Contract {")
	fmt.Fprintln(&out, "\tresult := make(map[string]Contract, len(variants))")
	fmt.Fprintln(&out, "\tfor name, entries := range variants {")
	fmt.Fprintln(&out, "\t\tif len(entries) == 1 {")
	fmt.Fprintln(&out, "\t\t\tresult[name] = entries[0].Contract")
	fmt.Fprintln(&out, "\t\t}")
	fmt.Fprintln(&out, "\t}")
	fmt.Fprintln(&out, "\treturn result")
	fmt.Fprintln(&out, "}")
	data, err := format.Source([]byte(out.String()))
	check(err)
	return data
}

func kernelContractVariantsBytes(contracts []normalizedContract, kind string) []byte {
	var out strings.Builder
	fmt.Fprintln(&out, generatedHeader)
	fmt.Fprintln(&out)
	fmt.Fprintln(&out, "package contracts")
	fmt.Fprintln(&out)
	name := "Method"
	if kind == "command" {
		name = "Command"
	}
	fmt.Fprintf(&out, "var %sVerifierContractOverloads = map[string][]VerifierContractVariant{\n", name)
	for _, contract := range contracts {
		var variants []normalizedOverload
		for _, overload := range contract.Overloads {
			if overload.Kind == kind || overload.Kind == "method+command" {
				variants = append(variants, overload)
			}
		}
		if len(variants) == 0 {
			continue
		}
		fmt.Fprintf(&out, "\t%q: []VerifierContractVariant{\n", contract.Name)
		for _, overload := range variants {
			fmt.Fprintf(&out, "\t\t%s,\n", kernelVariantLiteral(contract, overload, kind))
		}
		fmt.Fprintln(&out, "\t},")
	}
	fmt.Fprintln(&out, "}")
	data, err := format.Source([]byte(out.String()))
	check(err)
	return data
}

func kernelVariantLiteral(contract normalizedContract, overload normalizedOverload, kind string) string {
	if overload.Runtime != nil {
		contract.Runtime = *overload.Runtime
	}
	if semantics := overload.Semantics; semantics != nil {
		contract.ArgumentPolicy = semantics.ArgumentPolicy
		contract.Effect = semantics.Effect
		contract.Transfer = semantics.Transfer
		contract.MutationTargets = semantics.MutationTargets
	}
	result := contract.Result
	if overload.Result == "void" {
		result = normalizedResult{Kind: "void", Min: 0, Max: 0}
	}
	stateResults := ""
	if contract.StateResults != nil {
		stateResults = fmt.Sprintf(", StateResults: %s", kernelStateResults(*contract.StateResults, contract.Runtime))
	}
	mutationTargets := ""
	if len(contract.MutationTargets) != 0 {
		mutationTargets = fmt.Sprintf(", MutationTargets: %#v", contract.MutationTargets)
	}
	namedVariable := ""
	if contract.NamedVariable != "" {
		namedVariable = fmt.Sprintf(", NamedVariable: %q", contract.NamedVariable)
	}
	arguments := "nil"
	if len(overload.Arguments) != 0 {
		var parts []string
		for _, argument := range overload.Arguments {
			parts = append(parts, fmt.Sprintf("{Type: %q, Optional: %t}", argument.Type, argument.Optional))
		}
		arguments = "[]ContractArgument{" + strings.Join(parts, ", ") + "}"
	}
	availability := fmt.Sprintf("ContractAvailability{EmueraEM: %t, Emuera1824: %t, KnownEmueraEM: %t, Known1824: %t}",
		runtimeSupportsKind(contract.Runtime.EmueraEM, kind), runtimeSupportsKind(contract.Runtime.Emuera1824, kind),
		contract.Runtime.EmueraEM != "", contract.Runtime.Emuera1824 != "")
	return fmt.Sprintf("{Contract: %s, Arguments: %s, Availability: %s}",
		kernelVariantContractLiteral(contract, overload, result, namedVariable, stateResults, mutationTargets), arguments, availability)
}

func runtimeSupportsKind(availability, kind string) bool {
	return availability == "method+command" || availability == kind
}

func kernelVariantContractLiteral(contract normalizedContract, overload normalizedOverload, result normalizedResult, namedVariable, stateResults, mutationTargets string) string {
	return fmt.Sprintf("Contract{Result: %s, Minimum: %s, Maximum: %s, MinArity: %d, MaxArity: %d, ResultMinArity: %d, ResultMaxArity: %d, ArgumentPolicy: %q, Effect: %q, ResourceFamily: %q, Transfer: %q%s%s, Disposition: %q%s%s}",
		kernelResultConstant(result.Kind), goInt(result.Min), goInt(result.Max), overload.Min, overload.Max,
		result.MinArity, result.MaxArity, contract.ArgumentPolicy, contract.Effect, contract.ResourceFamily,
		contract.Transfer, namedVariable, stateResults, contract.Disposition, mutationTargets, kernelResultVariants(contract.ResultVariants))
}

func kernelResultVariants(variants []normalizedResult) string {
	if len(variants) == 0 {
		return ""
	}
	var out strings.Builder
	out.WriteString(", ResultVariants: []ResultVariant{")
	for _, variant := range variants {
		fmt.Fprintf(&out, "{Minimum: %s, Maximum: %s, MinArity: %d, MaxArity: %d},", goInt(variant.Min), goInt(variant.Max), variant.MinArity, variant.MaxArity)
	}
	out.WriteString("}")
	return out.String()
}

func kernelStateResults(results normalizedStateResults, runtime runtimeAvailability) string {
	return fmt.Sprintf("StateResults{Absent: %s, Present: %s, Profiles: StateResultProfiles{EmueraEM: %t, Emuera1824: %t}}",
		kernelStateResult(results.Absent), kernelStateResult(results.Present),
		runtime.EmueraEM != "-", runtime.Emuera1824 != "-")
}

func kernelStateResult(result *normalizedStateResult) string {
	if result == nil {
		return "StateResult{}"
	}
	switch result.Kind {
	case "integer":
		return fmt.Sprintf("StateResult{Kind: StateResultInteger, Integer: %d}", *result.Integer)
	case "string":
		return fmt.Sprintf("StateResult{Kind: StateResultString, String: %q}", *result.String)
	default:
		panic("invalid state result kind")
	}
}

func kernelResultConstant(kind string) string {
	switch kind {
	case "exact":
		return "ResultExact"
	case "bounded":
		return "ResultBounded"
	case "void":
		return "ResultVoid"
	default:
		return "ResultUnknown"
	}
}

func goInt(value int) string {
	switch value {
	case math.MaxInt:
		return "maxInt()"
	case math.MinInt:
		return "minInt()"
	default:
		return strconv.Itoa(value)
	}
}

func kernelMethodReturnTypesBytes(contracts []normalizedContract) []byte {
	var out strings.Builder
	fmt.Fprintln(&out, generatedHeader)
	fmt.Fprint(&out, "\npackage contracts\n\n")
	fmt.Fprintln(&out, "var MethodReturnTypes = map[string]StateResultKind{")
	for _, contract := range contracts {
		if contract.Kind != "method" && contract.Kind != "method+command" {
			continue
		}
		fields := strings.Fields(contract.Signature)
		kind := ""
		for i := 0; i+1 < len(fields); i++ {
			if fields[i] != "int" && fields[i] != "string" {
				continue
			}
			name := strings.TrimSuffix(strings.SplitN(fields[i+1], "(", 2)[0], ",")
			if name != contract.Name {
				continue
			}
			candidate := "StateResultInteger"
			if fields[i] == "string" {
				candidate = "StateResultString"
			}
			if kind != "" && kind != candidate {
				kind = ""
				break
			}
			kind = candidate
		}
		if kind != "" {
			fmt.Fprintf(&out, "\t%q: %s,\n", contract.Name, kind)
		}
	}
	fmt.Fprintln(&out, "}")
	data, err := format.Source([]byte(out.String()))
	check(err)
	return data
}
