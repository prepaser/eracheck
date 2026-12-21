package engine

import (
	"slices"
	"strings"

	proofsource "github.com/prepaser/eracheck/internal/proofkernel/source"
	"github.com/prepaser/eracheck/internal/proofkernel/summary/graph"
	value "github.com/prepaser/eracheck/internal/proofkernel/value"
)

type SourceCallAdmission struct {
	Kinds      []value.ValueKind
	Refs       []bool
	Optional   []bool
	Method     bool
	ReturnKind value.ValueKind
}

func (s SourceCallAdmission) Clone() SourceCallAdmission {
	s.Kinds = slices.Clone(s.Kinds)
	s.Refs = slices.Clone(s.Refs)
	s.Optional = slices.Clone(s.Optional)
	return s
}

// SourceCallSignature obtains the scalar parameter types from the current source snapshot.
func SourceCallSignature(authority *graph.CFGAuthority, target string) ([]value.ValueKind, bool, bool) {
	signature, known := SourceCallAdmissionSignature(authority, target)
	if !known || slices.Contains(signature.Refs, true) {
		return nil, false, false
	}
	return signature.Kinds, signature.Method, true
}

func SourceCallAdmissionSignature(authority *graph.CFGAuthority, target string) (SourceCallAdmission, bool) {
	function, declarations, ok := terminalSource(authority, target)
	if !ok {
		return SourceCallAdmission{}, false
	}
	function.RefParameters = summarySignatureRefs(function)
	function.ParameterDefaults, function.ParameterOptional = summarySourceParameterContracts(function)
	if !verifySummarySignature(function) {
		return SourceCallAdmission{}, false
	}
	info, valid := callAdmissionParameterInfoWithDeclarations(function, declarations)
	if !valid {
		return SourceCallAdmission{}, false
	}
	_, optional, valid := normalCompletionParameterContractsWithDeclarations(function, info, declarations)
	if !valid {
		return SourceCallAdmission{}, false
	}
	method := function.ReturnDirective == "#FUNCTION" || function.ReturnDirective == "#FUNCTIONS"
	var result value.ValueKind
	if function.ReturnDirective == "#FUNCTION" {
		result = value.IntegerValue
	} else if function.ReturnDirective == "#FUNCTIONS" {
		result = value.StringValue
	}
	return SourceCallAdmission{Kinds: info.kinds, Refs: info.refs, Optional: optional, Method: method, ReturnKind: result}, authority.Valid()
}

func callAdmissionParameterInfoFor(function SummaryFunction) (normalCompletionParameterInfo, bool) {
	declarations, complete := summaryFunctionSourceDeclarations(function)
	if !complete {
		return normalCompletionParameterInfo{}, false
	}
	return callAdmissionParameterInfoWithDeclarations(function, declarations)
}

func callAdmissionParameterInfoWithDeclarations(function SummaryFunction, declarations []proofsource.GlobalDeclaration) (normalCompletionParameterInfo, bool) {
	targets := normalizeParameterTargetsWithPolicy(summaryFunctionParameterTargets(function), function.NamePolicy)
	if len(function.RefParameters) != len(targets) {
		return normalCompletionParameterInfo{}, false
	}
	info := normalCompletionParameterInfo{kinds: make([]value.ValueKind, len(targets)), refs: make([]bool, len(targets))}
	counts := make([]int, len(targets))
	for _, declaration := range declarations {
		parsed, valid := normalCompletionDeclarationWithPolicy(declaration.Source, function.NamePolicy, function.Profile, function.SyntaxPolicy)
		for index, target := range targets {
			base, _, _ := strings.Cut(target, ":")
			if parsed.name != base {
				continue
			}
			counts[index]++
			if !valid || parsed.global || parsed.constant || parsed.array && !parsed.ref {
				return normalCompletionParameterInfo{}, false
			}
			info.kinds[index], info.refs[index] = parsed.kind, parsed.ref
		}
	}
	for index, count := range counts {
		if count == 0 && !function.RefParameters[index] {
			base, _, _ := strings.Cut(targets[index], ":")
			if contract, known := summaryWritableSystemVariable(base); known {
				info.kinds[index] = value.IntegerValue
				if contract.stringValue {
					info.kinds[index] = value.StringValue
				}
				continue
			}
		}
		if count != 1 || info.refs[index] != function.RefParameters[index] {
			return normalCompletionParameterInfo{}, false
		}
	}
	return info, true
}
