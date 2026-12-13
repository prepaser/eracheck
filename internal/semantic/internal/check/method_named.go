package check

import (
	"fmt"
	"strings"

	"github.com/prepaser/eracheck/internal/contracts"
	"github.com/prepaser/eracheck/internal/model"
)

func (a *Checker) checkBuiltinNamedValues(ref model.ExpressionReference, name string) {
	switch name {
	case "GETLINESTR", "GETCONFIG", "GETCONFIGS":
		a.checkNamedConfig(ref, name)
	case "VARSIZE", "GETNUMB":
		a.checkNamedVariable(ref, name)
	}
}

func (a *Checker) checkNamedConfig(ref model.ExpressionReference, name string) {
	value, known := a.constantMethodString(ref, 0)
	if !known {
		return
	}
	switch {
	case value == "":
		a.methodIssue(ref, "ERA178", fmt.Sprintf("argument 1 for built-in method %q cannot be an empty string", ref.Target))
	case name == "GETCONFIG" && contracts.StringConfigValue(value):
		a.methodIssue(ref, "ERA178", fmt.Sprintf("built-in method %q cannot read the string config value %q", ref.Target, value))
	case name == "GETCONFIGS" && contracts.NumericConfigValue(value):
		a.methodIssue(ref, "ERA178", fmt.Sprintf("built-in method %q cannot read the numeric config value %q", ref.Target, value))
	}
}

func (a *Checker) checkNamedVariable(ref model.ExpressionReference, name string) {
	value, valueKnown := a.constantMethodString(ref, 0)
	if valueKnown && invalidMethodVariableName(value) {
		a.methodIssue(ref, "ERA178", fmt.Sprintf("argument 1 for built-in method %q cannot name a variable", ref.Target))
		return
	}
	if name == "VARSIZE" && valueKnown && (a.namedSystemScalar(ref.Owner, value) || a.systemVariablePseudo(ref.Owner, value)) {
		a.methodIssue(ref, "ERA178", fmt.Sprintf("built-in method %q requires an array variable name", ref.Target))
		return
	}
	if name == "VARSIZE" && valueKnown && a.sourcesComplete && strings.EqualFold(strings.TrimSpace(a.config.World), "closed") &&
		!a.namedVariableNameKnown(ref.Owner, value) {
		a.methodIssue(ref, "ERA178", fmt.Sprintf("built-in method %q cannot name an undeclared variable %q", ref.Target, value))
		return
	}
	if name == "VARSIZE" && len(ref.Arguments) == 2 && model.TrimSyntaxSpace(ref.Arguments[1].Source, model.DefaultSyntaxPolicy()) != "" {
		a.checkVarSizeDimension(ref)
	}
}

func (a *Checker) namedVariableNameKnown(owner, name string) bool {
	if _, declared := a.formalStringIndexDeclaration(owner, name); declared {
		return true
	}
	variableName := a.names.Variable(name)
	if value := a.host.Variable(owner, name); value.Status != LookupAbsent {
		return true
	}
	_, _, declared := contracts.SystemVariableDeclaration(variableName)
	available, availableKnown := runtimeSystemVariableAvailable(variableName, a.config.Engine)
	return declared && availableKnown && available
}

func (a *Checker) checkVarSizeDimension(ref model.ExpressionReference) {
	value, valueKnown := a.constantMethodString(ref, 0)
	target, targetKnown := a.namedVariable(ref.Owner, value)
	if !targetKnown {
		target, targetKnown = a.availableSystemDeclaration(ref.Owner, value)
		if targetKnown {
			target.UnknownArray = false
		}
	}
	dimension, dimensionKnown := methodInteger(ref, 1)
	if valueKnown && targetKnown && !target.UnknownArray && dimensionKnown {
		dimension = int(int32(dimension))
		rank := semanticRank(target.Dimensions)
		if !varSizeDimensionInRange(a.loader.Runtime, dimension, rank) {
			a.methodIssue(ref, "ERA178", fmt.Sprintf("argument 2 for built-in method %q cannot select a dimension of the named variable", ref.Target))
		}
	}
}

func varSizeDimensionInRange(runtime model.RuntimeSettings, dimension, rank int) bool {
	if dimension < 0 || rank <= 0 {
		return false
	}
	// VARSIZE normally uses zero-based dimensions. Emuera's optional ERD
	// compatibility setting makes positive dimensions one-based while still
	// accepting zero as the first dimension.
	switch runtime.VarsizeDimConfig {
	case model.TriEnabled:
		return dimension <= rank
	case model.TriDisabled:
		return dimension < rank
	default:
		// An unknown loaded setting must not produce a profile-specific
		// diagnostic at the boundary where either native interpretation is
		// valid. Values below rank are valid in both; values above rank are
		// invalid in both.
		return dimension <= rank
	}
}
