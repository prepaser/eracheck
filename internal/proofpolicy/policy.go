package proofpolicy

import (
	"github.com/prepaser/eracheck/internal/model"
	pkpolicy "github.com/prepaser/eracheck/internal/proofkernel/policy"
)

func Names(settings model.RuntimeSettings) pkpolicy.NamePolicy {
	policy := model.NamePolicyForRuntime(settings)
	return pkpolicy.NamePolicy{
		Variables:         nameMatch(policy.Variables),
		Functions:         nameMatch(policy.Functions),
		Labels:            nameMatch(policy.Labels),
		Configured:        policy.Configured,
		OrdinalIgnoreCase: policy.OrdinalIgnoreCase,
		CommonFold:        policy.CommonFold,
		CultureSensitive:  policy.CultureSensitive,
	}
}

func Syntax(settings model.RuntimeSettings, debug ...bool) pkpolicy.SyntaxPolicy {
	markers := pkpolicy.SourceMarkersNone
	switch settings.Engine {
	case "emuera-em":
		markers = pkpolicy.SourceMarkersModern
	case "emuera-1824":
		markers = pkpolicy.SourceMarkersLegacy
	case "common":
		markers = pkpolicy.SourceMarkersCommon
	}
	triple := pkpolicy.TripleSymbolUnknown
	switch settings.SystemIgnoreTripleSymbol {
	case model.TriEnabled:
		triple = pkpolicy.TripleSymbolLiteral
	case model.TriDisabled:
		triple = pkpolicy.TripleSymbolExpand
	}
	debugMode := len(debug) > 0 && debug[0]
	return pkpolicy.SyntaxPolicy{
		AllowFullWidthSpace:  settings.SystemAllowFullSpace != model.TriDisabled,
		CaseSensitive:        settings.IgnoreCase == model.TriDisabled,
		CommandCaseSensitive: settings.FunctionCaseSensitive(),
		Markers:              markers,
		TripleSymbols:        triple,
		Debug:                debugMode,
		Configured:           settings.Loaded,
	}
}

func nameMatch(value model.NameMatch) pkpolicy.NameMatch {
	switch value {
	case model.NameMatchFold:
		return pkpolicy.NameMatchFold
	case model.NameMatchExact:
		return pkpolicy.NameMatchExact
	default:
		return pkpolicy.NameMatchUnknown
	}
}
