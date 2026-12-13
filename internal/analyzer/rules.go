package analyzer

import "github.com/prepaser/eracheck/internal/contracts"

//go:generate go run ./rulegen

type RuleStatus = contracts.RuleStatus
type RuleSpec = contracts.RuleSpec

const (
	Production  = contracts.Production
	Quarantined = contracts.Quarantined
)

func Rule(code string) (RuleSpec, bool) {
	return contracts.Rule(code)
}

func Rules() []RuleSpec {
	return contracts.Rules()
}

func RuleTableMarkdown(severity Severity) string {
	return contracts.RuleTableMarkdown(severity)
}
