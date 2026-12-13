package ir

import (
	"strings"

	pkpolicy "github.com/prepaser/eracheck/internal/proofkernel/policy"
)

func FormalTargetForName(name string, policies ...pkpolicy.NamePolicy) string {
	name = strings.TrimSpace(name)
	var policy pkpolicy.NamePolicy
	if len(policies) > 0 {
		policy = policies[0]
	}
	target, ok := policy.Normalize(pkpolicy.NameVariables, name)
	if !ok && policy.Configured {
		return ""
	}
	if !ok {
		target = strings.ToUpper(name)
	}
	if target == "" {
		return ""
	}
	if !strings.Contains(target, ":") {
		target += ":0"
	}
	return target
}
