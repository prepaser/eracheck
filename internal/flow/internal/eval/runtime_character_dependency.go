package eval

import (
	flowvalue "github.com/prepaser/eracheck/internal/flow/internal/value"

	"strconv"
	"strings"

	"github.com/prepaser/eracheck/internal/proofkernel/contracts"
	pkexpr "github.com/prepaser/eracheck/internal/proofkernel/expr"

	pkpolicy "github.com/prepaser/eracheck/internal/proofkernel/policy"
)

func CharacterArrayIdentityFact(fact string) bool {
	if !strings.HasPrefix(fact, flowvalue.AbstractArrayPrefix) {
		return false
	}
	parts := strings.Split(strings.TrimPrefix(fact, flowvalue.AbstractArrayPrefix), ":")
	if len(parts) < 2 || len(parts) > 3 || parts[0] == "" {
		return false
	}
	spec, known := contracts.SystemVariable(parts[0])
	if !known || spec.Storage != contracts.VariableCharacter || len(parts)-1 < int(spec.Rank) || len(parts)-1 > int(spec.Rank)+1 {
		return false
	}
	for _, part := range parts[1:] {
		index, err := strconv.Atoi(part)
		if err != nil || index < 0 || strconv.Itoa(index) != part {
			return false
		}
	}
	return true
}

func RuntimeFactArrayBase(fact string) (string, bool) {
	if !strings.HasPrefix(fact, flowvalue.AbstractArrayPrefix) {
		return "", false
	}
	rest := strings.TrimPrefix(fact, flowvalue.AbstractArrayPrefix)
	index := strings.IndexByte(rest, ':')
	if index <= 0 {
		return "", false
	}
	return rest[:index], true
}

func RuntimeCharacterImplicit(fact string, policies ...pkpolicy.NamePolicy) bool {
	if !CharacterArrayIdentityFact(fact) {
		return false
	}
	base, _ := RuntimeFactArrayBase(fact)
	var policy pkpolicy.NamePolicy
	if len(policies) != 0 {
		policy = policies[0]
	}
	rank, ok := pkexpr.RuntimeCharacterVariableRankWithPolicy(base, policy)
	return ok && strings.Count(strings.TrimPrefix(fact, flowvalue.AbstractArrayPrefix), ":") == rank
}
