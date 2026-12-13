package proof

import (
	floweval "github.com/prepaser/eracheck/internal/flow/internal/eval"
	flowvalue "github.com/prepaser/eracheck/internal/flow/internal/value"

	"strings"
)

func incomingConditionDependencies(dependencies string) (map[string]bool, bool) {
	pending := map[string]bool{}
	for _, dependency := range strings.Split(dependencies, "\x1f") {
		switch {
		case dependency == flowvalue.AbstractExistCSVDependency, dependency == floweval.AbstractERDDependency:
			continue
		case strings.HasPrefix(dependency, "$STATE:"):
			pending[dependency] = true
		case flowvalue.ExactOrdinaryArrayFact(dependency), floweval.CharacterArrayIdentityFact(dependency):
			pending[dependency] = true
		case strings.HasPrefix(dependency, flowvalue.FunctionDependencyPrefix),
			strings.HasPrefix(dependency, "$EXISTVAR:"), dependency == "GAMEBASE_DEFAULTCHARA",
			strings.HasPrefix(dependency, "$"):
			return nil, false
		default:
			pending[dependency] = true
		}
	}
	return pending, true
}
