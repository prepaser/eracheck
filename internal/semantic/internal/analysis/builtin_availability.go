package analysis

import (
	"fmt"

	"github.com/prepaser/eracheck/internal/contracts"
	"github.com/prepaser/eracheck/internal/model"
)

func (a *projectAnalyzer) unavailableBuiltin(spec contracts.BuiltinSpec, name string, kind contracts.BuiltinKind) bool {
	if a.customBuiltin(name) || a.config.Engine != "emuera-em" && a.config.Engine != "emuera-1824" {
		return false
	}
	em, old := spec.EmueraEM, spec.Emuera1824
	if kind == contracts.BuiltinCommand {
		em = contracts.BuiltinCommandAvailable(spec, "emuera-em")
		old = contracts.BuiltinCommandAvailable(spec, "emuera-1824")
	}
	return (em || old) && (a.config.Engine == "emuera-em" && !em || a.config.Engine == "emuera-1824" && !old)
}

func unavailableBuiltinCandidate(at model.Location, kind, name, engine string) model.DiagnosticCandidate {
	return model.DiagnosticCandidate{At: at, Code: "ERA213", Message: fmt.Sprintf("%s %q is not registered in selected runtime %q", kind, name, engine)}
}
