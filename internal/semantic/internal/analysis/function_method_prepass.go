package analysis

import (
	"strings"

	"github.com/prepaser/eracheck/internal/model"
	"github.com/prepaser/eracheck/internal/semantic/internal/symbols"
)

// A possible user method can shadow a builtin. Only an unambiguous header
// supplies a return type before the function table is complete.
func functionMethods(project model.Project, policy symbols.Policy, verified map[string]model.Location, ambiguous map[string]bool) (map[string]bool, map[string]bool) {
	possible := make(map[string]bool)
	seen := make(map[string]bool)
	var returns map[string]bool
	if project.SourcesComplete() && !project.SourceSetAmbiguous() && policy.FunctionKnown() {
		returns = make(map[string]bool)
	}
	for _, source := range project.SourceView() {
		script := !isHeader(source)
		if script && (source.DecodingAmbiguous || source.SourceSetAmbiguous || source.LoaderEffectsOpaque || project.LoaderFacts().RepeatedSources[source.Path] > 1) {
			returns = nil
		}
		name := ""
		valid := false
		for _, line := range source.Lines {
			uncertain := line.Ambiguous || line.ConditionalDepth != 0
			if uncertain && name != "" {
				possible[name] = true
				delete(returns, name)
				valid = false
			}
			if line.Statement == 0 || !line.Analyze && !uncertain {
				continue
			}
			record, parsed := source.IR.Statement(line.Statement)
			if name == "" && parsed && record.Kind != model.StatementFunction {
				continue
			}
			statement := source.StatementAt(line.Statement)
			certain := parsed && !uncertain && record.Flags&(model.StatementSyntaxInvalid|model.StatementFlowInvalid|model.StatementUncertainOperands) == 0
			if statement.Kind == model.StatementFunction {
				key, known := policy.FunctionDefinition(statement.Name)
				if !known {
					possible[strings.ToUpper(key)] = true
					if script {
						returns = nil
					}
				}
				if uncertain {
					possible[key] = true
				}
				provider, selected := verified[key]
				selected = selected && !ambiguous[key]
				shadowed := selected && certain && line.Analyze && (provider.File != source.Path || provider.Line != int(line.Line))
				duplicate := seen[key]
				if script && !shadowed {
					seen[key] = true
					if duplicate || !certain {
						delete(returns, key)
					}
				}
				if line.Analyze {
					name = key
					valid = script && !shadowed && returns != nil && known && !duplicate && certain && key != "" &&
						!line.FunctionScopeCertain && !line.FunctionNameAmbiguous && !policy.SystemFunction(statement.Name) &&
						!startsWithDigit(statement.Name) && model.IsFunctionIdentifier(statement.Name) &&
						policy.Function(statement.Name) == key && readFunctionHeader(source.IR, line.Statement).Error == ""
				}
				continue
			}
			if !line.Analyze || name == "" {
				continue
			}
			if !certain {
				possible[name] = true
				delete(returns, name)
				valid = false
			}
			if statement.Kind != model.StatementDirective {
				if !uncertain {
					name = ""
				}
				continue
			}
			if statement.Command == "#FUNCTION" || statement.Command == "#FUNCTIONS" {
				possible[name] = true
				if _, exists := returns[name]; valid && exists {
					delete(returns, name)
					valid = false
				} else if valid {
					returns[name] = statement.Command == "#FUNCTIONS"
				}
			}
		}
	}
	return possible, returns
}
