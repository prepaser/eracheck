package analysis

import (
	"strings"

	"github.com/prepaser/eracheck/internal/model"
	"github.com/prepaser/eracheck/internal/semantic/internal/symbols"
)

func possibleExpressionMethods(project model.Project, policy symbols.Policy) map[string]bool {
	possible := map[string]bool{}
	for _, source := range project.SourceView() {
		name := ""
		headerOpen := false
		mark := func(raw string) string {
			normalized, known := policy.FunctionDefinition(raw)
			if !known {
				possible[strings.ToUpper(normalized)] = true
			}
			return normalized
		}
		for _, line := range source.Lines {
			uncertain := line.Ambiguous || line.ConditionalDepth != 0
			if line.Statement == 0 {
				if uncertain && headerOpen && name != "" {
					possible[name] = true
				}
				continue
			}
			statement := source.StatementAt(line.Statement)
			if !line.Analyze {
				if uncertain {
					if headerOpen && name != "" {
						possible[name] = true
					}
					if statement.Kind == model.StatementFunction {
						possible[mark(statement.Name)] = true
					}
				}
				continue
			}
			if statement.Kind == model.StatementFunction {
				if uncertain && headerOpen && name != "" {
					possible[name] = true
				}
				name, headerOpen = mark(statement.Name), true
				if uncertain {
					possible[name] = true
				}
				continue
			}
			if !headerOpen || name == "" {
				continue
			}
			if record, ok := source.IR.Statement(line.Statement); uncertain || ok && record.Flags&(model.StatementSyntaxInvalid|model.StatementFlowInvalid|model.StatementUncertainOperands) != 0 {
				possible[name] = true
			}
			if statement.Kind == model.StatementDirective {
				if statement.Command == "#FUNCTION" || statement.Command == "#FUNCTIONS" {
					possible[name] = true
				}
				continue
			}
			if !uncertain {
				headerOpen = false
			}
		}
	}
	return possible
}
