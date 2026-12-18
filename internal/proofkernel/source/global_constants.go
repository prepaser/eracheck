package source

import (
	"strings"

	"github.com/prepaser/eracheck/internal/proofkernel/policy"
	"github.com/prepaser/eracheck/internal/proofkernel/value"
)

type globalConstant struct {
	fields      []string
	initializer string
	eligible    bool
	stringArray bool
	evaluated   bool
	value       value.Value
}

type globalConstants struct {
	declarations map[string]*globalConstant
	names        policy.NamePolicy
	builtin      builtinResolver
}

func collectGlobalConstants(files []File, names policy.NamePolicy, builtin builtinResolver) *globalConstants {
	result := &globalConstants{declarations: map[string]*globalConstant{}, names: names, builtin: builtin}
	for _, file := range files {
		if !strings.HasSuffix(strings.ToLower(file.Identity), ".erh") {
			continue
		}
		for _, line := range file.Lines {
			if strings.HasPrefix(sourceTrimSpace(line.Text), "@") {
				break
			}
			if line.Ambiguous && !line.ConditionalOnly {
				return &globalConstants{}
			}
			if !line.Active && !line.Ambiguous {
				continue
			}
			command, rest := sourceCommand(line.Text)
			if command != "#DIM" && command != "#DIMS" {
				if line.Ambiguous && !declarationFreeOutput(line) {
					return &globalConstants{}
				}
				continue
			}
			before, initializer := splitTopLevelEqual(rest)
			fields := splitTopLevel(before, ',')
			head, valid := parseSourceDeclarationHead(fields[0], names)
			if !valid {
				return &globalConstants{}
			}
			candidate := &globalConstant{
				fields: fields[1:], initializer: initializer,
				eligible:    head.constant && !head.other && initializer != "" && line.Active && line.ID != 0 && !line.Ambiguous && line.ConditionalDepth == 0 && !sourceSharpAmbiguous(line.Text),
				stringArray: command == "#DIMS",
			}
			if previous, exists := result.declarations[head.name]; exists {
				previous.eligible = false
			} else {
				result.declarations[head.name] = candidate
			}
		}
	}
	return result
}

func (g *globalConstants) lookup(name string) (value.Value, bool) {
	entry := g.declarations[name]
	if entry == nil || !entry.eligible {
		return value.Unknown(), false
	}
	if !entry.evaluated {
		// Recursive lookups see an unknown value until evaluation completes.
		entry.evaluated = true
		_, v, ok := sourceDeclarationValuesWithLookup(entry.fields, entry.initializer, entry.stringArray, g.names, g.lookup, true, g.builtin)
		if ok {
			entry.value = v
		}
	}
	return entry.value, entry.value.Tracked()
}
