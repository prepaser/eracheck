package frontend

import (
	"maps"
	"strings"

	"github.com/prepaser/eracheck/internal/model"
)

func agreedDecodedDefines(first, second string) map[string]string {
	parse := func(source string) ([][2]string, map[string]bool, bool) {
		var definitions [][2]string
		unknown := map[string]bool{}
		for line := range strings.SplitSeq(source, "\n") {
			trimmed := strings.TrimSpace(line)
			if strings.HasPrefix(trimmed, ";#;") || strings.HasPrefix(trimmed, ";^;") {
				return nil, nil, false
			}
			if after, ok := strings.CutPrefix(trimmed, ";!;"); ok {
				trimmed = strings.TrimSpace(after)
				command := model.ParseStatement(trimmed).Command
				if command == "#DIM" || command == "#DIMS" {
					continue
				}
				return nil, nil, false
			}
			body, _, _ := strings.Cut(line, ";")
			body = strings.TrimSpace(body)
			if body == "" {
				continue
			}
			command := model.ParseStatement(body).Command
			if command == "#DIM" || command == "#DIMS" {
				continue
			}
			if strings.ContainsAny(body, "\"'\\") {
				name, _, ok := MacroDeclaration(line)
				if !ok {
					return nil, nil, false
				}
				unknown[name] = true
				continue
			}
			for _, c := range body {
				if c > 127 {
					name, _, ok := MacroDeclaration(line)
					if !ok {
						return nil, nil, false
					}
					unknown[name] = true
					body = ""
					break
				}
			}
			if body == "" {
				continue
			}
			name, value, ok := MacroDeclaration(body)
			if !ok {
				return nil, nil, false
			}
			definitions = append(definitions, [2]string{name, value})
		}
		return definitions, unknown, true
	}
	definitions, unknown, valid := parse(first)
	other, otherUnknown, otherValid := parse(second)
	if !valid || !otherValid || !maps.Equal(unknown, otherUnknown) || len(definitions) == 0 || len(definitions) != len(other) {
		return nil
	}
	agreed := make(map[string]string, len(definitions))
	for i, definition := range definitions {
		if definition != other[i] {
			return nil
		}
		if value, exists := agreed[definition[0]]; exists && value != definition[1] {
			return nil
		}
		if unknown[definition[0]] || otherUnknown[definition[0]] {
			continue
		}
		agreed[definition[0]] = definition[1]
	}
	return agreed
}

type macroUncertaintyCache struct {
	policy  model.SyntaxPolicy
	valid   bool
	markers map[string]string
}

func (p *sourcePreprocessor) invalidateMacroUncertainty() {
	p.uncertainCache = macroUncertaintyCache{}
}

func (p *sourcePreprocessor) uncertainMacroMarkers(policy model.SyntaxPolicy) map[string]string {
	if p.uncertainCache.valid && p.uncertainCache.policy == policy {
		return p.uncertainCache.markers
	}
	uncertain := p.uncertainMacroNames(policy)
	markers := make(map[string]string, len(uncertain))
	for name := range uncertain {
		markers[name] = name + "__UNCERTAIN_MACRO"
	}
	p.uncertainCache = macroUncertaintyCache{policy: policy, valid: true, markers: markers}
	return markers
}

func (p *sourcePreprocessor) uncertainMacroNames(policy model.SyntaxPolicy) map[string]bool {
	uncertain := make(map[string]bool, len(p.unknownMacros))
	for name := range p.unknownMacros {
		uncertain[name] = true
	}
	propagateMacroUncertainty(p.macros, uncertain, policy, requestUsesOrdinalIgnoreCase(p.request), requestUsesCommonFold(p.request))
	return uncertain
}

func propagateMacroUncertainty(values map[string]string, uncertain map[string]bool, policy model.SyntaxPolicy, ordinalIgnoreCase, commonFold bool) {
	if len(uncertain) == 0 {
		return
	}
	dependents := make(map[string][]string, len(values))
	for name, source := range values {
		seen := make(map[string]struct{})
		visitMacroDependencies(source, policy, ordinalIgnoreCase, commonFold, func(dependency string) {
			if _, exists := seen[dependency]; exists {
				return
			}
			if _, defined := values[dependency]; !defined && !uncertain[dependency] {
				return
			}
			seen[dependency] = struct{}{}
			dependents[dependency] = append(dependents[dependency], name)
		})
	}
	queue := make([]string, 0, len(uncertain))
	for name := range uncertain {
		queue = append(queue, name)
	}
	for index := 0; index < len(queue); index++ {
		for _, name := range dependents[queue[index]] {
			if !uncertain[name] {
				uncertain[name] = true
				queue = append(queue, name)
			}
		}
	}
}

func visitMacroDependencies(source string, policy model.SyntaxPolicy, ordinalIgnoreCase, commonFold bool, visit func(string)) {
	for _, atom := range lexMacroAtoms(source, policy, false, true) {
		if !atom.word {
			continue
		}
		name := atom.text
		if !policy.CaseSensitive {
			name = macroNameKey(name, ordinalIgnoreCase, commonFold)
		}
		visit(name)
	}
}
