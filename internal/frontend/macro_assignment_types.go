package frontend

import (
	"path/filepath"
	"strings"

	"github.com/prepaser/eracheck/internal/model"
)

type macroAssignmentType uint8

const (
	macroNumeric macroAssignmentType = iota + 1
	macroString
	macroUncertain
)

type macroScope struct{ path, owner string }

type macroAssignmentTypes struct {
	globals   map[string]macroAssignmentType
	locals    map[macroScope]map[string]macroAssignmentType
	owners    map[string]string
	sensitive bool
}

func collectMacroAssignmentTypes(sources []model.SourceFile, policy model.SyntaxPolicy) *macroAssignmentTypes {
	t := &macroAssignmentTypes{globals: map[string]macroAssignmentType{}, locals: map[macroScope]map[string]macroAssignmentType{}, owners: map[string]string{}, sensitive: policy.CaseSensitive}
	for _, source := range sources {
		owner := ""
		depth := 0
		cursor := NewLineCursor(source.Text)
		for {
			line, _, _, _, ok := cursor.NextSpan()
			if !ok {
				break
			}
			raw := strings.TrimSpace(line)
			if len(raw) == 0 {
				continue
			}
			switch raw[0] {
			case '[':
				upper := strings.ToUpper(raw)
				if strings.HasPrefix(upper, "[IF") {
					depth++
				} else if strings.HasPrefix(upper, "[ENDIF") && depth > 0 {
					depth--
				}
				continue
			case '@':
				s := model.ParseStatementWithPolicy(line, policy)
				if s.Kind == model.StatementFunction {
					owner = t.name(s.Name)
					if path, exists := t.owners[owner]; exists && path != source.Path {
						t.owners[owner] = ""
					} else if !exists {
						t.owners[owner] = source.Path
					}
				}
				continue
			case '#':
				if !strings.HasPrefix(strings.ToUpper(raw), "#DIM") {
					continue
				}
			default:
				continue
			}
			d := model.ParseDeclarationWithPolicy(line, policy)
			if !d.Recognized || d.Name == "" {
				continue
			}
			kind := macroDeclarationType(d.Command)
			if depth != 0 || d.Ambiguous || source.DecodingAmbiguous || source.SourceSetAmbiguous {
				kind = macroUncertain
			}
			dst := t.globals
			if !strings.EqualFold(filepath.Ext(source.Path), ".erh") && !d.Has(model.DeclarationGlobal) && !d.Has(model.DeclarationCharaData) {
				key := macroScope{source.Path, owner}
				if t.locals[key] == nil {
					t.locals[key] = map[string]macroAssignmentType{}
				}
				dst = t.locals[key]
			}
			name := t.name(d.Name)
			if old := dst[name]; old != 0 && old != kind {
				kind = macroUncertain
			}
			dst[name] = kind
		}
	}
	return t
}

func (t *macroAssignmentTypes) name(s string) string {
	s = strings.TrimSpace(s)
	if !t.sensitive {
		s = strings.ToUpper(s)
	}
	return s
}

func (t *macroAssignmentTypes) targetType(path, owner, target string) macroAssignmentType {
	target, _, _ = strings.Cut(target, ":")
	target = strings.TrimSpace(target)
	if name, other, ok := strings.Cut(target, "@"); ok {
		target, owner = name, other
		if ownerPath := t.owners[t.name(owner)]; ownerPath != "" {
			path = ownerPath
		} else {
			return macroUncertain
		}
	}
	name := t.name(target)
	if kind := t.locals[macroScope{path, t.name(owner)}][name]; kind != 0 {
		return kind
	}
	return t.globals[name]
}

func (p *sourcePreprocessor) assignmentType(line string, parts model.AssignmentParts) macroAssignmentType {
	if parts.Operator != "=" {
		return 0
	}
	target := line[:parts.Start]
	if len(p.macros) != 0 {
		policy := requestSyntaxPolicy(p.request)
		name, _, _ := strings.Cut(target, ":")
		name, _, _ = strings.Cut(name, "@")
		name = strings.TrimSpace(name)
		ordinal, common := requestUsesOrdinalIgnoreCase(p.request), requestUsesCommonFold(p.request)
		if !policy.CaseSensitive {
			name = macroNameKey(name, ordinal, common)
		}
		if _, ok := p.macros[name]; ok {
			target, _, _, _ = expandMacroTextCountWithOptions(target, p.macros, policy, false, maxMacroExpansions, ordinal, common, false, p.macroTokens)
		}
	}
	if systemStringAssignment(target) {
		return macroString
	}
	if p.request.macroTypes == nil {
		return 0
	}
	owner := ""
	if n := len(p.structure.functions); n != 0 {
		owner = p.builder.Reader().Symbol(p.structure.functions[n-1].Name)
	}
	name, _, _ := strings.Cut(target, ":")
	if !strings.Contains(name, "@") {
		if kind := p.macroCurrent[p.request.macroTypes.name(name)]; kind != 0 {
			return kind
		}
	}
	return p.request.macroTypes.targetType(p.source.Path, owner, target)
}

func macroDeclarationType(command string) macroAssignmentType {
	if command == "#DIMS" {
		return macroString
	}
	return macroNumeric
}

func (p *sourcePreprocessor) recordLocalType(statement model.Statement, policy model.SyntaxPolicy) {
	d := model.ParseDeclarationWithPolicy(statement.Text, policy)
	if !d.Recognized || d.Ambiguous || d.Has(model.DeclarationGlobal) || d.Has(model.DeclarationCharaData) {
		return
	}
	if p.macroCurrent == nil {
		p.macroCurrent = map[string]macroAssignmentType{}
	}
	p.macroCurrent[p.request.macroTypes.name(d.Name)] = macroDeclarationType(d.Command)
}
