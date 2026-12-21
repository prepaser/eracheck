package source

import (
	"path/filepath"
	"reflect"
	"slices"
	"strings"

	"github.com/prepaser/eracheck/internal/runtimelex"
)

// ConditionalUnit identifies a physical function and selected guard sections.
type ConditionalUnit struct {
	File        int
	First, Last uint32
	Names       []string
	Sections    []ConditionalSection
}

type ConditionalSection struct{ First, Last uint32 }

type ConditionalUnitGroup struct {
	Names []string
	Units []ConditionalUnit
}

// ConditionalUnitGroups connects nested and repeated guards. Independent
// regions in one function can be checked with the others still unknown.
func ConditionalUnitGroups(raws []ConditionalFile) ([]ConditionalUnitGroup, bool) {
	known, ok := simpleMacroDefinitions(raws)
	if !ok {
		return nil, false
	}
	var units []ConditionalUnit
	for file, raw := range raws {
		lines := raw.lines
		if len(lines) == 1 && lines[0] == "" {
			continue
		}
		first, depth, section, firstUnit := -1, 0, -1, len(units)
		finish := func(last int) {
			for i := firstUnit; i < len(units); i++ {
				units[i].Last = uint32(last)
			}
			firstUnit = len(units)
		}
		for i, rawLine := range lines {
			line := strings.TrimSpace(rawLine)
			if strings.HasPrefix(line, ";") {
				continue
			}
			if line == "{" || line == "}" {
				return nil, false
			}
			if strings.HasPrefix(line, "@") {
				if depth != 0 {
					return nil, false
				}
				finish(i)
				first = i
				continue
			}
			if !strings.HasPrefix(line, "[") || !strings.HasSuffix(line, "]") {
				continue
			}
			kind, _ := parseGuard(line[1:len(line)-1], raw.fullWidth)
			switch {
			case kind.Opens():
				if first < 0 {
					return nil, false
				}
				if depth == 0 {
					section = i
				}
				depth++
			case kind == runtimelex.DirectiveElseIf, kind == runtimelex.DirectiveElse:
				if depth == 0 {
					return nil, false
				}
			case kind == runtimelex.DirectiveEndIf:
				depth--
				if depth < 0 {
					return nil, false
				}
				if depth == 0 {
					names, valid := conditionalNames([]ConditionalFile{{lines: lines[section : i+1], fullWidth: raw.fullWidth}}, known)
					if !valid {
						return nil, false
					}
					if len(names) != 0 {
						units = append(units, ConditionalUnit{File: file, First: uint32(first + 1), Names: names, Sections: []ConditionalSection{{First: uint32(section + 1), Last: uint32(i + 1)}}})
					}
				}
			default:
				return nil, false
			}
		}
		if depth != 0 {
			return nil, false
		}
		finish(len(lines))
	}
	if len(units) == 0 {
		return nil, false
	}
	parent := make([]int, len(units))
	for i := range parent {
		parent[i] = i
	}
	var find func(int) int
	find = func(i int) int {
		if parent[i] != i {
			parent[i] = find(parent[i])
		}
		return parent[i]
	}
	seen := make(map[string]int)
	for i, unit := range units {
		for _, name := range unit.Names {
			key := strings.ToUpper(name)
			if prev, ok := seen[key]; ok {
				parent[find(i)] = find(prev)
			} else {
				seen[key] = i
			}
		}
	}
	var groups []ConditionalUnitGroup
	indexes := make(map[int]int)
	for i, unit := range units {
		root := find(i)
		pos, ok := indexes[root]
		if !ok {
			pos = len(groups)
			indexes[root] = pos
			groups = append(groups, ConditionalUnitGroup{})
		}
		g := &groups[pos]
		index := -1
		for j, prior := range g.Units {
			if prior.File == unit.File && prior.First == unit.First {
				index = j
				break
			}
		}
		if index < 0 {
			g.Units = append(g.Units, unit)
		} else {
			g.Units[index].Sections = append(g.Units[index].Sections, unit.Sections...)
		}
		for _, name := range unit.Names {
			if !slices.Contains(g.Names, name) {
				g.Names = append(g.Names, name)
			}
		}
	}
	return groups, true
}

func ConditionalUnitGroupForChoice(raws []ConditionalFile, choice map[string]bool) (ConditionalUnitGroup, bool) {
	groups, ok := ConditionalUnitGroups(raws)
	if !ok {
		return ConditionalUnitGroup{}, false
	}
	for _, g := range groups {
		if len(g.Names) != len(choice) {
			continue
		}
		matched := true
		for _, n := range g.Names {
			if _, ok := choice[n]; !ok {
				matched = false
				break
			}
		}
		if matched {
			return g, true
		}
	}
	return ConditionalUnitGroup{}, false
}

type unitReader struct {
	source Reader
	file   int
	lines  []Line
}

func (r unitReader) FileCount() int            { return 1 }
func (r unitReader) FileIdentity(int) string   { return r.source.FileIdentity(r.file) }
func (r unitReader) FileLineCount(int) int     { return len(r.lines) }
func (r unitReader) FileLine(_, line int) Line { return r.lines[line] }

func VerifyConditionalUnitGroup(raws []ConditionalFile, choice map[string]bool, original, reader Reader, debug bool, replacement string) bool {
	group, ok := ConditionalUnitGroupForChoice(raws, choice)
	if !ok || original == nil || reader == nil || original.FileCount() != len(raws) || reader.FileCount() != len(raws) {
		return false
	}
	known, ok := simpleMacroDefinitions(raws)
	if !ok {
		return false
	}
	values := simpleMacroValues(raws)
	for file, raw := range raws {
		if original.FileIdentity(file) != reader.FileIdentity(file) {
			return false
		}
		if strings.EqualFold(filepath.Ext(reader.FileIdentity(file)), ".erh") {
			if !simpleMacroHeader(raw, original, file) || !simpleMacroHeader(raw, reader, file) {
				return false
			}
			continue
		}
		if hasMacroMutation(raw) || original.FileLineCount(file) != reader.FileLineCount(file) {
			return false
		}
		selected := func(line uint32) bool {
			for _, u := range group.Units {
				if u.File != file {
					continue
				}
				for _, section := range u.Sections {
					if line >= section.First && line <= section.Last {
						return true
					}
				}
			}
			return false
		}
		forward, reverse := map[uint32]uint32{}, map[uint32]uint32{}
		for i := 0; i < original.FileLineCount(file); i++ {
			a, b := original.FileLine(file, i), reader.FileLine(file, i)
			if selected(a.Line) {
				if !selected(b.Line) {
					return false
				}
				continue
			}
			ag, bg := a.GuardGroup, b.GuardGroup
			if (ag == 0) != (bg == 0) {
				return false
			}
			if ag != 0 {
				if old, ok := forward[ag]; ok && old != bg {
					return false
				}
				if old, ok := reverse[bg]; ok && old != ag {
					return false
				}
				forward[ag], reverse[bg] = bg, ag
			}
			a.ID, b.ID = 0, 0
			a.GuardGroup, b.GuardGroup = 0, 0
			if a != b {
				return false
			}
		}
		if left, lok := original.(guardedRegionReader); lok {
			right, rok := reader.(guardedRegionReader)
			if !rok {
				return false
			}
			var a, b []GuardRegion
			for i := 0; i < left.FileGuardRegionCount(file); i++ {
				_, v := left.FileGuardRegion(file, i)
				if !selected(v.First) {
					a = append(a, v)
				}
			}
			for i := 0; i < right.FileGuardRegionCount(file); i++ {
				_, v := right.FileGuardRegion(file, i)
				if !selected(v.First) {
					b = append(b, v)
				}
			}
			if !reflect.DeepEqual(a, b) {
				return false
			}
		}
		physical := raw.lines
		for _, u := range group.Units {
			if u.File != file {
				continue
			}
			for _, section := range u.Sections {
				if section.First == 0 || section.Last > uint32(len(physical)) {
					return false
				}
				var rows []Line
				for i := 0; i < reader.FileLineCount(file); i++ {
					line := reader.FileLine(file, i)
					if line.Line >= section.First && line.Line <= section.Last {
						line.Line -= section.First - 1
						line.EndLine -= section.First - 1
						rows = append(rows, line)
					}
				}
				fragment := ConditionalFile{lines: physical[section.First-1 : section.Last], fullWidth: raw.fullWidth}
				if !verifyConditionalSelection(fragment, unitReader{reader, file, rows}, 0, choice, known, values, debug, replacement) {
					return false
				}
			}
		}
	}
	return true
}
