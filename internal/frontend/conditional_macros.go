package frontend

import (
	"maps"
	"strings"

	"github.com/prepaser/eracheck/internal/model"
)

type macroEnvironment struct {
	values  map[string]string
	unknown map[string]bool
}

type macroConditional struct {
	start    int
	active   bool
	base     map[string]macroBinding
	current  map[string]bool
	branches []map[string]macroBinding
}

type macroBinding struct {
	value      string
	hasValue   bool
	unknown    bool
	hasUnknown bool
}

func (p *sourcePreprocessor) resolveCondition(name string) model.TriState {
	original := name
	if p.request.Defines != nil {
		if p.request.Defines[name] || p.request.Defines[strings.ToUpper(name)] {
			return model.TriEnabled
		}
		return model.TriDisabled
	}
	if p.request.Runtime.Loaded && p.request.Runtime.IgnoreCase == model.TriUnknown {
		return model.TriUnknown
	}
	if requestUsesCommonFold(p.request) && model.CommonFoldAmbiguous(name) {
		return model.TriUnknown
	}
	if !requestSyntaxPolicy(p.request).CaseSensitive {
		name = macroNameKey(name, requestUsesOrdinalIgnoreCase(p.request), requestUsesCommonFold(p.request))
	}
	if _, exists := p.macros[name]; exists && !p.unknownMacros[name] {
		return model.TriEnabled
	}
	if !p.unknownMacros[name] {
		if enabled, ok := p.request.assumptions[original]; ok {
			if enabled {
				return model.TriEnabled
			}
			return model.TriDisabled
		}
	}
	return model.TriUnknown
}

func (p *sourcePreprocessor) restoreMacros(snapshot macroEnvironment) {
	p.invalidateMacroUncertainty()
	p.macroJoinInitialized = false
	clear(p.macroJoinDirty)
	clear(p.macros)
	clear(p.unknownMacros)
	maps.Copy(p.macros, snapshot.values)
	maps.Copy(p.unknownMacros, snapshot.unknown)
}

func (p *sourcePreprocessor) macroBinding(name string) macroBinding {
	value, hasValue := p.macros[name]
	unknown, hasUnknown := p.unknownMacros[name]
	return macroBinding{value, hasValue, unknown, hasUnknown}
}

func (p *sourcePreprocessor) setMacroBinding(name string, binding macroBinding) {
	if p.macroJoinDirty == nil {
		p.macroJoinDirty = map[string]bool{}
	}
	p.macroJoinDirty[name] = true
	if binding.hasValue {
		if p.macros == nil {
			p.macros = map[string]string{}
		}
		p.macros[name] = binding.value
	} else {
		delete(p.macros, name)
	}
	if binding.hasUnknown {
		if p.unknownMacros == nil {
			p.unknownMacros = map[string]bool{}
		}
		p.unknownMacros[name] = binding.unknown
	} else {
		delete(p.unknownMacros, name)
	}
}

func (p *sourcePreprocessor) prepareMacroMutation(name string) {
	if p.macroJoinDirty == nil {
		p.macroJoinDirty = map[string]bool{}
	}
	p.macroJoinDirty[name] = true
	for i := range p.macroBranches {
		branch := &p.macroBranches[i]
		if !branch.active {
			continue
		}
		if branch.base == nil {
			branch.base = map[string]macroBinding{}
			branch.current = map[string]bool{}
		}
		if _, recorded := branch.base[name]; !recorded {
			branch.base[name] = p.macroBinding(name)
		}
		branch.current[name] = true
	}
}

func (p *sourcePreprocessor) normalizeMacroJoin() {
	if !p.macroJoinInitialized {
		if p.macroJoinDirty == nil {
			p.macroJoinDirty = map[string]bool{}
		}
		for name := range p.unknownMacros {
			p.macroJoinDirty[name] = true
		}
		p.macroJoinInitialized = true
	}
	changed := false
	for name := range p.macroJoinDirty {
		unknown, exists := p.unknownMacros[name]
		_, hasValue := p.macros[name]
		if !exists || !hasValue && unknown {
			delete(p.macroJoinDirty, name)
			continue
		}
		if !changed {
			p.invalidateMacroUncertainty()
			changed = true
		}
		p.prepareMacroMutation(name)
		delete(p.macros, name)
		p.unknownMacros[name] = true
		delete(p.macroJoinDirty, name)
	}
}

func (p *sourcePreprocessor) finishMacroBranch(branch *macroConditional, capture bool) {
	var changes map[string]macroBinding
	for name := range branch.current {
		binding := p.macroBinding(name)
		if capture && binding != branch.base[name] {
			if changes == nil {
				changes = map[string]macroBinding{}
			}
			changes[name] = binding
		}
		p.setMacroBinding(name, branch.base[name])
	}
	if len(branch.current) != 0 {
		p.invalidateMacroUncertainty()
		clear(branch.current)
	}
	if capture {
		branch.branches = append(branch.branches, changes)
	}
}

func (p *sourcePreprocessor) joinConditionalMacros(branch macroConditional) {
	for name, base := range branch.base {
		var value string
		equal, present := true, false
		for i, changes := range branch.branches {
			binding, changed := changes[name]
			if !changed {
				binding = base
			}
			present = present || binding.hasValue || binding.hasUnknown
			if i == 0 {
				value = binding.value
			}
			equal = equal && binding.hasValue && !binding.unknown && binding.value == value
		}
		joined := macroBinding{}
		if len(branch.branches) > 0 && equal {
			joined = macroBinding{value: value, hasValue: true}
		} else if present {
			joined = macroBinding{unknown: true, hasUnknown: true}
		}
		p.setMacroBinding(name, joined)
	}
	if len(branch.base) != 0 {
		p.invalidateMacroUncertainty()
	}
	p.normalizeMacroJoin()
}

func (p *sourcePreprocessor) updateConditional(line, directive string, at model.Location) model.CFGCommand {
	if !conditionalBoundary(directive) || !strings.HasPrefix(line, "[") || !strings.HasSuffix(line, "]") {
		return model.CFGNone
	}
	opening := strings.HasPrefix(directive, "IF_")
	oldDepth := p.conditions.Depth()
	var previous conditionalFrame
	if oldDepth > 0 {
		previous = p.conditions.frames[oldDepth-1]
	}
	if oldDepth > 0 && !opening && p.conditions.canTransition(directive) {
		branch := &p.macroBranches[oldDepth-1]
		if branch.active {
			p.finishMacroBranch(branch, previous.current != model.TriDisabled)
		}
	}
	resolve := p.resolveCondition
	native := model.TrimSyntaxSpace(line[1:len(line)-1], requestSyntaxPolicy(p.request))
	if native == "IF_DEBUG" || native == "IF_NDEBUG" {
		resolve = func(string) model.TriState {
			if p.request.Debug == (native == "IF_DEBUG") {
				return model.TriEnabled
			}
			return model.TriDisabled
		}
	}
	issues := p.conditions.UpdateResolved(line, directive, at, resolve)
	if p.caseAmbiguous {
		p.conditions.MarkSyntaxAmbiguous()
	} else {
		p.candidates = append(p.candidates, issues...)
	}
	if len(issues) != 0 {
		return model.CFGNone
	}
	if opening {
		branch := macroConditional{start: len(p.lines)}
		if p.conditions.Current() == model.TriUnknown {
			branch.active = true
		}
		p.macroBranches = append(p.macroBranches, branch)
	} else if directive == "ENDIF" {
		branch := p.macroBranches[oldDepth-1]
		p.macroBranches = p.macroBranches[:oldDepth-1]
		if branch.active {
			if previous.taken != model.TriEnabled {
				branch.branches = append(branch.branches, nil)
			}
			p.joinConditionalMacros(branch)
			return model.CFGPPFinal
		}
		return model.CFGNone
	} else if p.conditions.Current() == model.TriUnknown {
		branch := &p.macroBranches[oldDepth-1]
		if !branch.active {
			branch.active = true
			if branch.start < len(p.lines) {
				p.lines[branch.start].CFGCommand = model.CFGPPIf
				p.lines[branch.start].ConditionalDepth++
			}
		}
	}
	last := &p.macroBranches[len(p.macroBranches)-1]
	if !last.active {
		return model.CFGNone
	}
	switch {
	case opening:
		return model.CFGPPIf
	case directive == "ELSE":
		return model.CFGPPElse
	default:
		return model.CFGPPElseIf
	}
}

func (p *sourcePreprocessor) markNestedConditionalEffect() {
	if len(p.macroBranches) < 2 {
		return
	}
	for _, parent := range p.macroBranches[:len(p.macroBranches)-1] {
		if !parent.active || parent.start >= len(p.lines) {
			continue
		}
		if !p.conditionalFlowUncertain {
			p.barrierOpen = p.lines[parent.start].Line
		}
		p.conditionalFlowUncertain = true
		if p.builder != nil {
			p.builder.UpdateStatement(p.lines[parent.start].Statement, func(record *model.StatementRecord) {
				record.Flags &^= model.StatementConditionalPresence
			})
		}
	}
}

func joinMacroBranches(branches []macroEnvironment) macroEnvironment {
	out := macroEnvironment{values: map[string]string{}, unknown: map[string]bool{}}
	if len(branches) == 0 {
		return out
	}
	for _, branch := range branches {
		for name := range branch.values {
			out.unknown[name] = true
		}
		for name := range branch.unknown {
			out.unknown[name] = true
		}
	}
	for name := range out.unknown {
		value, exists := branches[0].values[name]
		equal := exists && !branches[0].unknown[name]
		for _, branch := range branches[1:] {
			other, present := branch.values[name]
			equal = equal && present && !branch.unknown[name] && value == other
		}
		if equal {
			out.values[name] = value
			delete(out.unknown, name)
		}
	}
	return out
}
