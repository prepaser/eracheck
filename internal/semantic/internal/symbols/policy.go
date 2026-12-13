package symbols

import (
	"sort"
	"strings"
	"unicode"

	"github.com/prepaser/eracheck/internal/contracts"
	"github.com/prepaser/eracheck/internal/model"
	"github.com/prepaser/eracheck/internal/runtimelex"
)

// Policy is the immutable identifier policy selected by the runtime loader.
// It keeps definition normalization separate from call-site normalization.
type Policy struct {
	runtime model.NamePolicy
	engine  string
}

func NewPolicy(settings model.RuntimeSettings) Policy {
	loaded := model.NamePolicyForRuntime(settings)
	variableFold := loaded.Variables == model.NameMatchFold
	return Policy{runtime: model.NamePolicy{
		Variables: loaded.Variables, Functions: loaded.Functions, Labels: loaded.Variables,
		OrdinalIgnoreCase: loaded.OrdinalIgnoreCase, CommonFold: loaded.CommonFold,
		CultureSensitive: (strings.EqualFold(settings.Engine, "emuera-1824") || strings.EqualFold(settings.Engine, "common")) && variableFold,
		Configured:       true,
	}, engine: settings.Engine}
}

func (p Policy) Runtime() model.NamePolicy { return p.runtime }
func (p Policy) labelVariants(raw string) ([]string, bool) {
	return p.NameVariants(model.NameLabels, raw)
}

// NameVariants returns all possible keys and whether there is one certain spelling.
func (p Policy) NameVariants(namespace model.NameNamespace, raw string) ([]string, bool) {
	raw = model.TrimSyntaxSpace(raw, model.DefaultSyntaxPolicy())
	if normalized, known := p.runtime.Normalize(namespace, raw); known {
		return []string{normalized}, true
	}
	if p.runtime.Match(namespace) != model.NameMatchFold || p.runtime.CommonFold && model.CommonFoldAmbiguous(raw) {
		return nil, false
	}
	if !model.CultureAmbiguous(raw) || runtimelex.LegacyCaseMappingAmbiguous(raw) {
		return nil, false
	}
	standard := strings.ToUpper(raw)
	turkish := strings.Map(func(r rune) rune {
		if r == 'i' {
			return '\u0130'
		}
		return unicode.ToUpper(r)
	}, raw)
	return []string{standard, turkish}, false
}

func (p Policy) LabelRelation(left, right string) (bool, bool) {
	left = model.TrimSyntaxSpace(left, model.DefaultSyntaxPolicy())
	right = model.TrimSyntaxSpace(right, model.DefaultSyntaxPolicy())
	if left == "" || right == "" {
		return false, false
	}
	if left == right {
		return true, true
	}
	a, ak := p.labelVariants(left)
	b, bk := p.labelVariants(right)
	if len(a) == 0 || len(b) == 0 {
		return true, false
	}
	for _, x := range a {
		for _, y := range b {
			if x == y {
				return true, ak && bk
			}
		}
	}
	return false, false
}

func (p Policy) LabelMayHavePrefix(name, prefix string) bool {
	name = model.TrimSyntaxSpace(name, model.DefaultSyntaxPolicy())
	prefix = model.TrimSyntaxSpace(prefix, model.DefaultSyntaxPolicy())
	if strings.HasPrefix(name, prefix) {
		return true
	}
	labels, _ := p.labelVariants(name)
	prefixes, _ := p.labelVariants(prefix)
	if len(labels) == 0 || len(prefixes) == 0 {
		return true
	}
	for _, label := range labels {
		for _, candidate := range prefixes {
			if strings.HasPrefix(label, candidate) {
				return true
			}
		}
	}
	return false
}

type LabelPrefixIndex struct {
	policy  Policy
	raw     []string
	folded  []string
	unknown bool
}

func (p Policy) NewLabelPrefixIndex(names []string) LabelPrefixIndex {
	index := LabelPrefixIndex{policy: p}
	for _, name := range names {
		if name == "" {
			index.unknown = true
			continue
		}
		name = model.TrimSyntaxSpace(name, model.DefaultSyntaxPolicy())
		index.raw = append(index.raw, name)
		variants, _ := p.labelVariants(name)
		if len(variants) == 0 {
			index.unknown = true
		}
		index.folded = append(index.folded, variants...)
	}
	sort.Strings(index.raw)
	sort.Strings(index.folded)
	return index
}

func (index LabelPrefixIndex) MayHavePrefix(prefix string) bool {
	if index.unknown {
		return true
	}
	prefix = model.TrimSyntaxSpace(prefix, model.DefaultSyntaxPolicy())
	if hasSortedPrefix(index.raw, prefix) {
		return true
	}
	variants, _ := index.policy.labelVariants(prefix)
	if len(variants) == 0 {
		return len(index.raw) != 0
	}
	for _, variant := range variants {
		if hasSortedPrefix(index.folded, variant) {
			return true
		}
	}
	return false
}

func hasSortedPrefix(names []string, prefix string) bool {
	i := sort.SearchStrings(names, prefix)
	return i < len(names) && strings.HasPrefix(names[i], prefix)
}
func (p Policy) Engine() string { return p.engine }
func (p Policy) Variable(value string) string {
	return p.normalize(model.NameVariables, value)
}
func (p Policy) VariableKnown() bool { return p.runtime.Known(model.NameVariables) }
func (p Policy) Function(value string) string {
	return p.normalize(model.NameFunctions, value)
}
func (p Policy) FunctionKnown() bool { return p.runtime.Known(model.NameFunctions) }
func (p Policy) FunctionDefinition(value string) (string, bool) {
	value = model.TrimSyntaxSpace(value, model.DefaultSyntaxPolicy())
	switch p.runtime.Match(model.NameVariables) {
	case model.NameMatchFold:
		if p.runtime.CultureSensitive && model.LegacyFoldAmbiguous(value) {
			return value, false
		}
		if p.runtime.CommonFold && model.CommonFoldAmbiguous(value) {
			return value, false
		}
		if p.runtime.OrdinalIgnoreCase {
			return model.OrdinalIgnoreCaseFold(value), true
		}
		return strings.ToUpper(value), true
	case model.NameMatchExact:
		return value, true
	default:
		return value, false
	}
}
func (p Policy) FunctionDefinitionKnown(value string) bool {
	_, ok := p.FunctionDefinition(value)
	return ok
}
func (p Policy) FunctionDefinitionOrFunction(value string) string {
	if normalized, ok := p.FunctionDefinition(value); ok {
		return normalized
	}
	return p.Function(value)
}
func (p Policy) ScopeOwner(value string) string {
	return p.FunctionDefinitionOrFunction(value)
}
func (p Policy) VariableReference(value string) string {
	base, owner, ok := SplitQualifiedLocal(value)
	if !ok {
		return p.Variable(value)
	}
	owner = model.TrimSyntaxSpace(owner, model.DefaultSyntaxPolicy())
	if p.FunctionKnown() {
		owner = p.Function(owner)
	}
	return p.Variable(base) + "@" + owner
}
func (p Policy) Label(value string) string { return p.Variable(value) }
func (p Policy) DefinitelyEqualVariable(left, right string) bool {
	left = model.TrimSyntaxSpace(left, model.DefaultSyntaxPolicy())
	right = model.TrimSyntaxSpace(right, model.DefaultSyntaxPolicy())
	if left == right {
		return true
	}
	if p.LegacyCultureAmbiguous(left) || p.LegacyCultureAmbiguous(right) {
		return false
	}
	return p.Variable(left) == p.Variable(right) && p.VariableKnown()
}
func (p Policy) LegacyCultureAmbiguous(value string) bool {
	return p.runtime.CultureSensitive && model.LegacyFoldAmbiguous(value)
}
func (p Policy) EventFunction(value string) bool {
	if !p.EventFunctionKnown(value) {
		return false
	}
	if p.engine == "emuera-em" {
		return contracts.EventFunctionExact(model.TrimSyntaxSpace(value, model.DefaultSyntaxPolicy()))
	}
	normalized := p.Label(value)
	if p.runtime.Variables == model.NameMatchExact && normalized != strings.ToUpper(normalized) {
		return false
	}
	return contracts.EventFunction(normalized)
}

func (p Policy) normalize(namespace model.NameNamespace, value string) string {
	raw := model.TrimSyntaxSpace(value, model.DefaultSyntaxPolicy())
	match := p.runtime.Match(namespace)
	if match == model.NameMatchExact {
		return raw
	}
	if match != model.NameMatchFold {
		return raw
	}
	if p.runtime.CommonFold && model.CommonFoldAmbiguous(raw) || p.runtime.CultureSensitive && runtimelex.LegacyCaseMappingAmbiguous(raw) {
		return raw
	}
	if p.runtime.OrdinalIgnoreCase {
		return model.OrdinalIgnoreCaseFold(raw)
	}
	return strings.ToUpper(raw)
}
func (p Policy) EventFunctionKnown(value string) bool {
	if !p.VariableKnown() {
		return false
	}
	if p.engine != "common" {
		return true
	}
	raw := model.TrimSyntaxSpace(value, model.DefaultSyntaxPolicy())
	normalized := p.Label(raw)
	return !contracts.EventFunction(normalized) || contracts.EventFunctionExact(raw)
}
func (p Policy) SystemFunction(value string) bool {
	raw := model.TrimSyntaxSpace(value, model.DefaultSyntaxPolicy())
	if p.engine == "emuera-em" {
		return contracts.SystemFunctionExact(raw)
	}
	if p.runtime.Functions == model.NameMatchExact && p.Function(raw) != strings.ToUpper(raw) {
		return false
	}
	return contracts.SystemFunction(p.Function(raw))
}

func NormalizeBuiltinNames(source map[string]bool, normalize func(string) string) map[string]bool {
	if len(source) == 0 {
		return nil
	}
	out := make(map[string]bool, len(source))
	for name, enabled := range source {
		if enabled {
			out[normalize(name)] = true
		}
	}
	return out
}

func SplitQualifiedLocal(name string) (string, string, bool) {
	base, owner, ok := strings.Cut(strings.TrimSpace(name), "@")
	if !ok || strings.Contains(owner, "@") || base == "" || owner == "" {
		return "", "", false
	}
	return base, owner, true
}
