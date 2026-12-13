package frontend

import (
	"maps"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/prepaser/eracheck/internal/model"
)

type macroOrderPlan struct {
	entries map[string]macroEnvironment
	final   macroEnvironment
	replay  bool
}

type macroReplayResult struct {
	environment macroEnvironment
	defined     map[string]bool
	ambiguous   map[string]bool
}

func buildMacroOrderPlan(request Request, sources []model.SourceFile) (macroOrderPlan, bool) {
	if !request.Runtime.Loaded || request.Runtime.SortWithFilename != model.TriEnabled || !macroOrderReplaySupported(request, sources) || request.Root == "" {
		return macroOrderPlan{}, false
	}
	orders := make([][]int, 0, 2)
	seen := map[string]bool{}
	pathsByOrder := request.sourceOrder.orders
	if len(pathsByOrder) == 0 {
		pathsByOrder = sourceOrdersFromLoaded(request.Root, sources, request.Runtime.SortWithFilename)
	}
	if len(pathsByOrder) == 0 {
		return macroOrderPlan{}, false
	}
	byPath := make(map[string]int, len(sources))
	for index, source := range sources {
		byPath[source.Path] = index
	}
	for _, paths := range pathsByOrder {
		indices := make([]int, 0, len(paths))
		for _, path := range paths {
			index, ok := byPath[path]
			if !ok {
				return macroOrderPlan{}, false
			}
			indices = append(indices, index)
		}
		if len(indices) != len(sources) {
			return macroOrderPlan{}, false
		}
		key := orderKey(indices)
		if !seen[key] {
			seen[key] = true
			orders = append(orders, indices)
		}
	}
	if len(orders) == 0 {
		return macroOrderPlan{}, false
	}
	if len(orders) == 1 {
		return macroOrderPlan{}, true
	}
	entries := make(map[string][]macroEnvironment, len(sources))
	finals := make([]macroEnvironment, 0, len(orders))
	for _, order := range orders {
		values := map[string]string{}
		unknown := map[string]bool{}
		for _, index := range order {
			source := sources[index]
			if !strings.EqualFold(filepath.Ext(source.Path), ".erh") {
				continue
			}
			text := applyRenameSource(request, source.Text)
			environment := macroEnvironment{values: values, unknown: unknown}
			entries[source.Path] = append(entries[source.Path], macroEnvironmentForSource(text, request, environment))
			replay := replayMacroSourceInPlace(source, text, request, environment)
			values, unknown = replay.environment.values, replay.environment.unknown
		}
		finals = append(finals, macroEnvironment{values: values, unknown: unknown})
	}
	plan := macroOrderPlan{entries: make(map[string]macroEnvironment, len(entries)), replay: true}
	for path, alternatives := range entries {
		plan.entries[path] = joinMacroBranches(alternatives)
	}
	plan.final = joinMacroBranches(finals)
	return plan, true
}

func macroEnvironmentForSource(source string, request Request, environment macroEnvironment) macroEnvironment {
	result := macroEnvironment{values: map[string]string{}, unknown: map[string]bool{}}
	policy := requestSyntaxPolicy(request)
	visited := map[string]bool{}
	var names []string
	scan := func(text string) {
		for index := 0; index < len(text); {
			current, size := utf8.DecodeRuneInString(text[index:])
			if !macroIdentifierRune(current) {
				index += size
				continue
			}
			end := macroTokenEnd(text, index+size)
			name := text[index:end]
			if !policy.CaseSensitive {
				name = macroNameKey(name, requestUsesOrdinalIgnoreCase(request), requestUsesCommonFold(request))
			}
			names = append(names, name)
			if suffix, ok := strings.CutPrefix(name, "IF_"); ok {
				names = append(names, suffix)
			} else if suffix, ok := strings.CutPrefix(name, "ELSEIF_"); ok {
				names = append(names, suffix)
			}
			index = end
		}
	}
	scan(source)
	for i := 0; i < len(names); i++ {
		name := names[i]
		if name == "" || visited[name] {
			continue
		}
		visited[name] = true
		if environment.unknown[name] {
			result.unknown[name] = true
		}
		if value, ok := environment.values[name]; ok {
			result.values[name] = value
			scan(value)
		}
	}
	return result
}

func sourceOrdersFromLoaded(root string, sources []model.SourceFile, sortWithFilename model.TriState) [][]string {
	if root == "" || sortWithFilename != model.TriEnabled {
		return nil
	}
	info, err := os.Stat(root)
	if err != nil {
		return nil
	}
	if !info.IsDir() {
		return sourceOrderForFiles(sourcePaths(sources), filepath.Dir(root), false, sortWithFilename).orders
	}
	if linkInfo, err := os.Lstat(root); err != nil {
		return nil
	} else if linkInfo.Mode()&os.ModeSymlink != 0 {
		root, err = filepath.EvalSymlinks(root)
		if err != nil {
			return nil
		}
	}
	scanRoot, gameRoot, err := sourceScanRootInfo(root)
	if err != nil {
		return nil
	}
	return sourceOrderForFiles(sourcePaths(sources), scanRoot, gameRoot, sortWithFilename).orders
}

func sourcePaths(sources []model.SourceFile) []string {
	paths := make([]string, len(sources))
	for index, source := range sources {
		paths[index] = source.Path
	}
	return paths
}

func macroOrderReplaySupported(request Request, sources []model.SourceFile) bool {
	engine := strings.ToLower(strings.TrimSpace(request.Engine))
	if engine != "" && engine != "common" {
		return false
	}
	if request.renameAmbiguous {
		for _, source := range sources {
			if sourceHasRenameTokens(source.Text) {
				return false
			}
		}
	}
	return true
}

func headerMacroNames(sources []model.SourceFile, request Request) map[string]bool {
	names := map[string]bool{}
	for _, source := range sources {
		if !strings.EqualFold(filepath.Ext(source.Path), ".erh") {
			continue
		}
		replay := replayMacroSource(source, applyRenameSource(request, source.Text), request, macroEnvironment{values: map[string]string{}, unknown: map[string]bool{}})
		for name := range replay.defined {
			names[name] = true
		}
	}
	return names
}

func stableHeaderMacros(sources []model.SourceFile, request Request) macroEnvironment {
	values := map[string]string{}
	unknown := map[string]bool{}
	defined := map[string]bool{}
	for _, source := range sources {
		if !strings.EqualFold(filepath.Ext(source.Path), ".erh") {
			continue
		}
		replay := replayMacroSource(source, applyRenameSource(request, source.Text), request, macroEnvironment{values: map[string]string{}, unknown: map[string]bool{}})
		for name := range replay.defined {
			defined[name] = true
			if replay.ambiguous[name] || replay.environment.unknown[name] {
				unknown[name] = true
			}
			if value, ok := replay.environment.values[name]; ok {
				if old, exists := values[name]; exists && old != value {
					unknown[name] = true
				}
				values[name] = value
			}
		}
	}
	policy := requestSyntaxPolicy(request)
	propagateMacroUncertainty(values, unknown, policy, requestUsesOrdinalIgnoreCase(request), requestUsesCommonFold(request))
	for name := range defined {
		if unknown[name] {
			delete(values, name)
		}
	}
	return macroEnvironment{values: values, unknown: unknown}
}

func orderKey(order []int) string {
	var builder strings.Builder
	for _, index := range order {
		builder.WriteString("/")
		builder.WriteString(strconv.Itoa(index))
	}
	return builder.String()
}

func replayMacroSource(source model.SourceFile, text string, request Request, initial macroEnvironment) macroReplayResult {
	return replayMacroSourceInPlace(source, text, request, macroEnvironment{values: maps.Clone(initial.values), unknown: maps.Clone(initial.unknown)})
}

func replayMacroSourceInPlace(source model.SourceFile, text string, request Request, initial macroEnvironment) macroReplayResult {
	p := sourcePreprocessor{
		source: source, macros: initial.values, unknownMacros: initial.unknown, request: request,
		erb: strings.EqualFold(filepath.Ext(source.Path), ".erb"), erh: strings.EqualFold(filepath.Ext(source.Path), ".erh"),
		lines: make([]model.SourceLine, 0), conditions: ConditionalState{}, skips: SkipState{}, macroBranches: nil, macroOnly: true, definedMacros: map[string]bool{}, ambiguousDefines: map[string]bool{},
		markerAmbiguous: model.SourceHasAmbiguousMarkers(text, requestSyntaxPolicy(request)),
	}
	cursor := NewLineCursor(text)
	policy := requestSyntaxPolicy(request)
	continuationIssue := func(int, string) {}
	for {
		raw, line, _, _, ok := cursor.NextSpan()
		if !ok {
			break
		}
		src := model.LogicalLine{Text: raw, Line: uint32(line), EndLine: uint32(line)}
		if normalized, _, changed := model.NormalizeLeadingSourceMarkers(src.Text, policy); changed {
			src.Text = normalized
		}
		if p.conditions.Current() != model.TriDisabled && !p.skips.Active() {
			trimmed := continuationLineStart(src.Text, policy)
			if strings.HasPrefix(trimmed, "{") && strings.TrimSpace(raw) == "{" {
				joined, end, _, malformed := consumeContinuation(&cursor, line, continuationReplacement(request), policy, continuationIssue)
				if malformed {
					continue
				}
				joined, _, _ = model.NormalizeLeadingSourceMarkers(joined, policy)
				src.Text, src.EndLine = joined, uint32(end)
			}
		}
		p.consume(src)
	}
	return macroReplayResult{
		environment: macroEnvironment{values: p.macros, unknown: p.unknownMacros},
		defined:     p.definedMacros,
		ambiguous:   p.ambiguousDefines,
	}
}
