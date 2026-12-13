package frontend

import (
	"fmt"
	"path/filepath"
	"slices"
	"strings"

	"github.com/prepaser/eracheck/internal/model"
)

func loadLazyManifest(root string, functionMatches ...model.NameMatch) model.LazyManifest {
	return loadLazyManifestWithEngine(root, "", functionMatches...)
}

func loadLazyManifestWithEngine(root, engine string, functionMatches ...model.NameMatch) model.LazyManifest {
	functionMatch, functionMatchKnown := model.NameMatchFold, false
	if len(functionMatches) != 0 {
		functionMatch, functionMatchKnown = functionMatches[0], true
	}
	policy := model.NamePolicy{Variables: functionMatch, Functions: functionMatch, Labels: model.NameMatchFold, Configured: functionMatchKnown}
	if engine == "emuera-em" && functionMatch == model.NameMatchFold {
		policy.OrdinalIgnoreCase = true
	}
	if engine == "common" && functionMatch == model.NameMatchFold {
		policy.CommonFold = true
	}
	policy.CultureSensitive = engine != "emuera-em" && functionMatch == model.NameMatchFold
	return loadLazyManifestWithPolicy(root, engine, policy, functionMatch, functionMatchKnown)
}

func loadLazyManifestWithPolicy(root, engine string, policy model.NamePolicy, functionMatch model.NameMatch, functionMatchKnown bool, encodings ...string) model.LazyManifest {
	return loadLazyManifestWithTracker(root, engine, policy, functionMatch, functionMatchKnown, firstEncoding(encodings), nil)
}

func loadLazyManifestWithTracker(root, engine string, policy model.NamePolicy, functionMatch model.NameMatch, functionMatchKnown bool, encoding string, tracker map[string]bool) model.LazyManifest {
	root = projectDir(root)
	if absolute, err := filepath.Abs(root); err == nil {
		root = absolute
	}
	if actual, err := filepath.EvalSymlinks(root); err == nil {
		root = actual
	}
	manifest := model.LazyManifest{
		FunctionMatch: functionMatch, FunctionMatchKnown: functionMatchKnown,
		FunctionOrdinalIgnoreCase: policy.OrdinalIgnoreCase,
		FunctionCommonFold:        policy.CommonFold,
		FunctionCultureSensitive:  policy.CultureSensitive,
	}
	cfgPath, cfgAmbiguous, pathErr := lazyManifestPath(root, "lazyloading.cfg")
	if pathErr != nil {
		manifest.Problems = []model.LazyProblem{{
			At:      model.Location{File: filepath.Join(root, "lazyloading.cfg"), Line: 1, Column: 1},
			Message: "cannot inspect lazyloading.cfg",
		}}
		return manifest
	}
	if cfgAmbiguous {
		manifest.Problems = []model.LazyProblem{{
			At:      model.Location{File: filepath.Join(root, "lazyloading.cfg"), Line: 1, Column: 1},
			Message: "multiple case-insensitive lazyloading.cfg files exist",
		}}
		return manifest
	}
	if cfgPath == "" {
		return manifest
	}
	cfg, err := readLazyDecoded(cfgPath, engine, encoding, tracker)
	if err != nil {
		if err != nil && !pathMissing(cfgPath, err) {
			manifest.Problems = []model.LazyProblem{{
				At:      model.Location{File: cfgPath, Line: 1, Column: 1},
				Message: "lazyloading.cfg exists but cannot be read or decoded",
			}}
		}
		return manifest
	}
	datPath, datAmbiguous, pathErr := lazyManifestPath(root, "lazyloading.dat")
	if pathErr != nil {
		manifest.Problems = []model.LazyProblem{{
			At:      model.Location{File: filepath.Join(root, "lazyloading.dat"), Line: 1, Column: 1},
			Message: "cannot inspect lazyloading.dat",
		}}
		return manifest
	}
	if datAmbiguous {
		manifest.Problems = []model.LazyProblem{{
			At:      model.Location{File: filepath.Join(root, "lazyloading.dat"), Line: 1, Column: 1},
			Message: "multiple case-insensitive lazyloading.dat files exist",
		}}
		return manifest
	}
	if datPath == "" {
		return manifest
	}
	dat, err := readLazyDecoded(datPath, engine, encoding, tracker)
	if err != nil {
		if err != nil {
			manifest.Problems = append(manifest.Problems, model.LazyProblem{
				At:      model.Location{File: datPath, Line: 1, Column: 1},
				Message: "lazyloading.cfg exists but lazyloading.dat cannot be read or decoded",
			})
		}
		return manifest
	}
	erbRoot, erbAmbiguous, pathErr := lazyManifestPath(root, "ERB")
	if pathErr != nil {
		manifest.Problems = append(manifest.Problems, model.LazyProblem{
			At:      model.Location{File: filepath.Join(root, "ERB"), Line: 1, Column: 1},
			Message: "cannot inspect ERB lazy-loading root",
		})
		return manifest
	}
	if erbAmbiguous {
		manifest.Problems = append(manifest.Problems, model.LazyProblem{
			At:      model.Location{File: filepath.Join(root, "ERB"), Line: 1, Column: 1},
			Message: "multiple case-insensitive ERB lazy-loading roots exist",
		})
		return manifest
	}
	if erbRoot == "" {
		erbRoot = filepath.Join(root, "ERB")
	}

	first := true
	for _, cfgText := range append([]string{cfg.text}, cfg.alternates...) {
		roots := lazyRoots(erbRoot, cfgText)
		for _, datText := range append([]string{dat.text}, dat.alternates...) {
			providers := map[string]model.LazyProvider{}
			ambiguous := map[string]bool{}
			var problems []model.LazyProblem
			paths := map[string]lazyProviderPath{}
			directories := map[string]map[string][]string{}
			for n, line := range runtimeSourceLines(datText) {
				at := model.Location{File: datPath, Line: n + 1, Column: 1}
				problems = append(problems, consumeLazyRow(line, at, erbRoot, roots, providers, ambiguous, paths, directories, policy)...)
			}
			for name := range ambiguous {
				delete(providers, name)
			}
			if first {
				manifest.Roots, manifest.Providers, manifest.Problems = roots, providers, problems
				first = false
				continue
			}
			for name, provider := range manifest.Providers {
				if other, ok := providers[name]; !ok || provider != other {
					delete(manifest.Providers, name)
				}
			}
			kept := manifest.Roots[:0]
			for _, root := range manifest.Roots {
				if slices.Contains(roots, root) {
					kept = append(kept, root)
				}
			}
			manifest.Roots = kept
			keptProblems := manifest.Problems[:0]
			for _, problem := range manifest.Problems {
				if slices.Contains(problems, problem) {
					keptProblems = append(keptProblems, problem)
				}
			}
			manifest.Problems = keptProblems
		}
	}
	return manifest

}

func lazyManifestPath(root, relative string) (string, bool, error) {
	paths, ambiguous, err := caseInsensitivePathsWithAmbiguity(root, relative)
	if err != nil {
		return "", false, err
	}
	if ambiguous {
		return "", true, nil
	}
	if len(paths) == 0 {
		return "", false, nil
	}
	return paths[0], false, nil
}

func lazyRoots(erbRoot, source string) []string {
	var roots []string
	for line := range strings.SplitSeq(source, "\n") {
		line = strings.TrimSpace(line)
		if line != "" && !strings.HasPrefix(line, ";") && !strings.HasPrefix(line, "#") {
			roots = append(roots, model.NormalizeLazyPath(erbRoot, line))
		}
	}
	return roots
}

type lazyProviderPath struct {
	path      string
	ambiguous bool
}

func consumeLazyRow(line string, at model.Location, erbRoot string, roots []string, providers map[string]model.LazyProvider, ambiguous map[string]bool, paths map[string]lazyProviderPath, directories map[string]map[string][]string, policy model.NamePolicy) []model.LazyProblem {
	line = strings.TrimSpace(line)
	if line == "" || strings.HasPrefix(line, ";") {
		return nil
	}
	fields := strings.SplitN(line, "\t", 2)
	if len(fields) != 2 || strings.TrimSpace(fields[0]) == "" || strings.TrimSpace(fields[1]) == "" {
		return []model.LazyProblem{{At: at, Message: "malformed lazy-loading manifest row"}}
	}
	name := model.TrimSyntaxSpace(fields[0], model.DefaultSyntaxPolicy())
	if normalized, ok := policy.NormalizeDefinition(model.NameFunctions, name); ok {
		name = normalized
	} else if policy.CultureSensitive && model.LegacyFoldAmbiguous(name) {
		return []model.LazyProblem{{At: at, Message: fmt.Sprintf("cannot certify culture-dependent lazy-loading function %q", fields[0])}}
	}
	path := model.NormalizeLazyPath(erbRoot, fields[1])
	if !model.WithinLazyRoot(path, roots) {
		return []model.LazyProblem{{At: at, Message: "lazy-loading provider is outside every directory in lazyloading.cfg"}}
	}
	var problems []model.LazyProblem
	resolved, known := paths[fields[1]]
	if !known {
		matches, ambiguousPath, _, err := caseInsensitivePathsCached(erbRoot, fields[1], directories)
		if err != nil {
			return []model.LazyProblem{{At: at, Message: "cannot inspect lazy-loading provider path"}}
		}
		resolved.ambiguous = ambiguousPath
		if len(matches) == 1 && !ambiguousPath {
			resolved.path = model.NormalizeLazyPath("", matches[0])
		}
		paths[fields[1]] = resolved
	}
	if resolved.path != "" {
		path = resolved.path
	}
	if resolved.ambiguous {
		ambiguous[name] = true
		problems = append(problems, model.LazyProblem{At: at, Message: fmt.Sprintf("function %q has ambiguous lazy-loading provider path", fields[0])})
	}
	if old, ok := providers[name]; ok && old.Path != path {
		ambiguous[name] = true
		problems = append(problems, model.LazyProblem{At: at, Message: fmt.Sprintf("function %q has conflicting lazy-loading providers", fields[0])})
	}
	providers[name] = model.LazyProvider{Path: path, At: at}
	return problems
}

func readDecodedFile(path string, engines ...string) (string, error) {
	text, _, err := readDecodedFileDetailed(path, engines...)
	return text, err
}

func readDecodedFileDetailed(path string, engines ...string) (string, bool, error) {
	contents, err := readRegularFile(path)
	if err != nil {
		return "", false, err
	}
	decoded, err := decodeRuntimeSourceDetailed(contents, runtimeEngine(engines), encodingOption(engines))
	return decoded.text, decoded.ambiguous, err
}

func readLazyDecoded(path, engine, encoding string, tracker map[string]bool) (runtimeSourceDecode, error) {
	data, err := readRegularFile(path)
	if err != nil {
		return runtimeSourceDecode{}, err
	}
	decoded, err := decodeRuntimeSourceDetailed(data, engine, encoding)
	if decoded.ambiguous && tracker != nil {
		tracker[filepath.Clean(path)] = true
	}
	return decoded, err
}
