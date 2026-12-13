package frontend

import (
	"os"
	"path/filepath"
	"slices"
)

// auditInputFiles records inputs inspected while loading a project. The config
// candidates also cover absent files whose creation would affect a later run.
func auditInputFiles(root string, sources []string, readers ...*csvSourceReader) []string {
	inputs := make(map[string]bool, len(sources))
	for _, path := range sources {
		inputs[path] = true
	}
	for _, reader := range readers {
		for path := range reader.sources {
			inputs[path] = true
		}
	}
	dir := projectDir(root)
	inputs[ProjectConfigPath(root)] = true
	if info, err := os.Stat(root); err == nil && info.IsDir() {
		inputs[filepath.Join(root, ".eracheckignore")] = true
	}
	for _, relative := range []string{"emuera.config", "lazyloading.cfg", "lazyloading.dat"} {
		paths, _, _ := caseInsensitivePathsWithAmbiguity(dir, relative)
		if len(paths) == 0 {
			inputs[filepath.Join(dir, relative)] = true
		}
		for _, path := range paths {
			inputs[path] = true
		}
	}
	csvDirs, _, _ := caseInsensitivePathsWithAmbiguity(dir, "CSV")
	if len(csvDirs) == 0 {
		csvDirs = []string{filepath.Join(dir, "CSV")}
	}
	for _, csvDir := range csvDirs {
		for _, name := range []string{"_default.config", "default.config", "_fixed.config", "fixed.config", "VariableSize.csv", "GameBase.csv"} {
			inputs[filepath.Join(csvDir, name)] = true
			paths, _, _ := caseInsensitivePathsWithAmbiguity(csvDir, name)
			for _, path := range paths {
				inputs[path] = true
			}
		}
	}
	list := make([]string, 0, len(inputs))
	for path := range inputs {
		list = append(list, path)
	}
	slices.Sort(list)
	return list
}
