package frontend

import (
	"os"
	"path/filepath"
	"strings"
	"unicode/utf8"

	"github.com/prepaser/eracheck/internal/model"
)

func preloadPathFold(path string) string {
	if utf8.ValidString(path) {
		return model.OrdinalIgnoreCaseFold(path)
	}
	// Invalid path bytes are distinct from U+FFFD and from one another.
	var folded strings.Builder
	folded.Grow(len(path))
	for len(path) != 0 {
		value, size := utf8.DecodeRuneInString(path)
		if value == utf8.RuneError && size == 1 {
			folded.WriteByte(path[0])
		} else {
			folded.WriteString(model.OrdinalIgnoreCaseFold(path[:size]))
		}
		path = path[size:]
	}
	return folded.String()
}

func sourcePreloadCollisions(paths []string, excluded []sourceDiscoveryExcluded, root, engine string) (map[string]bool, map[string]bool) {
	if engine == "emuera-1824" || len(paths) == 0 {
		return nil, nil
	}
	collisions := make(map[string]bool)
	opaque := make(map[string]bool)
	first := make(map[string]string, len(paths))
	var keys map[string]string
	if len(excluded) != 0 {
		keys = make(map[string]string, len(paths))
	}
	for _, path := range paths {
		key := preloadPathFold(filepath.Clean(path))
		if keys != nil {
			keys[path] = key
		}
		if previous, ok := first[key]; ok && previous != path {
			collisions[previous], collisions[path] = true, true
		} else {
			first[key] = path
		}
	}
	if len(excluded) != 0 {
		excludedFiles := make(map[string]bool, len(excluded))
		excludedDirs := make(map[string]bool, len(excluded))
		for _, entry := range excluded {
			key := preloadPathFold(filepath.Clean(entry.path))
			if entry.file && IsSource(entry.path) {
				excludedFiles[key] = true
			}
			if entry.directory {
				excludedDirs[key] = true
			}
		}
		for _, path := range paths {
			if excludedFiles[keys[path]] {
				collisions[path], opaque[path] = true, true
				continue
			}
			for parent := filepath.Dir(keys[path]); ; parent = filepath.Dir(parent) {
				if excludedDirs[parent] {
					collisions[path], opaque[path] = true, true
					break
				}
				if next := filepath.Dir(parent); next == parent {
					break
				}
			}
		}
	}
	if len(paths) == 1 {
		info, err := os.Stat(root)
		if err == nil && !info.IsDir() {
			path := paths[0]
			entries, readErr := os.ReadDir(filepath.Dir(path))
			if readErr != nil {
				collisions[path], opaque[path] = true, true
			} else {
				basename := filepath.Base(path)
				key := preloadPathFold(basename)
				for _, entry := range entries {
					if entry.Name() != basename && !entry.IsDir() && preloadPathFold(entry.Name()) == key {
						collisions[path], opaque[path] = true, true
						break
					}
				}
			}
		}
	}
	return collisions, opaque
}

func clearEquivalentPreloadCollisions(sources []model.SourceFile, collisions, opaque, optional map[string]bool, incomplete bool) {
	if len(collisions) == 0 {
		return
	}
	groups := make(map[string][]int)
	for i := range sources {
		if collisions[sources[i].Path] {
			key := preloadPathFold(filepath.Clean(sources[i].Path))
			groups[key] = append(groups[key], i)
		}
	}
	for _, indices := range groups {
		if len(indices) < 2 {
			continue
		}
		first := sources[indices[0]].Text
		equivalent := true
		for _, index := range indices {
			source := sources[index]
			if opaque[source.Path] || source.LoaderEffectsOpaque || source.DecodingAmbiguous || source.Text != first {
				equivalent = false
				break
			}
		}
		if !equivalent {
			continue
		}
		for _, index := range indices {
			source := &sources[index]
			delete(collisions, source.Path)
			source.SourceSetAmbiguous = optional[source.Path] || incomplete
		}
	}
}
