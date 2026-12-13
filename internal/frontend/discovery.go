package frontend

import (
	"fmt"
	"os"
	pathpkg "path"
	"path/filepath"
	"sort"
	"strings"
	"unicode/utf8"

	"github.com/prepaser/eracheck/internal/model"
)

func DiscoverSources(root string, excludes []string, engines ...string) ([]string, error) {
	facts, err := loadRuntimeConfigFacts(root, engines...)
	if err != nil {
		return nil, err
	}
	result, err := discoverSourcesResult(root, excludes, facts.searchSubdirectories, facts.sortWithFilename, engines...)
	if err != nil {
		return nil, err
	}
	if len(result.issues) != 0 {
		return result.files, result.issues[0].err
	}
	return result.files, nil
}

type sourceDiscoveryResult struct {
	files              []string
	directories        []string
	repeatedSources    map[string]int
	order              sourceOrderResult
	orderAmbiguous     bool
	sourceSetAmbiguous bool
	incomplete         bool
	optionalSources    map[string]bool
	excludedPaths      []sourceDiscoveryExcluded
	issues             []sourceDiscoveryIssue
}

type sourceDiscoveryExcluded struct {
	path      string
	file      bool
	directory bool
}

type sourceDiscoveryIssue struct {
	path string
	err  error
}

type sourceOrderResult struct {
	paths  []string
	orders [][]string
}

func discoverSourcesResult(root string, excludes []string, search, sortWithFilename model.TriState, engines ...string) (sourceDiscoveryResult, error) {
	return discoverSourcesWithDirectories(root, excludes, search, sortWithFilename, false, engines...)
}

func discoverSourcesWithDirectories(root string, excludes []string, search, sortWithFilename model.TriState, collectDirectories bool, engines ...string) (sourceDiscoveryResult, error) {
	info, err := os.Stat(root)
	if err != nil {
		return sourceDiscoveryResult{}, err
	}
	if err := validateExcludePatterns(excludes); err != nil {
		return sourceDiscoveryResult{}, err
	}
	if !info.IsDir() {
		if IsSource(root) {
			if Excluded(filepath.Dir(root), root, excludes) {
				return sourceDiscoveryResult{order: sourceOrderResult{}}, nil
			}
			files := []string{root}
			return sourceDiscoveryResult{files: files, order: sourceOrderForFiles(files, filepath.Dir(root), false, sortWithFilename)}, nil
		}
		return sourceDiscoveryResult{}, fmt.Errorf("%s is not an .erb or .erh file", root)
	}
	if linkInfo, linkErr := os.Lstat(root); linkErr != nil {
		return sourceDiscoveryResult{}, linkErr
	} else if linkInfo.Mode()&os.ModeSymlink != 0 {
		resolved, resolveErr := filepath.EvalSymlinks(root)
		if resolveErr != nil {
			return sourceDiscoveryResult{}, resolveErr
		}
		root = resolved
	}
	scanRoot, gameRoot, err := sourceScanRootInfo(root)
	if err != nil {
		return sourceDiscoveryResult{}, err
	}
	ignore, err := readIgnore(root)
	issues := []sourceDiscoveryIssue(nil)
	if err != nil {
		issues = append(issues, sourceDiscoveryIssue{path: filepath.Join(root, ".eracheckignore"), err: err})
	}
	excludes = append(append([]string(nil), excludes...), ignore...)
	excludedRoot := gameRoot && Excluded(root, scanRoot, excludes)
	if gameRoot && !search.Known() && !excludedRoot {
		return sourceDiscoveryResult{}, fmt.Errorf("SearchSubdirectory is unknown for game root %s", root)
	}
	if err := validateExcludePatterns(excludes); err != nil {
		return sourceDiscoveryResult{}, err
	}
	if excludedRoot {
		return sourceDiscoveryResult{
			order:      sourceOrderForFiles(nil, scanRoot, gameRoot, sortWithFilename),
			incomplete: len(issues) != 0, sourceSetAmbiguous: len(issues) != 0, excludedPaths: []sourceDiscoveryExcluded{{path: scanRoot, directory: true}}, issues: issues,
		}, nil
	}
	engine := "common"
	if len(engines) != 0 && strings.TrimSpace(engines[0]) != "" {
		engine = strings.ToLower(strings.TrimSpace(engines[0]))
	}
	includeHashDirs := engine == "emuera-em" || engine == "common"
	var files []string
	var directories []string
	if collectDirectories {
		directories = append(directories, scanRoot)
	}
	var excludedPaths []sourceDiscoveryExcluded
	sourceSetAmbiguous := false
	optionalSources := map[string]bool{}
	err = walkRuntimeDirectoriesFilteredWithIssues(scanRoot, func(path string, entry os.DirEntry) bool {
		if path != scanRoot && Excluded(root, path, excludes) {
			directory := entry.IsDir() || entry.Type()&os.ModeSymlink != 0
			if directory || IsSource(path) {
				excludedPaths = append(excludedPaths, sourceDiscoveryExcluded{path: path, file: !entry.IsDir(), directory: directory})
			}
			return true
		}
		return false
	}, func(path string, entry os.DirEntry, isDir bool) error {
		if gameRoot && search != model.TriEnabled && path != scanRoot && isDir {
			parts := sourcePathParts(path, scanRoot)
			if includeHashDirs && len(parts) == 1 && strings.Contains(parts[0], "#") && !Excluded(root, path, excludes) {
				if collectDirectories {
					directories = append(directories, path)
				}
				return nil
			}
			return filepath.SkipDir
		}
		if gameRoot && search != model.TriEnabled && path != scanRoot && !isDir {
			parts := sourcePathParts(path, scanRoot)
			if includeHashDirs && len(parts) == 2 && strings.Contains(parts[0], "#") {
				if strings.EqualFold(filepath.Ext(path), ".erb") && !Excluded(root, path, excludes) {
					files = append(files, path)
					if engine == "common" {
						sourceSetAmbiguous = true
						optionalSources[path] = true
					}
				}
				return nil
			}
			if len(parts) != 1 {
				return nil
			}
		}
		if isDir && collectDirectories {
			directories = append(directories, path)
		}
		return collectSourcePathInfo(root, scanRoot, path, entry, isDir, excludes, &files)
	}, &issues)
	incomplete := err == errIncompleteWalk || len(issues) != 0
	if incomplete {
		err = nil
	}
	order := sourceOrder{engine: engine, gameRoot: gameRoot, sortWithFilename: sortWithFilename}
	sort.SliceStable(files, func(i, j int) bool { return order.before(files[i], files[j], scanRoot) })
	var repeatedSources map[string]int
	if gameRoot && search == model.TriEnabled && includeHashDirs {
		for _, path := range files {
			if !strings.EqualFold(filepath.Ext(path), ".erb") {
				continue
			}
			parts := sourcePathParts(filepath.Dir(path), scanRoot)
			count := 0
			for _, part := range parts {
				if strings.Contains(part, "#") {
					count++
				}
			}
			if count > 1 {
				if repeatedSources == nil {
					repeatedSources = make(map[string]int)
				}
				repeatedSources[path] = count
			}
		}
	}
	orders := sourceOrderForFiles(files, scanRoot, gameRoot, sortWithFilename)
	orderAmbiguous := sourceLoaderOrderAmbiguous(files, scanRoot, sortWithFilename, engine, gameRoot)
	if engine == "common" && sourceLoaderOrdersDiffer(orders) {
		orderAmbiguous = true
	}
	return sourceDiscoveryResult{
		files: files, directories: directories, order: orders, repeatedSources: repeatedSources,
		orderAmbiguous:     orderAmbiguous,
		sourceSetAmbiguous: sourceSetAmbiguous || incomplete, incomplete: incomplete, optionalSources: optionalSources,
		excludedPaths: excludedPaths, issues: issues,
	}, err
}

func sourceLoaderOrdersDiffer(order sourceOrderResult) bool {
	if len(order.orders) != 2 {
		return false
	}
	first, second := order.orders[0], order.orders[1]
	for i, j := 0, 0; ; {
		for i < len(first) && !strings.EqualFold(filepath.Ext(first[i]), ".erb") {
			i++
		}
		for j < len(second) && !strings.EqualFold(filepath.Ext(second[j]), ".erb") {
			j++
		}
		if i == len(first) || j == len(second) {
			return i != len(first) || j != len(second)
		}
		if first[i] != second[j] {
			return true
		}
		i++
		j++
	}
}

// sourceLoaderOrderAmbiguous records order uncertainty separately from source
// set uncertainty. Loader defaults depend on sibling ERB order, while the
// rest of semantic analysis can still use a complete source set.
func sourceLoaderOrderAmbiguous(files []string, scanRoot string, sortWithFilename model.TriState, engine string, gameRoot bool) bool {
	erb := 0
	for _, path := range files {
		if strings.EqualFold(filepath.Ext(path), ".erb") {
			erb++
		}
	}
	if erb < 2 {
		return false
	}
	if sortWithFilename != model.TriEnabled {
		return true
	}
	if ambiguous, known := sourceLoaderOrderSimple(files, scanRoot); known {
		return ambiguous
	}
	if engine == "emuera-em" && gameRoot {
		var groups [2][]string
		usable := true
		for _, path := range files {
			if strings.EqualFold(filepath.Ext(path), ".erb") {
				// On POSIX, sourcePathParts also splits backslashes within a basename.
				if strings.Contains(filepath.Base(path), `\`) {
					usable = false
					break
				}
				priority := sourceDirectoryPriority(path, scanRoot, true, engine)
				groups[priority] = append(groups[priority], path)
			}
		}
		if usable && len(groups[0]) > 0 && len(groups[1]) > 0 {
			allKnown := true
			for _, group := range groups {
				ambiguous, known := sourceLoaderOrderSimple(group, scanRoot)
				if known && ambiguous {
					return true
				}
				allKnown = allKnown && known
			}
			if allKnown {
				return false
			}
		}
	}
	for leftIndex := range files {
		if !strings.EqualFold(filepath.Ext(files[leftIndex]), ".erb") {
			continue
		}
		for rightIndex := leftIndex + 1; rightIndex < len(files); rightIndex++ {
			if !strings.EqualFold(filepath.Ext(files[rightIndex]), ".erb") {
				continue
			}
			if !sourceLoaderOrderPairAudited(files[leftIndex], files[rightIndex], scanRoot, engine, gameRoot) {
				return true
			}
		}
	}
	return false
}

type sourceOrderChildren struct {
	directories map[string]bool
	files       map[string]bool
	raw         map[string]bool
}

func sourceLoaderOrderSimple(files []string, scanRoot string) (bool, bool) {
	parent := ""
	sameParent := true
	var names []string
	for _, path := range files {
		if !strings.EqualFold(filepath.Ext(path), ".erb") {
			continue
		}
		if parent == "" {
			parent = filepath.Dir(path)
		} else if parent != filepath.Dir(path) {
			sameParent = false
		}
		name := strings.TrimSuffix(filepath.Base(path), filepath.Ext(path))
		if strings.Contains(name, "#") {
			return false, false
		}
		names = append(names, name)
	}
	if len(names) < 2 {
		return false, true
	}
	if sameParent {
		return !sourceOrderNamesAudited(names), true
	}
	children := map[string]*sourceOrderChildren{}
	hashKey, haveHashKey := "", false
	for _, path := range files {
		if !strings.EqualFold(filepath.Ext(path), ".erb") {
			continue
		}
		parts := sourcePathParts(path, scanRoot)
		key := hashDirectoryKey(parts)
		if haveHashKey && key != hashKey {
			return false, false
		}
		hashKey, haveHashKey = key, true
		for i, part := range parts {
			parent := strings.Join(parts[:i], "/")
			group := children[parent]
			if group == nil {
				group = &sourceOrderChildren{directories: map[string]bool{}, files: map[string]bool{}, raw: map[string]bool{}}
				children[parent] = group
			}
			group.raw[part] = true
			if i == len(parts)-1 {
				group.files[strings.TrimSuffix(part, filepath.Ext(part))] = true
			} else {
				group.directories[part] = true
			}
		}
	}
	for _, group := range children {
		for name := range group.raw {
			if len(group.raw) > 1 && strings.Contains(name, "#") {
				return false, false
			}
		}
		if !sourceOrderNamesAudited(sourceOrderNames(group.files)) || !sourceOrderNamesAudited(sourceOrderNames(group.directories)) {
			return true, true
		}
		if len(group.files) != 0 && len(group.directories) != 0 && !sourceOrderNamesAudited(sourceOrderNames(group.raw)) {
			return false, false
		}
	}
	return false, true
}

func sourceOrderNames(set map[string]bool) []string {
	names := make([]string, 0, len(set))
	for name := range set {
		names = append(names, name)
	}
	return names
}

func sourceOrderNamesAudited(names []string) bool {
	seen := make(map[string]bool, len(names))
	for _, name := range names {
		seen[name] = true
	}
	sort.Strings(names)
	for i, name := range names {
		if i > 0 && !sourceOrderNamePairAudited(names[i-1], name) {
			return false
		}
		lastUncertain := -1
		for offset := 0; offset < len(name); {
			value, size := utf8.DecodeRuneInString(name[offset:])
			if !auditedOrderRune(value) {
				lastUncertain = offset + size - 1
			}
			offset += size
		}
		// A nonadjacent name may be a prefix whose remaining suffix has an uncertain character.
		for end := 0; end <= lastUncertain; end++ {
			if seen[name[:end]] {
				return false
			}
		}
	}
	return true
}

func sourceLoaderOrderPairAudited(left, right, scanRoot, engine string, gameRoot bool) bool {
	leftPriority := sourceDirectoryPriority(left, scanRoot, engine == "emuera-em" && gameRoot, engine)
	rightPriority := sourceDirectoryPriority(right, scanRoot, engine == "emuera-em" && gameRoot, engine)
	if leftPriority != rightPriority {
		return true
	}
	leftParts := sourcePathParts(left, scanRoot)
	rightParts := sourcePathParts(right, scanRoot)
	if gameRoot && (engine == "emuera-em" || engine == "common") &&
		hashDirectoryKey(leftParts) != hashDirectoryKey(rightParts) {
		return false
	}
	common := 0
	for common < len(leftParts) && common < len(rightParts) && leftParts[common] == rightParts[common] {
		common++
	}
	if common == len(leftParts) || common == len(rightParts) {
		return true
	}
	leftPart, rightPart := leftParts[common], rightParts[common]
	if common == len(leftParts)-1 && common == len(rightParts)-1 {
		leftPart = strings.TrimSuffix(leftPart, filepath.Ext(leftPart))
		rightPart = strings.TrimSuffix(rightPart, filepath.Ext(rightPart))
	}
	if strings.Contains(leftPart, "#") || strings.Contains(rightPart, "#") {
		// Emuera loads hash directories through a separate unsorted firstDir
		// enumeration before the ordinary ERB list.
		return false
	}
	return sourceOrderNamePairAudited(leftPart, rightPart)
}

func sourceOrderNamePairAudited(leftPart, rightPart string) bool {
	for index := 0; index < len(leftPart) && index < len(rightPart); index++ {
		if leftPart[index] == rightPart[index] {
			continue
		}
		return auditedOrderRune(rune(leftPart[index])) && auditedOrderRune(rune(rightPart[index]))
	}
	if len(leftPart) == len(rightPart) {
		return true
	}
	// ASCII suffixes remain significant to the native comparer. Non-ASCII or
	// punctuation suffixes may be ignored or weighted differently.
	longer := leftPart
	if len(rightPart) > len(longer) {
		longer = rightPart
	}
	start := min(len(rightPart), len(leftPart))
	for _, value := range longer[start:] {
		if !auditedOrderRune(rune(value)) {
			return false
		}
	}
	return true
}

func hashDirectoryKey(parts []string) string {
	var key strings.Builder
	for i, part := range parts {
		if i == len(parts)-1 {
			break
		}
		if strings.Contains(part, "#") {
			key.WriteString(strings.Join(parts[:i+1], "/"))
			key.WriteByte(0)
		}
	}
	return key.String()
}

func auditedOrderRune(value rune) bool {
	return value >= 'a' && value <= 'z' || value >= '0' && value <= '9'
}

var errIncompleteWalk = fmt.Errorf("runtime source walk incomplete")

func walkRuntimeDirectoriesFilteredWithIssues(root string, skip func(string, os.DirEntry) bool, visit func(string, os.DirEntry, bool) error, issues *[]sourceDiscoveryIssue) error {
	return walkRuntimeDirectoriesWithPolicy(root, skip, visit, issues, runtimeSourceWalkRelevant)
}

func runtimeSourceWalkRelevant(path string, entry os.DirEntry) bool {
	return IsSource(path) || entry.IsDir() || entry.Type()&os.ModeSymlink != 0 && strings.EqualFold(entry.Name(), "ERB")
}

// Only active ancestors are tracked, preserving duplicate logical paths and native ordering.
func walkRuntimeDirectoriesWithPolicy(root string, skip func(string, os.DirEntry) bool, visit func(string, os.DirEntry, bool) error, issues *[]sourceDiscoveryIssue, statRelevant func(string, os.DirEntry) bool) error {
	incomplete := false
	recordIssue := func(path string, err error) {
		incomplete = true
		if issues != nil {
			for _, issue := range *issues {
				if issue.path == path {
					return
				}
			}
			*issues = append(*issues, sourceDiscoveryIssue{path: path, err: err})
		}
	}
	var walk func(string, []os.FileInfo) error
	walk = func(dir string, active []os.FileInfo) error {
		info, err := os.Stat(dir)
		if err != nil {
			recordIssue(dir, err)
			return nil
		}
		for _, parent := range active {
			if os.SameFile(parent, info) {
				incomplete = true
				return nil
			}
		}
		entries, err := os.ReadDir(dir)
		if err != nil {
			recordIssue(dir, err)
			return nil
		}
		active = append(active, info)
		for _, entry := range entries {
			path := filepath.Join(dir, entry.Name())
			if skip != nil && skip(path, entry) {
				continue
			}
			childInfo, statErr := os.Stat(path)
			if statErr != nil {
				if statRelevant != nil && statRelevant(path, entry) {
					recordIssue(path, statErr)
				}
				continue
			}
			isDir := childInfo.IsDir()
			callbackErr := visit(path, entry, isDir)
			if callbackErr == filepath.SkipDir {
				continue
			}
			if callbackErr != nil {
				return callbackErr
			}
			if isDir {
				if err := walk(path, active); err != nil {
					return err
				}
			}
		}
		return nil
	}
	if err := walk(root, nil); err != nil {
		return err
	}
	if incomplete {
		return errIncompleteWalk
	}
	return nil
}

func validateExcludePatterns(patterns []string) error {
	for _, original := range patterns {
		pattern := strings.TrimSpace(original)
		if pattern == "" {
			return fmt.Errorf("exclude pattern must not be empty")
		}
		path := strings.ReplaceAll(pattern, `\`, "/")
		if strings.HasPrefix(path, "/") || len(path) >= 2 && path[1] == ':' {
			return fmt.Errorf("exclude pattern must be relative: %q", original)
		}
		for part := range strings.SplitSeq(path, "/") {
			if part == ".." {
				return fmt.Errorf("exclude pattern must stay within the project: %q", original)
			}
		}
		if _, err := pathpkg.Match(path, ""); err != nil {
			return fmt.Errorf("invalid exclude pattern %q: %w", original, err)
		}
	}
	return nil
}

func sourceOrderForFiles(files []string, scanRoot string, gameRoot bool, sortWithFilename model.TriState) sourceOrderResult {
	result := sourceOrderResult{paths: append([]string(nil), files...)}
	if sortWithFilename != model.TriEnabled {
		return result
	}
	for _, engine := range []string{"emuera-em", "emuera-1824"} {
		order := append([]string(nil), files...)
		sourceOrder := sourceOrder{engine: engine, gameRoot: gameRoot, sortWithFilename: sortWithFilename}
		sort.SliceStable(order, func(i, j int) bool { return sourceOrder.before(order[i], order[j], scanRoot) })
		result.orders = append(result.orders, order)
	}
	return result
}

type sourceOrder struct {
	engine           string
	gameRoot         bool
	sortWithFilename model.TriState
}

func (o sourceOrder) before(left, right, scanRoot string) bool {
	return sourcePathBefore(left, right, scanRoot, o.gameRoot, o.engine, o.sortWithFilename)
}

func sourcePathBefore(left, right, scanRoot string, prioritizeHashDirs bool, engine string, sortWithFilename model.TriState) bool {
	leftHeader := strings.EqualFold(filepath.Ext(left), ".erh")
	rightHeader := strings.EqualFold(filepath.Ext(right), ".erh")
	if leftHeader != rightHeader {
		return leftHeader
	}
	leftPriority := sourceDirectoryPriority(left, scanRoot, prioritizeHashDirs && !leftHeader, engine)
	rightPriority := sourceDirectoryPriority(right, scanRoot, prioritizeHashDirs && !rightHeader, engine)
	if leftPriority != rightPriority {
		return leftPriority < rightPriority
	}
	if engine == "emuera-em" {
		return runtimeTraversalBefore(left, right, scanRoot, true, false)
	}
	if engine == "emuera-1824" {
		return runtimeTraversalBefore(left, right, scanRoot, false, sortWithFilename == model.TriEnabled)
	}
	return left < right
}

func runtimeTraversalBefore(left, right, scanRoot string, filesFirst, caseInsensitive bool) bool {
	leftParts := sourcePathParts(left, scanRoot)
	rightParts := sourcePathParts(right, scanRoot)
	common := 0
	for common < len(leftParts) && common < len(rightParts) && leftParts[common] == rightParts[common] {
		common++
	}
	if common == len(leftParts) || common == len(rightParts) {
		return len(leftParts) < len(rightParts)
	}
	leftFile := common == len(leftParts)-1
	rightFile := common == len(rightParts)-1
	if leftFile != rightFile {
		return leftFile == filesFirst
	}
	leftPart, rightPart := leftParts[common], rightParts[common]
	if caseInsensitive {
		leftFolded, rightFolded := strings.ToLower(leftPart), strings.ToLower(rightPart)
		if leftFolded != rightFolded {
			return leftFolded < rightFolded
		}
	}
	return leftPart < rightPart
}

func sourcePathParts(path, scanRoot string) []string {
	relative, err := filepath.Rel(scanRoot, path)
	if err != nil {
		return []string{path}
	}
	return strings.FieldsFunc(relative, func(r rune) bool { return r == filepath.Separator })
}

func sourceDirectoryPriority(path, scanRoot string, prioritizeHashDirs bool, engine string) int {
	if !prioritizeHashDirs {
		return 1
	}
	if engine != "emuera-em" {
		return 1
	}
	relative, err := filepath.Rel(scanRoot, path)
	if err != nil {
		return 1
	}
	directory := filepath.Dir(relative)
	if directory == "." {
		return 1
	}
	for _, part := range strings.FieldsFunc(directory, func(r rune) bool { return r == filepath.Separator || r == '/' || r == '\\' }) {
		if strings.Contains(part, "#") {
			return 0
		}
	}
	return 1
}

func sourceScanRoot(root string) (string, error) {
	scanRoot, _, err := sourceScanRootInfo(root)
	return scanRoot, err
}

func sourceScanRootInfo(root string) (string, bool, error) {
	entries, err := os.ReadDir(root)
	if err != nil {
		return "", false, err
	}
	var roots []string
	for _, entry := range entries {
		path := filepath.Join(root, entry.Name())
		isDir := entry.IsDir()
		if !isDir {
			if info, statErr := os.Stat(path); statErr == nil {
				isDir = info.IsDir()
			}
		}
		if isDir && strings.EqualFold(entry.Name(), "ERB") {
			roots = append(roots, filepath.Join(root, entry.Name()))
		}
	}
	if len(roots) > 1 {
		return "", false, fmt.Errorf("multiple case-insensitive ERB roots in %s", root)
	}
	if len(roots) == 1 {
		return roots[0], true, nil
	}
	return root, false, nil
}

func normalizedProjectRoot(root string) string {
	root = projectDir(root)
	if resolved, err := filepath.EvalSymlinks(root); err == nil {
		return resolved
	}
	return root
}

func loaderExcludes(root string, excludes []string) ([]string, error) {
	result := append([]string(nil), excludes...)
	if info, err := os.Stat(root); err == nil && !info.IsDir() {
		return result, nil
	}
	ignored, err := readIgnore(root)
	if err != nil {
		return result, err
	}
	return append(result, ignored...), nil
}

func collectSourcePathInfo(root, scanRoot, path string, entry os.DirEntry, isDir bool, excludes []string, files *[]string) error {
	if isDir {
		if path != scanRoot && Excluded(root, path, excludes) {
			return filepath.SkipDir
		}
		return nil
	}
	if IsSource(path) && !Excluded(root, path, excludes) {
		*files = append(*files, path)
	}
	return nil
}

func Excluded(root, path string, patterns []string) bool {
	relative, err := filepath.Rel(root, path)
	if err != nil {
		return false
	}
	relative = filepath.ToSlash(relative)
	for _, pattern := range patterns {
		pattern = strings.TrimPrefix(strings.ReplaceAll(filepath.ToSlash(strings.TrimSpace(pattern)), `\`, "/"), "/")
		if before, ok := strings.CutSuffix(pattern, "/**"); ok {
			base := before
			if relative == base || strings.HasPrefix(relative, base+"/") {
				return true
			}
			for prefix := relative; ; {
				if matched, _ := pathpkg.Match(base, prefix); matched {
					return true
				}
				last := strings.LastIndexByte(prefix, '/')
				if last < 0 {
					break
				}
				prefix = prefix[:last]
			}
		}
		if matched, _ := pathpkg.Match(pattern, relative); matched {
			return true
		}
	}
	return false
}

func IsSource(path string) bool {
	extension := strings.ToLower(filepath.Ext(path))
	return extension == ".erb" || extension == ".erh"
}

func readIgnore(root string) ([]string, error) {
	path := filepath.Join(root, ".eracheckignore")
	contents, err := readRegularFile(path)
	if err != nil {
		if pathMissing(path, err) {
			return nil, nil
		}
		return nil, fmt.Errorf("read %s: %w", path, err)
	}
	var patterns []string
	for line := range strings.SplitSeq(string(contents), "\n") {
		line = strings.TrimSpace(line)
		if line != "" && !strings.HasPrefix(line, "#") {
			patterns = append(patterns, line)
		}
	}
	return patterns, nil
}
