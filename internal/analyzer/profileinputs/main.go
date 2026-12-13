package main

import (
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/prepaser/eracheck/internal/frontend"
)

var errInsideCorpus = errors.New("profile output must be outside the corpus")

func main() {
	if err := run(os.Args[1:], os.Stdout); err != nil {
		fmt.Fprintln(os.Stderr, err)
		if errors.Is(err, errInsideCorpus) {
			os.Exit(1)
		}
		os.Exit(2)
	}
}

func run(args []string, output io.Writer) error {
	if len(args) < 2 || len(args) > 3 || args[0] != "hash" && args[0] != "guard" {
		return fmt.Errorf("usage: profileinputs hash TARGET | guard TARGET OUTPUT")
	}
	if args[0] == "guard" && len(args) != 3 || args[0] == "hash" && len(args) != 2 {
		return fmt.Errorf("usage: profileinputs hash TARGET | guard TARGET OUTPUT")
	}
	root, err := filepath.Abs(args[1])
	if err != nil {
		return err
	}
	root = filepath.Clean(root)
	if args[0] == "guard" {
		out, err := resolvePath(args[2])
		if err != nil {
			return err
		}
		if err := checkPotentialRoot(root, out); err != nil {
			return err
		}
		inputs, err := frontend.ProfileInputs(root)
		if err != nil {
			return fmt.Errorf("cannot inspect corpus paths: %w", err)
		}
		for _, input := range inputs.Paths {
			resolved, err := resolvePath(input)
			if err != nil {
				return err
			}
			if within(out, resolved) {
				return fmt.Errorf("%w: %s", errInsideCorpus, out)
			}
		}
		for _, directory := range inputs.Directories {
			resolved, err := resolvePath(directory)
			if err != nil {
				return err
			}
			if within(resolved, out) {
				return fmt.Errorf("%w: %s", errInsideCorpus, out)
			}
		}
		return nil
	}
	inputs, err := frontend.ProfileInputs(root)
	if err != nil {
		return err
	}
	base := root
	if info, err := os.Stat(root); err == nil && !info.IsDir() {
		base = filepath.Dir(root)
	}
	physicalBase, err := filepath.EvalSymlinks(base)
	if err != nil {
		return err
	}
	type entry struct{ relative, path string }
	entries := make([]entry, 0, len(inputs.Paths))
	for _, path := range inputs.Paths {
		path, err = filepath.Abs(path)
		if err != nil {
			return err
		}
		relative, err := filepath.Rel(base, path)
		if err != nil {
			return err
		}
		if relative == ".." || strings.HasPrefix(relative, ".."+string(filepath.Separator)) {
			if physical, err := filepath.Rel(physicalBase, path); err == nil && physical != ".." && !strings.HasPrefix(physical, ".."+string(filepath.Separator)) {
				relative = physical
			}
		}
		entries = append(entries, entry{filepath.ToSlash(relative), path})
	}
	slices.SortFunc(entries, func(a, b entry) int { return strings.Compare(a.relative, b.relative) })
	hash := sha256.New()
	var length [binary.MaxVarintLen64]byte
	write := func(value []byte) {
		n := binary.PutUvarint(length[:], uint64(len(value)))
		hash.Write(length[:n])
		hash.Write(value)
	}
	for _, item := range entries {
		write([]byte(item.relative))
		info, err := os.Stat(item.path)
		if errors.Is(err, os.ErrNotExist) {
			write([]byte("absent"))
			continue
		}
		if err != nil {
			return err
		}
		if !info.Mode().IsRegular() {
			return fmt.Errorf("profile input %q is not a regular file", item.path)
		}
		file, err := os.Open(item.path)
		if err != nil {
			return err
		}
		content := sha256.New()
		_, copyErr := io.Copy(content, file)
		closeErr := file.Close()
		if copyErr != nil {
			return copyErr
		}
		if closeErr != nil {
			return closeErr
		}
		write(content.Sum(nil))
	}
	for _, item := range entries {
		if inputs.Collisions[item.path] {
			write([]byte("collision"))
			write([]byte(item.relative))
		}
		if inputs.Opaque[item.path] {
			write([]byte("opaque"))
			write([]byte(item.relative))
		}
	}
	if inputs.UserTableUnknown {
		write([]byte("user-table-unknown"))
	}
	var userTables []string
	for _, table := range inputs.UserTables {
		relative, err := filepath.Rel(base, table.Path)
		if err != nil {
			return err
		}
		if relative == ".." || strings.HasPrefix(relative, ".."+string(filepath.Separator)) {
			if physical, err := filepath.Rel(physicalBase, table.Path); err == nil && physical != ".." && !strings.HasPrefix(physical, ".."+string(filepath.Separator)) {
				relative = physical
			}
		}
		userTables = append(userTables, fmt.Sprintf("%q %q %d %t %t %t %t", filepath.ToSlash(relative), table.Variable, table.Dimension, table.Explicit, table.ERD, table.PrimaryExcluded, table.CompanionUnknown))
	}
	slices.Sort(userTables)
	for _, table := range userTables {
		write([]byte("user-table"))
		write([]byte(table))
	}
	for _, problem := range inputs.LazyProblems {
		write([]byte("lazy-problem"))
		write([]byte(filepath.Base(problem.At.File)))
		write([]byte(fmt.Sprint(problem.At.Line)))
		write([]byte(fmt.Sprint(problem.At.Column)))
		write([]byte(problem.Message))
	}
	links := append(slices.Clone(inputs.Paths), inputs.Directories...)
	slices.Sort(links)
	links = slices.Compact(links)
	for _, path := range links {
		if filepath.Clean(path) == base {
			continue
		}
		info, err := os.Lstat(path)
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			return err
		}
		if info.Mode()&os.ModeSymlink == 0 {
			continue
		}
		target, err := os.Readlink(path)
		if err != nil {
			return err
		}
		relative, err := filepath.Rel(base, path)
		if err != nil {
			return err
		}
		if relative == ".." || strings.HasPrefix(relative, ".."+string(filepath.Separator)) {
			if physical, err := filepath.Rel(physicalBase, path); err == nil && physical != ".." && !strings.HasPrefix(physical, ".."+string(filepath.Separator)) {
				relative = physical
			}
		}
		write([]byte("symlink"))
		write([]byte(filepath.ToSlash(relative)))
		write([]byte(target))
	}
	_, err = fmt.Fprintln(output, hex.EncodeToString(hash.Sum(nil)))
	return err
}

func checkPotentialRoot(root, output string) error {
	info, err := os.Stat(root)
	if err != nil {
		return err
	}
	if !info.IsDir() {
		return nil
	}
	resolved, err := resolvePath(root)
	if err != nil {
		return err
	}
	if within(resolved, output) {
		return fmt.Errorf("%w: %s", errInsideCorpus, output)
	}
	entries, err := os.ReadDir(root)
	if err != nil {
		return err
	}
	for _, entry := range entries {
		if !strings.EqualFold(entry.Name(), "ERB") || entry.Type()&os.ModeSymlink == 0 {
			continue
		}
		path := filepath.Join(root, entry.Name())
		if _, err := os.Stat(path); !errors.Is(err, os.ErrNotExist) {
			continue
		}
		target, err := resolvePath(path)
		if err != nil {
			return err
		}
		if within(target, output) {
			return fmt.Errorf("%w: %s", errInsideCorpus, output)
		}
	}
	return nil
}

func resolvePath(path string) (string, error) {
	return resolvePathDepth(path, 0)
}

func resolvePathDepth(path string, depth int) (string, error) {
	if depth > 255 {
		return "", fmt.Errorf("too many symbolic links resolving %q", path)
	}
	path, err := filepath.Abs(path)
	if err != nil {
		return "", err
	}
	path = filepath.Clean(path)
	if resolved, err := filepath.EvalSymlinks(path); err == nil {
		return resolved, nil
	}
	if target, err := os.Readlink(path); err == nil {
		if !filepath.IsAbs(target) {
			target = filepath.Join(filepath.Dir(path), target)
		}
		return resolvePathDepth(target, depth+1)
	}
	parent := filepath.Dir(path)
	if parent == path {
		return path, nil
	}
	parent, err = resolvePathDepth(parent, depth+1)
	if err != nil {
		return "", err
	}
	return filepath.Join(parent, filepath.Base(path)), nil
}

func within(root, path string) bool {
	rel, err := filepath.Rel(root, path)
	return err == nil && rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator)) && !filepath.IsAbs(rel)
}
