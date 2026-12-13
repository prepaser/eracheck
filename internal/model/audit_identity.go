package model

import (
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

const AuditIdentityVersion = "v1"

// AuditIdentityFields is the stable, source-relative identity of one proof
// candidate. It intentionally contains no project-specific ordinal.
type AuditIdentityFields struct {
	File       string
	Line       int
	Column     int
	Kind       string
	Code       string
	Expression string
}

// AuditScope reuses a normalized physical root.
type AuditScope struct {
	root string
}

// NewAuditScope resolves target once.
func NewAuditScope(target string) (AuditScope, error) {
	if target == "" {
		return AuditScope{}, nil
	}
	root, err := AuditRootForTarget(target)
	if err != nil {
		return AuditScope{}, err
	}
	return AuditScope{root: root}, nil
}

func (s AuditScope) Root() string { return s.root }

// IdentifyActualPath returns the absolute path with symlinks resolved.
func IdentifyActualPath(path string) (string, error) {
	abs, err := filepath.Abs(path)
	if err != nil {
		return "", fmt.Errorf("resolve path: %w", err)
	}
	actual, err := filepath.EvalSymlinks(filepath.Clean(abs))
	if err != nil {
		return "", fmt.Errorf("resolve path: %w", err)
	}
	return filepath.Clean(actual), nil
}

// AuditRootForTarget returns the physical directory shared by collector and verifier.
func AuditRootForTarget(target string) (string, error) {
	if strings.TrimSpace(target) == "" {
		return "", fmt.Errorf("audit root is empty")
	}
	actual, err := IdentifyActualPath(target)
	if err != nil {
		return "", err
	}
	info, err := os.Stat(actual)
	if err != nil {
		return "", fmt.Errorf("stat audit root: %w", err)
	}
	if !info.IsDir() {
		return filepath.Dir(actual), nil
	}
	return actual, nil
}

// CanonicalAuditPath returns a scope-relative path. A file target is treated
// as its containing directory, and paths that escape the physical scope are
// rejected instead of being guessed.
func CanonicalAuditPath(root, path string) (string, error) {
	scope, err := NewAuditScope(root)
	if err != nil {
		return "", err
	}
	return scope.CanonicalAuditPath(path)
}

func (s AuditScope) CanonicalAuditPath(path string) (string, error) {
	if strings.TrimSpace(path) == "" {
		return "", fmt.Errorf("empty audit source path")
	}
	path = filepath.Clean(path)
	if s.root == "" {
		if filepath.IsAbs(path) || path == ".." || strings.HasPrefix(path, ".."+string(filepath.Separator)) {
			return "", fmt.Errorf("audit source path is not project-relative: %q", path)
		}
		return filepath.ToSlash(path), nil
	}
	rootAbs := s.root
	pathAbs := path
	if !filepath.IsAbs(pathAbs) {
		// Prefer cwd-relative paths only when they are already inside root;
		// otherwise interpret the value as project-relative.
		cwdPath, cwdErr := filepath.Abs(pathAbs)
		if cwdErr == nil && pathWithinRoot(rootAbs, cwdPath) {
			pathAbs = cwdPath
		} else {
			pathAbs = filepath.Join(rootAbs, pathAbs)
		}
	}
	pathAbs, err := filepath.Abs(pathAbs)
	if err != nil {
		return "", fmt.Errorf("resolve audit source path: %w", err)
	}
	pathAbs = filepath.Clean(pathAbs)
	if !pathWithinRoot(rootAbs, pathAbs) {
		if actual, actualErr := IdentifyActualPath(pathAbs); actualErr == nil {
			pathAbs = actual
		}
	}
	rel, err := filepath.Rel(rootAbs, pathAbs)
	if err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) || filepath.IsAbs(rel) {
		return "", fmt.Errorf("audit source path escapes root: %q", path)
	}
	return filepath.ToSlash(rel), nil
}

func pathWithinRoot(root, path string) bool {
	rel, err := filepath.Rel(root, filepath.Clean(path))
	return err == nil && rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator)) && !filepath.IsAbs(rel)
}

func AuditIdentity(root string, fields AuditIdentityFields) (string, error) {
	scope, err := NewAuditScope(root)
	if err != nil {
		return "", err
	}
	return scope.AuditIdentity(fields)
}

func (s AuditScope) AuditIdentity(fields AuditIdentityFields) (string, error) {
	if fields.Line <= 0 || fields.Column <= 0 {
		return "", fmt.Errorf("invalid audit location %d:%d", fields.Line, fields.Column)
	}
	path, err := s.CanonicalAuditPath(fields.File)
	if err != nil {
		return "", err
	}
	hash := sha256.New()
	hash.Write([]byte("eracheck/audit-identity\x00" + AuditIdentityVersion + "\x00"))
	for _, value := range []string{path, fmt.Sprint(fields.Line), fmt.Sprint(fields.Column), fields.Kind, fields.Code, fields.Expression} {
		var length [binary.MaxVarintLen64]byte
		n := binary.PutUvarint(length[:], uint64(len(value)))
		hash.Write(length[:n])
		hash.Write([]byte(value))
	}
	return AuditIdentityVersion + ":" + hex.EncodeToString(hash.Sum(nil)), nil
}

func VerifyAuditIdentity(root, identity string, fields AuditIdentityFields) bool {
	scope, err := NewAuditScope(root)
	if err != nil {
		return false
	}
	return scope.VerifyAuditIdentity(identity, fields)
}

func (s AuditScope) VerifyAuditIdentity(identity string, fields AuditIdentityFields) bool {
	want, err := s.AuditIdentity(fields)
	return err == nil && identity == want
}
