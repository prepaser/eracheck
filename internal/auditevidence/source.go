// Package auditevidence contains private, independent checks for audit files.
package auditevidence

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/prepaser/eracheck/internal/frontend"
	"github.com/prepaser/eracheck/internal/model"
	"github.com/prepaser/eracheck/internal/pathencoding"
	pkvalue "github.com/prepaser/eracheck/internal/proofkernel/value"
)

type OutcomeRecord struct {
	Replay          *model.AuditReplayContext `json:"replay,omitempty"`
	Engine          string                    `json:"engine,omitempty"`
	Identity        string                    `json:"identity"`
	File            string                    `json:"file"`
	FileEncoding    string                    `json:"fileEncoding,omitempty"`
	Line            int                       `json:"line"`
	Column          int                       `json:"column"`
	Kind            string                    `json:"kind"`
	Code            string                    `json:"code"`
	Expression      string                    `json:"expression"`
	SourceSHA       string                    `json:"sourceSHA256"`
	Status          string                    `json:"status,omitempty"`
	Stage           string                    `json:"stage,omitempty"`
	Reason          string                    `json:"reason,omitempty"`
	Submitted       bool                      `json:"submitted,omitempty"`
	Dependencies    []string                  `json:"dependencies,omitempty"`
	FailureNode     int                       `json:"failureNode,omitempty"`
	FailureExpected *pkvalue.Value            `json:"failureExpected,omitempty"`
	FailureActual   *pkvalue.Value            `json:"failureActual,omitempty"`
}

type OutcomeVerifier struct {
	scope      model.AuditScope
	directory  *os.Root
	seen       map[string]string
	sources    map[string]map[string]string
	configRoot string
	configs    map[string]model.Config
}

func NewOutcomeVerifier(root string) (*OutcomeVerifier, error) {
	if root == "" {
		return nil, fmt.Errorf("source verification root is empty")
	}
	scope, err := model.NewAuditScope(root)
	if err != nil {
		return nil, fmt.Errorf("resolve source verification root: %w", err)
	}
	physical := scope.Root()
	directory, err := os.OpenRoot(physical)
	if err != nil {
		return nil, fmt.Errorf("open source verification root: %w", err)
	}
	return &OutcomeVerifier{scope: scope, configRoot: root, directory: directory, seen: make(map[string]string), sources: make(map[string]map[string]string), configs: make(map[string]model.Config)}, nil
}

func (v *OutcomeVerifier) Close() error {
	if v == nil || v.directory == nil {
		return nil
	}
	return v.directory.Close()
}

func (v *OutcomeVerifier) Verify(outcome OutcomeRecord) error {
	if v == nil || v.directory == nil {
		return fmt.Errorf("source verifier is not initialized")
	}
	file, err := pathencoding.Decode(outcome.File, outcome.FileEncoding)
	if err != nil {
		return fmt.Errorf("decode audit source path: %w", err)
	}
	outcome.File = file
	rel, err := v.scope.CanonicalAuditPath(outcome.File)
	if err != nil {
		return err
	}
	if !v.scope.VerifyAuditIdentity(outcome.Identity, model.AuditIdentityFields{
		File: outcome.File, Line: outcome.Line, Column: outcome.Column,
		Kind: outcome.Kind, Code: outcome.Code, Expression: outcome.Expression,
	}) {
		return fmt.Errorf("audit identity mismatch for %s:%d:%d", rel, outcome.Line, outcome.Column)
	}
	encoded, err := json.Marshal(outcome.Replay)
	if err != nil {
		return fmt.Errorf("encode audit replay configuration: %w", err)
	}
	configKey := outcome.Engine + "\x00" + string(encoded)
	config, ok := v.configs[configKey]
	if !ok {
		config, err = frontend.ResolveConfig(v.configRoot, outcome.Replay.Options(outcome.Engine))
		if err != nil {
			return fmt.Errorf("resolve audit source configuration: %w", err)
		}
		if !outcome.Replay.Matches(config) {
			return fmt.Errorf("audit analysis configuration changed")
		}
		v.configs[configKey] = config
	}
	key := configKey + "\x00" + rel
	digest, ok := v.seen[key]
	if !ok {
		path, err := v.sourcePath(configKey, config, rel)
		if err != nil {
			return err
		}
		digest, err = decodeDigest(v.directory, path, rel, config.Engine, config.Encoding)
		if err != nil {
			return err
		}
		v.seen[key] = digest
	}
	if outcome.SourceSHA == "" || outcome.SourceSHA != digest {
		return fmt.Errorf("source digest mismatch for %s", rel)
	}
	return nil
}

func (v *OutcomeVerifier) sourcePath(configKey string, config model.Config, rel string) (string, error) {
	path, err := filepath.EvalSymlinks(filepath.Join(v.directory.Name(), filepath.FromSlash(rel)))
	if err != nil {
		return "", fmt.Errorf("resolve audit source %s: %w", rel, err)
	}
	if _, within := relativeSourcePath(v.directory.Name(), path); within {
		return path, nil
	}
	sources, ok := v.sources[configKey]
	if !ok {
		files, err := frontend.DiscoverSources(v.configRoot, config.Exclude, config.Engine)
		if err != nil && files == nil {
			return "", fmt.Errorf("discover audit sources: %w", err)
		}
		sources = make(map[string]string, len(files))
		for _, file := range files {
			name, err := v.scope.CanonicalAuditPath(file)
			if err != nil {
				continue
			}
			actual, err := model.IdentifyActualPath(file)
			if err == nil {
				sources[name] = actual
			}
		}
		v.sources[configKey] = sources
	}
	actual, ok := sources[rel]
	if !ok || path != actual {
		return "", fmt.Errorf("audit source %s was not discovered", rel)
	}
	return actual, nil
}

func relativeSourcePath(root, path string) (string, bool) {
	rel, err := filepath.Rel(root, path)
	return rel, err == nil && rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator)) && !filepath.IsAbs(rel)
}

// VerifyOutcomes reopens every referenced source file, uses the shared frontend
// decoder, and checks both digest and identity. It never
// uses a source map produced by the analyzer.
func VerifyOutcomes(root string, outcomes []OutcomeRecord) error {
	verifier, err := NewOutcomeVerifier(root)
	if err != nil {
		return err
	}
	defer verifier.Close()
	for _, outcome := range outcomes {
		if err := verifier.Verify(outcome); err != nil {
			return err
		}
	}
	return nil
}

func decodeDigest(root *os.Root, path, rel, engine, encoding string) (string, error) {
	var raw []byte
	var err error
	if name, within := relativeSourcePath(root.Name(), path); within {
		raw, err = root.ReadFile(name)
	} else {
		raw, err = os.ReadFile(path)
	}
	if err != nil {
		return "", fmt.Errorf("read audit source %s: %w", rel, err)
	}
	decoded, _, err := frontend.DecodeForEngineWithEncoding(raw, engine, encoding)
	if err != nil {
		return "", fmt.Errorf("decode audit source %s: %w", rel, err)
	}
	digest := sha256.Sum256([]byte(decoded))
	return fmt.Sprintf("%x", digest), nil
}
