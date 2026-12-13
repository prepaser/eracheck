package model

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"maps"
	"slices"
)

// AuditReplayContext records explicit options and binds them to the resolved configuration.
type AuditReplayContext struct {
	AnalysisLevel string          `json:"analysisLevel,omitempty"`
	World         string          `json:"world,omitempty"`
	Encoding      string          `json:"encoding,omitempty"`
	Debug         *bool           `json:"debug,omitempty"`
	Defines       map[string]bool `json:"defines,omitzero"`
	Builtins      map[string]bool `json:"builtins,omitempty"`
	Exclude       []string        `json:"exclude,omitempty"`
	ConfigSHA256  string          `json:"configSHA256"`
}

func NewAuditReplayContext(options, resolved Config) *AuditReplayContext {
	context := &AuditReplayContext{
		AnalysisLevel: options.AnalysisLevel, World: options.World, Encoding: options.Encoding,
		Defines: maps.Clone(options.Defines), Builtins: maps.Clone(options.Builtins), Exclude: slices.Clone(options.Exclude),
		ConfigSHA256: auditReplayConfigDigest(resolved),
	}
	if options.DebugSet || options.Debug {
		context.Debug = &options.Debug
	}
	return context
}

func (c *AuditReplayContext) Options(engine string) Config {
	if c == nil {
		return Config{Engine: engine, Proofs: true, AnalysisLevel: "full"}
	}
	options := Config{Engine: engine, Proofs: true, AnalysisLevel: c.AnalysisLevel, World: c.World, Encoding: c.Encoding,
		Defines: c.Defines, Builtins: c.Builtins, Exclude: c.Exclude}
	if c.Debug != nil {
		options.Debug, options.DebugSet = *c.Debug, true
	}
	return options
}

func (c *AuditReplayContext) Matches(config Config) bool {
	return c == nil || c.ConfigSHA256 == auditReplayConfigDigest(config)
}

func auditReplayConfigDigest(config Config) string {
	config.AnalysisLevel = AnalysisPolicyFor(config.AnalysisLevel).Level
	config.Proofs, config.DebugSet = false, false
	if len(config.Exclude) == 0 {
		config.Exclude = nil
	}
	data, _ := json.Marshal(config)
	digest := sha256.Sum256(data)
	return hex.EncodeToString(digest[:])
}
