package graph

import (
	"crypto/sha256"
	"sort"

	"github.com/prepaser/eracheck/internal/proofkernel/internal/evidence"
	"github.com/prepaser/eracheck/internal/proofkernel/policy"
	"github.com/prepaser/eracheck/internal/proofkernel/source"
	"github.com/prepaser/eracheck/internal/proofkernel/value"
)

type FunctionSource struct {
	NameKey                                  string
	Profile                                  value.EngineProfile
	Debug, RequireSourceDeclarations         bool
	NamePolicy                               policy.NamePolicy
	SyntaxPolicy                             policy.SyntaxPolicy
	DefinitionIdentity, CFGIdentity          string
	CFGNamePolicy                            policy.NamePolicy
	CFGSyntaxPolicy                          policy.SyntaxPolicy
	ContextRevision, Header, ReturnDirective string
	StringReturn                             bool
	Parameters, ParameterTargets             []string
	RefParameters                            []bool
	ParameterDefaults                        []string
	ParameterOptional                        []bool
	Declarations                             []string
	DefinitionEndLine, SourceLineCount       int
	Lines                                    []source.FunctionLine
	GlobalDeclarations                       []source.GlobalDeclaration
	Catalog                                  *source.DeclarationCatalog
	Nodes                                    []Node
	ClosedProfile                            bool
	Available                                map[string]bool
}

func FunctionSourceHash(f FunctionSource) [sha256.Size]byte {
	h := evidence.NewDigest()
	h.WriteString(f.NameKey)
	h.WriteUint64(uint64(f.Profile))
	h.WriteUint64(digestBool(f.Debug))
	h.WriteUint64(digestBool(f.RequireSourceDeclarations))
	h.WriteString(f.NamePolicy.Revision())
	h.WriteString(f.SyntaxPolicy.Revision())
	h.WriteString(f.DefinitionIdentity)
	h.WriteString(f.CFGIdentity)
	h.WriteString(f.CFGNamePolicy.Revision())
	h.WriteString(f.CFGSyntaxPolicy.Revision())
	h.WriteString(f.ContextRevision)
	h.WriteString(f.Header)
	h.WriteString(f.ReturnDirective)
	if f.StringReturn {
		h.WriteString("string-return")
	} else {
		h.WriteString("numeric-return")
	}
	for _, parameter := range f.Parameters {
		h.WriteString(parameter)
	}
	for _, target := range f.ParameterTargets {
		h.WriteString("target")
		h.WriteString(target)
	}
	for _, ref := range f.RefParameters {
		if ref {
			h.WriteString("ref")
		} else {
			h.WriteString("value")
		}
	}
	for _, v := range f.ParameterDefaults {
		h.WriteString("default")
		h.WriteString(v)
	}
	for _, optional := range f.ParameterOptional {
		if optional {
			h.WriteString("optional")
		} else {
			h.WriteString("required")
		}
	}
	for _, declaration := range f.Declarations {
		h.WriteString(declaration)
	}
	h.WriteUint64(uint64(int64(f.DefinitionEndLine)))
	h.WriteUint64(uint64(f.SourceLineCount))
	for _, line := range f.Lines {
		h.WriteUint64(uint64(line.Index))
		h.WriteString(line.Identity)
		h.WriteUint64(uint64(int64(line.EndLine)))
		h.WriteString(line.Source)
		h.WriteString(line.SHA256)
		h.WriteUint64(digestBool(line.Active))
		h.WriteUint64(digestBool(line.Ambiguous))
	}
	declarations := append([]source.GlobalDeclaration(nil), f.GlobalDeclarations...)
	sort.Slice(declarations, func(i, j int) bool {
		if declarations[i].Identity != declarations[j].Identity {
			return declarations[i].Identity < declarations[j].Identity
		}
		if declarations[i].SHA256 != declarations[j].SHA256 {
			return declarations[i].SHA256 < declarations[j].SHA256
		}
		return declarations[i].Source < declarations[j].Source
	})
	for _, declaration := range declarations {
		h.WriteString(declaration.Identity)
		h.WriteString(declaration.Source)
		h.WriteString(declaration.SHA256)
		h.WriteString(declaration.SourceAuthority.StructuralFingerprint())
	}
	h.WriteString(f.Catalog.Fingerprint())
	for _, node := range f.Nodes {
		h.WriteString(node.Source)
	}
	if f.ClosedProfile {
		h.WriteString("closed-profile")
	} else {
		h.WriteString("open-profile")
	}
	targets := make(map[string]bool)
	for _, node := range f.Nodes {
		target := AuthenticateNodeWithSyntax(node, f.NamePolicy, f.SyntaxPolicy).Target
		if target != "" {
			targets[target] = true
		}
	}
	names := make([]string, 0, len(targets))
	for name := range targets {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		h.WriteString(name)
		lookup := name
		if normalized, ok := f.NamePolicy.Normalize(policy.NameFunctions, name); ok {
			lookup = normalized
		}
		if definite, declared := f.Available[lookup]; !declared {
			h.WriteString("undeclared")
		} else if definite {
			h.WriteString("available")
		} else {
			h.WriteString("unavailable")
		}
	}
	var out [sha256.Size]byte
	copy(out[:], h.Sum(nil))
	return out
}

func FunctionContextHash(f FunctionSource) [sha256.Size]byte {
	h := evidence.NewDigest()
	h.WriteString(f.NameKey)
	h.WriteString(f.NamePolicy.Revision())
	h.WriteString(f.SyntaxPolicy.Revision())
	h.WriteUint64(uint64(f.Profile))
	h.WriteUint64(digestBool(f.Debug))
	h.WriteString(f.Catalog.Fingerprint())
	var out [sha256.Size]byte
	copy(out[:], h.Sum(nil))
	return out
}

func digestBool(v bool) uint64 {
	if v {
		return 1
	}
	return 0
}
