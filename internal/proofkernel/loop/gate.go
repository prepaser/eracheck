package loop

import (
	"crypto/sha256"
	"encoding/hex"
	"strings"

	"github.com/prepaser/eracheck/internal/proofkernel/cfg"
	"github.com/prepaser/eracheck/internal/proofkernel/contracts"
	"github.com/prepaser/eracheck/internal/proofkernel/policy"
	"github.com/prepaser/eracheck/internal/proofkernel/source"
	"github.com/prepaser/eracheck/internal/proofkernel/syntax"
	"github.com/prepaser/eracheck/internal/proofkernel/value"
)

type ReturnRegionIdentity struct {
	File, Snapshot, Name string
	Statement            uint64
}
type ReturnRegionsGate struct {
	name, formal, digest, snapshot string
	identity                       ReturnRegionIdentity
	regions                        []ReturnRegion
	policy                         policy.NamePolicy
}

func (g ReturnRegionsGate) Valid() bool {
	return g.name != "" && g.formal != "" && g.digest != "" && g.snapshot != "" && len(g.regions) != 0
}
func (g ReturnRegionsGate) Name() string   { return g.name }
func (g ReturnRegionsGate) Formal() string { return g.formal }
func (g ReturnRegionsGate) nameMatches(name string) bool {
	normalized, ok := g.policy.Normalize(policy.NameFunctions, name)
	return ok && normalized == g.name
}
func (g ReturnRegionsGate) Regions() []ReturnRegion { return append([]ReturnRegion(nil), g.regions...) }
func (g ReturnRegionsGate) SourceDigest() string    { return g.digest }
func (g ReturnRegionsGate) SnapshotDigest() string  { return g.snapshot }
func (g ReturnRegionsGate) ValidForIdentity(id ReturnRegionIdentity) bool {
	return g.Valid() && id.File != "" && id.Snapshot != "" && id.Statement != 0 && g.identity == id
}
func (g ReturnRegionsGate) ValidForSnapshot(s source.FunctionSnapshot) bool {
	return g.Valid() && s.Valid() && g.snapshot == s.Digest()
}
func (g ReturnRegionsGate) Evaluate(actual value.Value) (value.Value, bool) {
	if g.Valid() && actual.Constant() {
		for _, region := range g.regions {
			if actual.Min >= region.Min && actual.Min <= region.Max {
				return region.Value, true
			}
		}
	}
	return value.Unknown(), false
}

func AuthenticateReturnRegions(s source.FunctionSnapshot) ReturnRegionsGate {
	if !s.Valid() {
		return ReturnRegionsGate{}
	}
	h, lines, names := s.Header(), s.Body(), s.Policy()
	if len(lines) == 0 || !lines[0].Active || !s.IsStandalone() && (h.Ambiguous || h.ID == 0 || lines[0].Ambiguous) {
		return ReturnRegionsGate{}
	}
	name, raw, ok := syntax.SignatureHeader(strings.TrimSpace(h.Text))
	normalized, nameOK := names.NormalizeDefinition(policy.NameFunctions, name)
	if !ok || !nameOK || normalized == "" || normalized != h.Name {
		return ReturnRegionsGate{}
	}
	targets := syntax.SignatureTargets(raw, names)
	defaults, _ := syntax.SignatureParameterContracts(raw, names)
	if len(targets) != 1 || targets[0] == "" || len(defaults) != 1 || strings.TrimSpace(defaults[0]) != "" {
		return ReturnRegionsGate{}
	}
	formal := targets[0]
	base, _, _ := strings.Cut(formal, ":")
	system, known := contracts.SystemVariable(strings.ToUpper(strings.TrimSpace(base)))
	numeric := known && system.Modeled && system.Storage == contracts.VariableLocal && system.Writable && system.Value == contracts.VariableInteger
	declared, directive := false, ""
	var declarations, body []string
	var regionLines []returnRegionLine
	for _, line := range lines[1:] {
		if !line.Active {
			continue
		}
		text := strings.TrimSpace(line.Text)
		if strings.HasPrefix(text, "@") {
			break
		}
		if line.Ambiguous {
			return ReturnRegionsGate{}
		}
		body = append(body, text)
		command, operand := cfg.CommandWithPolicy(text, policy.DefaultSyntaxPolicy())
		switch command {
		case "#FUNCTION", "#FUNCTIONS":
			if strings.Contains(operand, "=") {
				return ReturnRegionsGate{}
			}
			directive = command
			declarations = append(declarations, text)
			continue
		case "#DIM", "#DIMS", "#LOCALSIZE", "#LOCALSSIZE", "#ARGSIZE", "#ARGSSIZE":
			declarations = append(declarations, text)
			if strings.Contains(operand, "=") {
				return ReturnRegionsGate{}
			}
			if command == "#DIM" || command == "#DIMS" {
				before, _, _ := strings.Cut(operand, ",")
				fields := strings.Fields(before)
				if len(fields) == 0 {
					continue
				}
				for _, modifier := range fields[:len(fields)-1] {
					if modifier = strings.ToUpper(strings.TrimSpace(modifier)); modifier != "DYNAMIC" && modifier != "STATIC" {
						return ReturnRegionsGate{}
					}
				}
				decl, valid := names.Normalize(policy.NameVariables, fields[len(fields)-1])
				if !valid || decl == "" {
					continue
				}
				if decl != base || declared {
					return ReturnRegionsGate{}
				}
				declared = true
				numeric = command == "#DIM"
			}
			continue
		}
		if text == "" || strings.HasPrefix(text, ";") {
			continue
		}
		if strings.HasPrefix(command, "$") || strings.HasPrefix(command, "@") {
			return ReturnRegionsGate{}
		}
		regionLines = append(regionLines, returnRegionLine{command, strings.TrimSpace(operand)})
	}
	if directive == "" || !numeric || len(regionLines) == 0 {
		return ReturnRegionsGate{}
	}
	var regions []ReturnRegion
	switch regionLines[0].command {
	case "IF":
		regions, ok = compileIfReturnRegions(regionLines, formal, names)
	case "SELECTCASE":
		regions, ok = compileSelectReturnRegions(regionLines, formal, names)
	default:
		return ReturnRegionsGate{}
	}
	if !ok || !validReturnRegions(regions, directive == "#FUNCTIONS") {
		return ReturnRegionsGate{}
	}
	hash := sha256.New()
	hash.Write([]byte(strings.TrimSpace(normalized)))
	hash.Write([]byte{0})
	hash.Write([]byte(strings.TrimSpace(h.Text)))
	hash.Write([]byte{0})
	hash.Write([]byte(directive))
	for _, text := range append(declarations, body...) {
		hash.Write([]byte{0})
		hash.Write([]byte(strings.TrimSpace(text)))
	}
	digest := hex.EncodeToString(hash.Sum(nil))
	if !s.Valid() {
		return ReturnRegionsGate{}
	}
	snapshot := s.Digest()
	return ReturnRegionsGate{name: normalized, formal: formal, digest: digest, snapshot: snapshot, identity: ReturnRegionIdentity{File: s.Identity(), Snapshot: snapshot, Name: normalized, Statement: h.ID}, regions: regions, policy: names}
}
