package policy

import (
	"crypto/sha256"
	"encoding/hex"

	"github.com/prepaser/eracheck/internal/runtimelex"
)

type SyntaxPolicy struct {
	AllowFullWidthSpace  bool
	CaseSensitive        bool
	CommandCaseSensitive bool
	Markers              SourceMarkerMode
	Debug                bool
	Configured           bool
}

type SourceMarkerMode uint8

const (
	SourceMarkersNone SourceMarkerMode = iota
	SourceMarkersLegacy
	SourceMarkersModern
	SourceMarkersCommon
)

func RuntimeMarkerMode(mode SourceMarkerMode) runtimelex.MarkerMode {
	switch mode {
	case SourceMarkersLegacy:
		return runtimelex.MarkersLegacy
	case SourceMarkersModern:
		return runtimelex.MarkersModern
	case SourceMarkersCommon:
		return runtimelex.MarkersCommon
	default:
		return runtimelex.MarkersNone
	}
}

func DefaultSyntaxPolicy() SyntaxPolicy { return SyntaxPolicy{AllowFullWidthSpace: true} }

func (p SyntaxPolicy) Effective() SyntaxPolicy {
	if !p.Configured {
		return DefaultSyntaxPolicy()
	}
	return p
}

func (p SyntaxPolicy) Revision() string {
	p = p.Effective()
	return SyntaxPolicyRevision(p.AllowFullWidthSpace, p.CaseSensitive, p.CommandCaseSensitive, p.Markers, p.Debug)
}

func SyntaxPolicyRevision(fullWidth, caseSensitive, commandCaseSensitive bool, markers SourceMarkerMode, debug bool) string {
	if !caseSensitive && !commandCaseSensitive && markers == SourceMarkersNone && !debug {
		if fullWidth {
			return KnownSyntaxPolicyRevisionAllow
		}
		return KnownSyntaxPolicyRevisionDeny
	}
	hash := sha256.Sum256([]byte{syntaxBoolByte(fullWidth), syntaxBoolByte(caseSensitive), syntaxBoolByte(commandCaseSensitive), byte(markers), syntaxBoolByte(debug)})
	return hex.EncodeToString(hash[:])
}

func syntaxBoolByte(value bool) byte {
	if value {
		return 1
	}
	return 0
}

const (
	KnownSyntaxPolicyRevisionDeny  = "6e340b9cffb37a989ca544e6bb780a2c78901d3fb33738768511a30617afa01d"
	KnownSyntaxPolicyRevisionAllow = "4bf5122f344554c53bde2ebb8cd2b7e3d1600ad631c385a5d7cce23c7785459a"
)
