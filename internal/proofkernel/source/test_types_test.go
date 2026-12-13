package source

import (
	pkpolicy "github.com/prepaser/eracheck/internal/proofkernel/policy"
	pkvalue "github.com/prepaser/eracheck/internal/proofkernel/value"
)

type Value = pkvalue.Value
type EngineProfile = pkvalue.EngineProfile
type SyntaxPolicy = pkpolicy.SyntaxPolicy
type SourceMarkerMode = pkpolicy.SourceMarkerMode

const (
	EngineCommon     = pkvalue.EngineCommon
	EngineEmueraEM   = pkvalue.EngineEmueraEM
	EngineEmuera1824 = pkvalue.EngineEmuera1824

	SourceMarkersNone   = pkpolicy.SourceMarkersNone
	SourceMarkersModern = pkpolicy.SourceMarkersModern
)

func Constant(value int) Value         { return pkvalue.Constant(value) }
func sourceDigest(value string) string { return TextDigest(value) }
