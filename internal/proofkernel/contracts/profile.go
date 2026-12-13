package contracts

import pkvalue "github.com/prepaser/eracheck/internal/proofkernel/value"

type EngineProfile = pkvalue.EngineProfile

const (
	EngineCommon     EngineProfile = pkvalue.EngineCommon
	EngineEmueraEM   EngineProfile = pkvalue.EngineEmueraEM
	EngineEmuera1824 EngineProfile = pkvalue.EngineEmuera1824
)
