package certificate

import (
	"strings"

	pkvalue "github.com/prepaser/eracheck/internal/proofkernel/value"
)

func ProofEngineProfile(engine string) pkvalue.EngineProfile {
	switch strings.ToLower(strings.TrimSpace(engine)) {
	case "emuera-em":
		return pkvalue.EngineEmueraEM
	case "emuera-1824":
		return pkvalue.EngineEmuera1824
	default:
		return pkvalue.EngineCommon
	}
}
