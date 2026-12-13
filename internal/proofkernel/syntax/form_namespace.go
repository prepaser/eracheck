package syntax

import (
	"github.com/prepaser/eracheck/internal/proofkernel/policy"
	"strings"
)

func FormTargetNamespace(command string) policy.NameNamespace {
	switch strings.ToUpper(strings.TrimSpace(command)) {
	case "GOTOFORM", "TRYGOTOFORM", "TRYCGOTOFORM":
		return policy.NameLabels
	default:
		return policy.NameFunctions
	}
}
