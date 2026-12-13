package certificate

import (
	"github.com/prepaser/eracheck/internal/model"

	pkvalue "github.com/prepaser/eracheck/internal/proofkernel/value"
)

type FormVerificationKey struct {
	Statement model.StatementID     `json:"-"`
	Target    string                `json:"-"`
	Source    string                `json:"-"`
	Proof     [32]byte              `json:"-"`
	Policy    string                `json:"-"`
	Profile   pkvalue.EngineProfile `json:"-"`
}
