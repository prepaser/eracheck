package analyzer

import (
	"github.com/prepaser/eracheck/internal/contracts"
)

//go:generate go run ./contractmanifestgen

type BuiltinSpec = contracts.BuiltinSpec

func BuiltinSpecs() []BuiltinSpec { return contracts.BuiltinSpecs() }
