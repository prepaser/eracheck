package certificate

import (
	flowir "github.com/prepaser/eracheck/internal/flow/internal/ir"
	flowstate "github.com/prepaser/eracheck/internal/flow/internal/state"
	flowvalue "github.com/prepaser/eracheck/internal/flow/internal/value"

	"strconv"
	"strings"

	"github.com/prepaser/eracheck/internal/model"
	pkpolicy "github.com/prepaser/eracheck/internal/proofkernel/policy"
)

const MaxAggregateElements = 1 << 20

// aggregateArrayDeclaration is the source-backed declaration witness consumed
// by both abstract evaluation and certificate construction.
type AggregateArrayDeclaration struct {
	Name          string
	Source        string
	File          string
	Digest        string
	Dimensions    []int
	CharacterData bool
}

type AggregateArrayDeclarationReader interface {
	AggregateArrayDeclaration(name string) (AggregateArrayDeclaration, bool)
}

type aggregateAxis uint8

const (
	aggregateLastAxis aggregateAxis = iota + 1
	AggregateCharacterAxis
)

type aggregateKindValue uint8

const (
	AggregateSum aggregateKindValue = iota + 1
	aggregateMax
	aggregateMin
)

func aggregateKind(name string) (aggregateKindValue, bool) {
	switch aggregateKey(name) {
	case "SUMARRAY":
		return AggregateSum, true
	case "MAXARRAY":
		return aggregateMax, true
	case "MINARRAY":
		return aggregateMin, true
	default:
		return 0, false
	}
}

func AggregateName(name string) bool {
	_, _, ok := AggregateOperationForFlow(name)
	return ok
}

func AggregateOperationForFlow(name string) (aggregateKindValue, aggregateAxis, bool) {
	if kind, ok := aggregateKind(name); ok {
		return kind, aggregateLastAxis, true
	}
	switch aggregateKey(name) {
	case "SUMCARRAY":
		return AggregateSum, AggregateCharacterAxis, true
	case "MAXCARRAY":
		return aggregateMax, AggregateCharacterAxis, true
	case "MINCARRAY":
		return aggregateMin, AggregateCharacterAxis, true
	default:
		return 0, 0, false
	}
}

func aggregateKey(name string) string {
	return strings.ToUpper(model.TrimSyntaxSpace(name, model.DefaultSyntaxPolicy()))
}

func AggregateShapeSupported(kind aggregateKindValue, axis aggregateAxis, declaration AggregateArrayDeclaration) bool {
	rank := len(declaration.Dimensions)
	if declaration.CharacterData {
		if rank > 2 {
			return false
		}
	} else if rank > 3 {
		return false
	}
	for _, dimension := range declaration.Dimensions {
		if dimension <= 0 {
			return false
		}
	}
	if axis == AggregateCharacterAxis {
		return declaration.CharacterData && rank == 1
	}
	if axis != aggregateLastAxis || rank == 0 {
		return false
	}
	return kind == AggregateSum || rank == 1
}

func AggregateSelectorShape(axis aggregateAxis, declaration AggregateArrayDeclaration, count int) bool {
	if axis == AggregateCharacterAxis {
		return count == len(declaration.Dimensions)+1
	}
	if declaration.CharacterData {
		return count == len(declaration.Dimensions)
	}
	return count == len(declaration.Dimensions)-1
}

func AggregateCoordinatesInRange(axis aggregateAxis, declaration AggregateArrayDeclaration, coordinates []int, characterCount int) bool {
	if declaration.CharacterData {
		if characterCount < 0 || len(coordinates) == 0 || coordinates[0] < 0 || coordinates[0] >= characterCount {
			return false
		}
		if axis == AggregateCharacterAxis || axis == aggregateLastAxis {
			coordinates = coordinates[1:]
		}
		if len(coordinates) != len(declaration.Dimensions) && axis == AggregateCharacterAxis ||
			len(coordinates) != len(declaration.Dimensions)-1 && axis == aggregateLastAxis {
			return false
		}
		for index, coordinate := range coordinates {
			if coordinate < 0 || coordinate >= declaration.Dimensions[index] {
				return false
			}
		}
		return true
	}
	if len(coordinates) != len(declaration.Dimensions)-1 {
		return false
	}
	for index, coordinate := range coordinates {
		if coordinate < 0 || coordinate >= declaration.Dimensions[index] {
			return false
		}
	}
	return true
}

func aggregateFactKey(name string, coordinates []int, index int, axis aggregateAxis, policies ...pkpolicy.NamePolicy) string {
	indices := make([]int, 0, len(coordinates)+1)
	if axis == AggregateCharacterAxis {
		indices = append(indices, index)
		indices = append(indices, coordinates[1:]...)
	} else {
		indices = append(indices, coordinates...)
		indices = append(indices, index)
	}
	policy := pkpolicy.NamePolicy{}
	if len(policies) != 0 {
		policy = policies[0]
	}
	canonical, ok := policy.Normalize(pkpolicy.NameVariables, name)
	if !ok || canonical == "" {
		return ""
	}
	fact := flowvalue.AbstractArrayPrefix + canonical
	for _, coordinate := range indices {
		fact += ":" + strconv.Itoa(coordinate)
	}
	return fact
}

func AggregateFacts(reader flowstate.Reader, name string, kind aggregateKindValue, start, end int, coordinates []int, axis aggregateAxis, policies ...pkpolicy.NamePolicy) (flowvalue.Value, bool) {
	result, first := 0, true
	dependencies := ""
	for index := start; index < end; index++ {
		fact := aggregateFactKey(name, coordinates, index, axis, policies...)
		value, found := reader.LookupFact(flowstate.NewFactKey(fact))
		if !found || !value.IsConstant() || value.Proof == flowvalue.AbstractUnknownProof {
			return flowvalue.Unknown(), false
		}
		dependencies = flowvalue.MergeDependencies(dependencies, value.Dependencies)
		if first {
			result, first = value.Min, false
			continue
		}
		switch kind {
		case AggregateSum:
			next, ok := flowir.AddChecked(result, value.Min)
			if !ok {
				return flowvalue.Unknown(), false
			}
			result = next
		case aggregateMax:
			if value.Min > result {
				result = value.Min
			}
		case aggregateMin:
			if value.Min < result {
				result = value.Min
			}
		}
	}
	if first {
		return flowvalue.Constant(0), true
	}
	value := flowvalue.Constant(result)
	value.Dependencies = dependencies
	return value, true
}
