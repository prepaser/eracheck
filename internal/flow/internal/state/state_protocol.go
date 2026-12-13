package state

import (
	flowvalue "github.com/prepaser/eracheck/internal/flow/internal/value"
)

type FactKey struct {
	Name   string     `json:"-"`
	Family FactFamily `json:"-"`
}

func NewFactKey(name string) FactKey {
	return FactKey{Name: name, Family: ClassifyFactFamily(name)}
}

type Reader interface {
	LookupFact(FactKey) (flowvalue.Value, bool)
	RangeFacts(func(FactKey, flowvalue.Value) bool)
}

type Editor interface {
	Reader
	SetFact(FactKey, flowvalue.Value)
	DeleteFact(FactKey)
	InvalidateFactFamily(FactFamily)
	InvalidateFactPrefix(string)
	ClearMutableFacts()
}

type State interface {
	Editor
	CloneAbstractState() State
	JoinAbstractState(State) State
	WidenAbstractState(State) State
	EqualAbstractState(State) bool
	MaterializeAbstractState() flowvalue.Env
}
