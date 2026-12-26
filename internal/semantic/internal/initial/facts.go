package initial

import "github.com/prepaser/eracheck/internal/semantic/internal/symbols"

type scalarFact struct {
	value int
	known bool
	exact bool
	fault string
}

type arrayFact struct {
	unknown bool
	values  map[int]int
	known   map[int]bool
	faults  map[int]string
	zero    bool
	tail    int
	hasTail bool
}

type Facts struct {
	globalValues  map[string]scalarFact
	globalArrays  map[string]arrayFact
	localValues   map[symbols.ScopeKey]map[string]scalarFact
	localArrays   map[symbols.ScopeKey]map[string]arrayFact
	globalStrings map[string]string
	localStrings  map[symbols.ScopeKey]map[string]string
}

type ArraySnapshot struct {
	Unknown bool
	Zero    bool
	Tail    int
	HasTail bool
	Known   map[int]bool
	Values  map[int]int
	Faults  map[int]string
}

func newFacts() Facts {
	return Facts{
		globalValues:  map[string]scalarFact{},
		globalArrays:  map[string]arrayFact{},
		localValues:   map[symbols.ScopeKey]map[string]scalarFact{},
		localArrays:   map[symbols.ScopeKey]map[string]arrayFact{},
		globalStrings: map[string]string{},
		localStrings:  map[symbols.ScopeKey]map[string]string{},
	}
}

func (f *Facts) GlobalValue(name string) (value int, known, exact bool, fault string) {
	fact, ok := f.globalValues[name]
	if !ok {
		return 0, false, false, ""
	}
	return fact.value, fact.known, fact.exact, fact.fault
}

func (f *Facts) LocalValue(scope symbols.ScopeKey, name string) (value int, known, exact bool, fault string) {
	fact, ok := f.localValues[scope][name]
	if !ok {
		return 0, false, false, ""
	}
	return fact.value, fact.known, fact.exact, fact.fault
}

func (f *Facts) GlobalArrayElement(name string, index int) (value int, known, exact bool, fault string) {
	return arrayElement(f.globalArrays[name], index)
}

func (f *Facts) LocalArrayElement(scope symbols.ScopeKey, name string, index int) (value int, known, exact bool, fault string) {
	return arrayElement(f.localArrays[scope][name], index)
}

func arrayElement(fact arrayFact, index int) (value int, known, exact bool, fault string) {
	if index < 0 {
		return 0, false, false, ""
	}
	if fact.unknown {
		return 0, true, false, ""
	}
	if fact.zero {
		value, exact = fact.values[index], false
		if stored, ok := fact.values[index]; ok {
			value, exact = stored, true
		}
		return value, true, exact, fact.faults[index]
	}
	if fact.known[index] {
		value, exact = fact.values[index], false
		if stored, ok := fact.values[index]; ok {
			value, exact = stored, true
		}
		return value, true, exact, fact.faults[index]
	}
	if fact.hasTail && index >= fact.tail {
		return 0, true, false, ""
	}
	return 0, false, false, ""
}

func (f *Facts) resetGlobal() {
	clear(f.globalValues)
	clear(f.globalArrays)
}
