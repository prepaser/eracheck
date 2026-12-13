package model

type Symbols struct {
	ids    map[string]SymbolID
	values []string
}

const linearSymbolLimit = 8

func NewSymbols() Symbols {
	return Symbols{}
}

func (s *Symbols) Intern(value string) SymbolID {
	if value == "" {
		return 0
	}
	if id, ok := s.find(value); ok {
		return id
	}
	if s.ids == nil && len(s.values) > linearSymbolLimit {
		s.promote()
	}
	if len(s.values) == 0 {
		s.values = append(s.values, "")
	}
	id := SymbolID(len(s.values))
	s.values = append(s.values, value)
	if s.ids != nil {
		s.ids[value] = id
	}
	return id
}

func (s *Symbols) find(value string) (SymbolID, bool) {
	if s.ids != nil {
		id, ok := s.ids[value]
		return id, ok
	}
	for id := 1; id < len(s.values); id++ {
		if s.values[id] == value {
			return SymbolID(id), true
		}
	}
	return 0, false
}

func (s *Symbols) promote() {
	s.ids = make(map[string]SymbolID, len(s.values)*2)
	for id, current := range s.values {
		s.ids[current] = SymbolID(id)
	}
}

func (s *Symbols) Value(id SymbolID) string {
	if int(id) >= len(s.values) {
		return ""
	}
	return s.values[id]
}

func (s *Symbols) ValuesView() []string { return s.values }

func (s *Symbols) Len() int {
	if len(s.values) == 0 {
		return 1
	}
	return len(s.values)
}

func (s *Symbols) Truncate(size int) {
	if size < 1 {
		size = 1
	}
	if len(s.values) == 0 {
		return
	}
	if size >= len(s.values) {
		return
	}
	for _, value := range s.values[size:] {
		if s.ids != nil {
			delete(s.ids, value)
		}
	}
	clear(s.values[size:])
	s.values = s.values[:size]
}
