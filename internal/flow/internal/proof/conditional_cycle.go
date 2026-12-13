package proof

func (p CallCyclePlan) HasReferences() bool { return len(p.references) != 0 }
