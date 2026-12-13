package contracts

// This describes audited summary eligibility, not runtime constant folding.
type SummaryPolicy struct {
	Known, Nondeterministic, EvaluatesSource bool
	Reads, Writes                            EffectMask
}

func (p SummaryPolicy) ArgumentsOnly() bool {
	return p.Known && !p.Nondeterministic && !p.EvaluatesSource && p.Reads == 0 && p.Writes == 0
}

func (spec BuiltinSpec) SummaryPolicy() SummaryPolicy {
	if spec.Kind&BuiltinMethod == 0 || spec.MethodSupport != BuiltinModeled {
		return SummaryPolicy{}
	}
	policy, ok := AuditedSummaryPolicy(spec.Name)
	if !ok {
		return SummaryPolicy{}
	}
	return policy
}
