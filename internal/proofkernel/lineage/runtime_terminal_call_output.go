package lineage

// OutputEnabled certifies the display state at the exact source occurrence.
func (v *FormattedCallVerifier) OutputEnabled(at int) bool {
	return v != nil && v.cfg.Authority.Valid() && at >= 0 && at < len(v.source) &&
		v.states[at] == runtimeSkipOff && v.cfg.Nodes[at].Source == v.source[at]
}
