package lineage

func CertifiesRepeatCounterReset(cfg CFGCertificate, owner string, at int) bool {
	if cfg.Authority == nil || !cfg.Authority.Valid() || cfg.Profile != cfg.Authority.Profile() ||
		cfg.NamePolicy.Revision() != cfg.Authority.PolicyRevision() || !cfg.Authority.SyntaxMatches(cfg.SyntaxPolicy) || at < 0 || at >= len(cfg.Nodes) {
		return false
	}
	view, ok := sourceFunctionView(cfg.Authority, owner)
	if !ok || !view.complete || view.function.CFG.FunctionIdentity != cfg.FunctionIdentity {
		return false
	}
	count := len(cfg.Nodes)
	for count > 0 && trimSyntaxSpace(cfg.Nodes[count-1].Source, cfg.SyntaxPolicy) == "" {
		count--
	}
	if len(view.executable) != count || at >= count {
		return false
	}
	for i, index := range view.executable {
		if trimSyntaxSpace(view.function.CFG.Nodes[index].Source, cfg.SyntaxPolicy) != trimSyntaxSpace(cfg.Nodes[i].Source, cfg.SyntaxPolicy) {
			return false
		}
	}
	command, _ := sourceCommandWithPolicy(view.function.CFG.Nodes[view.executable[at]].Source, cfg.SyntaxPolicy)
	return command == "REPEAT" && cfg.Authority.Valid()
}
