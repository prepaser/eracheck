package expr

type ExpressionFailure struct {
	Stage  string
	Reason string
	Node   uint32
}

func recordExpressionFailure(failure *ExpressionFailure, stage, reason string, node uint32) {
	if failure != nil && failure.Stage == "" {
		*failure = ExpressionFailure{Stage: stage, Reason: reason, Node: node}
	}
}

func recordNodeFailure(failure *ExpressionFailure, certificate ExprCertificate, id uint32) {
	if failure == nil || failure.Stage != "" {
		return
	}
	node := certificate.Nodes[id]
	stage, reason := "certificate", "operation-replay-failed"
	switch node.Kind {
	case ExprFact:
		stage, reason = "lineage", "fact-authentication-failed"
	case ExprCall:
		if node.Provenance == SummaryProvenance && !certificateBuiltinMethod(certificate, node.Symbol) {
			stage, reason = "application", "summary-application-failed"
		} else {
			stage, reason = "contract", "builtin-replay-failed"
		}
	}
	recordExpressionFailure(failure, stage, reason, id)
}
