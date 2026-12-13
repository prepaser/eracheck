package lineage

func runtimeSourceExpressionCalls(expression summaryExprRef, calls *[]summaryExprRef) {
	if !expression.valid() {
		return
	}
	node := expression.node()
	if node.kind == sourceCall {
		*calls = append(*calls, expression)
	}
	for _, child := range runtimeCharacterExpressionChildren(expression, node) {
		runtimeSourceExpressionCalls(child, calls)
	}
}

func runtimeCharacterExpressionChildren(expression summaryExprRef, node summaryExprNode) []summaryExprRef {
	switch node.kind {
	case sourceArray, sourceCall:
		children := make([]summaryExprRef, int(node.count))
		for index := range children {
			children[index] = expression.arg(index)
		}
		return children
	case sourceUnary:
		return []summaryExprRef{expression.child(node.left)}
	case sourceBinary:
		return []summaryExprRef{expression.child(node.left), expression.child(node.right)}
	case sourceConditional:
		return []summaryExprRef{expression.child(node.left), expression.child(node.right), expression.child(node.third)}
	default:
		return nil
	}
}

func summaryExpressionCallCount(expression summaryExprRef) int {
	if !expression.valid() {
		return 0
	}
	count := 0
	if expression.node().kind == sourceCall {
		count = 1
	}
	for _, child := range runtimeCharacterExpressionChildren(expression, expression.node()) {
		count += summaryExpressionCallCount(child)
	}
	return count
}
