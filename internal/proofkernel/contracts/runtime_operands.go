package contracts

func RuntimeOperandLimit(command string) (int, bool) {
	switch command {
	case "BAR", "BARL":
		return 3, true
	}
	switch ExecutionFor(command).Operation {
	case OpPrintString, OpPrintForms:
		return 1, true
	}
	return 0, false
}
