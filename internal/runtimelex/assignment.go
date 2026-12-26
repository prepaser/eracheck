package runtimelex

import "strings"

func CompatibilityEqual(source string, index int) bool {
	return index > 0 && index+1 < len(source) && source[index-1] != '=' && source[index] == '=' && source[index+1] == '='
}

// AssignmentStart identifies the operator ending at equal without parsing its operands.
func AssignmentStart(source string, equal int) int {
	if equal < 0 || equal >= len(source) || source[equal] != '=' || equal+1 < len(source) && source[equal+1] == '=' || equal > 0 && source[equal-1] == '=' {
		return -1
	}
	if equal == 0 {
		return equal
	}
	previous := source[equal-1]
	if strings.ContainsRune("+-*/%&|^'", rune(previous)) {
		return equal - 1
	}
	if equal >= 2 && (previous == '<' || previous == '>') && source[equal-2] == previous {
		return equal - 2
	}
	if strings.ContainsRune("!<>", rune(previous)) {
		return -1
	}
	return equal
}
