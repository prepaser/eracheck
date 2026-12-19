package runtimelex

import "strings"

func PrintDataCommand(command string) bool {
	switch command {
	case "PRINTDATA", "PRINTDATAD", "PRINTDATADL", "PRINTDATADW", "PRINTDATAK", "PRINTDATAKL", "PRINTDATAKW", "PRINTDATAL", "PRINTDATAW":
		return true
	}
	return false
}

func RawPrintCommand(command string) bool {
	suffix, ok := strings.CutPrefix(command, "PRINT")
	if !ok {
		return false
	}
	switch suffix {
	case "PLAIN", "PLAINFORM", "SINGLE", "SINGLED", "SINGLEK", "SINGLEFORM", "SINGLEFORMD", "SINGLEFORMK":
		return true
	}
	switch strings.TrimPrefix(suffix, "FORM") {
	case "", "C", "CD", "CK", "D", "DL", "DW", "K", "KL", "KW", "L", "LC", "LCD", "LCK", "N", "W":
		return true
	}
	return false
}
