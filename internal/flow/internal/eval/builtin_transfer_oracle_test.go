package eval

import (
	"strings"

	"github.com/prepaser/eracheck/internal/contracts"
)

func expectedBuiltinTransferFamily(name string) contracts.BuiltinTransferFamily {
	switch {
	case name == "MAP_GETKEYS":
		return contracts.BuiltinTransferMapGetKeys
	case strings.HasPrefix(name, "PRINTDATA") || name == "STRDATA" || name == "POWER" || name == "TIMES":
		return contracts.BuiltinTransferKillFirst
	case name == "CVARSET" || name == "ARRAYSHIFT" || name == "ARRAYREMOVE" || name == "ARRAYSORT":
		return contracts.BuiltinTransferKillWholeFirst
	case name == "VARSIZE" || name == "ENCODETOUNI" || name == "INPUT" ||
		name == "TINPUT" || name == "TONEINPUT" || name == "ONEINPUT" || name == "BINPUT" ||
		name == "ONEBINPUT" || name == "GETMILLISECOND" || name == "STRLEN" || name == "STRLENFORM" ||
		name == "STRLENU" || name == "STRLENFORMU" || name == "DT_COLUMN_OPTIONS" || name == "UPDATECHECK":
		return contracts.BuiltinTransferResult
	case name == "INPUTS" || name == "TINPUTS" || name == "TONEINPUTS" || name == "ONEINPUTS" ||
		name == "BINPUTS" || name == "ONEBINPUTS" || name == "HTML_SUBSTRING" || name == "CHKDATA" || name == "CHKCHARADATA" || name == "FIND_CHARADATA":
		return contracts.BuiltinTransferResults
	case name == "INPUTMOUSEKEY" || name == "INPUTANY" || name == "GETTIME":
		return contracts.BuiltinTransferBothResults
	case name == "PRINTCPERLINE" || name == "SAVENOS":
		return contracts.BuiltinTransferResultOrKillFirst
	case name == "SKIPDISP":
		return contracts.BuiltinTransferSkipDisp
	case name == "ARRAYCOPY":
		return contracts.BuiltinTransferArrayCopy
	case name == "SPLIT":
		return contracts.BuiltinTransferSplit
	case name == "HTML_TAGSPLIT":
		return contracts.BuiltinTransferHTMLTagSplit
	case name == "VARSET":
		return contracts.BuiltinTransferVarSet
	case name == "SETBIT" || name == "CLEARBIT" || name == "INVERTBIT":
		return contracts.BuiltinTransferBits
	case name == "SWAP":
		return contracts.BuiltinTransferSwap
	case broadMethodCommand(name):
		return contracts.BuiltinTransferBroad
	case methodResultCommand(name):
		return contracts.BuiltinTransferMethodResult
	default:
		return contracts.BuiltinTransferNone
	}
}
