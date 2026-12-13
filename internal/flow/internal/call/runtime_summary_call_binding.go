package call

import (
	"strconv"
	"strings"
)

func encodeSummaryCallMetadata(summary Summary) string {
	total := summary.ParameterCount
	if total == 0 {
		total = len(summary.ReturnParams)
	}
	parts := []string{strconv.Itoa(total)}
	for index := 0; index < total; index++ {
		optional := index < len(summary.ParameterOptional) && summary.ParameterOptional[index]
		defaultValue := ""
		if index < len(summary.ParameterDefaults) {
			defaultValue = summary.ParameterDefaults[index]
		}
		if optional {
			parts = append(parts, "1", defaultValue)
		} else {
			parts = append(parts, "0", defaultValue)
		}
	}
	return strings.Join(parts, "\x1f")
}

func DecodeSummaryCallMetadata(value string) (int, []bool, []string, bool) {
	parts := strings.Split(value, "\x1f")
	if len(parts) == 0 {
		return 0, nil, nil, false
	}
	total, err := strconv.Atoi(parts[0])
	if err != nil || total < 0 || len(parts) != 1+total*2 {
		return 0, nil, nil, false
	}
	optional := make([]bool, total)
	defaults := make([]string, total)
	for index := 0; index < total; index++ {
		if parts[1+index*2] == "1" {
			optional[index] = true
		} else if parts[1+index*2] != "0" {
			return 0, nil, nil, false
		}
		defaults[index] = parts[2+index*2]
	}
	return total, optional, defaults, true
}
