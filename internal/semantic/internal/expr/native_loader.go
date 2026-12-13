package expr

import "strings"

func TextFileArgumentOrder(name, engine string, count int) ([]int, bool) {
	var order []int
	switch name {
	case "LOADTEXT":
		switch engine {
		case "emuera-em":
			order = []int{1, 2, 0}
		case "emuera-1824":
			order = []int{0, 1, 2}
		default:
			if count > 1 {
				return nil, false
			}
			order = []int{0}
		}
	case "SAVETEXT":
		switch engine {
		case "emuera-em":
			order = []int{0, 2, 3, 1}
		case "emuera-1824":
			order = []int{0, 1, 2, 3}
		default:
			if count > 2 {
				return []int{0}, false
			}
			order = []int{0, 1}
		}
	default:
		return nil, false
	}
	valid := order[:0]
	for _, index := range order {
		if index < count {
			valid = append(valid, index)
		}
	}
	return valid, true
}

func EnumFilesArgumentsReachable(directory string) (bool, bool) {
	directory = strings.ReplaceAll(strings.ReplaceAll(directory, "/", `\`), `..\`, "")
	if directory == "" {
		return true, true
	}
	if strings.HasPrefix(directory, `\`) || len(directory) >= 2 && directory[1] == ':' && (directory[0] >= 'A' && directory[0] <= 'Z' || directory[0] >= 'a' && directory[0] <= 'z') {
		return false, true
	}
	self := true
	for _, part := range strings.Split(directory, `\`) {
		if part != "" && part != "." {
			self = false
			break
		}
	}
	if self {
		return true, true
	}
	return false, false
}

func DataTableColumnTypeValid(value string) bool {
	switch value {
	case "int8", "int16", "int32", "int64", "string":
		return true
	default:
		return false
	}
}

func DataTableColumnNumberValid(value int) bool { return value >= 1 && value <= 5 }
