package initial

// loaderResourceState is deliberately tri-state. An absent resource skips
// dependent arguments in the runtime; an unknown resource must not certify
// either execution path.
type loaderResourceState uint8

const (
	loaderResourceUnknown loaderResourceState = iota
	loaderResourceAbsent
	loaderResourcePresent
)

// NativeLoaderArgumentOrder returns the runtime evaluation order for loader
// expressions. The returned slice contains argument indexes only.
func NativeLoaderArgumentOrder(name string, count int) []int {
	order := make([]int, count)
	for i := range order {
		order[i] = i
	}
	switch name {
	case "CONVERT", "STRCOUNT":
		order = []int{1, 0}
	case "REPLACE":
		if count == 4 {
			order = []int{0, 3, 1, 2}
		}
	case "XML_GET", "XML_GET_BYNAME":
		order = []int{0, 1, 3, 2}
	case "XML_REPLACE", "XML_REPLACE_BYNAME":
		if count == 2 {
			order = []int{1, 0}
		} else if count == 3 {
			order = []int{2, 0, 1}
		} else {
			order = []int{2, 0, 1, 3}
		}
	case "XML_SET", "XML_SET_BYNAME":
		switch {
		case count >= 5:
			order = []int{0, 1, 3, 4, 2}
		case count >= 4:
			order = []int{0, 1, 3, 2}
		default:
			order = []int{0, 1, 2}
		}
	case "XML_ADDNODE", "XML_ADDNODE_BYNAME":
		switch {
		case count >= 5:
			order = []int{3, 0, 1, 4, 2}
		case count >= 4:
			order = []int{3, 0, 1, 2}
		default:
			order = []int{0, 1, 2}
		}
	case "XML_REMOVENODE", "XML_REMOVENODE_BYNAME", "XML_REMOVEATTRIBUTE", "XML_REMOVEATTRIBUTE_BYNAME":
		order = []int{3, 0, 1, 2}
	case "XML_ADDATTRIBUTE", "XML_ADDATTRIBUTE_BYNAME":
		switch {
		case count >= 6:
			order = []int{4, 0, 1, 5, 2, 3}
		case count >= 5:
			order = []int{4, 0, 1, 2, 3}
		default:
			order = []int{0, 1, 2, 3}
		}
	case "DT_CELL_GET", "DT_CELL_GETS", "DT_CELL_ISNULL":
		order = []int{0, 3, 1, 2}
	case "DT_COLUMN_ADD":
		order = []int{0, 1, 2, 3, 4}
	case "DT_TOXML":
		order = []int{0, 1, 2}
	case "VARSETEX":
		order = []int{0, 3, 4, 2, 1}
	case "ERDNAME", "GETNUM":
		if count >= 3 {
			order = []int{2, 1, 0}
		} else {
			order = []int{1, 0}
		}
	case "FINDELEMENT", "FINDLASTELEMENT":
		order = []int{2, 3, 4, 0, 1}
	case "STRJOIN":
		order = []int{1, 2, 3, 0}
	case "SUMARRAY", "MAXARRAY", "MINARRAY", "SUMCARRAY", "MAXCARRAY", "MINCARRAY":
		order = []int{1, 2, 0}
	case "INRANGEARRAY", "INRANGECARRAY":
		order = []int{1, 2, 3, 4, 0}
	case "MATCH", "CMATCH":
		order = []int{2, 3, 0, 1}
	}
	return validLoaderArgumentOrder(order, count)
}

func validLoaderArgumentOrder(order []int, count int) []int {
	valid := order[:0]
	seen := make(map[int]bool, len(order))
	for _, index := range order {
		if index >= 0 && index < count && !seen[index] {
			valid = append(valid, index)
			seen[index] = true
		}
	}
	return valid
}

// NativeLoaderResourceOrder returns the argument indexes that are evaluated
// before a resource lookup. If the resource is absent, no dependent argument
// is evaluated. If it is unknown, callers must preserve both possibilities.
func NativeLoaderResourceOrder(name string, count int, resource loaderResourceState) []int {
	order, _ := NativeLoaderResourcePlan(name, count, resource)
	return order
}

// NativeLoaderResourcePlan returns the order and whether that order is
// definite. Unknown resource state must be merged by the caller instead of
// replaying dependent arguments as if the resource were present.
func NativeLoaderResourcePlan(name string, count int, resource loaderResourceState) ([]int, bool) {
	order := NativeLoaderArgumentOrder(name, count)
	if resource == loaderResourcePresent {
		return order, true
	}
	if resource == loaderResourceUnknown {
		return order, false
	}
	switch name {
	case "XML_GET", "XML_GET_BYNAME", "DT_CELL_GET", "DT_CELL_GETS", "DT_CELL_ISNULL",
		"DT_COLUMN_ADD", "DT_TOXML":
		return prefixOrder(order, 0), true
	case "XML_REPLACE", "XML_REPLACE_BYNAME":
		if count == 2 {
			return order, true
		}
		return prefixOrder(order, 2, 0), true
	case "XML_SET", "XML_SET_BYNAME":
		return prefixOrder(order, 0), true
	case "XML_ADDNODE", "XML_ADDNODE_BYNAME", "XML_REMOVENODE", "XML_REMOVENODE_BYNAME",
		"XML_REMOVEATTRIBUTE", "XML_REMOVEATTRIBUTE_BYNAME":
		return prefixOrder(order, 3, 0), true
	case "XML_ADDATTRIBUTE", "XML_ADDATTRIBUTE_BYNAME":
		return prefixOrder(order, 4, 0), true
	default:
		return order, true
	}
}

func prefixOrder(order []int, prefix ...int) []int {
	result := make([]int, 0, len(prefix))
	for _, index := range prefix {
		for _, candidate := range order {
			if candidate == index {
				result = append(result, index)
				break
			}
		}
	}
	return result
}
