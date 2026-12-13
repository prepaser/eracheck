package model

func SortOrder(source string, ignoreCase bool) bool {
	source = TrimSyntaxSpace(source, DefaultSyntaxPolicy())
	if ignoreCase {
		source = OrdinalIgnoreCaseFold(source)
	}
	return source == "FORWARD" || source == "BACK"
}
