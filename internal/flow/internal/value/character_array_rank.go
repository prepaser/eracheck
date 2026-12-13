package value

func CharacterArrayMetadataRank(metadata Value, base string) (int, bool) {
	if metadata.Metadata == nil {
		return 0, false
	}
	value, found := metadata.Metadata.Facts[base]
	if !found && metadata.Metadata.Parent != nil {
		value, found = AbstractLookup(metadata.Metadata.Parent, base)
	}
	if found {
		if value.IsConstant() && value.Min > 0 {
			return value.Min, true
		}
		return 0, true
	}
	return 0, false
}
