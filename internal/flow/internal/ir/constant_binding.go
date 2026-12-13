package ir

func (arena *Arena) ConstantCallName(name string, count int) (string, bool) {
	if arena == nil {
		return "", false
	}
	if bindings := arena.ConstantBindings; bindings != nil {
		return bindings.ConstantCallName(name, count)
	}
	return (ConstantCallBindings{Policy: arena.ArenaPolicy()}).ConstantCallName(name, count)
}
