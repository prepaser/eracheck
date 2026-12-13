package source

type FunctionLine struct {
	ID        uint64
	Index     int
	Identity  string
	EndLine   int
	Source    string
	SHA256    string
	Active    bool
	Ambiguous bool
}
