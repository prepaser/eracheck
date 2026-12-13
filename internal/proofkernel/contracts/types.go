package contracts

type ResultKind uint8

const (
	ResultUnknown ResultKind = iota
	ResultExact
	ResultBounded
	ResultVoid
)

type StateResultKind uint8

const (
	StateResultUnknown StateResultKind = iota
	StateResultInteger
	StateResultString
)

type StateResult struct {
	Kind    StateResultKind
	Integer int
	String  string
}

type StateResultProfiles struct {
	EmueraEM   bool
	Emuera1824 bool
}

type StateResults struct {
	Absent   StateResult
	Present  StateResult
	Profiles StateResultProfiles
}

type ResultVariant struct {
	Minimum, Maximum   int
	MinArity, MaxArity int
}

type Contract struct {
	ResultVariants  []ResultVariant
	Result          ResultKind
	Minimum         int
	Maximum         int
	MinArity        int
	MaxArity        int
	ResultMinArity  int
	ResultMaxArity  int
	ArgumentPolicy  string
	Effect          string
	ResourceFamily  string
	Transfer        string
	StateResults    StateResults
	NamedVariable   string
	Disposition     string
	MutationTargets []int
}

type ContractArgument struct {
	Type     string
	Optional bool
}

type ContractAvailability struct {
	EmueraEM      bool
	Emuera1824    bool
	KnownEmueraEM bool
	Known1824     bool
}

type VerifierContractVariant struct {
	Contract     Contract
	Arguments    []ContractArgument
	Availability ContractAvailability
}

type VerifierContractKind uint8

const (
	VerifierMethodKind VerifierContractKind = iota + 1
	VerifierCommandKind
)

func maxInt() int { return int(^uint(0) >> 1) }

func (c Contract) ForArity(arity int) Contract {
	for _, variant := range c.ResultVariants {
		if arity >= variant.MinArity && (variant.MaxArity < 0 || arity <= variant.MaxArity) {
			c.Minimum, c.Maximum = variant.Minimum, variant.Maximum
			break
		}
	}
	c.ResultVariants = nil
	return c
}
func minInt() int { return -maxInt() - 1 }
