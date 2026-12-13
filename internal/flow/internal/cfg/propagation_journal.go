package cfg

type propagationStep struct {
	at, pushes, undoStart int
}

// A replay resumes before the first changed transfer. Undo restores both the
// incoming states and the LIFO queue, including work that was already pending.
type propagationJournal struct {
	steps   []propagationStep
	undo    []func()
	limit   int
	enabled bool
}

func (j *propagationJournal) init(size int) {
	*j = propagationJournal{limit: min(32*size, 1<<18), enabled: true}
}

func (j *propagationJournal) record(undo func()) {
	if !j.enabled {
		return
	}
	if len(j.undo) >= j.limit {
		j.disable()
		return
	}
	j.undo = append(j.undo, undo)
}

func (j *propagationJournal) disable() {
	*j = propagationJournal{}
}

func (j *propagationJournal) restart(changed []bool) []int {
	first := len(j.steps)
	for i, step := range j.steps {
		if changed[step.at] {
			first = i
			break
		}
	}
	var work []int
	for i := len(j.steps) - 1; i >= first; i-- {
		step := j.steps[i]
		for u := len(j.undo) - 1; u >= step.undoStart; u-- {
			j.undo[u]()
			j.undo[u] = nil
		}
		j.undo = j.undo[:step.undoStart]
		work = append(work[:len(work)-step.pushes], step.at)
	}
	j.steps = j.steps[:first]
	return work
}

func runPropagationWorklist(work []int, journal *propagationJournal, visit func(at int, work []int) []int) {
	for len(work) > 0 {
		at := work[len(work)-1]
		work = work[:len(work)-1]
		pending := len(work)
		if journal == nil || !journal.enabled {
			work = visit(at, work)
			continue
		}
		undoStart := len(journal.undo)
		work = visit(at, work)
		if journal.enabled {
			if len(journal.steps) >= journal.limit {
				journal.disable()
			} else {
				journal.steps = append(journal.steps, propagationStep{at, len(work) - pending, undoStart})
			}
		}
	}
}
