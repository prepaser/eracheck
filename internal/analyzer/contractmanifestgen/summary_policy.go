package main

type normalizedSummaryPolicy struct {
	Known            bool   `json:"known"`
	Nondeterministic bool   `json:"nondeterministic"`
	EvaluatesSource  bool   `json:"evaluatesSource"`
	Reads            string `json:"reads"`
	Writes           string `json:"writes"`
	ArgumentsOnly    bool   `json:"argumentsOnly"`
}
