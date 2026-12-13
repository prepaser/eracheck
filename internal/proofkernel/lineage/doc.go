// Package lineage authenticates mutable facts and their preservation across
// source CFG paths. It owns the source-bound runtime transition witnesses;
// expression replay, CFG construction, and summary issuance are supplied by
// the lower proofkernel packages.
//
// The package deliberately does not import the proofkernel facade. Callers
// adapt frontend records into the typed witnesses here, so a lineage result
// cannot be manufactured from analyzer state or a caller-owned "verified"
// flag.
package lineage
