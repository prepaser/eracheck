#!/usr/bin/env bash

parse_benchmark() {
	local bench=$1
	awk '
		/^BenchmarkCorpus(-[0-9]+)?[[:space:]]/ {
			matches++
			for (i = 1; i <= NF; i++) {
				if ($i == "ns/op") wall = $(i - 1)
				if ($i == "B/op") allocated = $(i - 1)
				if ($i == "allocs/op") allocations = $(i - 1)
				if ($i == "retained-bytes/op" || $i == "post-gc-heap-bytes") { retained = $(i - 1); retainedFields++ }
				if ($i == "diagnostics/op") { diagnostics = $(i - 1); diagnosticFields++ }
			}
		}
		END {
			if (matches != 1 || retainedFields != 1 || wall !~ /^[0-9]+$/ || allocated !~ /^[0-9]+$/ ||
				allocations !~ /^[0-9]+$/ || retained !~ /^[0-9]+$/ || wall == 0) exit 1
			if (diagnosticFields > 1 || diagnosticFields == 1 && diagnostics !~ /^[0-9]+([.][0-9]+)?$/) exit 1
			if (diagnosticFields == 0) diagnostics = "-"
			print wall, allocated, allocations, retained, diagnostics
		}
	' "$bench"
}

require_benchmark() {
	local bench=$1
	grep -qx 'PASS' "$bench" || return 1
	parse_benchmark "$bench" >/dev/null
}
