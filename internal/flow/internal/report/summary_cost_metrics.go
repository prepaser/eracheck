package report

import (
	"cmp"
	"slices"
	"strconv"
	"strings"
	"time"
)

type summaryCostBucket uint8

const (
	summaryCostBelow32 summaryCostBucket = iota
	summaryCost32To255
	summaryCost256Plus
	summaryCostBucketCount
)

type summaryCostClass uint8

const (
	summaryCostCallFree summaryCostClass = iota
	summaryCostCallBearing
	summaryCostClassCount
)

type summaryCostCounters struct {
	functions        uint64
	nodes            uint64
	transfers        uint64
	postPropagations uint64
	effectsNanos     uint64
	returnsNanos     uint64
	postNanos        uint64
}

const summaryCostTopFunctionLimit = 32

type summaryCostFunctionCost struct {
	name         string
	totalNanos   uint64
	effectsNanos uint64
	returnsNanos uint64
	postNanos    uint64
}

type summaryCostActive struct {
	entries   map[string]summaryCostFunctionCost
	component string
	started   time.Time
}

type summaryCostMetrics struct {
	Phases              summaryPhaseCosts `json:"-"`
	buckets             [summaryCostBucketCount][summaryCostClassCount]summaryCostCounters
	top                 [summaryCostTopFunctionLimit]summaryCostFunctionCost
	topLen              uint8
	active              *summaryCostActive
	componentGeneration uint64
}

type SummaryCostTiming struct {
	metrics              *Metrics
	owner                string
	bucket               summaryCostBucket
	class                summaryCostClass
	effectsAt            time.Time
	returnsAt            time.Time
	postAt               time.Time
	effects              uint64
	returns              uint64
	post                 uint64
	returnClassification uint64
	Enabled              bool `json:"-"`
}

func (m *Metrics) EnableSummaryCostTiming() {
	if m != nil {
		m.SummaryCostTiming = true
	}
}

func (m *Metrics) BeginSummaryCostComponent(component []string) {
	if m == nil || !m.SummaryCostTiming {
		return
	}
	m.FinishSummaryCostComponent()
	m.SummaryCost.componentGeneration++
	identity := "empty"
	if len(component) > 0 {
		identity = component[0] + ":" + strconv.Itoa(len(component))
	}
	m.SummaryCost.active = &summaryCostActive{
		entries:   make(map[string]summaryCostFunctionCost, len(component)),
		component: identity,
		started:   time.Now(),
	}
}

func (m *Metrics) FinishSummaryCostComponent() {
	if m == nil || m.SummaryCost.active == nil {
		if m != nil {
			m.SummaryCost.active = nil
		}
		return
	}
	identityPrefix := m.SummaryCost.active.component + "#" + strconv.FormatUint(m.SummaryCost.componentGeneration, 10) + "/"
	m.SummaryCost.Phases.component += uint64(time.Since(m.SummaryCost.active.started))
	for owner, entry := range m.SummaryCost.active.entries {
		entry.name = identityPrefix + owner
		m.AddSummaryCostTop(entry)
	}
	m.SummaryCost.active = nil
}

func (m *Metrics) BeginSummaryCostTiming(owner string, nodes int, callBearing bool) SummaryCostTiming {
	if m == nil || !m.SummaryCostTiming {
		return SummaryCostTiming{}
	}
	return SummaryCostTiming{
		metrics: m, owner: owner,
		bucket: summaryCostBucketForNodes(nodes), class: summaryCostClassForCallBearing(callBearing),
		effectsAt: time.Now(), Enabled: true,
	}
}

func (t *SummaryCostTiming) FinishEffects() {
	if !t.Enabled {
		return
	}
	t.effects = uint64(time.Since(t.effectsAt))
	t.returnsAt = time.Now()
}

func (t *SummaryCostTiming) FinishReturns() {
	if !t.Enabled {
		return
	}
	t.returns = uint64(time.Since(t.returnsAt))
	t.postAt = time.Now()
}

func (t *SummaryCostTiming) FinishPost() {
	if !t.Enabled {
		return
	}
	t.post = uint64(time.Since(t.postAt))
	if t.returnClassification < t.post {
		t.post -= t.returnClassification
	}
	t.returns += t.returnClassification
}

func (t *SummaryCostTiming) RecordReturnClassification(started time.Time) {
	if t.Enabled {
		t.returnClassification += uint64(time.Since(started))
	}
}

func (t *SummaryCostTiming) Finish() {
	if !t.Enabled {
		return
	}
	t.metrics.RecordSummaryCostTiming(t.owner, t.bucket, t.class, t.effects, t.returns, t.post)
	t.Enabled = false
}

func (m *Metrics) RecordSummaryCostTiming(
	owner string,
	bucket summaryCostBucket,
	class summaryCostClass,
	effects, returns, post uint64,
) {
	if m == nil || !m.SummaryCostTiming {
		return
	}
	counters := &m.SummaryCost.buckets[bucket][class]
	counters.effectsNanos += effects
	counters.returnsNanos += returns
	counters.postNanos += post
	total := effects + returns + post
	if m.SummaryCost.active != nil {
		entry := m.SummaryCost.active.entries[owner]
		entry.name = owner
		entry.totalNanos += total
		entry.effectsNanos += effects
		entry.returnsNanos += returns
		entry.postNanos += post
		m.SummaryCost.active.entries[owner] = entry
		return
	}
	entry := summaryCostFunctionCost{
		name: owner, totalNanos: total,
		effectsNanos: effects, returnsNanos: returns, postNanos: post,
	}
	m.AddSummaryCostTop(entry)
}

func (m *Metrics) AddSummaryCostTop(entry summaryCostFunctionCost) {
	top := &m.SummaryCost
	if int(top.topLen) < len(top.top) {
		top.top[top.topLen] = entry
		top.topLen++
		return
	}
	least := 0
	for i := 1; i < len(top.top); i++ {
		if compareSummaryCost(top.top[i], top.top[least]) > 0 {
			least = i
		}
	}
	if compareSummaryCost(entry, top.top[least]) < 0 {
		top.top[least] = entry
	}
}

func compareSummaryCost(left, right summaryCostFunctionCost) int {
	if order := cmp.Compare(right.totalNanos, left.totalNanos); order != 0 {
		return order
	}
	return strings.Compare(left.name, right.name)
}

func summaryCostBucketForNodes(nodes int) summaryCostBucket {
	switch {
	case nodes < 32:
		return summaryCostBelow32
	case nodes < 256:
		return summaryCost32To255
	default:
		return summaryCost256Plus
	}
}

func summaryCostClassForCallBearing(callBearing bool) summaryCostClass {
	if callBearing {
		return summaryCostCallBearing
	}
	return summaryCostCallFree
}

// recordSummaryCostFunction records one function plan. Callers should invoke
// this once per plan build, not once per fixed-point transfer.
func (m *Metrics) RecordSummaryCostFunction(nodes int, callBearing bool) {
	if m == nil {
		return
	}
	bucket := summaryCostBucketForNodes(nodes)
	class := summaryCostClassForCallBearing(callBearing)
	counters := &m.SummaryCost.buckets[bucket][class]
	counters.functions++
	if nodes > 0 {
		counters.nodes += uint64(nodes)
	}
}

// recordSummaryCostTransfer records one summary transfer for a previously
// recorded plan.
func (m *Metrics) RecordSummaryCostTransfer(nodes int, callBearing bool) {
	if m == nil {
		return
	}
	m.SummaryCost.buckets[summaryCostBucketForNodes(nodes)][summaryCostClassForCallBearing(callBearing)].transfers++
}

// recordSummaryCostPostPropagation records an actual post-state propagation,
// excluding cache hits.
func (m *Metrics) RecordSummaryCostPostPropagation(nodes int, callBearing bool) {
	if m == nil {
		return
	}
	m.SummaryCost.buckets[summaryCostBucketForNodes(nodes)][summaryCostClassForCallBearing(callBearing)].postPropagations++
}

func summaryCostBucketName(bucket summaryCostBucket) string {
	switch bucket {
	case summaryCostBelow32:
		return "lt32"
	case summaryCost32To255:
		return "32to255"
	case summaryCost256Plus:
		return "ge256"
	default:
		return "unknown"
	}
}

func summaryCostClassName(class summaryCostClass) string {
	if class == summaryCostCallBearing {
		return "callbearing"
	}
	return "callfree"
}

func summaryCostAnalysisMetrics(m Metrics) []AnalysisMetric {
	slices.SortFunc(m.SummaryCost.top[:m.SummaryCost.topLen], compareSummaryCost)
	entries := make([]AnalysisMetric, 0, int(summaryCostBucketCount)*int(summaryCostClassCount)*7+5)
	for bucket := summaryCostBucket(0); bucket < summaryCostBucketCount; bucket++ {
		for class := summaryCostClass(0); class < summaryCostClassCount; class++ {
			name := "summary-cost-" + summaryCostBucketName(bucket) + "-" + summaryCostClassName(class)
			counters := m.SummaryCost.buckets[bucket][class]
			entries = append(entries,
				AnalysisMetric{Name: name + "-functions/op", Value: counters.functions},
				AnalysisMetric{Name: name + "-nodes/op", Value: counters.nodes},
				AnalysisMetric{Name: name + "-transfers/op", Value: counters.transfers},
				AnalysisMetric{Name: name + "-post-propagations/op", Value: counters.postPropagations},
				AnalysisMetric{Name: name + "-effects-ns/op", Value: counters.effectsNanos},
				AnalysisMetric{Name: name + "-returns-ns/op", Value: counters.returnsNanos},
				AnalysisMetric{Name: name + "-post-ns/op", Value: counters.postNanos},
			)
		}
	}
	var topTotal, topEffects, topReturns, topPost uint64
	for index := 0; index < int(m.SummaryCost.topLen); index++ {
		entry := m.SummaryCost.top[index]
		topTotal += entry.totalNanos
		topEffects += entry.effectsNanos
		topReturns += entry.returnsNanos
		topPost += entry.postNanos
	}
	entries = append(entries,
		AnalysisMetric{Name: "summary-cost-top-functions/op", Value: uint64(m.SummaryCost.topLen)},
		AnalysisMetric{Name: "summary-cost-top-total-ns/op", Value: topTotal},
		AnalysisMetric{Name: "summary-cost-top-effects-ns/op", Value: topEffects},
		AnalysisMetric{Name: "summary-cost-top-returns-ns/op", Value: topReturns},
		AnalysisMetric{Name: "summary-cost-top-post-ns/op", Value: topPost},
	)
	for index := 0; index < int(m.SummaryCost.topLen); index++ {
		entry := m.SummaryCost.top[index]
		name := "summary-cost-top-" + strconv.Itoa(index+1) + "-" + summaryCostSafeQuotedName(entry.name)
		entries = append(entries,
			AnalysisMetric{Name: name + "-ns/op", Value: entry.totalNanos},
			AnalysisMetric{Name: name + "-effects-ns/op", Value: entry.effectsNanos},
			AnalysisMetric{Name: name + "-returns-ns/op", Value: entry.returnsNanos},
			AnalysisMetric{Name: name + "-post-ns/op", Value: entry.postNanos},
		)
	}
	return append(entries, summaryPhaseAnalysisMetrics(m.SummaryCost)...)
}

func summaryCostSafeQuotedName(name string) string {
	quoted := strconv.QuoteToASCII(name)
	return strings.ReplaceAll(quoted, " ", "\\u0020")
}
