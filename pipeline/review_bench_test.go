package pipeline

import (
	"slices"
	"strconv"
	"testing"
	"time"
)

var reviewClock = func() time.Duration { return time.Duration(time.Now().UnixNano()) }

func profileReview(b *testing.B, fn func(int)) {
	samples := make([]time.Duration, b.N)
	b.ReportAllocs()
	b.ResetTimer()
	for i := range b.N {
		start := reviewClock()
		fn(i)
		samples[i] = reviewClock() - start
	}
	b.StopTimer()
	slices.Sort(samples)
	b.ReportMetric(float64(samples[len(samples)*95/100]), "p95-ns")
}
func BenchmarkReviewRing(b *testing.B) {
	for _, n := range []int{100, 1000, 10000} {
		b.Run(strconv.Itoa(n), func(b *testing.B) {
			rb := NewRingBuffer(n)
			ids := make([]string, n+1)
			for i := range ids {
				ids[i] = strconv.Itoa(i)
				rb.Push(TrafficEvent{Request: RequestMeta{ID: ids[i]}})
			}
			profileReview(b, func(i int) { rb.Push(TrafficEvent{Request: RequestMeta{ID: ids[i%len(ids)]}}) })
		})
	}
}
