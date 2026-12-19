package pool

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
func BenchmarkReviewPool(b *testing.B) {
	for _, n := range []int{10, 100, 1000} {
		b.Run(strconv.Itoa(n), func(b *testing.B) {
			members := make([]MemberSpec, n)
			for i := range members {
				members[i] = MemberSpec{Name: strconv.Itoa(i), Dialer: stubDialer{}}
			}
			p, err := New(members, Options{Strategy: StrategyFallback})
			if err != nil {
				b.Fatal(err)
			}
			profileReview(b, func(i int) {
				for range p.candidateIndices("key") {
					break
				}
			})
		})
	}
	b.Run("sticky", func(b *testing.B) {
		p, _ := New([]MemberSpec{{Name: "member", Dialer: stubDialer{}}}, Options{Strategy: StrategyStickySession})
		for i := range defaultMaxStickyEntries {
			p.setSticky(strconv.Itoa(i), 0, 1)
		}
		profileReview(b, func(i int) { p.setSticky(strconv.Itoa(defaultMaxStickyEntries+i), 0, 1) })
	})
}
