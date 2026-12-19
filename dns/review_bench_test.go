package dns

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
func BenchmarkReviewDNS(b *testing.B) {
	r, err := NewSplitResolver(Config{MaxCacheEntries: 4096})
	if err != nil {
		b.Fatal(err)
	}
	expires := time.Now().Add(time.Hour)
	put := func(i int) { key := strconv.Itoa(i); r.putCacheEntry(key, &cacheEntry{key: key, expiresAt: expires}) }
	for i := range 4096 {
		put(i)
	}
	profileReview(b, func(i int) { put(4096 + i) })
}
