package metric

import (
	"encoding/binary"
	"math"
	"testing"
)

func buildRawTDigestBlob(compression, minVal, maxVal, count float64, centroids []centroid) []byte {
	buf := make([]byte, 3+8*4+4+len(centroids)*16)
	buf[0], buf[1], buf[2] = tdigestMagic0, tdigestMagic1, tdigestVersion
	off := 3
	putF := func(v float64) {
		binary.LittleEndian.PutUint64(buf[off:off+8], math.Float64bits(v))
		off += 8
	}
	putF(compression)
	putF(minVal)
	putF(maxVal)
	putF(count)
	binary.LittleEndian.PutUint32(buf[off:off+4], uint32(len(centroids)))
	off += 4
	for _, c := range centroids {
		putF(c.mean)
		putF(c.weight)
	}
	return buf
}

func TestTDigestSanitizesCompressionWeightsAndCorruptBlobs(t *testing.T) {
	for _, comp := range []float64{math.NaN(), math.Inf(1), math.Inf(-1), 0, -5, 1e9} {
		td := NewTDigest(comp)
		td.Add(10, 1)
		td.Add(20, math.NaN())
		td.Add(30, math.Inf(1))
		td.Add(40, 0)
		td.Add(50, -2)
		td.Add(60, 1)
		if td.Count() != 2 {
			t.Fatalf("comp=%v count=%v, want 2", comp, td.Count())
		}
		if q := td.Quantile(0.5); math.IsNaN(q) || math.IsInf(q, 0) {
			t.Fatalf("comp=%v Quantile(0.5)=%v", comp, q)
		}
		if !math.IsNaN(td.Quantile(math.NaN())) {
			t.Fatalf("comp=%v expected NaN for Quantile(NaN)", comp)
		}
	}

	// Corrupt centroid weights inside raw struct must not produce NaN/Inf on process/Quantile.
	corrupt := NewTDigest(100)
	corrupt.centroids = []centroid{{mean: 10, weight: math.NaN()}, {mean: 20, weight: -1}, {mean: 30, weight: 0}}
	corrupt.count = 0
	corrupt.processed = false
	if !math.IsNaN(corrupt.Quantile(0.5)) {
		t.Fatalf("expected NaN for digest containing only invalid centroids")
	}

	// Corrupt encoded blobs must be rejected by DecodeTDigest.
	if _, err := DecodeTDigest(buildRawTDigestBlob(math.NaN(), 10, 10, 1, []centroid{{mean: 10, weight: 1}})); err == nil {
		t.Fatal("expected DecodeTDigest to reject NaN compression")
	}
	if _, err := DecodeTDigest(buildRawTDigestBlob(math.Inf(1), 10, 10, 1, []centroid{{mean: 10, weight: 1}})); err == nil {
		t.Fatal("expected DecodeTDigest to reject +Inf compression")
	}
	if _, err := DecodeTDigest(buildRawTDigestBlob(100, 10, 10, 1, []centroid{{mean: 10, weight: 0}})); err == nil {
		t.Fatal("expected DecodeTDigest to reject zero centroid weight")
	}
	if _, err := DecodeTDigest(buildRawTDigestBlob(100, 10, 10, 1, []centroid{{mean: math.NaN(), weight: 1}})); err == nil {
		t.Fatal("expected DecodeTDigest to reject NaN centroid mean")
	}
	if _, err := DecodeTDigest(buildRawTDigestBlob(100, 20, 10, 1, []centroid{{mean: 10, weight: 1}})); err == nil {
		t.Fatal("expected DecodeTDigest to reject min > max")
	}
}
