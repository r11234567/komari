package metricstore

import "testing"

func TestSQLiteResourceProfilesBoundMemoryAndConcurrency(t *testing.T) {
	tests := []struct {
		name       string
		memory     int64
		cpus       int
		writerKB   int
		readerKB   int
		readers    int
		concurrent int
	}{
		{"tiny-many-cpu", 256 * mib, 8, 2 * 1024, 1 * 1024, 1, 1},
		{"small-many-cpu", 512 * mib, 8, 4 * 1024, 2 * 1024, 1, 1},
		{"one-gib-many-cpu", gib, 8, 6 * 1024, 4 * 1024, 3, 3},
		{"two-gib-one-cpu", 2 * gib, 1, 8 * 1024, 4 * 1024, 1, 1},
		{"large-many-cpu", 8 * gib, 16, 12 * 1024, 6 * 1024, 3, 3},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			got := sqliteResourceProfileFor(test.memory, test.cpus)
			if got.WriterCacheKB != test.writerKB || got.ReaderCacheKB != test.readerKB ||
				got.ReadPoolSize != test.readers || got.HeavyReadConcurrent != test.concurrent ||
				got.MMapBytes != 0 {
				t.Fatalf("profile = %#v", got)
			}
		})
	}
}
