package metricstore

import (
	"os"
	"runtime"
	"runtime/debug"
)

// ConfigurePanelMemoryLimit reserves space for SQLite and other memory that
// the Go runtime does not track. On a small bare host, also leave room for
// unrelated services.
func ConfigurePanelMemoryLimit() {
	if _, explicit := os.LookupEnv("GOMEMLIMIT"); explicit {
		return
	}
	if hard := panelCgroupMemoryLimit(); hard >= 192<<20 {
		debug.SetMemoryLimit(hard - hard/3)
		return
	}
	if memory, _ := detectEffectiveResources(); memory >= 384<<20 && memory <= gib {
		debug.SetMemoryLimit(memory / 3)
	}
}

const (
	mib = int64(1024 * 1024)
	gib = 1024 * mib
)

type sqliteResourceProfile struct {
	MemoryBytes         int64
	CPUCount            int
	WriterCacheKB       int
	ReaderCacheKB       int
	ReadPoolSize        int
	HeavyReadConcurrent int
	MMapBytes           int64
}

func detectSQLiteResourceProfile() sqliteResourceProfile {
	memoryBytes, cpuCount := detectEffectiveResources()
	return sqliteResourceProfileFor(memoryBytes, cpuCount)
}

func sqliteResourceProfileFor(memoryBytes int64, cpuCount int) sqliteResourceProfile {
	if memoryBytes <= 0 {
		memoryBytes = gib
	}
	if cpuCount <= 0 {
		cpuCount = runtime.NumCPU()
	}
	if cpuCount <= 0 {
		cpuCount = 1
	}

	// Keep mmap disabled so SQLite pages are never double-resident in both the
	// SQLite page cache and OS page-cache mappings on low-memory containers.
	profile := sqliteResourceProfile{
		MemoryBytes:         memoryBytes,
		CPUCount:            cpuCount,
		WriterCacheKB:       6 * 1024,
		ReaderCacheKB:       4 * 1024,
		ReadPoolSize:        2,
		HeavyReadConcurrent: 2,
		MMapBytes:           0,
	}
	switch {
	case memoryBytes <= 256*mib:
		profile.WriterCacheKB = 2 * 1024
		profile.ReaderCacheKB = 1 * 1024
	case memoryBytes <= 512*mib:
		profile.WriterCacheKB = 4 * 1024
		profile.ReaderCacheKB = 2 * 1024
	case memoryBytes <= gib:
		// Defaults above: 6 MiB writer / 4 MiB reader on 1 GiB hosts.
	case memoryBytes <= 2*gib:
		profile.WriterCacheKB = 8 * 1024
		profile.ReaderCacheKB = 4 * 1024
	default:
		profile.WriterCacheKB = 12 * 1024
		profile.ReaderCacheKB = 6 * 1024
	}

	switch {
	case cpuCount <= 1:
		profile.ReadPoolSize = 1
		profile.HeavyReadConcurrent = 1
	case cpuCount == 2:
		profile.ReadPoolSize = 2
		profile.HeavyReadConcurrent = 2
	default:
		profile.ReadPoolSize = 3
		profile.HeavyReadConcurrent = 3
	}
	// A small memory limit always wins over a large CPU allocation.
	if memoryBytes <= 512*mib {
		profile.ReadPoolSize = 1
		profile.HeavyReadConcurrent = 1
	}
	return profile
}
