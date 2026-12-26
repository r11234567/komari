package metric

import (
	"context"
	"database/sql"
	"errors"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/komari-monitor/komari/internal/datadir"
)

const archiveAuditSampleLimit = 12

type ArchiveAuditIssue struct {
	Kind    string `json:"kind"`
	Path    string `json:"path"`
	Segment string `json:"segment,omitempty"`
}

type ArchiveAuditStatus struct {
	Running   bool                `json:"running"`
	Failed    bool                `json:"check_failed,omitempty"`
	CheckedAt *time.Time          `json:"checked_at,omitempty"`
	Issues    int                 `json:"issue_count"`
	Samples   []ArchiveAuditIssue `json:"issues,omitempty"`
}

type archiveAuditRun struct {
	sync.Mutex
	published   atomic.Pointer[ArchiveAuditStatus]
	running     bool
	previous    ArchiveAuditStatus
	current     ArchiveAuditStatus
	after       string
	segment     *telemetrySegment
	index       *telemetryArchiveIndex
	frame       int
	disk        bool
	pendingPath string
	dirs        []archiveAuditDirectory
}

type archiveAuditDirectory struct {
	path string
	file *os.File
}

func (t *Telemetry) ArchiveAuditStatus() ArchiveAuditStatus {
	if status := t.archiveAudit.published.Load(); status != nil {
		return *status
	}
	return ArchiveAuditStatus{}
}

func (a *archiveAuditRun) publish(failed bool) {
	status := a.previous
	status.Failed = failed
	status.Running = a.running && !failed
	if a.current.Issues > status.Issues {
		status.Issues = a.current.Issues
		status.Samples = a.current.Samples
	}
	status.Samples = append([]ArchiveAuditIssue(nil), status.Samples...)
	a.published.Store(&status)
}

func (a *archiveAuditRun) issue(kind, path, segment string) {
	a.current.Issues++
	if len(a.current.Samples) < archiveAuditSampleLimit {
		a.current.Samples = append(a.current.Samples, ArchiveAuditIssue{Kind: kind, Path: filepath.ToSlash(path), Segment: segment})
	}
}

func (a *archiveAuditRun) closeDirs() {
	for _, dir := range a.dirs {
		_ = dir.file.Close()
	}
	a.dirs = nil
}

// AuditArchiveStep inspects bounded work without modifying archive bytes or
// catalog entries. The same lease as publication and expiry prevents false
// findings while a file is on disk but its catalog change is not committed.
func (t *Telemetry) AuditArchiveStep(ctx context.Context) (done bool, auditErr error) {
	a := &t.archiveAudit
	a.Lock()
	defer a.Unlock()
	defer func() { a.publish(auditErr != nil) }()
	select {
	case t.archiveGate <- struct{}{}:
		defer func() { <-t.archiveGate }()
	case <-ctx.Done():
		return false, ctx.Err()
	}
	if err := t.claimWork(ctx, "archive"); err != nil {
		return false, err
	}
	defer t.releaseWork("archive")
	a.running = true
	// The SQL cursor and directory handles retain progress between small steps.
	// A restarted process starts a fresh scan.
	if !a.disk {
		if a.segment == nil {
			var id string
			err := t.s.reader().QueryRowContext(ctx, t.bind("SELECT id FROM "+t.table("segments")+" WHERE id>? AND state IN ('archived','deleting','complete') ORDER BY id LIMIT 1"), a.after).Scan(&id)
			if errors.Is(err, sql.ErrNoRows) {
				dir, err := t.root.Open(".")
				if err != nil {
					return false, err
				}
				a.dirs = []archiveAuditDirectory{{path: ".", file: dir}}
				a.disk = true
				return false, nil
			}
			if err != nil {
				return false, err
			}
			seg, err := t.segment(ctx, t.s.reader(), id)
			if err != nil {
				return false, err
			}
			a.segment = &seg
		}
		return false, t.auditCatalogExtent(ctx, a)
	}
	for range 128 {
		if err := ctx.Err(); err != nil {
			return false, err
		}
		var path string
		if a.pendingPath != "" {
			path = a.pendingPath
		} else {
			if len(a.dirs) == 0 {
				now := time.Now().UTC()
				a.current.CheckedAt = &now
				a.previous, a.current = a.current, ArchiveAuditStatus{}
				a.after, a.disk, a.running = "", false, false
				return true, nil
			}
			dir := a.dirs[len(a.dirs)-1]
			entries, err := dir.file.ReadDir(1)
			if errors.Is(err, io.EOF) {
				_ = dir.file.Close()
				a.dirs = a.dirs[:len(a.dirs)-1]
				continue
			}
			if err != nil {
				return false, err
			}
			entry := entries[0]
			if strings.HasPrefix(entry.Name(), ".") {
				continue
			}
			path = filepath.Join(dir.path, entry.Name())
			if entry.IsDir() {
				child, err := t.root.Open(path)
				if errors.Is(err, fs.ErrNotExist) {
					continue
				}
				if err != nil {
					a.closeDirs()
					a.after, a.disk, a.pendingPath, a.current = "", false, "", ArchiveAuditStatus{}
					return false, err
				}
				a.dirs = append(a.dirs, archiveAuditDirectory{path: path, file: child})
				continue
			}
			if !strings.HasSuffix(entry.Name(), ".jsonl.zst") {
				continue
			}
		}
		found, err := t.auditFileOwner(ctx, path)
		if err != nil {
			// Retain the pending entry so transient SQL timeouts retry this
			// file instead of resetting the entire disk audit back to zero.
			a.pendingPath = path
			return false, err
		}
		a.pendingPath = ""
		if !found {
			a.issue("orphan", path, "")
		}
	}
	return false, nil
}

func (t *Telemetry) auditCatalogExtent(ctx context.Context, a *archiveAuditRun) error {
	pending := a.segment
	seg, err := t.segment(ctx, t.s.reader(), pending.ID)
	advance := func() {
		a.after, a.segment, a.index, a.frame = pending.ID, nil, nil, 0
	}
	if errors.Is(err, sql.ErrNoRows) || (err == nil && (seg.State == "expiring" || seg.State == "expired")) {
		advance()
		return nil
	}
	if err != nil {
		return err
	}
	if seg.FileBytes != pending.FileBytes || seg.ArchiveOffset != pending.ArchiveOffset || seg.ArchiveFile != pending.ArchiveFile || seg.ArchiveDay != pending.ArchiveDay {
		// Compaction merged an extent between steps; inspect the new range.
		a.segment, a.index, a.frame = &seg, nil, 0
	}
	path := t.segmentPath(seg)
	fail := func(kind string) error {
		a.issue(kind, path, seg.ID)
		advance()
		return nil
	}
	info, err := t.root.Lstat(path)
	if errors.Is(err, fs.ErrNotExist) {
		return fail("missing")
	}
	if err != nil {
		return err
	}
	if seg.FileBytes <= 0 || !telemetryArchiveExtentValid(info, seg) {
		return fail("corrupt")
	}
	if seg.Hash != "" {
		if err = t.visitArchive(ctx, seg, nil); err != nil {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			return fail("corrupt")
		}
		advance()
		return nil
	}
	file, err := t.root.Open(path)
	if err != nil {
		return err
	}
	defer file.Close()
	input := telemetryArchiveReader(file, seg)
	if a.index == nil {
		a.index, err = readTelemetryArchiveIndex(input, seg)
		if err != nil || a.index == nil || a.index.Version != 3 {
			return fail("corrupt")
		}
	}
	// Verify up to 32 checksummed frames per step so large archives finish promptly.
	for stop := min(a.frame+32, len(a.index.Frames)); a.frame < stop; a.frame++ {
		frame := a.index.Frames[a.frame]
		part := seg
		part.Points, part.First, part.Last = frame.Points, frame.First, frame.Last
		if err = t.visitScalarArchiveFrame(ctx, part, io.NewSectionReader(input, frame.Offset, frame.Bytes), nil); err != nil {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			return fail("corrupt")
		}
	}
	if a.frame == len(a.index.Frames) {
		advance()
	}
	return nil
}

func (t *Telemetry) auditFileOwner(ctx context.Context, path string) (bool, error) {
	id := strings.TrimSuffix(filepath.Base(path), ".jsonl.zst")
	// The primary-key path covers legacy standalone files and interrupted
	// publications; the indexed archive_file path covers shared extents.
	rows, err := t.s.reader().QueryContext(ctx, t.bind("SELECT id,created,archive_day,archive_file FROM "+t.table("segments")+" WHERE (id=? OR archive_file=?) AND state IN ('writing','archived','deleting','complete','expiring')"), id, id)
	if err != nil {
		return false, err
	}
	defer rows.Close()
	for rows.Next() {
		var seg telemetrySegment
		if err = rows.Scan(&seg.ID, &seg.Created, &seg.ArchiveDay, &seg.ArchiveFile); err != nil {
			return false, err
		}
		seg.ID = strings.TrimSpace(seg.ID)
		seg.ArchiveFile = strings.TrimSpace(seg.ArchiveFile)
		if t.segmentPath(seg) == path {
			return true, nil
		}
	}
	return false, rows.Err()
}

const maxOrphanArchivePrunesPerCall = 64

// PruneOrphanArchives safely removes unreferenced .jsonl.zst archive files
// strictly older than minAge while holding the archive gate and lease so
// concurrent publications or in-flight writes are never deleted.
func (t *Telemetry) PruneOrphanArchives(ctx context.Context, now time.Time, minAge time.Duration) (removed int, bytesFreed int64, err error) {
	if minAge <= 0 {
		return 0, 0, ErrInvalidArgument
	}
	select {
	case t.archiveGate <- struct{}{}:
		defer func() { <-t.archiveGate }()
	case <-ctx.Done():
		return 0, 0, ctx.Err()
	}
	if err := t.claimWork(ctx, "archive"); err != nil {
		return 0, 0, err
	}
	defer t.releaseWork("archive")

	stack := []string{"."}
	for len(stack) > 0 && removed < maxOrphanArchivePrunesPerCall {
		if err := ctx.Err(); err != nil {
			return removed, bytesFreed, err
		}
		dirPath := stack[len(stack)-1]
		stack = stack[:len(stack)-1]
		dir, openErr := t.root.Open(dirPath)
		if errors.Is(openErr, fs.ErrNotExist) {
			continue
		}
		if openErr != nil {
			return removed, bytesFreed, openErr
		}
		entries, readErr := dir.ReadDir(-1)
		_ = dir.Close()
		if readErr != nil {
			return removed, bytesFreed, readErr
		}
		for _, entry := range entries {
			if removed >= maxOrphanArchivePrunesPerCall {
				break
			}
			if err := ctx.Err(); err != nil {
				return removed, bytesFreed, err
			}
			if strings.HasPrefix(entry.Name(), ".") {
				continue
			}
			relPath := filepath.Join(dirPath, entry.Name())
			if entry.IsDir() {
				stack = append(stack, relPath)
				continue
			}
			if !strings.HasSuffix(entry.Name(), ".jsonl.zst") {
				continue
			}
			info, statErr := t.root.Lstat(relPath)
			if errors.Is(statErr, fs.ErrNotExist) {
				continue
			}
			if statErr != nil {
				return removed, bytesFreed, statErr
			}
			if !info.Mode().IsRegular() || now.Sub(info.ModTime()) < minAge {
				continue
			}
			found, ownerErr := t.auditFileOwner(ctx, relPath)
			if ownerErr != nil {
				return removed, bytesFreed, ownerErr
			}
			if found {
				continue
			}
			if rmErr := t.root.Remove(relPath); rmErr != nil && !errors.Is(rmErr, fs.ErrNotExist) {
				return removed, bytesFreed, rmErr
			}
			if syncErr := datadir.SyncRootDirectory(t.root, filepath.Dir(relPath)); syncErr != nil {
				return removed, bytesFreed, syncErr
			}
			removed++
			bytesFreed += info.Size()
		}
	}
	return removed, bytesFreed, nil
}
