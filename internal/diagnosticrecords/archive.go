// Package diagnosticrecords stores sealed records and issues durable receipts.
package diagnosticrecords

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/r11234567/komari-proto/diagnostics"
)

const maxArchiveRecords = 4096

// Bound expensive signing/compression separately from the short publication lock.
var writers = make(chan struct{}, 8)
var quotaMu sync.Mutex
var nodeBudget = map[[16]byte]*quota{}

type quota struct {
	active bool
	tokens float64
	last   time.Time
}

func admit(node [16]byte) (func(), bool) {
	quotaMu.Lock()
	defer quotaMu.Unlock()
	now := time.Now()
	for id, b := range nodeBudget {
		if !b.active && now.Sub(b.last) > time.Minute {
			delete(nodeBudget, id)
		}
	}
	b := nodeBudget[node]
	if b == nil {
		if len(nodeBudget) >= 1024 {
			return nil, false
		}
		b = &quota{tokens: 300, last: now}
		nodeBudget[node] = b
	}
	b.tokens = min(300, b.tokens+now.Sub(b.last).Seconds()*16)
	b.last = now
	if b.active || b.tokens < 1 {
		return nil, false
	}
	b.active = true
	b.tokens--
	return func() { quotaMu.Lock(); b.active = false; quotaMu.Unlock() }, true
}

var ErrBusy = errors.New("archive writer busy; retry")
var ErrFull = errors.New("private evidence archive capacity reached")
var (
	ErrIdentity = errors.New("diagnostic envelope does not match the authenticated node")
	ErrConflict = errors.New("diagnostic record sequence already has a different envelope")
	bundleName  = regexp.MustCompile(`^[0-9a-f]{32}-[0-9a-f]{32}-[0-9]{20}\.tar\.gz$`)
)

type Entry struct {
	Name     string    `json:"name"`
	Size     int64     `json:"size"`
	StoredAt time.Time `json:"stored_at"`
}

func ValidName(name string) bool { return bundleName.MatchString(name) }

// Archive writes unique immutable entries on a local filesystem. A trusted
// deployment protects this directory and configures separate off-host retention.
type Archive struct {
	dir     *os.Root
	signing ed25519.PrivateKey
}

func Open(path string, signing ed25519.PrivateKey) (*Archive, error) {
	if len(signing) != ed25519.PrivateKeySize {
		return nil, diagnostics.ErrReceipt
	}
	root, err := os.OpenRoot(path)
	if err != nil {
		return nil, err
	}
	info, err := root.Stat(".")
	if err != nil || !info.IsDir() || info.Mode().Perm() != 0o700 {
		_ = root.Close()
		return nil, errors.New("diagnostic archive requires a private directory")
	}
	return &Archive{dir: root, signing: bytes.Clone(signing)}, nil
}

func (a *Archive) Close() error {
	clear(a.signing)
	return a.dir.Close()
}

// Put authenticates the node binding before writing any data. A retry of the
// same ciphertext returns exactly the original receipt.
func (a *Archive) Put(node [16]byte, envelope []byte) (diagnostics.Receipt, error) {
	header, err := diagnostics.Inspect(envelope)
	if err != nil {
		return diagnostics.Receipt{}, err
	}
	if header.Node != node {
		return diagnostics.Receipt{}, ErrIdentity
	}
	name := recordName(header)
	end, ok := admit(node)
	if !ok {
		return diagnostics.Receipt{}, ErrBusy
	}
	defer end()
	select {
	case writers <- struct{}{}:
		defer func() { <-writers }()
	default:
		return diagnostics.Receipt{}, ErrBusy
	}
	if _, err := a.dir.Stat(name); err == nil {
		old, receipt, err := a.Read(header)
		if err != nil {
			return diagnostics.Receipt{}, err
		}
		if !bytes.Equal(old, envelope) {
			return diagnostics.Receipt{}, ErrConflict
		}
		if err := a.syncDir(); err != nil {
			return diagnostics.Receipt{}, err
		}
		return receipt, nil
	} else if !errors.Is(err, os.ErrNotExist) {
		return diagnostics.Receipt{}, err
	}
	var random [16]byte
	if _, err := rand.Read(random[:]); err != nil {
		return diagnostics.Receipt{}, err
	}
	stage := ".incoming-" + hex.EncodeToString(random[:])
	file, err := a.dir.OpenFile(stage, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return diagnostics.Receipt{}, err
	}
	defer a.dir.Remove(stage)
	if err := tryWorkLock(file, true); err != nil {
		file.Close()
		return diagnostics.Receipt{}, err
	}
	defer file.Close()
	receipt, err := diagnostics.SignReceipt(a.signing, envelope, time.Now())
	if err != nil {
		_ = file.Close()
		return diagnostics.Receipt{}, err
	}
	if err = errors.Join(writeBundle(file, header, receipt, envelope), file.Sync()); err != nil {
		return diagnostics.Receipt{}, err
	}
	if err := a.publish(stage, name); errors.Is(err, os.ErrExist) {
		old, previous, err := a.Read(header)
		if err != nil {
			return diagnostics.Receipt{}, err
		}
		if !bytes.Equal(old, envelope) {
			return diagnostics.Receipt{}, ErrConflict
		}
		receipt = previous
	} else if err != nil {
		return diagnostics.Receipt{}, err
	}
	if err := a.syncDir(); err != nil {
		return diagnostics.Receipt{}, err
	}
	return receipt, nil
}

func (a *Archive) syncDir() error {
	d, err := a.dir.Open(".")
	if err != nil {
		return err
	}
	return errors.Join(d.Sync(), d.Close())
}

func (a *Archive) entries(visit func(os.DirEntry) error) error {
	dir, err := a.dir.Open(".")
	if err != nil {
		return err
	}
	defer dir.Close()
	for {
		entries, err := dir.ReadDir(128)
		for _, entry := range entries {
			if entry.Type().IsRegular() && len(entry.Name()) == 42 && strings.HasPrefix(entry.Name(), ".incoming-") {
				a.cleanStage(entry)
			}
			if entry.Type().IsRegular() && ValidName(entry.Name()) {
				if e := visit(entry); e != nil {
					return e
				}
			}
		}
		if errors.Is(err, io.EOF) {
			return nil
		}
		if err != nil {
			return err
		}
	}
}

// A matching name and age alone do not prove that an upload has stopped.
func (a *Archive) cleanStage(entry os.DirEntry) {
	name := entry.Name()
	if _, err := hex.DecodeString(name[10:]); err != nil {
		return
	}
	info, err := entry.Info()
	if err != nil || time.Since(info.ModTime()) < 24*time.Hour {
		return
	}
	f, err := a.dir.OpenFile(name, os.O_RDWR, 0)
	if err != nil {
		return
	}
	defer f.Close()
	if tryWorkLock(f, true) != nil {
		return
	}
	defer unlockWork(f)
	current, err := f.Stat()
	if err != nil || !os.SameFile(current, info) || time.Since(current.ModTime()) < 24*time.Hour {
		return
	}
	_ = a.dir.Remove(name)
}

func (a *Archive) publish(stage, name string) error {
	// Cross-process serialization covers only the quota check and hard link.
	guard, err := a.dir.OpenFile(".publish.lock", os.O_CREATE|os.O_RDWR, 0600)
	if err != nil {
		return err
	}
	defer guard.Close()
	if err := tryWorkLock(guard, true); err != nil {
		if workLockBusy(err) {
			return ErrBusy
		}
		return err
	}
	defer unlockWork(guard)
	if _, err := a.dir.Stat(name); err == nil {
		return os.ErrExist
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	total, local := 0, 0
	err = a.entries(func(entry os.DirEntry) error {
		total++
		if strings.HasPrefix(entry.Name(), name[:33]) {
			local++
		}
		if total >= maxArchiveRecords || local >= maxArchiveRecords/4 {
			return ErrFull
		}
		return nil
	})
	if err != nil {
		return err
	}
	return a.dir.Link(stage, name)
}

func (a *Archive) Read(header diagnostics.Header) ([]byte, diagnostics.Receipt, error) {
	file, err := a.dir.Open(recordName(header))
	if err != nil {
		return nil, diagnostics.Receipt{}, err
	}
	defer file.Close()
	stored, receipt, envelope, err := VerifyBundle(file, a.signing.Public().(ed25519.PublicKey))
	if err != nil || stored.Node != header.Node || stored.Stream != header.Stream || stored.Sequence != header.Sequence {
		return nil, diagnostics.Receipt{}, errors.New("stored diagnostic identity mismatch")
	}
	return envelope, receipt, nil
}

func (a *Archive) List() ([]Entry, error) {
	result := make([]Entry, 0)
	err := a.entries(func(file os.DirEntry) error {
		info, err := file.Info()
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		if err != nil {
			return err
		}
		if info.Size() > MaxBundleSize {
			return nil
		}
		if len(result) >= maxArchiveRecords {
			return ErrFull
		}
		result = append(result, Entry{Name: file.Name(), Size: info.Size(), StoredAt: info.ModTime().UTC()})
		return nil
	})
	if err != nil {
		return nil, err
	}
	slices.SortFunc(result, func(a, b Entry) int { return b.StoredAt.Compare(a.StoredAt) })
	return result, nil
}

func (a *Archive) Download(name string) ([]byte, error) {
	if !ValidName(name) {
		return nil, os.ErrInvalid
	}
	file, err := a.dir.Open(name)
	if err != nil {
		return nil, err
	}
	defer file.Close()
	info, err := file.Stat()
	if err != nil || !info.Mode().IsRegular() || info.Size() > MaxBundleSize {
		return nil, errors.New("invalid stored diagnostic archive")
	}
	data, err := io.ReadAll(io.LimitReader(file, MaxBundleSize+1))
	if err != nil || len(data) > MaxBundleSize {
		return nil, errors.New("invalid stored diagnostic archive")
	}
	header, _, _, err := VerifyBundle(bytes.NewReader(data), a.signing.Public().(ed25519.PublicKey))
	if err != nil || recordName(header) != name {
		return nil, errors.New("diagnostic archive failed verification")
	}
	return data, nil
}

func recordName(h diagnostics.Header) string {
	return fmt.Sprintf("%x-%x-%020d.tar.gz", h.Node, h.Stream, h.Sequence)
}
