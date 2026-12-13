package plugin

import (
	"archive/zip"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/komari-monitor/komari/database/models"
	"github.com/komari-monitor/komari/internal/datadir"
)

// Package admission is serialized independently of runtime locks. Callers must
// verify a human proof inside DecidePackage's callback, after authoritative
// package/active-revision validation and before any authority or code changes.
var packageMu sync.Mutex

const packageReceipt = ".komari-package.json"
const maxPackageBytes int64 = 100 << 20
const maxPackageStoreBytes int64 = 512 << 20
const maxStoredPackages = 64

type PackageReview struct {
	Plugin                   models.Plugin      `json:"plugin"`
	Digest                   string             `json:"digest"`
	EntrySHA256              string             `json:"entry_sha256,omitempty"`
	LegacyAgentTasks         []string           `json:"legacy_agent_tasks"`
	LegacyExportNames        []string           `json:"legacy_export_names,omitempty"`
	RecommendedExecutionTier uint32             `json:"recommended_execution_tier,omitempty"`
	ApprovedExecutionTier    uint32             `json:"approved_execution_tier,omitempty"`
	Source                   string             `json:"source"`
	PermissionsHash          string             `json:"permissions_hash"`
	CreatedAt                time.Time          `json:"created_at"`
	ApprovedAt               *time.Time         `json:"approved_at,omitempty"`
	ApprovedBy               string             `json:"approved_by,omitempty"`
	Revoked                  bool               `json:"revoked"`
	Status                   string             `json:"status"`
	CurrentDigest            string             `json:"current_digest"`
	RequiresApproval         bool               `json:"requires_approval"`
	Activation               *PackageActivation `json:"-"`
}

type PackageActivation struct {
	Enable                bool
	DataAccess            *LegacyDataAccess
	ExecutionTier         uint32
	EnableAllReadyTargets bool
}

func (p PackageReview) Targets() []string {
	targets := []string{p.Plugin.Short, p.Digest, p.Plugin.Version, p.PermissionsHash, p.CurrentDigest}
	if p.Activation != nil {
		targets = append(targets, strconv.FormatBool(p.Activation.Enable))
		if p.Activation.DataAccess != nil {
			targets = append(targets, p.Activation.DataAccess.Targets(p.Plugin.Short, p.Digest)[2:]...)
		}
		if p.Activation.ExecutionTier != 0 {
			targets = append(targets, strconv.FormatUint(uint64(p.Activation.ExecutionTier), 10))
		}
		if p.Activation.EnableAllReadyTargets {
			targets = append(targets, "all-ready")
		}
	}
	return targets
}

func canReviewLegacyData(p PackageReview) bool {
	return p.Plugin.APIVersion < 2 && p.Plugin.Permissions.AllowSystemRPC && !legacyReviewRequired(p)
}

func legacyReviewRequired(p PackageReview) bool {
	return p.Plugin.APIVersion < 2 && p.Plugin.Permissions.AllowSystemRPC &&
		(p.EntrySHA256 == "" || p.LegacyAgentTasks == nil)
}

func executionTierApprovalRequired(p PackageReview) bool {
	return p.Plugin.APIVersion < 2 && p.RecommendedExecutionTier != ExecutionTierUnspecified &&
		p.ApprovedExecutionTier == ExecutionTierUnspecified
}

func (p *PackageReview) inspectEntry(dir string) error {
	if len(p.Plugin.AgentTasks) == 0 && !p.Plugin.Permissions.AllowSystemRPC {
		return nil
	}
	source, err := os.ReadFile(filepath.Join(dir, p.Plugin.Entry))
	if err != nil {
		return err
	}
	p.EntrySHA256 = scriptSHA256(source)
	if p.Plugin.APIVersion < 2 {
		p.LegacyAgentTasks, p.LegacyExportNames, p.RecommendedExecutionTier = reviewedLegacyExec(dir, p.Plugin.Entry, source)
	} else {
		p.RecommendedExecutionTier = manifestExecutionTier(p.Plugin.AgentTasks)
	}
	return nil
}

func packageDir() string { return filepath.Join(datadir.Resolve(DataDir), ".packages") }
func validDigest(s string) bool {
	b, e := hex.DecodeString(s)
	return e == nil && len(b) == sha256.Size && s == strings.ToLower(s)
}
func packagePath(digest, suffix string) string { return filepath.Join(packageDir(), digest+suffix) }
func packagePermissions(p models.PluginPermissions) string {
	b, _ := json.Marshal(p)
	h := sha256.Sum256(b)
	return hex.EncodeToString(h[:])
}

func atomicPackageFile(path string, data []byte) error {
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		return err
	}
	f, err := os.CreateTemp(filepath.Dir(path), ".write-")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	if err = f.Chmod(0600); err == nil {
		_, err = f.Write(data)
	}
	if err == nil {
		err = f.Sync()
	}
	closeErr := f.Close()
	if err == nil {
		err = closeErr
	}
	if err != nil {
		return err
	}
	if err := os.Rename(f.Name(), path); err != nil {
		return err
	}
	return syncPackageDirectory(filepath.Dir(path))
}

func syncPackageDirectory(path string) error {
	// Windows does not support fsync on directory handles. On Unix persist
	// the journal/state rename before allowing newly approved code to execute.
	if runtime.GOOS == "windows" {
		return nil
	}
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	return f.Sync()
}

func deleteRetainedPackages(short string) error {
	entries, err := os.ReadDir(packageDir())
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		return err
	}
	for _, entry := range entries {
		if entry.IsDir() || !strings.HasSuffix(entry.Name(), ".json") || strings.HasPrefix(entry.Name(), "journal-") {
			continue
		}
		p, err := readPackage(strings.TrimSuffix(entry.Name(), ".json"))
		if err != nil {
			return err
		}
		if p.Plugin.Short != short {
			continue
		}
		if err = os.Remove(packagePath(p.Digest, ".zip")); err != nil && !os.IsNotExist(err) {
			return err
		}
		if err = os.Remove(packagePath(p.Digest, ".json")); err != nil {
			return err
		}
	}
	return syncPackageDirectory(packageDir())
}

func DiscardPluginPackages(digests []string) error {
	packageMu.Lock()
	defer packageMu.Unlock()
	return discardPluginPackages(digests)
}

func discardPluginPackages(digests []string) error {
	if len(digests) == 0 || len(digests) > maxStoredPackages {
		return errors.New("select between 1 and 64 packages to discard")
	}
	seen := make(map[string]bool, len(digests))
	for _, digest := range digests {
		if seen[digest] {
			return errors.New("duplicate package digest")
		}
		seen[digest] = true
		p, err := readPackage(digest)
		if err != nil {
			return err
		}
		if receiptDigest(p.Plugin.Short) == digest || global.stateStore().get(p.Plugin.Short).ApprovedPackageDigest == digest {
			return errors.New("cannot discard an installed package")
		}
		if _, err := os.Stat(journalPath(p.Plugin.Short)); !os.IsNotExist(err) {
			return errors.New("cannot discard packages during activation recovery")
		}
	}
	for _, digest := range digests {
		if err := os.Remove(packagePath(digest, ".zip")); err != nil && !os.IsNotExist(err) {
			return err
		}
		if err := os.Remove(packagePath(digest, ".json")); err != nil {
			return err
		}
	}
	return syncPackageDirectory(packageDir())
}
func savePackage(p PackageReview) error {
	b, e := json.Marshal(p)
	if e != nil {
		return e
	}
	return atomicPackageFile(packagePath(p.Digest, ".json"), b)
}
func readPackage(digest string) (PackageReview, error) {
	var p PackageReview
	if !validDigest(digest) {
		return p, errors.New("invalid package digest")
	}
	b, e := os.ReadFile(packagePath(digest, ".json"))
	if e != nil {
		return p, e
	}
	if len(b) > 2*maxPluginManifestSize {
		return p, errors.New("package metadata too large")
	}
	if e = json.Unmarshal(b, &p); e != nil {
		return p, e
	}
	if p.Digest != digest || !validShort(p.Plugin.Short) || p.PermissionsHash != packagePermissions(p.Plugin.Permissions) {
		return p, errors.New("invalid package metadata")
	}
	migrateLegacyReview(&p)
	return p, nil
}

// migrateLegacyReview deterministically upgrades persisted V1 reviews that
// still carry 1-to-1 legacy adapter tasks into universal sandbox v2 execution.
func migrateLegacyReview(p *PackageReview) bool {
	if p == nil || p.Plugin.APIVersion >= 2 || len(p.LegacyAgentTasks) == 0 {
		return false
	}
	if p.ApprovedExecutionTier != ExecutionTierUnspecified {
		return false
	}
	hasMedia := slices.Contains(p.LegacyAgentTasks, "mediaUnlock.probe")
	hasIPQA := slices.Contains(p.LegacyAgentTasks, "ipqa.readSnapshot") || slices.Contains(p.LegacyAgentTasks, "ipqa.readArchive")
	hasCPU := slices.Contains(p.LegacyAgentTasks, "cpuSteal.sample") || slices.Contains(p.LegacyAgentTasks, "proc.sample")
	if !hasMedia && !hasIPQA && !hasCPU {
		return false
	}
	if hasIPQA && !slices.Contains(p.LegacyExportNames, "ipqa") {
		p.LegacyExportNames = append(p.LegacyExportNames, "ipqa")
	}
	p.LegacyAgentTasks = []string{}
	if hasMedia {
		p.RecommendedExecutionTier = ExecutionTierSandboxNetwork
		return true
	}
	p.RecommendedExecutionTier = ExecutionTierSandboxOffline
	p.ApprovedExecutionTier = ExecutionTierSandboxOffline
	return true
}

// recheckLegacyPackageReview re-evaluates an already-stored V1 package review
// when static classification rules improve (for example clearing SDK schema
// false positives, raising an overlooked command, or downgrading a resolved
// false-positive tier). When the signed/content-addressed .zip archive is still
// retained in .packages/, full archive extraction verifies multi-module require()
// dependencies rather than only checking EntrySHA256 on disk.
func recheckLegacyPackageReview(p *PackageReview) bool {
	if p == nil || p.Plugin.APIVersion >= 2 || !p.Plugin.Permissions.AllowSystemRPC || p.EntrySHA256 == "" {
		return false
	}
	entry := filepath.Clean(strings.TrimPrefix(p.Plugin.Entry, "/"))
	if !filepath.IsLocal(entry) {
		return false
	}

	var reviewDir string
	if zipPath := packagePath(p.Digest, ".zip"); validDigest(p.Digest) {
		if actualDigest, err := digestFile(zipPath); err == nil && actualDigest == p.Digest {
			if _, unpackedDir, err := unpackPackage(zipPath); err == nil {
				reviewDir = unpackedDir
				defer os.RemoveAll(unpackedDir)
			}
		}
	}
	if reviewDir == "" {
		reviewDir = filepath.Join(datadir.Resolve(DataDir), p.Plugin.Short)
	}

	root, err := os.OpenRoot(reviewDir)
	if err != nil {
		return false
	}
	defer root.Close()
	f, err := root.Open(entry)
	if err != nil {
		return false
	}
	source, err := io.ReadAll(io.LimitReader(f, (4<<20)+1))
	_ = f.Close()
	if err != nil || len(source) > 4<<20 || scriptSHA256(source) != p.EntrySHA256 {
		return false
	}
	_, exports, rec := reviewedLegacyExec(reviewDir, p.Plugin.Entry, source)
	changed := false
	if rec != p.RecommendedExecutionTier {
		p.RecommendedExecutionTier = rec
		changed = true
	}
	if rec == ExecutionTierUnspecified {
		if p.ApprovedExecutionTier != ExecutionTierUnspecified {
			p.ApprovedExecutionTier = ExecutionTierUnspecified
			changed = true
		}
		if len(p.LegacyExportNames) > 0 {
			p.LegacyExportNames = nil
			changed = true
		}
	} else if len(exports) > 0 && len(p.LegacyExportNames) == 0 {
		p.LegacyExportNames = exports
		changed = true
	}
	return changed
}

func migrateLegacyPackages() error {
	entries, err := os.ReadDir(packageDir())
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return err
	}
	var errs []error
	for _, entry := range entries {
		if entry.IsDir() || !strings.HasSuffix(entry.Name(), ".json") || strings.HasPrefix(entry.Name(), "journal-") {
			continue
		}
		digest := strings.TrimSuffix(entry.Name(), ".json")
		if !validDigest(digest) {
			continue
		}
		raw, err := os.ReadFile(packagePath(digest, ".json"))
		if err != nil || len(raw) > 2*maxPluginManifestSize {
			continue
		}
		var stored PackageReview
		if json.Unmarshal(raw, &stored) != nil || stored.Digest != digest || !validShort(stored.Plugin.Short) ||
			stored.PermissionsHash != packagePermissions(stored.Plugin.Permissions) {
			continue
		}
		changed := migrateLegacyReview(&stored)
		if !changed && recheckLegacyPackageReview(&stored) {
			changed = true
		}
		if changed {
			if err := savePackage(stored); err != nil {
				errs = append(errs, err)
			}
		}
	}
	return errors.Join(errs...)
}
func digestFile(path string) (string, error) {
	f, e := os.Open(path)
	if e != nil {
		return "", e
	}
	defer f.Close()
	h := sha256.New()
	n, e := io.Copy(h, io.LimitReader(f, maxPackageBytes+1))
	if e != nil {
		return "", e
	}
	if n > maxPackageBytes {
		return "", errors.New("plugin package exceeds 100 MiB")
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

// unpackPackage performs complete validation in a private disposable directory;
// no JavaScript or installation hook executes during staging/inspection.
func unpackPackage(path string) (models.Plugin, string, error) {
	var info models.Plugin
	r, e := zip.OpenReader(path)
	if e != nil {
		return info, "", e
	}
	defer r.Close()
	if e = validatePluginArchive(r.File); e != nil {
		return info, "", e
	}
	for _, entry := range r.File {
		if entry.Name != manifestFile {
			continue
		}
		f, err := entry.Open()
		if err != nil {
			return info, "", err
		}
		b, err := io.ReadAll(io.LimitReader(f, maxPluginManifestSize+1))
		_ = f.Close()
		if err != nil {
			return info, "", err
		}
		if len(b) > maxPluginManifestSize {
			return info, "", errors.New("plugin manifest too large")
		}
		if err = json.Unmarshal(b, &info); err != nil {
			return info, "", err
		}
	}
	if e = validateManifest(&info); e != nil {
		return info, "", e
	}
	if e = checkPluginRuntimePolicy(info); e != nil {
		return info, "", e
	}
	if e = checkArchiveEntryPolicy(r.File, info.Entry); e != nil {
		return info, "", e
	}
	if len(info.Short) > 128 || len(info.Version) > 256 {
		return info, "", errors.New("plugin identity/version exceeds review limits")
	}
	if e = CheckKomariVersion(info.Komari); e != nil {
		return info, "", e
	}
	if e = os.MkdirAll(datadir.Resolve(DataDir), 0700); e != nil {
		return info, "", e
	}
	dir, e := os.MkdirTemp(datadir.Resolve(DataDir), ".activate-")
	if e != nil {
		return info, "", e
	}
	ok := false
	defer func() {
		if !ok {
			_ = os.RemoveAll(dir)
		}
	}()
	if e = extractPluginArchive(r.File, dir); e != nil {
		return info, "", e
	}
	files := []string{info.Entry}
	for _, page := range info.Pages {
		if page.Type == models.PageTypeIframe {
			files = append(files, page.File)
		}
	}
	for _, name := range files {
		st, err := os.Stat(filepath.Join(dir, name))
		if err != nil {
			return info, "", err
		}
		if !st.Mode().IsRegular() {
			return info, "", errors.New("plugin entry/page must be a regular file")
		}
	}
	ok = true
	return info, dir, nil
}

// StageZip stores a content-addressed, bounded package without replacing or
// stopping the active version. Expected identity is checked before retention.
func StageZip(path, source, expectedShort, expectedVersion string) (models.Plugin, error) {
	packageMu.Lock()
	defer packageMu.Unlock()
	info, _, err := stageZip(path, source, expectedShort, expectedVersion)
	return info, err
}
func stageZip(path, source, expectedShort, expectedVersion string) (models.Plugin, string, error) {
	var empty models.Plugin
	if len(source) > 8192 {
		return empty, "", errors.New("package source too long")
	}
	if e := os.MkdirAll(packageDir(), 0700); e != nil {
		return empty, "", e
	}
	// Hash the retained copy, never an attacker-changeable source after review.
	f, e := os.CreateTemp(packageDir(), ".incoming-")
	if e != nil {
		return empty, "", e
	}
	defer os.Remove(f.Name())
	src, e := os.Open(path)
	if e != nil {
		f.Close()
		return empty, "", e
	}
	n, e := io.Copy(f, io.LimitReader(src, maxPackageBytes+1))
	_ = src.Close()
	ce := f.Close()
	if e == nil {
		e = ce
	}
	if e != nil {
		return empty, "", e
	}
	if n > maxPackageBytes {
		return empty, "", errors.New("plugin package exceeds 100 MiB")
	}
	digest, e := digestFile(f.Name())
	if e != nil {
		return empty, "", e
	}
	info, dir, e := unpackPackage(f.Name())
	if e != nil {
		return empty, "", e
	}
	defer os.RemoveAll(dir)
	if (expectedShort != "" && info.Short != expectedShort) || (expectedVersion != "" && info.Version != expectedVersion) {
		return empty, "", errors.New("plugin manifest does not match the selected catalog identity")
	}
	if existing, err := readPackage(digest); err == nil {
		return existing.Plugin, digest, nil
	} else if !os.IsNotExist(err) {
		return empty, "", err
	}
	entries, e := os.ReadDir(packageDir())
	if e != nil {
		return empty, "", e
	}
	count := 0
	var used int64
	for _, entry := range entries {
		if strings.HasSuffix(entry.Name(), ".zip") {
			st, err := entry.Info()
			if err != nil {
				return empty, "", err
			}
			count++
			used += st.Size()
		}
	}
	if count >= maxStoredPackages || used+n > maxPackageStoreBytes {
		return empty, "", errors.New("plugin package storage limit reached; discard unused packages first")
	}
	review := PackageReview{Plugin: info, Digest: digest, Source: source, PermissionsHash: packagePermissions(info.Permissions), CreatedAt: time.Now().UTC()}
	if e = review.inspectEntry(dir); e != nil {
		return empty, "", e
	}
	if e = os.Rename(f.Name(), packagePath(digest, ".zip")); e != nil {
		return empty, "", e
	}
	if e = savePackage(review); e != nil {
		_ = os.Remove(packagePath(digest, ".zip"))
		return empty, "", e
	}
	return info, digest, nil
}

// Existing installations are snapshotted once for explicit migration review.
// Deterministic headers/path ordering keep unchanged snapshots stable.
func snapshotInstalled(short string) error {
	dir := filepath.Join(datadir.Resolve(DataDir), short)
	temp, e := os.CreateTemp("", "komari-plugin-review-*.zip")
	if e != nil {
		return e
	}
	defer os.Remove(temp.Name())
	w := zip.NewWriter(temp)
	var total int64
	count := 0
	err := filepath.WalkDir(dir, func(path string, entry fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if entry.IsDir() {
			return nil
		}
		if entry.Type()&os.ModeSymlink != 0 {
			return errors.New("cannot review a symlink in an existing plugin")
		}
		st, err := entry.Info()
		if err != nil {
			return err
		}
		if !st.Mode().IsRegular() {
			return errors.New("non-regular plugin file")
		}
		rel, err := filepath.Rel(dir, path)
		if err != nil {
			return err
		}
		if rel == packageReceipt {
			return nil
		}
		count++
		total += st.Size()
		if count > maxPluginArchiveFiles || st.Size() > maxPluginFileSize || total > maxPluginExtractedSize {
			return errors.New("existing plugin snapshot exceeds limits")
		}
		dst, err := w.Create(filepath.ToSlash(rel))
		if err != nil {
			return err
		}
		f, err := os.Open(path)
		if err != nil {
			return err
		}
		_, err = io.Copy(dst, io.LimitReader(f, maxPluginFileSize+1))
		_ = f.Close()
		return err
	})
	closeErr := w.Close()
	fileErr := temp.Close()
	if err != nil {
		return err
	}
	if closeErr != nil {
		return closeErr
	}
	if fileErr != nil {
		return fileErr
	}
	_, _, e = stageZip(temp.Name(), "Existing installation snapshot", short, "")
	return e
}

func receiptDigest(short string) string {
	if !validShort(short) || !filepath.IsLocal(short) {
		return ""
	}
	root, err := os.OpenRoot(datadir.Resolve(DataDir))
	if err != nil {
		return ""
	}
	defer root.Close()
	pluginRoot, err := root.OpenRoot(short)
	if err != nil {
		return ""
	}
	defer pluginRoot.Close()
	file, err := pluginRoot.Open(packageReceipt)
	if err != nil {
		return ""
	}
	defer file.Close()

	const maxReceiptBytes = 1024
	b, err := io.ReadAll(io.LimitReader(file, maxReceiptBytes+1))
	if err != nil || len(b) > maxReceiptBytes {
		return ""
	}
	var receipt struct {
		Digest string `json:"digest"`
	}
	if json.Unmarshal(b, &receipt) != nil || !validDigest(receipt.Digest) {
		return ""
	}
	return receipt.Digest
}
func writeReceipt(dir, digest string) error {
	b, _ := json.Marshal(map[string]string{"digest": digest})
	return atomicPackageFile(filepath.Join(dir, packageReceipt), b)
}
func packageApproved(short string, st PluginState) bool {
	return st.ApprovedPackageDigest != "" && receiptDigest(short) == st.ApprovedPackageDigest
}

// Reuse only the live grant of this installed identity, never a historical or
// revoked package. Runtime settings are separate from special capabilities.
func canReusePackageApproval(candidate PackageReview) bool {
	if candidate.Revoked || executionTierApprovalRequired(candidate) || checkPluginRuntimePolicy(candidate.Plugin) != nil || checkPluginEntryPolicy(candidate.EntrySHA256) != nil {
		return false
	}
	short := candidate.Plugin.Short
	st := global.stateStore().get(short)
	if !packageApproved(short, st) {
		return false
	}
	approved, err := readPackage(st.ApprovedPackageDigest)
	if err != nil || approved.Revoked || approved.ApprovedAt == nil || approved.Plugin.Short != short {
		return false
	}
	if candidate.ApprovedExecutionTier >= ExecutionTierSandboxNetwork ||
		candidate.RecommendedExecutionTier >= ExecutionTierSandboxNetwork ||
		approved.ApprovedExecutionTier >= ExecutionTierSandboxNetwork ||
		manifestExecutionTier(candidate.Plugin.AgentTasks) >= ExecutionTierSandboxNetwork ||
		manifestExecutionTier(approved.Plugin.AgentTasks) >= ExecutionTierSandboxNetwork ||
		candidate.RecommendedExecutionTier > approved.ApprovedExecutionTier {
		return false
	}
	if legacyReviewRequired(approved) || legacyReviewRequired(candidate) ||
		!slices.Equal(approved.LegacyAgentTasks, candidate.LegacyAgentTasks) {
		return false
	}
	installed, err := readManifest(short)
	if err != nil || st.ApprovedPermissionsHash != approvalPermissionsHash(installed.Permissions) {
		return false
	}
	if installed.APIVersion != candidate.Plugin.APIVersion {
		return false
	}
	if candidate.Digest != st.ApprovedPackageDigest {
		oldSource, newSource := packageCatalog(approved.Source), packageCatalog(candidate.Source)
		if oldSource != newSource {
			return false
		}
		hasExtraGrants := st.LegacyDataAccess.PrivateMonitoring || st.LegacyDataAccess.PublicAddresses ||
			len(st.PluginJobTargets) != 0
		hasAgentTasks := len(candidate.Plugin.AgentTasks) != 0 || len(candidate.LegacyAgentTasks) != 0
		if (hasExtraGrants || hasAgentTasks) && !samePackageScope(approved, candidate) {
			return false
		}
	}
	return !permissionsExpand(installed.Permissions, candidate.Plugin.Permissions)
}

// Catalog entries carry the source URL and the release download URL on separate
// lines. A release may move, but its catalog and its capabilities must match.
// An upload label is not an identity for extending a package grant.
func samePackageScope(old, next PackageReview) bool {
	if old.ApprovedExecutionTier >= ExecutionTierSandboxNetwork ||
		next.RecommendedExecutionTier >= ExecutionTierSandboxNetwork ||
		manifestExecutionTier(old.Plugin.AgentTasks) >= ExecutionTierSandboxNetwork ||
		manifestExecutionTier(next.Plugin.AgentTasks) >= ExecutionTierSandboxNetwork ||
		next.RecommendedExecutionTier > old.ApprovedExecutionTier {
		return false
	}
	source := packageCatalog(old.Source)
	return source != "" && source == packageCatalog(next.Source) &&
		old.Plugin.APIVersion == next.Plugin.APIVersion &&
		approvalPermissionsHash(old.Plugin.Permissions) == approvalPermissionsHash(next.Plugin.Permissions) &&
		slices.Equal(old.Plugin.AgentTasks, next.Plugin.AgentTasks) &&
		slices.Equal(old.Plugin.AgentExports, next.Plugin.AgentExports) &&
		slices.Equal(old.LegacyAgentTasks, next.LegacyAgentTasks) &&
		slices.Equal(old.LegacyExportNames, next.LegacyExportNames)
}

func packageCatalog(source string) string {
	catalog, _, separated := strings.Cut(source, "\n")
	u, err := url.Parse(catalog)
	if !separated || err != nil || u.Host == "" || (u.Scheme != "http" && u.Scheme != "https") {
		return ""
	}
	return catalog
}

type PackageInstallResult struct {
	models.Plugin
	Digest           string `json:"digest"`
	RequiresApproval bool   `json:"requires_approval"`
}

// InstallOrStageZip is for authenticated human upload/catalog operations. A
// normal update reuses the current grant; first installs and expansions stage
// without execution. Both paths retain authoritative archive validation.
func InstallOrStageZip(path, source, expectedShort, expectedVersion, actor string) (PackageInstallResult, error) {
	packageMu.Lock()
	defer packageMu.Unlock()
	var result PackageInstallResult
	if actor == "" {
		return result, errors.New("interactive administrator required")
	}
	info, digest, err := stageZip(path, source, expectedShort, expectedVersion)
	if err != nil {
		return result, err
	}
	result = PackageInstallResult{Plugin: info, Digest: digest, RequiresApproval: true}
	err = decidePackage(info.Short, digest, receiptDigest(info.Short), "activate", actor, nil, func(p PackageReview) error {
		if p.RequiresApproval {
			return ErrPermissionApprovalRequired
		}
		return nil
	})
	if errors.Is(err, ErrPermissionApprovalRequired) {
		return result, nil
	}
	result.RequiresApproval = false
	return result, err
}

// Explicitly trusted Go callers may approve existing directories. No transport
// forwards an approval flag to this path; existing production grants must go
// through snapshot staging and a scoped human proof instead.
func approveTrustedDirectory(short string) error {
	if e := snapshotInstalled(short); e != nil {
		return e
	}
	entries, e := os.ReadDir(packageDir())
	if e != nil {
		return e
	}
	var newest PackageReview
	for _, entry := range entries {
		if entry.IsDir() || !strings.HasSuffix(entry.Name(), ".json") || strings.HasPrefix(entry.Name(), "journal-") {
			continue
		}
		p, err := readPackage(strings.TrimSuffix(entry.Name(), ".json"))
		if err != nil {
			return err
		}
		if p.Plugin.Short == short && (newest.Digest == "" || p.CreatedAt.After(newest.CreatedAt)) {
			newest = p
		}
	}
	if newest.Digest == "" {
		return errors.New("existing plugin snapshot not found")
	}
	if e = writeReceipt(filepath.Join(datadir.Resolve(DataDir), short), newest.Digest); e != nil {
		return e
	}
	st := global.stateStore().get(short)
	st.ApprovedPackageDigest = newest.Digest
	return global.stateStore().set(short, st)
}

func ListPackages() ([]PackageReview, error) {
	packageMu.Lock()
	defer packageMu.Unlock()
	for _, installed := range global.list() {
		digest := receiptDigest(installed.Short)
		if digest == "" {
			if e := snapshotInstalled(installed.Short); e != nil && !errors.Is(e, errPluginPolicy) {
				return nil, e
			}
		} else if _, e := readPackage(digest); os.IsNotExist(e) {
			if e = snapshotInstalled(installed.Short); e != nil && !errors.Is(e, errPluginPolicy) {
				return nil, e
			}
		}
	}
	entries, e := os.ReadDir(packageDir())
	if os.IsNotExist(e) {
		return []PackageReview{}, nil
	}
	if e != nil {
		return nil, e
	}
	result := []PackageReview{}
	for _, entry := range entries {
		if entry.IsDir() || !strings.HasSuffix(entry.Name(), ".json") || strings.HasPrefix(entry.Name(), "journal-") {
			continue
		}
		p, err := readPackage(strings.TrimSuffix(entry.Name(), ".json"))
		if err != nil {
			return nil, err
		}
		p.CurrentDigest = receiptDigest(p.Plugin.Short)
		p.Status = "pending"
		if p.ApprovedAt != nil {
			p.Status = "retained"
		}
		if p.Revoked {
			p.Status = "revoked"
		}
		if p.CurrentDigest == p.Digest {
			p.Status = "installed"
			if !legacyReviewRequired(p) && !executionTierApprovalRequired(p) && packageApproved(p.Plugin.Short, global.stateStore().get(p.Plugin.Short)) {
				p.Status = "approved"
			}
		}
		if p.Revoked {
			p.Status = "revoked"
		}
		p.RequiresApproval = !canReusePackageApproval(p)
		if p.RequiresApproval && canReviewLegacyData(p) {
			st := global.stateStore().get(p.Plugin.Short)
			p.Activation = &PackageActivation{DataAccess: &LegacyDataAccess{Revision: st.LegacyDataAccess.Revision}}
		}
		if (p.Status == "pending" || p.Status == "retained") && !p.RequiresApproval {
			p.Status = "ready"
		}
		result = append(result, p)
	}
	sort.Slice(result, func(i, j int) bool {
		if result[i].Plugin.Short != result[j].Plugin.Short {
			return result[i].Plugin.Short < result[j].Plugin.Short
		}
		return result[i].CreatedAt.After(result[j].CreatedAt)
	})
	return result, nil
}

// DecidePackage is the only untrusted-input admission path. The verifier is
// supplied by trusted Go transport code, not serialized in an RPC request.
func DecidePackage(short, digest, current, action, actor string, verify func(PackageReview) error) error {
	return DecidePackageWithActivation(short, digest, current, action, actor, nil, verify)
}

func DecidePackageWithActivation(short, digest, current, action, actor string, activation *PackageActivation, verify func(PackageReview) error) error {
	packageMu.Lock()
	defer packageMu.Unlock()
	return decidePackage(short, digest, current, action, actor, activation, verify)
}

func decidePackage(short, digest, current, action, actor string, activation *PackageActivation, verify func(PackageReview) error) error {
	if !validShort(short) || actor == "" || verify == nil {
		return errors.New("human package approval is required")
	}
	if action != "activate" && action != "revoke" && action != "discard" {
		return errors.New("invalid package action")
	}
	if action != "activate" && activation != nil {
		return errors.New("activation options require package activation")
	}
	p, e := readPackage(digest)
	if e != nil {
		return e
	}
	if p.Plugin.Short != short {
		return errors.New("package identity mismatch")
	}
	if action == "activate" && IsRetiredPlugin(short, p.Plugin.Short) {
		return errors.New("legacy Passkey plugin is retired; configure native Passkey instead")
	}
	if _, err := os.Stat(journalPath(short)); !os.IsNotExist(err) {
		return errors.New("plugin activation recovery is pending")
	}
	p.CurrentDigest = receiptDigest(short)
	if current != p.CurrentDigest {
		return errors.New("active package changed; review again")
	}
	var prepared string
	if action == "activate" {
		actual, err := digestFile(packagePath(digest, ".zip"))
		if err != nil {
			return err
		}
		if actual != digest {
			return errors.New("staged package content changed")
		}
		// Verify actual archive identity/permissions before granting execution.
		// Revocation must remain available even if retained bytes are damaged.
		info, dir, err := unpackPackage(packagePath(digest, ".zip"))
		if err != nil {
			return err
		}
		prepared = dir
		defer os.RemoveAll(prepared)
		p.Plugin = info
		p.PermissionsHash = packagePermissions(info.Permissions)
		if info.Short != short {
			return errors.New("archive identity mismatch")
		}
		if err := p.inspectEntry(dir); err != nil {
			return err
		}
	}
	if action == "discard" && p.CurrentDigest == digest {
		return errors.New("cannot discard an installed package")
	}
	old := global.stateStore().get(short)
	// Only granting execution can expand authority. Revoking and discarding
	// must remain available without a second factor.
	p.RequiresApproval = action == "activate" && !canReusePackageApproval(p)
	p.Activation = activation
	if activation != nil {
		if activation.ExecutionTier > ExecutionTierHostUnsandboxed {
			return errors.New("invalid plugin execution tier")
		}
		if p.Plugin.APIVersion >= 2 && activation.ExecutionTier != 0 && activation.ExecutionTier != p.RecommendedExecutionTier {
			return errors.New("v2 plugin execution tier is fixed by manifest agentTasks")
		}
		if activation.Enable && !old.Enabled {
			p.RequiresApproval = true
		}
		if activation.ExecutionTier != 0 &&
			(activation.ExecutionTier != p.RecommendedExecutionTier || activation.ExecutionTier != p.ApprovedExecutionTier) {
			p.RequiresApproval = true
		}
		if activation.ExecutionTier >= ExecutionTierSandboxNetwork {
			p.RequiresApproval = true
		}
		if activation.EnableAllReadyTargets {
			effectiveTier := activation.ExecutionTier
			if effectiveTier == 0 {
				effectiveTier = p.RecommendedExecutionTier
			}
			if effectiveTier != ExecutionTierSandboxOffline && effectiveTier != ExecutionTierSandboxNetwork {
				return errors.New("all-ready target mode requires a sandboxed execution tier")
			}
			if effectiveTier == ExecutionTierSandboxNetwork {
				p.RequiresApproval = true
			}
		}
		if access := activation.DataAccess; access != nil {
			if !canReviewLegacyData(p) ||
				access.Revision != old.LegacyDataAccess.Revision || access.Revision == ^uint64(0) {
				return ErrLegacyDataConflict
			}
			p.RequiresApproval = true
		}
	}
	if p.RecommendedExecutionTier >= ExecutionTierSandboxNetwork ||
		manifestExecutionTier(p.Plugin.AgentTasks) >= ExecutionTierSandboxNetwork {
		p.RequiresApproval = true
	}
	if e = verify(p); e != nil {
		return e
	}
	if action == "discard" {
		return discardPluginPackages([]string{digest})
	}
	now := time.Now().UTC()
	if action == "revoke" {
		if p.CurrentDigest == digest {
			st := global.stateStore().get(short)
			st.Enabled = false
			st.ApprovedPackageDigest = ""
			st.PluginJobPackageDigest = ""
			st.PluginJobTargets = nil
			st.PluginJobTargetDraft = nil
			st.LegacyDataAccess = st.LegacyDataAccess.cleared()
			if e = global.stateStore().set(short, st); e != nil {
				return e
			}
			e = global.unload(short)
			if errors.Is(e, errNotLoaded) {
				e = nil
			}
		}
		p.Revoked = true
		return errors.Join(e, savePackage(p))
	}
	if activation == nil && !p.RequiresApproval && p.CurrentDigest == digest && packageApproved(short, old) &&
		old.ApprovedPermissionsHash == approvalPermissionsHash(p.Plugin.Permissions) {
		p.ApprovedAt = &now
		p.ApprovedBy = actor
		p.Revoked = false
		if err := savePackage(p); err != nil {
			return err
		}
		if p.RequiresApproval || old.Enabled {
			return global.setEnabled(short, true, false)
		}
		return nil
	}
	if e = writeReceipt(prepared, digest); e != nil {
		return e
	}
	prev, previousErr := readPackage(old.ApprovedPackageDigest)
	reuseGrants := !p.Revoked && packageApproved(short, old) && previousErr == nil && !prev.Revoked &&
		prev.ApprovedAt != nil && !legacyReviewRequired(prev) &&
		(prev.Digest == digest || samePackageScope(prev, p))
	p.ApprovedAt = &now
	p.ApprovedBy = actor
	p.Revoked = false
	approvedTier := p.RecommendedExecutionTier
	if p.Plugin.APIVersion < 2 {
		if activation != nil && activation.ExecutionTier != 0 {
			approvedTier = activation.ExecutionTier
		} else if reuseGrants && previousErr == nil && prev.ApprovedExecutionTier != 0 && prev.ApprovedExecutionTier < ExecutionTierSandboxNetwork {
			approvedTier = prev.ApprovedExecutionTier
		}
	}
	p.ApprovedExecutionTier = approvedTier
	if e = savePackage(p); e != nil {
		return e
	}
	enabled := p.RequiresApproval || old.Enabled
	if activation != nil {
		enabled = activation.Enable
	}
	tierChanged := previousErr == nil && prev.ApprovedExecutionTier != 0 && approvedTier != prev.ApprovedExecutionTier
	reuseTargetGrants := reuseGrants && !tierChanged && approvedTier < ExecutionTierSandboxNetwork
	preserveLegacyData := reuseGrants || (previousErr == nil && prev.Digest == digest && !p.Revoked && packageApproved(short, old))
	return activatePrepared(p, prepared, old, enabled, reuseTargetGrants, preserveLegacyData)
}

type packageJournal struct {
	Short, Prepared, Backup, Digest string
	Old                             PluginState
	HadOld                          bool
}

func journalPath(short string) string { return filepath.Join(packageDir(), "journal-"+short+".json") }
func activatePrepared(review PackageReview, prepared string, old PluginState, enabled, reuseTargetGrants, preserveLegacyData bool) error {
	short, digest := review.Plugin.Short, review.Digest
	active := filepath.Join(datadir.Resolve(DataDir), short)
	backup, e := os.MkdirTemp(datadir.Resolve(DataDir), ".rollback-")
	if e != nil {
		return e
	}
	if e = os.Remove(backup); e != nil {
		return e
	}
	_, statErr := os.Stat(active)
	if statErr != nil && !os.IsNotExist(statErr) {
		return statErr
	}
	j := packageJournal{Short: short, Prepared: filepath.Base(prepared), Backup: filepath.Base(backup), Digest: digest, Old: old, HadOld: statErr == nil}
	data, _ := json.Marshal(j)
	if e = atomicPackageFile(journalPath(short), data); e != nil {
		return e
	}
	restore := func(cause error) error {
		_ = global.unload(short)
		if err := restorePackageJournal(j); err != nil {
			return errors.Join(cause, err)
		}
		if old.Enabled {
			if err := global.restartPlugin(short); err != nil {
				return errors.Join(cause, err)
			}
		}
		return cause
	}
	if e = global.unload(short); e != nil && !errors.Is(e, errNotLoaded) {
		_ = os.Remove(journalPath(short))
		if old.Enabled {
			_ = global.restartPlugin(short)
		}
		return e
	}
	if j.HadOld {
		if e = os.Rename(active, backup); e != nil {
			_ = os.Remove(journalPath(short))
			if old.Enabled {
				_ = global.restartPlugin(short)
			}
			return e
		}
	}
	if e = os.Rename(prepared, active); e != nil {
		return restore(e)
	}
	if e = syncPackageDirectory(datadir.Resolve(DataDir)); e != nil {
		return restore(e)
	}
	st := old
	st.Enabled = false
	st.LastError = ""
	st.ApprovedPackageDigest = digest
	if old.PluginJobPackageDigest == old.ApprovedPackageDigest && len(old.PluginJobTargets) != 0 {
		st.PluginJobTargetDraft = old.PluginJobTargets
	}
	st.PluginJobPackageDigest = ""
	st.PluginJobTargetMode = ""
	st.PluginJobTargets = nil
	if old.ApprovedPackageDigest != "" {
		st.LegacyDataAccess = st.LegacyDataAccess.cleared()
	}
	if preserveLegacyData {
		st.LegacyDataAccess = old.LegacyDataAccess
	}
	if reuseTargetGrants {
		if old.PluginJobPackageDigest == old.ApprovedPackageDigest && supportsPluginJobs(short, digest) {
			// Retain the panel's selection. Lease dispatch still checks the
			// new package against the live Agent capabilities and local grants.
			st.PluginJobPackageDigest = digest
			st.PluginJobTargetMode = old.PluginJobTargetMode
			st.PluginJobTargets = old.PluginJobTargets
			st.PluginJobTargetDraft = old.PluginJobTargetDraft
		}
	}
	if review.Activation != nil && review.Activation.EnableAllReadyTargets &&
		(review.ApprovedExecutionTier == ExecutionTierSandboxOffline || review.ApprovedExecutionTier == ExecutionTierSandboxNetwork) &&
		supportsPluginJobs(short, digest) {
		st.PluginJobPackageDigest = digest
		st.PluginJobTargetMode = TargetModeAllReady
		st.PluginJobTargets = nil
		st.PluginJobTargetDraft = nil
	}
	if review.Activation != nil && review.Activation.DataAccess != nil {
		st.LegacyDataAccess = *review.Activation.DataAccess
		st.LegacyDataAccess.Revision++
	}
	info, e := readManifest(short)
	if e != nil {
		return restore(e)
	}
	st.ApprovedPermissionsHash = approvalPermissionsHash(info.Permissions)
	if e = global.stateStore().set(short, st); e != nil {
		return restore(e)
	}
	if enabled {
		if e = global.setEnabled(short, true, false); e != nil {
			return restore(e)
		}
	}
	if e = os.Remove(journalPath(short)); e != nil {
		return restore(e)
	}
	if e = syncPackageDirectory(packageDir()); e != nil {
		return e
	}
	_ = os.RemoveAll(backup)
	return nil
}
func restorePackageJournal(j packageJournal) error {
	if !validShort(j.Short) || !validDigest(j.Digest) || !strings.HasPrefix(j.Backup, ".rollback-") || filepath.Base(j.Backup) != j.Backup || !strings.HasPrefix(j.Prepared, ".activate-") || filepath.Base(j.Prepared) != j.Prepared {
		return errors.New("invalid plugin recovery journal")
	}
	active := filepath.Join(datadir.Resolve(DataDir), j.Short)
	backup := filepath.Join(datadir.Resolve(DataDir), j.Backup)
	if _, e := os.Stat(backup); e == nil {
		if e = os.RemoveAll(active); e != nil {
			return e
		}
		if e = os.Rename(backup, active); e != nil {
			return e
		}
	} else if !os.IsNotExist(e) {
		return e
	} else if !j.HadOld && receiptDigest(j.Short) == j.Digest {
		if e = os.RemoveAll(active); e != nil {
			return e
		}
	}
	if e := global.stateStore().set(j.Short, j.Old); e != nil {
		return e
	}
	_ = os.RemoveAll(filepath.Join(datadir.Resolve(DataDir), j.Prepared))
	return os.Remove(journalPath(j.Short))
}
func recoverPackageTransactions() error {
	entries, e := os.ReadDir(packageDir())
	if os.IsNotExist(e) {
		return nil
	}
	if e != nil {
		return e
	}
	for _, entry := range entries {
		if !strings.HasPrefix(entry.Name(), "journal-") || !strings.HasSuffix(entry.Name(), ".json") {
			continue
		}
		b, err := os.ReadFile(filepath.Join(packageDir(), entry.Name()))
		if err != nil {
			return err
		}
		var j packageJournal
		if json.Unmarshal(b, &j) != nil {
			return errors.New("invalid plugin recovery journal")
		}
		if entry.Name() != "journal-"+j.Short+".json" {
			return errors.New("plugin journal name mismatch")
		}
		if err = restorePackageJournal(j); err != nil {
			return fmt.Errorf("recover plugin package: %w", err)
		}
	}
	return nil
}
