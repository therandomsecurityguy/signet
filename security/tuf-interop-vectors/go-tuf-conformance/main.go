// Verify the checked-in external-updater fixture with the real go-tuf client.
//
// This exercises the standard TUF 1.0 updater request flow from
// github.com/theupdateframework/go-tuf/v2 against the Signet profile fixture:
// v1 refresh/downloads, v1-root-pinned root rotation to v2, consistent
// snapshot metadata, top-level/delegated targets, nested target paths, and
// literal multi-segment repository target URLs.
package main

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"runtime/debug"
	"strconv"
	"strings"
	"sync"

	"github.com/theupdateframework/go-tuf/v2/metadata"
	"github.com/theupdateframework/go-tuf/v2/metadata/config"
	"github.com/theupdateframework/go-tuf/v2/metadata/updater"
)

const repositoryID = "signet-external-updater-fixture"

var (
	targetPaths = []string{
		"plain/top.json",
		"nested/dir/skill-publication.json",
		"delegated/file.json",
	}
	versionedMetadata = regexp.MustCompile(`^(\d+)\.([a-z0-9_-]+)\.json$`)
)

type document struct {
	Text string `json:"text"`
}

type targetFileEntry struct {
	Content    string `json:"content"`
	LayoutPath string `json:"layout_path"`
}

type release struct {
	Root         document                   `json:"root"`
	Targets      document                   `json:"targets"`
	Snapshot     document                   `json:"snapshot"`
	Timestamp    document                   `json:"timestamp"`
	Delegated    map[string]document        `json:"delegated"`
	TargetsFiles map[string]targetFileEntry `json:"targets_files"`
}

type fixture struct {
	RepositoryID string             `json:"repository_id"`
	Releases     map[string]release `json:"releases"`
}

type requestRecord struct {
	Path        string
	EscapedPath string
	Status      int
}

type repositoryServer struct {
	fixture       fixture
	metadata      map[string][]byte
	targets       map[string][]byte
	mu            sync.Mutex
	activeRelease int
	requests      []requestRecord
	server        *httptest.Server
}

func newRepositoryServer(fx fixture) *repositoryServer {
	s := &repositoryServer{
		fixture:       fx,
		metadata:      map[string][]byte{},
		targets:       map[string][]byte{},
		activeRelease: 1,
	}
	for versionKey, rel := range fx.Releases {
		s.metadata[versionKey+".root.json"] = []byte(rel.Root.Text)
		s.metadata[versionKey+".targets.json"] = []byte(rel.Targets.Text)
		s.metadata[versionKey+".snapshot.json"] = []byte(rel.Snapshot.Text)
		s.metadata[versionKey+".timestamp.json"] = []byte(rel.Timestamp.Text)
		for roleName, doc := range rel.Delegated {
			s.metadata[versionKey+"."+roleName+".json"] = []byte(doc.Text)
		}
		for _, entry := range rel.TargetsFiles {
			s.targets[entry.LayoutPath] = []byte(entry.Content)
		}
	}
	s.server = httptest.NewServer(http.HandlerFunc(s.handle))
	return s
}

func (s *repositoryServer) close() {
	s.server.Close()
}

func (s *repositoryServer) baseURL() string {
	return s.server.URL
}

func (s *repositoryServer) metadataURL() string {
	return s.server.URL + "/repository/metadata/"
}

func (s *repositoryServer) targetsURL() string {
	return s.server.URL + "/repository/targets/"
}

func (s *repositoryServer) setActiveRelease(version int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.activeRelease = version
}

func (s *repositoryServer) requestCount() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.requests)
}

func (s *repositoryServer) requestsSince(start int) []requestRecord {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]requestRecord(nil), s.requests[start:]...)
}

func (s *repositoryServer) resolve(path string) ([]byte, bool) {
	s.mu.Lock()
	active := s.activeRelease
	s.mu.Unlock()
	const metadataPrefix = "/repository/metadata/"
	const targetsPrefix = "/repository/targets/"
	switch {
	case strings.HasPrefix(path, metadataPrefix):
		relative := strings.TrimPrefix(path, metadataPrefix)
		if relative == "timestamp.json" {
			return []byte(s.fixture.Releases[strconv.Itoa(active)].Timestamp.Text), true
		}
		match := versionedMetadata.FindStringSubmatch(relative)
		if match == nil {
			return nil, false
		}
		version, err := strconv.Atoi(match[1])
		if err != nil || version > active {
			return nil, false
		}
		body, ok := s.metadata[relative]
		return body, ok
	case strings.HasPrefix(path, targetsPrefix):
		body, ok := s.targets[strings.TrimPrefix(path, targetsPrefix)]
		return body, ok
	default:
		return nil, false
	}
}

func (s *repositoryServer) handle(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	body, ok := s.resolve(r.URL.Path)
	status := http.StatusOK
	if !ok {
		status = http.StatusNotFound
		body = nil
	}
	s.mu.Lock()
	s.requests = append(s.requests, requestRecord{
		Path:        r.URL.Path,
		EscapedPath: r.URL.EscapedPath(),
		Status:      status,
	})
	s.mu.Unlock()
	w.Header().Set("Content-Type", "application/json")
	if !ok {
		w.WriteHeader(status)
		return
	}
	_, _ = w.Write(body)
}

func requiref(condition bool, format string, args ...any) error {
	if condition {
		return nil
	}
	return fmt.Errorf(format, args...)
}

func assertRequestedLayouts(requests []requestRecord, rel release) error {
	successful := map[string]bool{}
	for _, record := range requests {
		if strings.Contains(record.EscapedPath, "%2F") || strings.Contains(record.EscapedPath, "%2f") {
			return fmt.Errorf("go-tuf requested a percent-encoded slash path: %q", record.EscapedPath)
		}
		if record.Status == http.StatusOK {
			successful[record.Path] = true
		}
	}
	for _, entry := range rel.TargetsFiles {
		expected := "/repository/targets/" + entry.LayoutPath
		if err := requiref(successful[expected], "go-tuf did not request %q", expected); err != nil {
			return err
		}
	}
	return nil
}

func hasRequest(requests []requestRecord, path string, status int) bool {
	for _, record := range requests {
		if record.Path == path && record.Status == status {
			return true
		}
	}
	return false
}

func assertTargets(up *updater.Updater, rel release, targetDir, targetsURL string) error {
	for _, targetPath := range targetPaths {
		info, err := up.GetTargetInfo(targetPath)
		if err != nil {
			return fmt.Errorf("get target info %q: %w", targetPath, err)
		}
		if info == nil {
			return fmt.Errorf("go-tuf did not resolve target %q", targetPath)
		}
		outPath := filepath.Join(targetDir, targetPath)
		if err := os.MkdirAll(filepath.Dir(outPath), 0o755); err != nil {
			return fmt.Errorf("create target parent for %q: %w", targetPath, err)
		}
		written, data, err := up.DownloadTarget(info, outPath, targetsURL)
		if err != nil {
			return fmt.Errorf("download target %q: %w", targetPath, err)
		}
		expected := []byte(rel.TargetsFiles[targetPath].Content)
		if string(data) != string(expected) {
			return fmt.Errorf("downloaded content mismatch for %q", targetPath)
		}
		onDisk, err := os.ReadFile(outPath)
		if err != nil {
			return fmt.Errorf("read logical target file %q: %w", targetPath, err)
		}
		if string(onDisk) != string(expected) {
			return fmt.Errorf("logical target file mismatch for %q", targetPath)
		}
		if written != outPath {
			return fmt.Errorf("unexpected download path %q for %q (want %q)", written, targetPath, outPath)
		}
	}
	return nil
}

func newUpdater(server *repositoryServer, root1Text, metadataDir, targetsDir string) (*updater.Updater, error) {
	cfg, err := config.New(server.metadataURL(), []byte(root1Text))
	if err != nil {
		return nil, fmt.Errorf("build updater config: %w", err)
	}
	cfg.LocalMetadataDir = metadataDir
	cfg.LocalTargetsDir = targetsDir
	cfg.RemoteTargetsURL = server.targetsURL()
	if err := cfg.EnsurePathsExist(); err != nil {
		return nil, fmt.Errorf("prepare updater directories: %w", err)
	}
	up, err := updater.New(cfg)
	if err != nil {
		return nil, fmt.Errorf("create go-tuf updater: %w", err)
	}
	return up, nil
}

func run() error {
	_, sourceFile, _, ok := runtime.Caller(0)
	if !ok {
		return fmt.Errorf("cannot resolve conformance source path")
	}
	fixturePath := filepath.Join(filepath.Dir(sourceFile), "..", "external-updater-fixtures.json")
	raw, err := os.ReadFile(fixturePath)
	if err != nil {
		return fmt.Errorf("read fixture %s: %w", fixturePath, err)
	}
	var fx fixture
	if err := json.Unmarshal(raw, &fx); err != nil {
		return fmt.Errorf("decode fixture: %w", err)
	}
	if fx.RepositoryID != repositoryID {
		return fmt.Errorf("unexpected repository_id %q", fx.RepositoryID)
	}
	release1, ok := fx.Releases["1"]
	if !ok {
		return fmt.Errorf("fixture is missing release 1")
	}
	release2, ok := fx.Releases["2"]
	if !ok {
		return fmt.Errorf("fixture is missing release 2")
	}
	var root1Envelope struct {
		Signed struct {
			Roles  map[string]any `json:"roles"`
			Keys   map[string]any `json:"keys"`
			Signet struct {
				MirrorsRole struct {
					Keyids []string `json:"keyids"`
				} `json:"mirrors_role"`
			} `json:"signet"`
		} `json:"signed"`
	}
	if err := json.Unmarshal([]byte(release1.Root.Text), &root1Envelope); err != nil {
		return fmt.Errorf("decode release 1 root: %w", err)
	}
	root1Signed := root1Envelope.Signed
	if len(root1Signed.Roles) != 4 {
		return fmt.Errorf("release 1 root must have exactly four top-level roles, got %d", len(root1Signed.Roles))
	}
	for _, role := range []string{"root", "targets", "snapshot", "timestamp"} {
		if _, ok := root1Signed.Roles[role]; !ok {
			return fmt.Errorf("release 1 root is missing role %q", role)
		}
	}
	if len(root1Signed.Signet.MirrorsRole.Keyids) != 1 {
		return fmt.Errorf("release 1 root signet.mirrors_role must name exactly one keyid")
	}
	if _, ok := root1Signed.Keys[root1Signed.Signet.MirrorsRole.Keyids[0]]; !ok {
		return fmt.Errorf("release 1 root mirrors role keyid is missing from keys")
	}

	server := newRepositoryServer(fx)
	defer server.close()
	tmpDir, err := os.MkdirTemp("", "signet-go-tuf-")
	if err != nil {
		return fmt.Errorf("create temp dir: %w", err)
	}
	defer os.RemoveAll(tmpDir)

	// Phase 1: an up-to-date v1 client (2.root.json is not yet served).
	phase1Dir := filepath.Join(tmpDir, "v1")
	phase1MetadataDir := filepath.Join(phase1Dir, "metadata")
	phase1TargetDir := filepath.Join(phase1Dir, "targets")
	phase1Start := server.requestCount()
	updaterV1, err := newUpdater(server, release1.Root.Text, phase1MetadataDir, phase1TargetDir)
	if err != nil {
		return err
	}
	if err := updaterV1.Refresh(); err != nil {
		return fmt.Errorf("phase 1 refresh: %w", err)
	}
	if err := assertTargets(updaterV1, release1, phase1TargetDir, server.targetsURL()); err != nil {
		return fmt.Errorf("phase 1: %w", err)
	}
	phase1Requests := server.requestsSince(phase1Start)
	if !hasRequest(phase1Requests, "/repository/metadata/2.root.json", http.StatusNotFound) {
		return fmt.Errorf("phase 1 did not observe 404 for 2.root.json")
	}
	if !hasRequest(phase1Requests, "/repository/metadata/1.skill-targets.json", http.StatusOK) {
		return fmt.Errorf("phase 1 did not fetch 1.skill-targets.json")
	}
	if err := assertRequestedLayouts(phase1Requests, release1); err != nil {
		return fmt.Errorf("phase 1: %w", err)
	}

	// Phase 2: a fresh v1-root-pinned client rotates to root v2 and downloads
	// release 2 targets through the same Signet-profile repository.
	server.setActiveRelease(2)
	phase2Dir := filepath.Join(tmpDir, "v2")
	phase2MetadataDir := filepath.Join(phase2Dir, "metadata")
	phase2TargetDir := filepath.Join(phase2Dir, "targets")
	phase2Start := server.requestCount()
	updaterV2, err := newUpdater(server, release1.Root.Text, phase2MetadataDir, phase2TargetDir)
	if err != nil {
		return err
	}
	if err := updaterV2.Refresh(); err != nil {
		return fmt.Errorf("phase 2 refresh: %w", err)
	}
	if err := assertTargets(updaterV2, release2, phase2TargetDir, server.targetsURL()); err != nil {
		return fmt.Errorf("phase 2: %w", err)
	}
	phase2Requests := server.requestsSince(phase2Start)
	if !hasRequest(phase2Requests, "/repository/metadata/2.root.json", http.StatusOK) {
		return fmt.Errorf("phase 2 did not fetch 2.root.json")
	}
	if !hasRequest(phase2Requests, "/repository/metadata/2.skill-targets.json", http.StatusOK) {
		return fmt.Errorf("phase 2 did not fetch 2.skill-targets.json")
	}
	if err := assertRequestedLayouts(phase2Requests, release2); err != nil {
		return fmt.Errorf("phase 2: %w", err)
	}
	rootMetadata := &metadata.Metadata[metadata.RootType]{}
	if _, err := rootMetadata.FromFile(filepath.Join(phase2MetadataDir, "root.json")); err != nil {
		return fmt.Errorf("read rotated root.json: %w", err)
	}
	if rootMetadata.Signed.Version != 2 {
		return fmt.Errorf("rotated local root version is %d, want 2", rootMetadata.Signed.Version)
	}

	fmt.Printf(
		"go-tuf %s external updater conformance OK: %d HTTP requests across v1 and v2 root rotation, %d targets incl. literal nested/delegated paths\n",
		goTufVersion(),
		server.requestCount(),
		len(targetPaths),
	)
	return nil
}

func goTufVersion() string {
	info, ok := debug.ReadBuildInfo()
	if ok {
		for _, dependency := range info.Deps {
			if dependency.Path == "github.com/theupdateframework/go-tuf/v2" {
				return dependency.Version
			}
		}
	}
	return "unknown"
}

func main() {
	if err := run(); err != nil {
		fmt.Fprintf(os.Stderr, "go-tuf external updater conformance FAILED: %v\n", err)
		os.Exit(1)
	}
}
