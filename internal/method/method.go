// Package method implements the apt acquire-method main loop: handshake,
// configuration ingestion, and the fetch+verify loop for 600 URI Acquire
// requests.
//
// Status codes below match APT's actual method IPC protocol as implemented
// by apt-pkg/acquire-method.cc (Configuration is sent by apt as "601
// Configuration"; "101 Log" is a method->apt informational message, not
// configuration -- some early drafts of this project's spec had those
// swapped).
package method

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"

	"apt-cosign/internal/aptmsg"
	"apt-cosign/internal/config"
	"apt-cosign/internal/fetch"
	"apt-cosign/internal/verify"

	"github.com/sigstore/sigstore-go/pkg/root"
)

const (
	codeCapabilities   = 100
	codeLog            = 101
	codeURIStart       = 200
	codeURIDone        = 201
	codeURIFailure     = 400
	codeGeneralFailure = 401
	codeURIAcquire     = 600
	codeConfiguration  = 601
)

// maxBundleBytes bounds how large a single Sigstore bundle (sidecar file or
// GitHub attestation) we'll read into memory; real bundles are a few KB to
// a few hundred KB even with a full cert chain and inclusion proof.
const maxBundleBytes = 1 << 20

func openSafeLogFile(path string) (*os.File, error) {
	if !filepath.IsAbs(path) {
		return nil, fmt.Errorf("debug log path must be absolute: %q", path)
	}

	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, fmt.Errorf("creating debug log directory: %w", err)
	}

	f, err := os.OpenFile(path, os.O_CREATE|os.O_APPEND|os.O_WRONLY|syscall.O_NOFOLLOW, 0o600)
	if err != nil {
		return nil, fmt.Errorf("opening debug log %q: %w", path, err)
	}

	fi, err := f.Stat()
	if err != nil {
		_ = f.Close()
		return nil, fmt.Errorf("stating debug log: %w", err)
	}
	if stat, ok := fi.Sys().(*syscall.Stat_t); ok {
		uid := uint32(os.Getuid())
		if stat.Uid != 0 && stat.Uid != uid {
			_ = f.Close()
			return nil, fmt.Errorf("debug log %q owned by unexpected uid %d (current uid %d)", path, stat.Uid, uid)
		}
	}

	return f, nil
}

func stderrLogger() *log.Logger {
	return log.New(os.Stderr, "apt-cosign: ", log.LstdFlags|log.Lmicroseconds)
}

func isStderrDest(dest string) bool {
	return dest == "stderr" || dest == "-"
}

func debugLogPath(dest, defaultPath string) string {
	if !config.IsTrue(dest) {
		return dest
	}
	if defaultPath != "" {
		return defaultPath
	}
	return filepath.Join(config.DefaultCacheDir, "debug.log")
}

// createLogger opens the logger for dest. The returned closer is nil unless
// the logger owns a file.
func createLogger(dest, defaultPath string) (*log.Logger, io.Closer) {
	dest = strings.TrimSpace(dest)
	if isStderrDest(dest) {
		return stderrLogger(), nil
	}
	path := debugLogPath(dest, defaultPath)
	f, err := openSafeLogFile(path)
	if err != nil {
		fmt.Fprintf(os.Stderr, "apt-cosign: failed to open debug log %q (%v); falling back to stderr\n", path, err)
		return stderrLogger(), nil
	}
	return log.New(f, "", log.LstdFlags|log.Lmicroseconds), f
}

const maxDeferredLogBytes = 64 << 10

// deferredLog buffers log lines in memory until open is called, so a
// file-backed debug log is created by the sandbox user and not by root.
type deferredLog struct {
	mu   sync.Mutex
	path string
	buf  bytes.Buffer
	f    *os.File
}

func (d *deferredLog) Write(p []byte) (int, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.f != nil {
		return d.f.Write(p)
	}
	if d.buf.Len()+len(p) <= maxDeferredLogBytes {
		d.buf.Write(p)
	}
	return len(p), nil
}

func (d *deferredLog) open() error {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.f != nil {
		return nil
	}
	f, err := openSafeLogFile(d.path)
	if err != nil {
		return err
	}
	if _, err := f.Write(d.buf.Bytes()); err != nil {
		_ = f.Close()
		return fmt.Errorf("writing buffered debug log lines: %w", err)
	}
	d.buf.Reset()
	d.f = f
	return nil
}

func (d *deferredLog) Close() error {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.f == nil {
		return nil
	}
	err := d.f.Close()
	d.f = nil
	return err
}

// OpenDebugLog returns the debug logger. Logging is disabled by default to
// avoid unconditional writes to world-visible directories; it can be enabled
// via the APT_SIGSTORE_DEBUG environment variable (set to "1", "true",
// "stderr", or a file path) or via Acquire::sigstore::Debug in apt config.
// A file destination is not created until the Method has dropped privileges.
func OpenDebugLog() *log.Logger {
	env := strings.TrimSpace(os.Getenv("APT_SIGSTORE_DEBUG"))
	if env == "" {
		return log.New(io.Discard, "", 0)
	}
	if isStderrDest(env) {
		return stderrLogger()
	}
	d := &deferredLog{path: debugLogPath(env, filepath.Join(config.DefaultCacheDir, "debug.log"))}
	return log.New(d, "", log.LstdFlags|log.Lmicroseconds)
}

// Method runs the apt acquire-method protocol loop over the given streams.
type Method struct {
	in     *aptmsg.Reader
	out    *aptmsg.Writer
	dl     *fetch.Downloader
	logger *log.Logger
	// logCloser is the file behind logger, if any; closed when logger is replaced.
	logCloser io.Closer

	configItems map[string]string
	policy      *config.Policy
	policyErr   error

	trustedMaterial root.TrustedMaterial

	// loadTrustedRoot, verifyBundle, and dropPrivs are swappable seams for
	// testing the protocol/orchestration logic without live network access,
	// real Fulcio-issued certificates, or root capabilities.
	loadTrustedRoot func(ctx context.Context, cacheDir string, logger *log.Logger) (root.TrustedMaterial, error)
	verifyBundle    func(tm root.TrustedMaterial, bundleJSON []byte, artifact io.Reader, pol verify.IdentityPolicy) (*verify.Result, error)
	dropPrivs       func(username, cacheDir string) error
	die             func(code int)
	privsDropped    bool
}

// ErrDropPrivileges indicates that dropping root privileges to the sandbox user failed.
var ErrDropPrivileges = errors.New("drop privileges failed")

// SetDie sets the termination callback invoked on fatal errors like DropPrivsOrDie failure.
func (m *Method) SetDie(die func(code int)) {
	m.die = die
}

func New(r io.Reader, w io.Writer, logger *log.Logger) *Method {
	if logger == nil {
		logger = log.New(io.Discard, "", 0)
	}
	return &Method{
		in:              aptmsg.NewReader(r),
		out:             aptmsg.NewWriter(w),
		dl:              fetch.NewDownloader(),
		logger:          logger,
		configItems:     map[string]string{},
		policyErr:       errors.New("no 601 Configuration message received yet"),
		loadTrustedRoot: verify.LoadTrustedRoot,
		verifyBundle:    verify.Bundle,
		dropPrivs:       dropPrivileges,
	}
}

// Run reads messages until EOF, handling 601 Configuration and 600 URI
// Acquire; it returns nil on a clean EOF.
func (m *Method) Run(ctx context.Context) error {
	if err := m.sendCapabilities(); err != nil {
		return fmt.Errorf("method: sending capabilities: %w", err)
	}

	for {
		msg, err := m.in.ReadMessage()
		if err != nil {
			if err == io.EOF {
				return nil
			}
			return fmt.Errorf("method: reading message: %w", err)
		}
		m.logger.Printf("recv %d %s", msg.Code, msg.Description)

		switch msg.Code {
		case codeConfiguration:
			if err := m.handleConfiguration(msg); err != nil {
				m.logger.Printf("configuration error: %v", err)
				return fmt.Errorf("method: handling configuration: %w", err)
			}
		case codeURIAcquire:
			m.handleAcquire(ctx, msg)
		default:
			m.logger.Printf("ignoring unhandled message code %d %s", msg.Code, msg.Description)
		}
	}
}

func (m *Method) sendCapabilities() error {
	return m.out.WriteMessage(codeCapabilities, "Capabilities",
		aptmsg.H("Version", "1.2"),
		aptmsg.H("Single-Instance", "true"),
		aptmsg.H("Pipeline", "true"),
		aptmsg.H("Send-Config", "true"),
	)
}

func (m *Method) logMessage(uri, text string) {
	m.logger.Printf("%s", text)
	_ = m.out.WriteMessage(codeLog, "Log", aptmsg.H("URI", uri), aptmsg.H("Message", text))
}

// DropPrivsOrDie drops root privileges to the sandbox user or dies with exit code 112,
// mimicking apt's pkgAcqMethod::DropPrivsOrDie().
func (m *Method) DropPrivsOrDie() error {
	if m.privsDropped {
		return nil
	}
	m.privsDropped = true

	if config.IsTrue(m.configItems["Debug::NoDropPrivs"]) {
		m.logger.Printf("Debug::NoDropPrivs is set, skipping privilege drop")
		return nil
	}

	sandboxUser, ok := m.configItems["APT::Sandbox::User"]
	if !ok {
		sandboxUser = "_apt"
	}
	if sandboxUser == "" || sandboxUser == "root" {
		return nil
	}

	cacheDir := m.configItems["Acquire::sigstore::CacheDir"]
	if cacheDir == "" {
		cacheDir = config.DefaultCacheDir
	}

	if err := m.dropPrivs(sandboxUser, cacheDir); err != nil {
		m.logger.Printf("DropPrivsOrDie failed: %v", err)
		_ = m.out.WriteMessage(codeGeneralFailure, "General Failure", aptmsg.H("Message", err.Error()))
		if m.die != nil {
			m.die(112)
		}
		return fmt.Errorf("%w: %v", ErrDropPrivileges, err)
	}
	return nil
}

func (m *Method) handleConfiguration(msg *aptmsg.Message) error {
	for _, item := range msg.All("Config-Item") {
		key, value, ok := config.ParseConfigItem(item)
		if !ok {
			continue
		}
		m.configItems[key] = value
	}

	if err := m.DropPrivsOrDie(); err != nil {
		return err
	}
	m.openDeferredLog()

	policy, err := config.FromItems(m.configItems)
	if err != nil {
		m.policy, m.policyErr = nil, err
		m.logger.Printf("sigstore policy configuration error: %v", err)
		return nil
	}
	m.policy, m.policyErr = policy, nil

	if policy.Debug {
		dest := policy.DebugLog
		defaultPath := filepath.Join(policy.CacheDir, "debug.log")
		if dest == "" {
			dest = defaultPath
		}
		m.closeLogger()
		m.logger, m.logCloser = createLogger(dest, defaultPath)
		m.logger.Printf("debug logging enabled (dest: %s)", dest)
	}
	return nil
}

func (m *Method) closeLogger() {
	if m.logCloser != nil {
		_ = m.logCloser.Close()
		m.logCloser = nil
	}
}

// openDeferredLog creates the file behind a logger from OpenDebugLog; it
// must run after privileges are dropped.
func (m *Method) openDeferredLog() {
	d, ok := m.logger.Writer().(*deferredLog)
	if !ok {
		return
	}
	if err := d.open(); err != nil {
		fmt.Fprintf(os.Stderr, "apt-cosign: failed to open debug log %q (%v); falling back to stderr\n", d.path, err)
		m.logger = stderrLogger()
		return
	}
	m.logCloser = d
}

func (m *Method) handleAcquire(ctx context.Context, msg *aptmsg.Message) {
	uri, _ := msg.Get("URI")
	filename, _ := msg.Get("Filename")

	if err := m.acquire(ctx, uri, filename); err != nil {
		m.logger.Printf("acquire %s failed: %v", uri, err)
		headers := []aptmsg.Header{
			aptmsg.H("URI", uri),
			aptmsg.H("Message", err.Error()),
		}
		if fetch.IsTransient(err) {
			headers = append(headers, aptmsg.H("Transient-Failure", "true"))
			if reason := fetch.FailReason(err); reason != "" {
				headers = append(headers, aptmsg.H("FailReason", reason))
			}
		}
		_ = m.out.WriteMessage(codeURIFailure, "URI Failure", headers...)
	}
}

func (m *Method) acquire(ctx context.Context, uri, filename string) error {
	if m.policyErr != nil {
		return fmt.Errorf("sigstore policy not configured: %w", m.policyErr)
	}
	if uri == "" || filename == "" {
		return fmt.Errorf("acquire request missing URI or Filename")
	}

	targetURL, err := fetch.MapURI(uri)
	if err != nil {
		return err
	}
	parsedTarget, err := url.Parse(targetURL)
	if err != nil {
		return fmt.Errorf("parsing target URL %q: %w", targetURL, err)
	}

	enforce, policySource, err := m.policy.PolicyFor(targetURL)
	if err != nil {
		return err
	}

	if m.trustedMaterial == nil {
		m.logMessage(uri, "loading sigstore trusted root")
		var tufLog bytes.Buffer
		tm, err := m.loadTrustedRoot(ctx, m.policy.CacheDir, log.New(&tufLog, "", 0))
		for _, line := range strings.Split(tufLog.String(), "\n") {
			if line = strings.TrimSpace(line); line != "" {
				m.logMessage(uri, line)
			}
		}
		if err != nil {
			return fmt.Errorf("loading sigstore trusted root: %w", err)
		}
		m.trustedMaterial = tm
	}

	// apt only prints its human-readable "Get:N ..." line for a URI in
	// response to a "200 URI Start" message (apt-pkg/acquire-worker.cc's
	// URI_START handler is what calls pkgAcquireStatus::Fetch()) -- jumping
	// straight to 201 URI Done, as this method used to, left every fetch
	// invisible in that output even though it succeeded: no Get:/Ign: line,
	// and its size left out of apt's own "Fetched X" total. Confirmed by
	// reading apt's real source, not just inferred from the symptom.
	if err := m.out.WriteMessage(codeURIStart, "URI Start", aptmsg.H("URI", uri)); err != nil {
		return err
	}

	m.logMessage(uri, "downloading "+targetURL)
	size, sha256Hex, finalURL, err := m.dl.FetchToFile(ctx, targetURL, filename)
	if err != nil {
		return fmt.Errorf("downloading target: %w", err)
	}

	bundles, source, err := m.candidateBundles(ctx, parsedTarget, targetURL, finalURL, sha256Hex, enforce)
	if err != nil {
		_ = os.Remove(filename)
		return fmt.Errorf("fetching signature bundle: %w", err)
	}

	m.logMessage(uri, fmt.Sprintf("verifying sigstore bundle from %s (policy: %s)", source, policySource))
	artifactFile, err := os.Open(filename)
	if err != nil {
		return fmt.Errorf("reopening downloaded file for verification: %w", err)
	}
	defer artifactFile.Close()

	identityPolicy, err := identityPolicyFor(enforce, parsedTarget)
	if err != nil {
		_ = artifactFile.Close()
		_ = os.Remove(filename)
		return fmt.Errorf("building identity policy: %w", err)
	}

	var result *verify.Result
	var verr error
	for i, b := range bundles {
		if i > 0 {
			if _, err := artifactFile.Seek(0, io.SeekStart); err != nil {
				_ = artifactFile.Close()
				_ = os.Remove(filename)
				return fmt.Errorf("rewinding downloaded file for verification: %w", err)
			}
		}
		result, verr = m.verifyBundle(m.trustedMaterial, b, artifactFile, identityPolicy)
		if verr == nil {
			break
		}
	}
	if verr != nil {
		_ = artifactFile.Close()
		_ = os.Remove(filename)
		return fmt.Errorf("sigstore verification failed (bundle source: %s): %w", source, verr)
	}
	_ = artifactFile.Close()
	m.logMessage(uri, fmt.Sprintf("verified (rekor log index %d)", result.LogIndex))

	return m.out.WriteMessage(codeURIDone, "URI Done",
		aptmsg.H("URI", uri),
		aptmsg.H("Filename", filename),
		aptmsg.H("Size", strconv.FormatInt(size, 10)),
		aptmsg.H("SHA256-Hash", sha256Hex),
	)
}

// candidateBundles returns the Sigstore bundle(s) to try verifying the
// target against: the sidecar bundle file next to the target (the classic
// Debian detached-signature convention, e.g. Release/Release.gpg, just with
// a Sigstore bundle instead), or -- if that's missing and the target is
// GitHub-hosted -- bundles from GitHub's native Artifact Attestations API.
// When finalURL differs from targetURL (e.g. redirect to a mirror), candidateBundles
// checks finalURL's sidecar first to prevent mirror desynchronization.
func (m *Method) candidateBundles(ctx context.Context, target *url.URL, targetURL, finalURL, sha256Hex string, enforce *config.Enforce) (bundles [][]byte, source string, err error) {
	targetSidecarURL, err := fetch.BundleURL(targetURL, m.policy.BundleExtension)
	if err != nil {
		return nil, "", err
	}

	var sidecarURLs []string
	if finalURL != "" && finalURL != targetURL {
		finalParsed, perr := url.Parse(finalURL)
		if perr == nil && finalParsed.RawQuery == "" {
			if finalSidecarURL, berr := fetch.BundleURL(finalURL, m.policy.BundleExtension); berr == nil {
				sidecarURLs = append(sidecarURLs, finalSidecarURL)
			}
		}
	}
	sidecarURLs = append(sidecarURLs, targetSidecarURL)

	var lastErr error
	for _, sidecarURL := range sidecarURLs {
		data, err := m.dl.FetchBytes(ctx, sidecarURL, maxBundleBytes)
		if err == nil {
			return [][]byte{data}, sidecarURL, nil
		}

		var statusErr *fetch.HTTPStatusError
		if errors.As(err, &statusErr) && statusErr.StatusCode == http.StatusNotFound {
			lastErr = err
			continue
		}
		return nil, "", err
	}

	if !fetch.IsGitHubHost(target) {
		return nil, "", fmt.Errorf("no sidecar bundle at %s: %w", targetSidecarURL, lastErr)
	}

	owner, repo, ok := ownerRepoForAttestations(enforce, target)
	if !ok {
		return nil, "", fmt.Errorf("no sidecar bundle at %s (%v), and could not determine a GitHub owner/repo for the attestations API fallback", targetSidecarURL, lastErr)
	}

	bundles, aerr := m.dl.GitHubAttestations(ctx, owner, repo, sha256Hex, m.policy.GitHubToken)
	if aerr != nil {
		return nil, "", fmt.Errorf("no sidecar bundle at %s (%v); GitHub attestations fallback also failed: %w", targetSidecarURL, lastErr, aerr)
	}
	return bundles, fmt.Sprintf("GitHub attestations API (%s/%s)", owner, repo), nil
}

func ownerRepoForAttestations(enforce *config.Enforce, u *url.URL) (owner, repo string, ok bool) {
	if r := enforce.Repo; r != nil && r.Owner != "" && r.Name != "" {
		return r.Owner, r.Name, true
	}
	return fetch.GitHubOwnerRepo(u)
}

func identityPolicyFor(enforce *config.Enforce, target *url.URL) (verify.IdentityPolicy, error) {
	pol := verify.IdentityPolicy{MinLogIndex: enforce.MinRekorLogIndex}
	if enforce.Repo != nil {
		issuer, san, sanRegexp, err := enforce.Repo.Identity(target)
		if err != nil {
			return verify.IdentityPolicy{}, err
		}
		pol.Issuer, pol.SAN, pol.SANRegexp = issuer, san, sanRegexp
		return pol, nil
	}
	pol.Issuer = enforce.Issuer
	pol.SAN = enforce.Identity
	return pol, nil
}
