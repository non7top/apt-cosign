package method

import (
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"apt-cosign/internal/aptmsg"
	"apt-cosign/internal/config"
	"apt-cosign/internal/verify"

	"github.com/sigstore/sigstore-go/pkg/root"
)

// runMethod feeds input (already-framed protocol messages) to a Method and
// returns everything it wrote to stdout, after wiring in no-op/fake
// trusted-root loading and a verifyBundle stub controlled by verifyResult.
func runMethod(t *testing.T, input string, verifyResult func(bundleJSON []byte) (*verify.Result, error)) string {
	t.Helper()
	var out bytes.Buffer
	m := New(strings.NewReader(input), &out, nil)
	m.dl.Client = insecureTestClient()
	m.loadTrustedRoot = func(context.Context, string, *log.Logger) (root.TrustedMaterial, error) {
		return &fakeTrustedMaterial{}, nil
	}
	if verifyResult != nil {
		m.verifyBundle = func(_ root.TrustedMaterial, bundleJSON []byte, _ io.Reader, _ verify.IdentityPolicy) (*verify.Result, error) {
			return verifyResult(bundleJSON)
		}
	}
	if err := m.Run(context.Background()); err != nil {
		t.Fatalf("Run: %v", err)
	}
	return out.String()
}

// insecureTestClient trusts the self-signed certificates of httptest TLS
// servers; the method only fetches over https.
func insecureTestClient() *http.Client {
	return &http.Client{
		Timeout:   10 * time.Second,
		Transport: &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}},
	}
}

type fakeTrustedMaterial struct {
	root.BaseTrustedMaterial
}

func configMessage(items ...string) string {
	var b strings.Builder
	b.WriteString("601 Configuration\n")
	for _, item := range items {
		fmt.Fprintf(&b, "Config-Item: %s\n", item)
	}
	b.WriteString("\n")
	return b.String()
}

func repoConfigMessage() string {
	return configMessage(
		"Acquire::sigstore::Enforce::Repo::Owner=octo-org",
		"Acquire::sigstore::Enforce::Repo::Name=widgets",
		"Acquire::sigstore::Enforce::Repo::Pipeline=release.yml",
	)
}

func acquireMessage(uri, filename string) string {
	return fmt.Sprintf("600 URI Acquire\nURI: %s\nFilename: %s\n\n", uri, filename)
}

func firstMessage(t *testing.T, stream string) *aptmsg.Message {
	t.Helper()
	msg, err := aptmsg.NewReader(strings.NewReader(stream)).ReadMessage()
	if err != nil {
		t.Fatalf("reading message: %v", err)
	}
	return msg
}

func allMessages(t *testing.T, stream string) []*aptmsg.Message {
	t.Helper()
	r := aptmsg.NewReader(strings.NewReader(stream))
	var msgs []*aptmsg.Message
	for {
		msg, err := r.ReadMessage()
		if err == io.EOF {
			break
		}
		if err != nil {
			t.Fatalf("reading message: %v", err)
		}
		msgs = append(msgs, msg)
	}
	return msgs
}

func TestHandshake_SendsCapabilities(t *testing.T) {
	out := runMethod(t, "", nil)
	msg := firstMessage(t, out)
	if msg.Code != codeCapabilities {
		t.Fatalf("code = %d, want %d", msg.Code, codeCapabilities)
	}
	if v, _ := msg.Get("Send-Config"); v != "true" {
		t.Fatalf("Send-Config = %q", v)
	}
}

func TestAcquire_WithoutConfiguration_Fails(t *testing.T) {
	input := acquireMessage("sigstore+https://example.com/InRelease", "/tmp/x")
	out := runMethod(t, input, nil)

	msgs := allMessages(t, out)
	last := msgs[len(msgs)-1]
	if last.Code != codeURIFailure {
		t.Fatalf("code = %d, want %d (%s)", last.Code, codeURIFailure, last.Description)
	}
	if msg, _ := last.Get("Message"); !strings.Contains(msg, "not configured") {
		t.Fatalf("Message = %q", msg)
	}
}

func TestAcquire_Success_SidecarBundle(t *testing.T) {
	const targetContent = "Origin: test\n"
	var sawSidecarRequest bool
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/dists/stable/InRelease":
			_, _ = w.Write([]byte(targetContent))
		case "/dists/stable/InRelease.sigstore":
			sawSidecarRequest = true
			_, _ = w.Write([]byte(`{"fake":"bundle"}`))
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	destDir := t.TempDir()
	destFile := filepath.Join(destDir, "InRelease")
	uri := "sigstore+" + srv.URL + "/dists/stable/InRelease"

	input := repoConfigMessage() + acquireMessage(uri, destFile)
	out := runMethod(t, input, func(bundleJSON []byte) (*verify.Result, error) {
		if !strings.Contains(string(bundleJSON), "fake") {
			t.Fatalf("unexpected bundle content passed to verifier: %s", bundleJSON)
		}
		return &verify.Result{LogIndex: 42}, nil
	})

	if !sawSidecarRequest {
		t.Fatal("expected the .sigstore sidecar to be requested")
	}

	msgs := allMessages(t, out)
	last := msgs[len(msgs)-1]
	if last.Code != codeURIDone {
		t.Fatalf("code = %d, want %d (%s)", last.Code, codeURIDone, last.Description)
	}
	if fn, _ := last.Get("Filename"); fn != destFile {
		t.Fatalf("Filename = %q, want %q", fn, destFile)
	}
	if sz, _ := last.Get("Size"); sz != fmt.Sprint(len(targetContent)) {
		t.Fatalf("Size = %q", sz)
	}

	got, err := os.ReadFile(destFile)
	if err != nil {
		t.Fatalf("reading downloaded file: %v", err)
	}
	if string(got) != targetContent {
		t.Fatalf("downloaded content = %q", got)
	}
}

func TestAcquire_Redirect_ResolvesSidecarAtDestination(t *testing.T) {
	const targetContent = "Origin: test\n"
	var sawMirrorSidecar bool
	mirrorSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/mirror/InRelease":
			_, _ = w.Write([]byte(targetContent))
		case "/mirror/InRelease.sigstore":
			sawMirrorSidecar = true
			_, _ = w.Write([]byte(`{"fake":"mirror-bundle"}`))
		default:
			http.NotFound(w, r)
		}
	}))
	defer mirrorSrv.Close()

	originSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/dists/stable/InRelease":
			http.Redirect(w, r, mirrorSrv.URL+"/mirror/InRelease", http.StatusFound)
		default:
			// Origin server does not have the sidecar.
			http.NotFound(w, r)
		}
	}))
	defer originSrv.Close()

	destFile := filepath.Join(t.TempDir(), "InRelease")
	uri := "sigstore+" + originSrv.URL + "/dists/stable/InRelease"

	input := repoConfigMessage() + acquireMessage(uri, destFile)
	out := runMethod(t, input, func(bundleJSON []byte) (*verify.Result, error) {
		if !strings.Contains(string(bundleJSON), "mirror-bundle") {
			t.Fatalf("unexpected bundle content: %s", bundleJSON)
		}
		return &verify.Result{LogIndex: 1}, nil
	})

	if !sawMirrorSidecar {
		t.Fatal("expected the sidecar to be resolved from the mirror destination")
	}

	msgs := allMessages(t, out)
	last := msgs[len(msgs)-1]
	if last.Code != codeURIDone {
		t.Fatalf("code = %d, want %d (%s)", last.Code, codeURIDone, last.Description)
	}
}

func TestAcquire_VerificationFailure_RemovesFile(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/InRelease":
			_, _ = w.Write([]byte("content"))
		case "/InRelease.sigstore":
			_, _ = w.Write([]byte(`{"fake":"bundle"}`))
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	destFile := filepath.Join(t.TempDir(), "InRelease")
	uri := "sigstore+" + srv.URL + "/InRelease"

	input := repoConfigMessage() + acquireMessage(uri, destFile)
	out := runMethod(t, input, func([]byte) (*verify.Result, error) {
		return nil, fmt.Errorf("boom: identity mismatch")
	})

	msgs := allMessages(t, out)
	last := msgs[len(msgs)-1]
	if last.Code != codeURIFailure {
		t.Fatalf("code = %d, want %d", last.Code, codeURIFailure)
	}
	if msg, _ := last.Get("Message"); !strings.Contains(msg, "boom") {
		t.Fatalf("Message = %q", msg)
	}
	if v, ok := last.Get("Transient-Failure"); ok {
		t.Fatalf("expected no Transient-Failure header on verification failure, got %q", v)
	}
	if _, err := os.Stat(destFile); !os.IsNotExist(err) {
		t.Fatalf("expected downloaded file to be removed after failed verification, stat err = %v", err)
	}
}

func TestAcquire_NoSidecar_NonGitHubHost_Fails(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/InRelease":
			_, _ = w.Write([]byte("content"))
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	destFile := filepath.Join(t.TempDir(), "InRelease")
	uri := "sigstore+" + srv.URL + "/InRelease"

	input := repoConfigMessage() + acquireMessage(uri, destFile)
	out := runMethod(t, input, nil)

	msgs := allMessages(t, out)
	last := msgs[len(msgs)-1]
	if last.Code != codeURIFailure {
		t.Fatalf("code = %d, want %d", last.Code, codeURIFailure)
	}
	if msg, _ := last.Get("Message"); !strings.Contains(msg, "no sidecar bundle") {
		t.Fatalf("Message = %q", msg)
	}
}

func TestAcquire_BadURIScheme_Fails(t *testing.T) {
	for _, uri := range []string{
		"https://example.com/InRelease",
		"sigstore+http://example.com/InRelease",
		"sigstore+http://raw.githubusercontent.com/octo-org/widgets/InRelease",
		"sigstore+file:///etc/passwd",
	} {
		input := repoConfigMessage() + acquireMessage(uri, "/tmp/x")
		out := runMethod(t, input, nil)

		msgs := allMessages(t, out)
		last := msgs[len(msgs)-1]
		if last.Code != codeURIFailure {
			t.Errorf("%s: code = %d, want %d", uri, last.Code, codeURIFailure)
		}
		for _, msg := range msgs {
			if msg.Code == codeURIStart {
				t.Errorf("%s: fetch started for a non-https URI", uri)
			}
		}
	}
}

func TestAcquire_MultipleSourcesDispatchByURL(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case strings.HasSuffix(r.URL.Path, ".sigstore"):
			_, _ = w.Write([]byte(`{"fake":"bundle"}`))
		default:
			_, _ = w.Write([]byte("content for " + r.URL.Path))
		}
	}))
	defer srv.Close()

	input := configMessage(
		"Acquire::sigstore::Sources::repo-a::Match="+srv.URL+"/repo-a/",
		"Acquire::sigstore::Sources::repo-a::Enforce::Repo::Owner=org-a",
		"Acquire::sigstore::Sources::repo-a::Enforce::Repo::Name=repo-a",
		"Acquire::sigstore::Sources::repo-b::Match="+srv.URL+"/repo-b/",
		"Acquire::sigstore::Sources::repo-b::Enforce::Repo::Owner=org-b",
		"Acquire::sigstore::Sources::repo-b::Enforce::Repo::Name=repo-b",
	) +
		acquireMessage("sigstore+"+srv.URL+"/repo-a/InRelease", filepath.Join(t.TempDir(), "a")) +
		acquireMessage("sigstore+"+srv.URL+"/repo-b/InRelease", filepath.Join(t.TempDir(), "b"))

	var out bytes.Buffer
	m := New(strings.NewReader(input), &out, nil)
	m.dl.Client = insecureTestClient()
	m.loadTrustedRoot = func(context.Context, string, *log.Logger) (root.TrustedMaterial, error) {
		return &fakeTrustedMaterial{}, nil
	}
	var sawSANs []string
	m.verifyBundle = func(_ root.TrustedMaterial, _ []byte, _ io.Reader, pol verify.IdentityPolicy) (*verify.Result, error) {
		sawSANs = append(sawSANs, pol.SANRegexp)
		return &verify.Result{LogIndex: 1}, nil
	}
	if err := m.Run(context.Background()); err != nil {
		t.Fatalf("Run: %v", err)
	}

	msgs := allMessages(t, out.String())
	var done int
	for _, msg := range msgs {
		if msg.Code == codeURIDone {
			done++
		}
	}
	if done != 2 {
		t.Fatalf("expected 2 successful acquisitions, got %d (messages: %+v)", done, msgs)
	}

	if len(sawSANs) != 2 {
		t.Fatalf("expected 2 verifyBundle calls, got %d", len(sawSANs))
	}
	if !strings.Contains(sawSANs[0], "org-a/repo-a") {
		t.Fatalf("first request's policy = %q, want it scoped to org-a/repo-a", sawSANs[0])
	}
	if !strings.Contains(sawSANs[1], "org-b/repo-b") {
		t.Fatalf("second request's policy = %q, want it scoped to org-b/repo-b", sawSANs[1])
	}
}

// redirectedTLSClient returns a client that sends requests for host to srv at
// the TCP level (skipping certificate verification), so fetch.IsGitHubHost
// (which only looks at the hostname) sees the genuine article while the
// request is actually served locally.
func redirectedTLSClient(srv *httptest.Server, host string) *http.Client {
	serverAddr := strings.TrimPrefix(srv.URL, "https://")
	return &http.Client{
		Timeout: 10 * time.Second,
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{InsecureSkipVerify: true},
			DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
				if strings.HasPrefix(addr, host+":") {
					addr = serverAddr
				}
				return (&net.Dialer{}).DialContext(ctx, network, addr)
			},
		},
	}
}

func TestAcquire_ZeroConfig_GitHubHost_Succeeds(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case strings.HasSuffix(r.URL.Path, ".sigstore"):
			_, _ = w.Write([]byte(`{"fake":"bundle"}`))
		default:
			_, _ = w.Write([]byte("content"))
		}
	}))
	defer srv.Close()

	client := redirectedTLSClient(srv, "raw.githubusercontent.com")

	destFile := filepath.Join(t.TempDir(), "InRelease")
	uri := "sigstore+https://raw.githubusercontent.com/octo-org/widgets/InRelease"

	// A bare, empty 601 Configuration -- no Enforce/Sources at all.
	input := configMessage() + acquireMessage(uri, destFile)

	var out bytes.Buffer
	m := New(strings.NewReader(input), &out, nil)
	m.dl.Client = client
	m.loadTrustedRoot = func(context.Context, string, *log.Logger) (root.TrustedMaterial, error) {
		return &fakeTrustedMaterial{}, nil
	}
	var sawIssuer, sawSAN string
	m.verifyBundle = func(_ root.TrustedMaterial, _ []byte, _ io.Reader, pol verify.IdentityPolicy) (*verify.Result, error) {
		sawIssuer, sawSAN = pol.Issuer, pol.SANRegexp
		return &verify.Result{LogIndex: 1}, nil
	}
	if err := m.Run(context.Background()); err != nil {
		t.Fatalf("Run: %v", err)
	}

	msgs := allMessages(t, out.String())
	last := msgs[len(msgs)-1]
	if last.Code != codeURIDone {
		t.Fatalf("code = %d, want %d (%s): %+v", last.Code, codeURIDone, last.Description, msgs)
	}
	if sawIssuer != "https://token.actions.githubusercontent.com" {
		t.Fatalf("issuer = %q, want the GitHub Actions issuer (derived Repo policy)", sawIssuer)
	}
	if !strings.Contains(sawSAN, "octo-org/widgets") {
		t.Fatalf("SAN regexp = %q, want it scoped to octo-org/widgets (derived from the URL)", sawSAN)
	}
}

func TestMethod_ZeroConfigGitHubPagesURL(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case strings.HasSuffix(r.URL.Path, ".sigstore"):
			_, _ = w.Write([]byte(`{"fake":"bundle"}`))
		default:
			_, _ = w.Write([]byte("content"))
		}
	}))
	defer srv.Close()

	client := redirectedTLSClient(srv, "octo-org.github.io")

	destFile := filepath.Join(t.TempDir(), "InRelease")
	uri := "sigstore+https://octo-org.github.io/widgets/InRelease"

	input := configMessage() + acquireMessage(uri, destFile)

	var out bytes.Buffer
	m := New(strings.NewReader(input), &out, nil)
	m.dl.Client = client
	m.loadTrustedRoot = func(context.Context, string, *log.Logger) (root.TrustedMaterial, error) {
		return &fakeTrustedMaterial{}, nil
	}
	var sawIssuer, sawSAN string
	m.verifyBundle = func(_ root.TrustedMaterial, _ []byte, _ io.Reader, pol verify.IdentityPolicy) (*verify.Result, error) {
		sawIssuer, sawSAN = pol.Issuer, pol.SANRegexp
		return &verify.Result{LogIndex: 1}, nil
	}
	if err := m.Run(context.Background()); err != nil {
		t.Fatalf("Run: %v", err)
	}

	msgs := allMessages(t, out.String())
	last := msgs[len(msgs)-1]
	if last.Code != codeURIDone {
		t.Fatalf("code = %d, want %d (%s): %+v", last.Code, codeURIDone, last.Description, msgs)
	}
	if sawIssuer != "https://token.actions.githubusercontent.com" {
		t.Fatalf("issuer = %q, want the GitHub Actions issuer", sawIssuer)
	}
	if !strings.Contains(sawSAN, "octo-org/widgets") {
		t.Fatalf("SAN regexp = %q, want it scoped to octo-org/widgets", sawSAN)
	}
}

func TestHandleConfiguration_EmptyConfiguration_NoError(t *testing.T) {
	// An empty configuration is valid at parse time now: PolicyFor decides
	// per-request whether a GitHub-hosted URL can fall back to a derived
	// identity (see TestAcquire_ZeroConfig_GitHubHost_Succeeds below).
	var out bytes.Buffer
	m := New(strings.NewReader(""), &out, nil)
	m.handleConfiguration(&aptmsg.Message{
		Code: codeConfiguration, Description: "Configuration",
	})
	if m.policyErr != nil {
		t.Fatalf("expected no policyErr for an empty configuration, got %v", m.policyErr)
	}
}

func TestHandleConfiguration_InvalidPolicy_RecordsError(t *testing.T) {
	var out bytes.Buffer
	m := New(strings.NewReader(""), &out, nil)
	m.handleConfiguration(&aptmsg.Message{
		Code:        codeConfiguration,
		Description: "Configuration",
		Headers: []aptmsg.Header{
			aptmsg.H("Config-Item", "Acquire::sigstore::Enforce::Fields::rekorLogIndex=not-a-number"),
			aptmsg.H("Config-Item", "Acquire::sigstore::Enforce::Fields::certificate-oidc-issuer=https://accounts.google.com"),
			aptmsg.H("Config-Item", "Acquire::sigstore::Enforce::Fields::certificate-identity=someone@example.com"),
		},
	})
	if m.policyErr == nil {
		t.Fatal("expected policyErr to be set for a malformed rekorLogIndex")
	}
}

func TestAcquire_TransientFailure_SendsTransientHeader(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "busy", http.StatusTooManyRequests)
	}))
	defer srv.Close()

	destFile := filepath.Join(t.TempDir(), "InRelease")
	uri := "sigstore+" + srv.URL + "/InRelease"

	input := repoConfigMessage() + acquireMessage(uri, destFile)
	out := runMethod(t, input, nil)

	msgs := allMessages(t, out)
	last := msgs[len(msgs)-1]
	if last.Code != codeURIFailure {
		t.Fatalf("code = %d, want %d", last.Code, codeURIFailure)
	}
	if v, ok := last.Get("Transient-Failure"); !ok || v != "true" {
		t.Fatalf("Transient-Failure = %q (ok=%v), want %q", v, ok, "true")
	}
	if v, ok := last.Get("FailReason"); !ok || v != "TooManyRequests" {
		t.Fatalf("FailReason = %q (ok=%v), want %q", v, ok, "TooManyRequests")
	}
}

func TestAcquire_PermanentFailure_NoTransientHeader(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.NotFound(w, r)
	}))
	defer srv.Close()

	destFile := filepath.Join(t.TempDir(), "InRelease")
	uri := "sigstore+" + srv.URL + "/InRelease"

	input := repoConfigMessage() + acquireMessage(uri, destFile)
	out := runMethod(t, input, nil)

	msgs := allMessages(t, out)
	last := msgs[len(msgs)-1]
	if last.Code != codeURIFailure {
		t.Fatalf("code = %d, want %d", last.Code, codeURIFailure)
	}
	if v, ok := last.Get("Transient-Failure"); ok {
		t.Fatalf("expected no Transient-Failure header on 404, got %q", v)
	}
}

func TestAcquire_StreamArtifact(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case strings.HasSuffix(r.URL.Path, ".sigstore"):
			_, _ = w.Write([]byte(`{"fake":"bundle"}`))
		default:
			_, _ = w.Write([]byte("large artifact payload content"))
		}
	}))
	defer srv.Close()

	destFile := filepath.Join(t.TempDir(), "test.deb")
	uri := "sigstore+" + srv.URL + "/test.deb"

	input := repoConfigMessage() + acquireMessage(uri, destFile)

	var isFile bool
	var readOffset int64
	var readPayload []byte

	var out bytes.Buffer
	m := New(strings.NewReader(input), &out, nil)
	m.dl.Client = insecureTestClient()
	m.loadTrustedRoot = func(context.Context, string, *log.Logger) (root.TrustedMaterial, error) {
		return &fakeTrustedMaterial{}, nil
	}
	m.verifyBundle = func(_ root.TrustedMaterial, _ []byte, artifact io.Reader, _ verify.IdentityPolicy) (*verify.Result, error) {
		if f, ok := artifact.(*os.File); ok {
			isFile = true
			pos, err := f.Seek(0, io.SeekCurrent)
			if err != nil {
				return nil, err
			}
			readOffset = pos
		}
		var err error
		readPayload, err = io.ReadAll(artifact)
		if err != nil {
			return nil, err
		}
		return &verify.Result{LogIndex: 1}, nil
	}

	if err := m.Run(context.Background()); err != nil {
		t.Fatalf("Run: %v", err)
	}

	if !isFile {
		t.Fatal("expected artifact passed to verifyBundle to be an *os.File")
	}
	if readOffset != 0 {
		t.Fatalf("expected initial file offset to be 0, got %d", readOffset)
	}
	if string(readPayload) != "large artifact payload content" {
		t.Fatalf("read payload = %q, want %q", string(readPayload), "large artifact payload content")
	}

	content, err := os.ReadFile(destFile)
	if err != nil {
		t.Fatalf("reading destination file after acquire: %v", err)
	}
	if string(content) != "large artifact payload content" {
		t.Fatalf("destination file content = %q, want %q", string(content), "large artifact payload content")
	}
}

func TestAcquire_StreamArtifact_MultipleBundlesRewound(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case strings.HasSuffix(r.URL.Path, ".sigstore"):
			http.NotFound(w, r)
		case strings.Contains(r.URL.Path, "/attestations/"):
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{
				"attestations": [
					{"bundle": {"mediaType": "application/vnd.dev.sigstore.bundle+json;version=0.2", "attempt": 1}},
					{"bundle": {"mediaType": "application/vnd.dev.sigstore.bundle+json;version=0.2", "attempt": 2}}
				]
			}`))
		default:
			_, _ = w.Write([]byte("streaming artifact to verify"))
		}
	}))
	defer srv.Close()

	serverHostPort := strings.TrimPrefix(srv.URL, "https://")
	client := &http.Client{
		Timeout: 10 * time.Second,
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{InsecureSkipVerify: true},
			DialTLSContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
				return (&tls.Dialer{
					Config: &tls.Config{InsecureSkipVerify: true},
				}).DialContext(ctx, network, serverHostPort)
			},
			DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
				return (&net.Dialer{}).DialContext(ctx, network, serverHostPort)
			},
		},
	}

	destFile := filepath.Join(t.TempDir(), "InRelease")
	uri := "sigstore+https://raw.githubusercontent.com/octo-org/widgets/InRelease"

	input := repoConfigMessage() + acquireMessage(uri, destFile)

	var calls int
	var readPayloads []string

	var out bytes.Buffer
	m := New(strings.NewReader(input), &out, nil)
	m.dl.Client = client
	m.loadTrustedRoot = func(context.Context, string, *log.Logger) (root.TrustedMaterial, error) {
		return &fakeTrustedMaterial{}, nil
	}
	m.verifyBundle = func(_ root.TrustedMaterial, _ []byte, artifact io.Reader, _ verify.IdentityPolicy) (*verify.Result, error) {
		calls++
		data, err := io.ReadAll(artifact)
		if err != nil {
			return nil, err
		}
		readPayloads = append(readPayloads, string(data))
		if calls == 1 {
			// First bundle fails; method must rewind artifact and try second bundle.
			return nil, fmt.Errorf("bundle 1 invalid")
		}
		return &verify.Result{LogIndex: 2}, nil
	}

	if err := m.Run(context.Background()); err != nil {
		t.Fatalf("Run: %v", err)
	}

	if calls != 2 {
		t.Fatalf("expected 2 verifyBundle calls, got %d", calls)
	}
	if len(readPayloads) != 2 {
		t.Fatalf("expected 2 read payloads, got %d", len(readPayloads))
	}
	for i, payload := range readPayloads {
		if payload != "streaming artifact to verify" {
			t.Fatalf("call %d read payload = %q, want %q (was file properly rewound?)", i+1, payload, "streaming artifact to verify")
		}
	}
}

func TestOpenSafeLogFile(t *testing.T) {
	dir := t.TempDir()
	logPath := filepath.Join(dir, "sub", "test.log")

	f, err := openSafeLogFile(logPath)
	if err != nil {
		t.Fatalf("openSafeLogFile: %v", err)
	}
	defer f.Close()

	fi, err := f.Stat()
	if err != nil {
		t.Fatalf("Stat: %v", err)
	}
	if perm := fi.Mode().Perm(); perm != 0o600 {
		t.Fatalf("expected 0600 permissions, got %04o", perm)
	}

	// Relative path rejected.
	if _, err := openSafeLogFile("relative.log"); err == nil {
		t.Fatal("expected error for relative path")
	}

	// Symlink target rejected with O_NOFOLLOW.
	linkPath := filepath.Join(dir, "symlink.log")
	if err := os.Symlink(logPath, linkPath); err != nil {
		t.Fatalf("Symlink: %v", err)
	}
	if _, err := openSafeLogFile(linkPath); err == nil {
		t.Fatal("expected error opening symlink with O_NOFOLLOW")
	}
}

func TestOpenDebugLog(t *testing.T) {
	// Default: disabled, writes nothing to disk.
	t.Setenv("APT_SIGSTORE_DEBUG", "")

	logger := OpenDebugLog()
	logger.Println("this should be discarded")

	// Enabled via environment variable.
	logFile := filepath.Join(t.TempDir(), "env-debug.log")
	t.Setenv("APT_SIGSTORE_DEBUG", logFile)
	logger = OpenDebugLog()
	logger.Println("hello from env logger")

	// A file destination is not created until privileges are dropped.
	if _, err := os.Stat(logFile); !os.IsNotExist(err) {
		t.Fatalf("log file exists before openDeferredLog: err=%v", err)
	}

	m := New(strings.NewReader(""), io.Discard, logger)
	m.openDeferredLog()
	t.Cleanup(m.closeLogger)
	logger.Println("after open")

	data, err := os.ReadFile(logFile)
	if err != nil {
		t.Fatalf("reading log: %v", err)
	}
	for _, want := range []string{"hello from env logger", "after open"} {
		if !strings.Contains(string(data), want) {
			t.Fatalf("log does not contain %q: %q", want, string(data))
		}
	}
}

func TestHandleConfiguration_EnvDebugLogOpenedAfterDropPrivs(t *testing.T) {
	logFile := filepath.Join(t.TempDir(), "env-debug.log")
	t.Setenv("APT_SIGSTORE_DEBUG", logFile)

	var existedAtDrop bool
	m := New(strings.NewReader(""), io.Discard, OpenDebugLog())
	t.Cleanup(m.closeLogger)
	m.dropPrivs = func(string, string) error {
		_, err := os.Stat(logFile)
		existedAtDrop = err == nil
		return nil
	}

	msg := &aptmsg.Message{Code: codeConfiguration, Headers: []aptmsg.Header{aptmsg.H("Config-Item", "APT::Sandbox::User=_apt")}}
	if err := m.handleConfiguration(msg); err != nil {
		t.Fatalf("handleConfiguration: %v", err)
	}
	if existedAtDrop {
		t.Fatal("debug log file was created before dropPrivs ran")
	}
	if _, err := os.Stat(logFile); err != nil {
		t.Fatalf("debug log file missing after configuration: %v", err)
	}
}

func TestHandleConfiguration_ReplacingLoggerClosesPreviousFile(t *testing.T) {
	dir := t.TempDir()
	first := filepath.Join(dir, "first.log")
	t.Setenv("APT_SIGSTORE_DEBUG", first)

	m := New(strings.NewReader(""), io.Discard, OpenDebugLog())
	t.Cleanup(m.closeLogger)
	m.dropPrivs = func(string, string) error { return nil }
	d := m.logger.Writer().(*deferredLog)

	msg := &aptmsg.Message{Code: codeConfiguration, Headers: []aptmsg.Header{
		aptmsg.H("Config-Item", "Acquire::sigstore::Enforce::Repo::Owner=octo-org"),
		aptmsg.H("Config-Item", "Acquire::sigstore::Enforce::Repo::Name=widgets"),
		aptmsg.H("Config-Item", "Acquire::sigstore::Debug=true"),
		aptmsg.H("Config-Item", "Acquire::sigstore::DebugLog="+filepath.Join(dir, "second.log")),
	}}
	if err := m.handleConfiguration(msg); err != nil {
		t.Fatalf("handleConfiguration: %v", err)
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.f != nil {
		t.Fatal("env-opened debug log file was not closed when the logger was replaced")
	}
}

func TestHandleConfiguration_DebugLogging(t *testing.T) {
	dir := t.TempDir()
	logFile := filepath.Join(dir, "config-debug.log")

	input := configMessage(
		"Acquire::sigstore::Enforce::Repo::Owner=octo-org",
		"Acquire::sigstore::Enforce::Repo::Name=widgets",
		"Acquire::sigstore::Debug=true",
		"Acquire::sigstore::DebugLog="+logFile,
	)

	var out bytes.Buffer
	m := New(strings.NewReader(input), &out, nil)
	m.loadTrustedRoot = func(context.Context, string, *log.Logger) (root.TrustedMaterial, error) {
		return &fakeTrustedMaterial{}, nil
	}

	if err := m.Run(context.Background()); err != nil {
		t.Fatalf("Run: %v", err)
	}

	data, err := os.ReadFile(logFile)
	if err != nil {
		t.Fatalf("reading debug log: %v", err)
	}
	if !strings.Contains(string(data), "debug logging enabled") {
		t.Fatalf("expected debug log output, got: %q", string(data))
	}
}

func TestCreateLogger_FallbackOnOpenError(t *testing.T) {
	// Relative path causes openSafeLogFile to fail, writing a warning to
	// os.Stderr and falling back to logging to os.Stderr.
	oldStderr := os.Stderr
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	os.Stderr = w
	defer func() {
		os.Stderr = oldStderr
	}()

	logger, closer := createLogger("relative/path.log", "")
	if closer != nil {
		t.Fatal("expected no closer for the stderr fallback")
	}
	if logger == nil {
		t.Fatal("expected fallback logger, got nil")
	}

	logger.Print("fallback message")
	w.Close()

	var buf bytes.Buffer
	if _, err := io.Copy(&buf, r); err != nil {
		t.Fatal(err)
	}
	r.Close()

	out := buf.String()
	if !strings.Contains(out, "failed to open debug log") || !strings.Contains(out, "falling back to stderr") {
		t.Fatalf("expected warning on stderr, got: %q", out)
	}
	if !strings.Contains(out, "fallback message") {
		t.Fatalf("expected fallback logger to write to stderr, got: %q", out)
	}
}

func TestHandleConfiguration_DropPrivileges_DefaultUser(t *testing.T) {
	var out bytes.Buffer
	m := New(strings.NewReader(""), &out, nil)
	var sawUser, sawCacheDir string
	m.dropPrivs = func(user, cacheDir string) error {
		sawUser = user
		sawCacheDir = cacheDir
		return nil
	}

	err := m.handleConfiguration(&aptmsg.Message{
		Code:        codeConfiguration,
		Description: "Configuration",
	})
	if err != nil {
		t.Fatalf("handleConfiguration: %v", err)
	}
	if sawUser != "_apt" {
		t.Fatalf("expected default sandbox user _apt, got %q", sawUser)
	}
	if sawCacheDir != config.DefaultCacheDir {
		t.Fatalf("expected DefaultCacheDir %q, got %q", config.DefaultCacheDir, sawCacheDir)
	}
}

func TestHandleConfiguration_DropPrivileges_ConfiguredUser(t *testing.T) {
	var out bytes.Buffer
	m := New(strings.NewReader(""), &out, nil)
	var sawUser, sawCacheDir string
	m.dropPrivs = func(user, cacheDir string) error {
		sawUser = user
		sawCacheDir = cacheDir
		return nil
	}

	err := m.handleConfiguration(&aptmsg.Message{
		Code:        codeConfiguration,
		Description: "Configuration",
		Headers: []aptmsg.Header{
			aptmsg.H("Config-Item", "APT::Sandbox::User=sandbox-user"),
			aptmsg.H("Config-Item", "Acquire::sigstore::CacheDir=/var/cache/custom"),
		},
	})
	if err != nil {
		t.Fatalf("handleConfiguration: %v", err)
	}
	if sawUser != "sandbox-user" {
		t.Fatalf("expected sandbox-user, got %q", sawUser)
	}
	if sawCacheDir != "/var/cache/custom" {
		t.Fatalf("expected /var/cache/custom, got %q", sawCacheDir)
	}
}

func TestHandleConfiguration_DropPrivileges_EmptyUser_Skips(t *testing.T) {
	var out bytes.Buffer
	m := New(strings.NewReader(""), &out, nil)
	calls := 0
	m.dropPrivs = func(user, cacheDir string) error {
		calls++
		return nil
	}

	err := m.handleConfiguration(&aptmsg.Message{
		Code:        codeConfiguration,
		Description: "Configuration",
		Headers: []aptmsg.Header{
			aptmsg.H("Config-Item", "APT::Sandbox::User="),
		},
	})
	if err != nil {
		t.Fatalf("handleConfiguration: %v", err)
	}
	if calls != 0 {
		t.Fatalf("expected privilege drop to be skipped for empty user, got %d calls", calls)
	}
}

func TestHandleConfiguration_DropPrivileges_RootUser_Skips(t *testing.T) {
	var out bytes.Buffer
	m := New(strings.NewReader(""), &out, nil)
	calls := 0
	m.dropPrivs = func(user, cacheDir string) error {
		calls++
		return nil
	}

	err := m.handleConfiguration(&aptmsg.Message{
		Code:        codeConfiguration,
		Description: "Configuration",
		Headers: []aptmsg.Header{
			aptmsg.H("Config-Item", "APT::Sandbox::User=root"),
		},
	})
	if err != nil {
		t.Fatalf("handleConfiguration: %v", err)
	}
	if calls != 0 {
		t.Fatalf("expected privilege drop to be skipped for root user, got %d calls", calls)
	}
}

func TestHandleConfiguration_DropPrivileges_DebugNoDropPrivs_Skips(t *testing.T) {
	var out bytes.Buffer
	m := New(strings.NewReader(""), &out, nil)
	calls := 0
	m.dropPrivs = func(user, cacheDir string) error {
		calls++
		return nil
	}

	err := m.handleConfiguration(&aptmsg.Message{
		Code:        codeConfiguration,
		Description: "Configuration",
		Headers: []aptmsg.Header{
			aptmsg.H("Config-Item", "Debug::NoDropPrivs=true"),
			aptmsg.H("Config-Item", "APT::Sandbox::User=_apt"),
		},
	})
	if err != nil {
		t.Fatalf("handleConfiguration: %v", err)
	}
	if calls != 0 {
		t.Fatalf("expected privilege drop to be skipped when Debug::NoDropPrivs=true, got %d calls", calls)
	}
}

func TestHandleConfiguration_DropPrivileges_CalledOnlyOnce(t *testing.T) {
	var out bytes.Buffer
	m := New(strings.NewReader(""), &out, nil)
	calls := 0
	m.dropPrivs = func(user, cacheDir string) error {
		calls++
		return nil
	}

	msg := &aptmsg.Message{
		Code:        codeConfiguration,
		Description: "Configuration",
	}
	if err := m.handleConfiguration(msg); err != nil {
		t.Fatalf("handleConfiguration 1: %v", err)
	}
	if err := m.handleConfiguration(msg); err != nil {
		t.Fatalf("handleConfiguration 2: %v", err)
	}
	if calls != 1 {
		t.Fatalf("expected dropPrivs to be called once, got %d", calls)
	}
}

func TestHandleConfiguration_DropPrivileges_Failure_Emits401(t *testing.T) {
	input := "601 Configuration\nConfig-Item: APT::Sandbox::User=invalid-user\n\n"
	var out bytes.Buffer
	m := New(strings.NewReader(input), &out, nil)
	var diedCode int
	m.SetDie(func(code int) {
		diedCode = code
	})
	m.dropPrivs = func(user, cacheDir string) error {
		return fmt.Errorf("user %q not found", user)
	}

	err := m.Run(context.Background())
	if err == nil {
		t.Fatal("expected error from Run on drop privileges failure")
	}
	if !errors.Is(err, ErrDropPrivileges) {
		t.Fatalf("expected ErrDropPrivileges, got: %v", err)
	}
	if diedCode != 112 {
		t.Fatalf("expected DropPrivsOrDie to exit with 112, got %d", diedCode)
	}

	r := aptmsg.NewReader(&out)
	msg1, err := r.ReadMessage()
	if err != nil {
		t.Fatalf("reading message 1: %v", err)
	}
	if msg1.Code != codeCapabilities {
		t.Fatalf("expected capabilities message, got %d", msg1.Code)
	}

	msg2, err := r.ReadMessage()
	if err != nil {
		t.Fatalf("reading message 2: %v", err)
	}
	if msg2.Code != codeGeneralFailure {
		t.Fatalf("expected code %d (General Failure), got %d (%s)", codeGeneralFailure, msg2.Code, msg2.Description)
	}
	msgText, _ := msg2.Get("Message")
	if !strings.Contains(msgText, "user \"invalid-user\" not found") {
		t.Fatalf("unexpected message in 401: %q", msgText)
	}
}

func TestDropPrivileges_NonRoot(t *testing.T) {
	// When running unprivileged (e.g. standard tests), dropPrivileges is a clean no-op.
	if err := dropPrivileges("", ""); err != nil {
		t.Fatalf("dropPrivileges empty user: %v", err)
	}
	if err := dropPrivileges("root", ""); err != nil {
		t.Fatalf("dropPrivileges root: %v", err)
	}
	if err := dropPrivileges("someuser", "/tmp/nonexistent"); err != nil {
		t.Fatalf("dropPrivileges someuser: %v", err)
	}
}

func TestAcquire_TrustedRootWarning_Emits101Log(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.NotFound(w, r)
	}))
	defer srv.Close()

	destFile := filepath.Join(t.TempDir(), "InRelease")
	uri := "sigstore+" + srv.URL + "/InRelease"
	input := repoConfigMessage() + acquireMessage(uri, destFile)

	var out bytes.Buffer
	m := New(strings.NewReader(input), &out, nil)
	m.dl.Client = insecureTestClient()
	m.loadTrustedRoot = func(_ context.Context, _ string, logger *log.Logger) (root.TrustedMaterial, error) {
		logger.Printf("warning: TUF trusted root refresh failed; falling back to cached trusted root")
		return &fakeTrustedMaterial{}, nil
	}
	if err := m.Run(context.Background()); err != nil {
		t.Fatalf("Run: %v", err)
	}

	var sawWarning bool
	for _, msg := range allMessages(t, out.String()) {
		if msg.Code == codeLog {
			if text, ok := msg.Get("Message"); ok && strings.Contains(text, "falling back to cached trusted root") {
				sawWarning = true
			}
		}
	}
	if !sawWarning {
		t.Fatalf("expected 101 Log fallback warning on stdout, got:\n%s", out.String())
	}
}
