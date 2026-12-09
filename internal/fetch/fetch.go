// Package fetch maps sigstore+https:// URIs to their plain https://
// equivalents and downloads targets and their Sigstore verification
// material. It works identically against a normal apt repo webserver and a
// GitHub-hosted one (e.g. raw.githubusercontent.com): both are just static
// HTTPS file servers from the downloader's point of view. The one
// GitHub-specific path is the Attestations API fallback, used only when a
// target has no sidecar bundle file of its own.
package fetch

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"strings"
	"syscall"
	"time"
)

const schemePrefix = "sigstore+"

// apiBaseURL is the GitHub API base URL; overridden in tests.
var apiBaseURL = "https://api.github.com"

// MapURI converts an apt "sigstore+https://..." URI into the real URI to
// fetch. Only https is accepted: any other inner scheme would send the
// target and its bundle over an unauthenticated channel.
func MapURI(uri string) (string, error) {
	if !strings.HasPrefix(uri, schemePrefix) {
		return "", fmt.Errorf("fetch: URI %q does not use a sigstore+ scheme", uri)
	}
	target := strings.TrimPrefix(uri, schemePrefix)
	u, err := url.Parse(target)
	if err != nil {
		return "", fmt.Errorf("fetch: parsing %q: %w", target, err)
	}
	if u.Scheme != "https" || u.Host == "" {
		return "", fmt.Errorf("fetch: URI %q must be sigstore+https://<host>/...", uri)
	}
	return target, nil
}

// BundleURL returns the sidecar signature-bundle URL for a target URL. This
// mirrors the classic Debian detached-signature convention of publishing
// Release next to Release.gpg: the bundle is fetched from the same host and
// path, just with extension appended to the path (a query string or fragment
// stays where it is).
func BundleURL(targetURL, extension string) (string, error) {
	u, err := url.Parse(targetURL)
	if err != nil {
		return "", fmt.Errorf("fetch: parsing %q: %w", targetURL, err)
	}
	u.Path += extension
	if u.RawPath != "" {
		u.RawPath += extension
	}
	return u.String(), nil
}

// Downloader fetches targets and Sigstore material over HTTP(S).
type Downloader struct {
	Client *http.Client
}

func NewDownloader() *Downloader {
	return &Downloader{
		Client: &http.Client{
			Timeout: 2 * time.Minute,
			CheckRedirect: func(req *http.Request, via []*http.Request) error {
				if len(via) >= 10 {
					return errors.New("stopped after 10 redirects")
				}
				if len(via) > 0 && via[0].URL.Scheme == "https" && req.URL.Scheme != "https" {
					return fmt.Errorf("fetch: redirect from https to insecure %s forbidden", req.URL.Scheme)
				}
				return nil
			},
		},
	}
}

// FetchToFile GETs url and streams the response body into destPath,
// returning the size, hex-encoded SHA-256 digest of what was written,
// and the final URL after following redirects. A partial destPath is removed
// if the download or the final flush fails.
// destPath's parent directory must already exist (APT creates lists/partial
// and archives/partial itself).
func (d *Downloader) FetchToFile(ctx context.Context, rawURL, destPath string) (size int64, sha256Hex string, finalURL string, err error) {
	body, respURL, err := d.get(ctx, rawURL)
	if err != nil {
		return 0, "", "", err
	}
	defer body.Close()

	f, err := os.Create(destPath)
	if err != nil {
		return 0, "", "", fmt.Errorf("fetch: creating %s: %w", destPath, err)
	}

	h := sha256.New()
	n, err := io.Copy(io.MultiWriter(f, h), body)
	if err != nil {
		err = fmt.Errorf("fetch: downloading %s: %w", rawURL, err)
	}
	if cerr := f.Close(); cerr != nil && err == nil {
		err = fmt.Errorf("fetch: writing %s: %w", destPath, cerr)
	}
	if err != nil {
		_ = os.Remove(destPath)
		return 0, "", "", err
	}
	resolved := rawURL
	if respURL != nil {
		resolved = respURL.String()
	}
	return n, hex.EncodeToString(h.Sum(nil)), resolved, nil
}

// FetchBytes GETs url fully into memory, up to maxBytes (+1, to detect
// truncation) to bound memory use against an oversized or malicious
// response.
func (d *Downloader) FetchBytes(ctx context.Context, rawURL string, maxBytes int64) ([]byte, error) {
	body, _, err := d.get(ctx, rawURL)
	if err != nil {
		return nil, err
	}
	defer body.Close()

	data, err := io.ReadAll(io.LimitReader(body, maxBytes+1))
	if err != nil {
		return nil, fmt.Errorf("fetch: reading %s: %w", rawURL, err)
	}
	if int64(len(data)) > maxBytes {
		return nil, fmt.Errorf("fetch: %s exceeds %d byte limit", rawURL, maxBytes)
	}
	return data, nil
}

func (d *Downloader) get(ctx context.Context, rawURL string) (io.ReadCloser, *url.URL, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return nil, nil, fmt.Errorf("fetch: building request for %s: %w", rawURL, err)
	}
	resp, err := d.Client.Do(req)
	if err != nil {
		return nil, nil, fmt.Errorf("fetch: %s: %w", rawURL, err)
	}
	if resp.StatusCode != http.StatusOK {
		resp.Body.Close()
		return nil, nil, &HTTPStatusError{URL: rawURL, StatusCode: resp.StatusCode}
	}
	return resp.Body, resp.Request.URL, nil
}

// HTTPStatusError is returned when a fetch gets a non-200 response. Callers
// use errors.As to detect a 404 (e.g. "no sidecar bundle published") and
// fall back to another bundle source.
type HTTPStatusError struct {
	URL        string
	StatusCode int
}

func (e *HTTPStatusError) Error() string {
	return fmt.Sprintf("fetch: %s: unexpected status %d", e.URL, e.StatusCode)
}

func (e *HTTPStatusError) IsTransient() bool {
	return e.StatusCode == http.StatusTooManyRequests ||
		e.StatusCode == http.StatusRequestTimeout ||
		(e.StatusCode >= 500 && e.StatusCode <= 599)
}

// IsTransient reports whether err represents a temporary network, timeout,
// or server error that should trigger apt retry.
func IsTransient(err error) bool {
	if err == nil {
		return false
	}

	var statusErr *HTTPStatusError
	if errors.As(err, &statusErr) {
		return statusErr.IsTransient()
	}

	if errors.Is(err, context.DeadlineExceeded) {
		return true
	}

	if errors.Is(err, io.ErrUnexpectedEOF) || errors.Is(err, io.EOF) {
		return true
	}

	if errors.Is(err, syscall.ECONNRESET) ||
		errors.Is(err, syscall.ECONNREFUSED) ||
		errors.Is(err, syscall.ETIMEDOUT) ||
		errors.Is(err, syscall.EPIPE) ||
		errors.Is(err, syscall.ENETUNREACH) ||
		errors.Is(err, syscall.EHOSTUNREACH) {
		return true
	}

	var netErr net.Error
	if errors.As(err, &netErr) {
		if netErr.Timeout() {
			return true
		}
	}

	var dnsErr *net.DNSError
	if errors.As(err, &dnsErr) {
		if !dnsErr.IsNotFound {
			return true
		}
	}

	return false
}

// FailReason returns an apt FailReason string for err if one applies.
func FailReason(err error) string {
	var statusErr *HTTPStatusError
	if errors.As(err, &statusErr) {
		if statusErr.StatusCode == http.StatusTooManyRequests {
			return "TooManyRequests"
		}
		if statusErr.StatusCode == http.StatusRequestTimeout || statusErr.StatusCode == http.StatusGatewayTimeout {
			return "Timeout"
		}
	}
	if errors.Is(err, context.DeadlineExceeded) {
		return "Timeout"
	}
	var dnsErr *net.DNSError
	if errors.As(err, &dnsErr) {
		if dnsErr.IsTimeout {
			return "Timeout"
		}
		return "ResolveFailure"
	}
	if errors.Is(err, syscall.ECONNREFUSED) {
		return "ConnectionRefused"
	}
	if errors.Is(err, syscall.ETIMEDOUT) {
		return "ConnectionTimedOut"
	}
	var netErr net.Error
	if errors.As(err, &netErr) && netErr.Timeout() {
		return "Timeout"
	}
	return ""
}

func gitHubPagesOwner(host string) (string, bool) {
	if !strings.HasSuffix(strings.ToLower(host), ".github.io") {
		return "", false
	}
	owner := host[:len(host)-len(".github.io")]
	if owner == "" || strings.Contains(owner, ".") {
		return "", false
	}
	return owner, true
}

// IsGitHubHost reports whether u is an https github.com,
// raw.githubusercontent.com, api.github.com, or GitHub Pages
// (<owner>.github.io) endpoint. Other schemes never qualify, so a plaintext
// URL cannot be handed a GitHub-derived policy.
func IsGitHubHost(u *url.URL) bool {
	if u.Scheme != "https" {
		return false
	}
	host := strings.ToLower(u.Hostname())
	switch host {
	case "github.com", "raw.githubusercontent.com", "api.github.com",
		"release-assets.githubusercontent.com", "objects.githubusercontent.com":
		return true
	}
	_, ok := gitHubPagesOwner(host)
	return ok
}

// GitHubOwnerRepo extracts an "owner/repo" pair from an https github.com,
// raw.githubusercontent.com (e.g. /OWNER/REPO/refs/heads/main/...), or
// GitHub Pages (<owner>.github.io/<repo>/...) URL. ok is false for any other
// host (including the API and asset hosts, whose paths do not start with
// owner/repo) and if the path doesn't carry enough segments.
func GitHubOwnerRepo(u *url.URL) (owner, repo string, ok bool) {
	if u.Scheme != "https" {
		return "", "", false
	}
	host := strings.ToLower(u.Hostname())
	segments := strings.Split(strings.TrimPrefix(u.Path, "/"), "/")
	if pagesOwner, isPages := gitHubPagesOwner(host); isPages {
		if len(segments) < 2 || segments[0] == "" {
			return "", "", false
		}
		return pagesOwner, segments[0], true
	}
	if host != "github.com" && host != "raw.githubusercontent.com" {
		return "", "", false
	}
	if len(segments) < 2 || segments[0] == "" || segments[1] == "" {
		return "", "", false
	}
	return segments[0], segments[1], true
}

// gitHubAttestationsResponse mirrors the relevant subset of GitHub's
// Artifact Attestations API response:
// GET /repos/{owner}/{repo}/attestations/{subjectDigest}
type gitHubAttestationsResponse struct {
	Attestations []struct {
		Bundle json.RawMessage `json:"bundle"`
	} `json:"attestations"`
}

// GitHubAttestations fetches Sigstore bundles from GitHub's native Artifact
// Attestations API for an artifact with the given SHA-256 digest, used as a
// fallback when a GitHub-hosted target has no sidecar bundle file of its
// own. token is optional (anonymous requests are rate-limited more
// strictly); each returned []byte is a standalone Sigstore bundle JSON
// document, exactly as accepted by internal/verify.
func (d *Downloader) GitHubAttestations(ctx context.Context, owner, repo, sha256Hex, token string) ([][]byte, error) {
	apiURL := fmt.Sprintf("%s/repos/%s/%s/attestations/sha256:%s", apiBaseURL, url.PathEscape(owner), url.PathEscape(repo), sha256Hex)

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, apiURL, nil)
	if err != nil {
		return nil, fmt.Errorf("fetch: building attestations request: %w", err)
	}
	req.Header.Set("Accept", "application/vnd.github+json")
	req.Header.Set("X-GitHub-Api-Version", "2022-11-28")
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}

	resp, err := d.Client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("fetch: attestations for %s/%s: %w", owner, repo, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, &HTTPStatusError{URL: apiURL, StatusCode: resp.StatusCode}
	}

	data, err := io.ReadAll(io.LimitReader(resp.Body, 8<<20))
	if err != nil {
		return nil, fmt.Errorf("fetch: reading attestations response: %w", err)
	}

	var parsed gitHubAttestationsResponse
	if err := json.Unmarshal(data, &parsed); err != nil {
		return nil, fmt.Errorf("fetch: parsing attestations response: %w", err)
	}
	if len(parsed.Attestations) == 0 {
		return nil, fmt.Errorf("fetch: no attestations found for %s/%s digest sha256:%s", owner, repo, sha256Hex)
	}

	bundles := make([][]byte, 0, len(parsed.Attestations))
	for _, a := range parsed.Attestations {
		bundles = append(bundles, []byte(a.Bundle))
	}
	return bundles, nil
}
