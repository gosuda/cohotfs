package runtime

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"github.com/sigstore/sigstore-go/pkg/bundle"
	"github.com/sigstore/sigstore-go/pkg/fulcio/certificate"
	"github.com/sigstore/sigstore-go/pkg/root"
	"github.com/sigstore/sigstore-go/pkg/verify"
	"golang.org/x/mod/semver"
)

const (
	// DefaultReleaseAPIBase is the GitHub Releases API endpoint for gfire-sigs/gvx.
	DefaultReleaseAPIBase = "https://api.github.com/repos/gfire-sigs/gvx/releases"

	gvxRepoURI            = "https://github.com/gfire-sigs/gvx"
	gvxReleaseWorkflowURI = "https://github.com/gfire-sigs/gvx/.github/workflows/release.yml"
	githubOIDCIssuer      = "https://token.actions.githubusercontent.com"
	githubHostedRunner    = "github-hosted"
	slsaV1PredicateType   = "https://slsa.dev/provenance/v1"

	maxReleaseJSONBytes = 4 << 20
	maxSumsBytes        = 1 << 20
	maxBundleBytes      = 16 << 20
	maxArchiveBytes     = 512 << 20
	maxBinaryBytes      = 256 << 20
)

// InstallOptions controls rungvx download, verification, and atomic install.
type InstallOptions struct {
	Version         string
	DestPath        string
	GOOS            string
	GOARCH          string
	ReleaseAPIBase  string
	HTTPClient      *http.Client
	TrustedMaterial root.TrustedMaterial
	VerifierFunc    func(bundlePath, archiveName string, archiveSHA256 []byte, version string) error
}

// AssetName returns the official gfire-sigs/gvx release archive filename for
// the given tag version, OS, and architecture. Unsupported platforms are rejected.
func AssetName(version, goos, goarch string) (string, error) {
	ver := strings.TrimSpace(version)
	if !semver.IsValid(ver) {
		return "", fmt.Errorf("invalid release version %q", version)
	}
	switch goos + "/" + goarch {
	case "linux/amd64":
		return fmt.Sprintf("rungvx-%s-linux-amd64.tar.gz", ver), nil
	case "linux/arm64":
		return fmt.Sprintf("rungvx-%s-linux-arm64.tar.gz", ver), nil
	case "darwin/arm64":
		return fmt.Sprintf("rungvx-%s-darwin-arm64.tar.gz", ver), nil
	case "windows/amd64":
		return fmt.Sprintf("rungvx-%s-windows-amd64.zip", ver), nil
	case "windows/arm64":
		return fmt.Sprintf("rungvx-%s-windows-arm64.zip", ver), nil
	default:
		return "", fmt.Errorf("unsupported rungvx target platform %s/%s", goos, goarch)
	}
}

// ParseSHA256SUMS parses GNU sha256sum output and returns the 32-byte digest
// matching filename exactly. Conflicting duplicate entries are rejected.
func ParseSHA256SUMS(data []byte, filename string) ([]byte, error) {
	target := strings.TrimSpace(filename)
	if target == "" {
		return nil, errors.New("checksum target filename is empty")
	}
	var found []byte
	for _, rawLine := range strings.Split(string(data), "\n") {
		line := strings.TrimSpace(rawLine)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		sep := strings.IndexAny(line, " \t")
		if sep < 0 {
			continue
		}
		hexPart := line[:sep]
		namePart := strings.TrimLeft(line[sep:], " \t")
		namePart = strings.TrimPrefix(namePart, "*")
		if namePart != target {
			continue
		}
		if len(hexPart) != sha256.Size*2 {
			return nil, fmt.Errorf("invalid sha256 digest length for %q", target)
		}
		digest, err := hex.DecodeString(hexPart)
		if err != nil {
			return nil, fmt.Errorf("invalid sha256 hex digest for %q: %w", target, err)
		}
		if found != nil && !bytes.Equal(found, digest) {
			return nil, fmt.Errorf("conflicting SHA256SUMS entries for %q", target)
		}
		found = digest
	}
	if found == nil {
		return nil, fmt.Errorf("checksum for %q not found in SHA256SUMS", target)
	}
	return found, nil
}

// VerifySLSAProvenance verifies a multi-subject Sigstore bundle against the
// pinned gfire-sigs/gvx release workflow, OIDC issuer, BuildSignerURI,
// repository URI, tag ref, GitHub-hosted runner environment, SLSA v1 predicate
// type, and exact (archiveName, archiveSHA256) in-toto subject binding.
func VerifySLSAProvenance(bundlePath, archiveName string, archiveSHA256 []byte, version string, tm root.TrustedMaterial) error {
	if strings.TrimSpace(bundlePath) == "" {
		return errors.New("sigstore bundle path is empty")
	}
	name := strings.TrimSpace(archiveName)
	if name == "" || path.Base(name) != name || strings.ContainsAny(name, `/\`) {
		return fmt.Errorf("invalid archive name %q for SLSA verification", archiveName)
	}
	if len(archiveSHA256) != sha256.Size {
		return fmt.Errorf("invalid archive sha256 digest length: got %d, want %d", len(archiveSHA256), sha256.Size)
	}
	ver := strings.TrimSpace(version)
	if !semver.IsValid(ver) {
		return fmt.Errorf("invalid release version %q for SLSA verification", version)
	}

	if tm == nil {
		fetched, err := root.FetchTrustedRoot()
		if err != nil {
			return fmt.Errorf("fetch sigstore trusted root: %w", err)
		}
		tm = fetched
	}

	b, err := bundle.LoadJSONFromPath(bundlePath)
	if err != nil {
		return fmt.Errorf("load sigstore bundle %q: %w", bundlePath, err)
	}

	sev, err := verify.NewVerifier(
		tm,
		verify.WithSignedCertificateTimestamps(1),
		verify.WithTransparencyLog(1),
		verify.WithObserverTimestamps(1),
	)
	if err != nil {
		return fmt.Errorf("create sigstore verifier: %w", err)
	}

	expectedSAN := fmt.Sprintf("%s@refs/tags/%s", gvxReleaseWorkflowURI, ver)
	sanMatcher, err := verify.NewSANMatcher(expectedSAN, "")
	if err != nil {
		return fmt.Errorf("create SAN matcher: %w", err)
	}
	issuerMatcher, err := verify.NewIssuerMatcher(githubOIDCIssuer, "")
	if err != nil {
		return fmt.Errorf("create OIDC issuer matcher: %w", err)
	}
	exts := certificate.Extensions{
		BuildSignerURI:      expectedSAN,
		SourceRepositoryURI: gvxRepoURI,
		SourceRepositoryRef: "refs/tags/" + ver,
		RunnerEnvironment:   githubHostedRunner,
	}
	certID, err := verify.NewCertificateIdentity(sanMatcher, issuerMatcher, exts)
	if err != nil {
		return fmt.Errorf("create certificate identity policy: %w", err)
	}

	pol := verify.NewPolicy(
		verify.WithArtifactDigest("sha256", archiveSHA256),
		verify.WithCertificateIdentity(certID),
	)
	res, err := sev.Verify(b, pol)
	if err != nil {
		return fmt.Errorf("verify SLSA v1 provenance for %s: %w", ver, err)
	}
	if res == nil || res.Statement == nil {
		return fmt.Errorf("verify SLSA v1 provenance for %s: verified bundle contains no in-toto statement", ver)
	}
	if res.Statement.PredicateType != slsaV1PredicateType {
		return fmt.Errorf("verify SLSA v1 provenance for %s: unexpected predicateType %q (want %q)", ver, res.Statement.PredicateType, slsaV1PredicateType)
	}

	wantHex := hex.EncodeToString(archiveSHA256)
	matchedSubject := false
	for _, subj := range res.Statement.Subject {
		if subj == nil {
			continue
		}
		if path.Base(subj.Name) != name {
			continue
		}
		gotHex := strings.ToLower(strings.TrimSpace(subj.Digest["sha256"]))
		if len(gotHex) == len(wantHex) && subtle.ConstantTimeCompare([]byte(gotHex), []byte(wantHex)) == 1 {
			matchedSubject = true
			break
		}
	}
	if !matchedSubject {
		return fmt.Errorf("verify SLSA v1 provenance for %s: no statement subject matches archive %q with digest %s", ver, name, wantHex)
	}
	return nil
}

type githubRelease struct {
	TagName string        `json:"tag_name"`
	Assets  []githubAsset `json:"assets"`
}

type githubAsset struct {
	Name               string `json:"name"`
	BrowserDownloadURL string `json:"browser_download_url"`
}

// InstallRungvx resolves a gfire-sigs/gvx release, rejects downgrades below
// MinRungvxVersion (and below any existing installed valid semver on upgrade),
// downloads the platform archive, SHA256SUMS, and Sigstore bundle over HTTPS
// when ReleaseAPIBase uses https://, verifies both SHA-256 and SLSA v1
// provenance, safely extracts the binary, atomically installs it at DestPath
// with mode 0755, and clears OS quarantine metadata.
func InstallRungvx(ctx context.Context, opts InstallOptions) (string, error) {
	goos := strings.TrimSpace(opts.GOOS)
	if goos == "" {
		goos = runtime.GOOS
	}
	goarch := strings.TrimSpace(opts.GOARCH)
	if goarch == "" {
		goarch = runtime.GOARCH
	}
	apiBase := strings.TrimRight(strings.TrimSpace(opts.ReleaseAPIBase), "/")
	if apiBase == "" {
		apiBase = DefaultReleaseAPIBase
	}
	requireHTTPS := strings.HasPrefix(strings.ToLower(apiBase), "https://")
	restrictGitHubHosts := strings.EqualFold(apiBase, DefaultReleaseAPIBase)

	baseClient := opts.HTTPClient
	if baseClient == nil {
		baseClient = &http.Client{Timeout: 5 * time.Minute}
	}
	clientCopy := *baseClient
	prevCheckRedirect := baseClient.CheckRedirect
	clientCopy.CheckRedirect = func(req *http.Request, via []*http.Request) error {
		if len(via) >= 10 {
			return errors.New("stopped after 10 redirects")
		}
		if err := validateDownloadURL(req.URL.String(), requireHTTPS, restrictGitHubHosts); err != nil {
			return fmt.Errorf("redirect blocked: %w", err)
		}
		if prevCheckRedirect != nil {
			return prevCheckRedirect(req, via)
		}
		return nil
	}
	client := &clientCopy

	destPath := strings.TrimSpace(opts.DestPath)
	if destPath == "" {
		var err error
		destPath, err = defaultInstallDestPath(goos)
		if err != nil {
			return "", err
		}
	} else {
		var err error
		destPath, err = expandHomePath(destPath)
		if err != nil {
			return "", err
		}
	}

	verifier := opts.VerifierFunc
	if verifier == nil {
		tm := opts.TrustedMaterial
		verifier = func(bundlePath, archiveName string, archiveSHA256 []byte, version string) error {
			return VerifySLSAProvenance(bundlePath, archiveName, archiveSHA256, version, tm)
		}
	}

	reqVersion := strings.TrimSpace(opts.Version)
	isLatestUpgrade := reqVersion == "" || strings.EqualFold(reqVersion, "latest")
	var releaseURL string
	if isLatestUpgrade {
		releaseURL = apiBase + "/latest"
	} else {
		if err := CheckVersion(reqVersion, false); err != nil {
			return "", fmt.Errorf("requested rungvx version %q rejected: %w", reqVersion, err)
		}
		releaseURL = apiBase + "/tags/" + url.PathEscape(reqVersion)
	}
	if err := validateDownloadURL(releaseURL, requireHTTPS, restrictGitHubHosts); err != nil {
		return "", err
	}

	rel, err := fetchReleaseMetadata(ctx, client, releaseURL)
	if err != nil {
		return "", err
	}
	tag := strings.TrimSpace(rel.TagName)
	if tag == "" {
		return "", errors.New("release metadata missing tag_name")
	}
	if !isLatestUpgrade && tag != reqVersion {
		return "", fmt.Errorf("release tag mismatch: requested %q, got %q", reqVersion, tag)
	}
	if err := CheckVersion(tag, false); err != nil {
		return "", fmt.Errorf("release %q rejected: %w", tag, err)
	}

	if isLatestUpgrade {
		if err := checkUpgradeAntiRollback(ctx, destPath, tag); err != nil {
			return "", err
		}
	}

	archiveName, err := AssetName(tag, goos, goarch)
	if err != nil {
		return "", err
	}
	sumsName := "SHA256SUMS"
	bundleName := fmt.Sprintf("rungvx-%s.sigstore.json", tag)

	archiveURL, ok := findAssetURL(rel.Assets, archiveName)
	if !ok {
		return "", fmt.Errorf("release %s missing asset %q", tag, archiveName)
	}
	sumsURL, ok := findAssetURL(rel.Assets, sumsName)
	if !ok {
		return "", fmt.Errorf("release %s missing asset %q", tag, sumsName)
	}
	bundleURL, ok := findAssetURL(rel.Assets, bundleName)
	if !ok {
		return "", fmt.Errorf("release %s missing asset %q", tag, bundleName)
	}

	for _, assetURL := range []string{archiveURL, sumsURL, bundleURL} {
		if err := validateDownloadURL(assetURL, requireHTTPS, restrictGitHubHosts); err != nil {
			return "", err
		}
	}

	destDir := filepath.Dir(destPath)
	if err := os.MkdirAll(destDir, 0o755); err != nil {
		return "", fmt.Errorf("create destination directory %q: %w", destDir, err)
	}
	tmpDir, err := os.MkdirTemp(destDir, ".rungvx-install-*")
	if err != nil {
		return "", fmt.Errorf("create staging directory: %w", err)
	}
	defer func() { _ = os.RemoveAll(tmpDir) }()

	sumsData, err := downloadBytes(ctx, client, sumsURL, maxSumsBytes)
	if err != nil {
		return "", fmt.Errorf("download %s: %w", sumsName, err)
	}
	expectedDigest, err := ParseSHA256SUMS(sumsData, archiveName)
	if err != nil {
		return "", err
	}

	bundlePath := filepath.Join(tmpDir, bundleName)
	if _, err := downloadFile(ctx, client, bundleURL, bundlePath, maxBundleBytes); err != nil {
		return "", fmt.Errorf("download %s: %w", bundleName, err)
	}

	archivePath := filepath.Join(tmpDir, archiveName)
	actualDigest, err := downloadFile(ctx, client, archiveURL, archivePath, maxArchiveBytes)
	if err != nil {
		return "", fmt.Errorf("download %s: %w", archiveName, err)
	}
	if subtle.ConstantTimeCompare(actualDigest, expectedDigest) != 1 {
		return "", fmt.Errorf("SHA256 mismatch for %s: got %x, expected %x", archiveName, actualDigest, expectedDigest)
	}

	if err := verifier(bundlePath, archiveName, actualDigest, tag); err != nil {
		return "", fmt.Errorf("provenance verification failed for %s: %w", archiveName, err)
	}

	binName := "rungvx"
	if goos == "windows" {
		binName = "rungvx.exe"
	}
	stagedBin := filepath.Join(tmpDir, binName+".staged")
	if strings.HasSuffix(archiveName, ".zip") {
		err = extractBinaryFromZip(archivePath, binName, stagedBin)
	} else {
		err = extractBinaryFromTarGz(archivePath, binName, stagedBin)
	}
	if err != nil {
		return "", fmt.Errorf("extract %s from %s: %w", binName, archiveName, err)
	}

	if err := os.Chmod(stagedBin, 0o755); err != nil {
		return "", fmt.Errorf("chmod extracted binary: %w", err)
	}
	_ = clearQuarantine(stagedBin)

	if err := os.Rename(stagedBin, destPath); err != nil {
		return "", fmt.Errorf("install binary to %q: %w", destPath, err)
	}
	if err := clearQuarantine(destPath); err != nil {
		return "", fmt.Errorf("clear quarantine on %q: %w", destPath, err)
	}
	return tag, nil
}

func checkUpgradeAntiRollback(ctx context.Context, destPath, targetTag string) error {
	info, err := os.Stat(destPath)
	if err != nil || info.IsDir() {
		return nil
	}
	installedVer, err := ProbeRungvx(ctx, destPath, false)
	if err != nil || !semver.IsValid(installedVer) {
		return nil
	}
	if semver.Compare(targetTag, installedVer) < 0 {
		return fmt.Errorf("refusing upgrade downgrade: installed rungvx %s is newer than release %s", installedVer, targetTag)
	}
	return nil
}

func validateDownloadURL(rawURL string, requireHTTPS, restrictGitHubHosts bool) error {
	u, err := url.Parse(strings.TrimSpace(rawURL))
	if err != nil || u.Scheme == "" || u.Host == "" {
		return fmt.Errorf("invalid download URL %q", rawURL)
	}
	if requireHTTPS && !strings.EqualFold(u.Scheme, "https") {
		return fmt.Errorf("download URL %q must use https scheme", rawURL)
	}
	if restrictGitHubHosts && !isTrustedGitHubDownloadHost(u.Hostname()) {
		return fmt.Errorf("download URL host %q is not an allowed GitHub release host", u.Hostname())
	}
	return nil
}

func isTrustedGitHubDownloadHost(host string) bool {
	h := strings.ToLower(strings.TrimSpace(host))
	switch h {
	case "api.github.com", "github.com":
		return true
	default:
		return strings.HasSuffix(h, ".githubusercontent.com")
	}
}

func defaultInstallDestPath(goos string) (string, error) {
	home, err := os.UserHomeDir()
	if err != nil {
		return "", fmt.Errorf("resolve home directory for default install path: %w", err)
	}
	binName := "rungvx"
	if goos == "windows" {
		binName = "rungvx.exe"
	}
	return filepath.Join(home, ".local", "bin", binName), nil
}

func fetchReleaseMetadata(ctx context.Context, client *http.Client, endpoint string) (githubRelease, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return githubRelease{}, fmt.Errorf("build release request: %w", err)
	}
	req.Header.Set("Accept", "application/vnd.github+json")
	req.Header.Set("User-Agent", "cohotfs")

	resp, err := client.Do(req)
	if err != nil {
		return githubRelease{}, fmt.Errorf("fetch release metadata from %s: %w", endpoint, err)
	}
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode != http.StatusOK {
		bodySnippet, _ := io.ReadAll(io.LimitReader(resp.Body, 1024))
		return githubRelease{}, fmt.Errorf("release metadata HTTP %d from %s: %s", resp.StatusCode, endpoint, strings.TrimSpace(string(bodySnippet)))
	}
	data, err := readAllBounded(resp.Body, maxReleaseJSONBytes)
	if err != nil {
		return githubRelease{}, fmt.Errorf("read release metadata: %w", err)
	}
	var rel githubRelease
	if err := json.Unmarshal(data, &rel); err != nil {
		return githubRelease{}, fmt.Errorf("decode release metadata: %w", err)
	}
	return rel, nil
}

func findAssetURL(assets []githubAsset, name string) (string, bool) {
	for _, a := range assets {
		if a.Name == name && strings.TrimSpace(a.BrowserDownloadURL) != "" {
			return a.BrowserDownloadURL, true
		}
	}
	return "", false
}

func downloadBytes(ctx context.Context, client *http.Client, endpoint string, maxBytes int64) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", "cohotfs")

	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	return readAllBounded(resp.Body, maxBytes)
}

func downloadFile(ctx context.Context, client *http.Client, endpoint, dstPath string, maxBytes int64) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", "cohotfs")

	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("HTTP %d", resp.StatusCode)
	}

	f, err := os.OpenFile(dstPath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()

	h := sha256.New()
	limited := io.LimitReader(resp.Body, maxBytes+1)
	n, err := io.Copy(io.MultiWriter(f, h), limited)
	if err != nil {
		return nil, err
	}
	if n > maxBytes {
		return nil, fmt.Errorf("download exceeds size limit (%d bytes)", maxBytes)
	}
	if err := f.Sync(); err != nil {
		return nil, err
	}
	return h.Sum(nil), nil
}

func readAllBounded(r io.Reader, maxBytes int64) ([]byte, error) {
	data, err := io.ReadAll(io.LimitReader(r, maxBytes+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > maxBytes {
		return nil, fmt.Errorf("response exceeds size limit (%d bytes)", maxBytes)
	}
	return data, nil
}

func validateArchiveEntryPath(raw string, isDir bool) (string, error) {
	if raw == "" {
		return "", errors.New("archive entry has empty path")
	}
	if strings.ContainsRune(raw, '\x00') {
		return "", fmt.Errorf("archive entry %q contains NUL byte", raw)
	}
	if strings.HasPrefix(raw, "/") || strings.HasPrefix(raw, `\`) {
		return "", fmt.Errorf("archive entry %q uses absolute path", raw)
	}
	if len(raw) >= 2 && ((raw[0] >= 'a' && raw[0] <= 'z') || (raw[0] >= 'A' && raw[0] <= 'Z')) && raw[1] == ':' {
		return "", fmt.Errorf("archive entry %q uses drive-qualified path", raw)
	}
	normalized := strings.ReplaceAll(raw, `\`, "/")
	for _, seg := range strings.Split(normalized, "/") {
		if seg == ".." {
			return "", fmt.Errorf("archive entry %q contains path traversal", raw)
		}
	}
	cleaned := path.Clean(normalized)
	if cleaned == "." {
		if isDir {
			return ".", nil
		}
		return "", fmt.Errorf("archive file entry %q resolves to root directory", raw)
	}
	if cleaned == ".." || strings.HasPrefix(cleaned, "../") || strings.HasPrefix(cleaned, "/") {
		return "", fmt.Errorf("archive entry %q escapes extraction root", raw)
	}
	return cleaned, nil
}

func isExpectedBinaryPath(cleanPOSIX, binName string) bool {
	if cleanPOSIX == binName {
		return true
	}
	return strings.Count(cleanPOSIX, "/") == 1 && path.Base(cleanPOSIX) == binName
}

func extractBinaryFromTarGz(archivePath, binName, dstPath string) error {
	f, err := os.Open(archivePath)
	if err != nil {
		return err
	}
	defer func() { _ = f.Close() }()

	gz, err := gzip.NewReader(f)
	if err != nil {
		return fmt.Errorf("open gzip stream: %w", err)
	}
	defer func() { _ = gz.Close() }()

	tr := tar.NewReader(gz)
	found := false
	for {
		hdr, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return fmt.Errorf("read tar entry: %w", err)
		}
		isDir := hdr.Typeflag == tar.TypeDir
		clean, err := validateArchiveEntryPath(hdr.Name, isDir)
		if err != nil {
			return err
		}
		switch hdr.Typeflag {
		case tar.TypeDir:
			continue
		case tar.TypeReg:
			if !isExpectedBinaryPath(clean, binName) {
				continue
			}
			if found {
				return fmt.Errorf("archive contains duplicate %q binary", binName)
			}
			if err := writeExtractedBinary(dstPath, tr); err != nil {
				return err
			}
			found = true
		case tar.TypeSymlink, tar.TypeLink:
			return fmt.Errorf("archive entry %q uses disallowed link type", hdr.Name)
		default:
			return fmt.Errorf("archive entry %q uses unsupported tar type %d", hdr.Name, hdr.Typeflag)
		}
	}
	if !found {
		return fmt.Errorf("binary %q not found in tar.gz archive", binName)
	}
	return nil
}

func extractBinaryFromZip(archivePath, binName, dstPath string) error {
	zr, err := zip.OpenReader(archivePath)
	if err != nil {
		return fmt.Errorf("open zip archive: %w", err)
	}
	defer func() { _ = zr.Close() }()

	found := false
	for _, zf := range zr.File {
		isDir := zf.FileInfo().IsDir()
		clean, err := validateArchiveEntryPath(zf.Name, isDir)
		if err != nil {
			return err
		}
		if zf.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("archive entry %q uses disallowed symlink", zf.Name)
		}
		if isDir {
			continue
		}
		if !isExpectedBinaryPath(clean, binName) {
			continue
		}
		if found {
			return fmt.Errorf("archive contains duplicate %q binary", binName)
		}
		rc, err := zf.Open()
		if err != nil {
			return fmt.Errorf("open zip entry %q: %w", zf.Name, err)
		}
		writeErr := writeExtractedBinary(dstPath, rc)
		closeErr := rc.Close()
		if writeErr != nil {
			return writeErr
		}
		if closeErr != nil {
			return closeErr
		}
		found = true
	}
	if !found {
		return fmt.Errorf("binary %q not found in zip archive", binName)
	}
	return nil
}

func writeExtractedBinary(dstPath string, src io.Reader) error {
	out, err := os.OpenFile(dstPath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o755)
	if err != nil {
		return err
	}
	n, copyErr := io.Copy(out, io.LimitReader(src, maxBinaryBytes+1))
	if copyErr != nil {
		_ = out.Close()
		return copyErr
	}
	if n > maxBinaryBytes {
		_ = out.Close()
		return fmt.Errorf("extracted binary exceeds size limit (%d bytes)", maxBinaryBytes)
	}
	if err := out.Sync(); err != nil {
		_ = out.Close()
		return err
	}
	return out.Close()
}
