package runtime

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/gzip"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/sigstore/sigstore-go/pkg/fulcio/certificate"
	"github.com/sigstore/sigstore-go/pkg/root"
	"golang.org/x/crypto/cryptobyte"
)

func TestParseRungvxVersion(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name    string
		input   string
		want    string
		wantErr bool
	}{
		{
			name:  "standard multiline output",
			input: "rungvx v0.44.10022026122600\ncommit 0123456789abcdef\ngo go1.27.4 linux/amd64 GOAMD64=v2\n",
			want:  "v0.44.10022026122600",
		},
		{
			name:  "crlf and leading blank lines",
			input: "\r\n\r\n  rungvx v0.45.0  \r\nbuild options: cgo=0\r\n",
			want:  "v0.45.0",
		},
		{
			name:  "devel build",
			input: "rungvx (devel)\ngo go1.27.4 linux/arm64\n",
			want:  "(devel)",
		},
		{
			name:    "unknown version rejected",
			input:   "rungvx (unknown)\n",
			wantErr: true,
		},
		{
			name:    "empty output rejected",
			input:   "   \n\t\n",
			wantErr: true,
		},
		{
			name:    "wrong tool prefix rejected",
			input:   "otherbin v1.0.0\n",
			wantErr: true,
		},
		{
			name:    "missing version token rejected",
			input:   "rungvx\n",
			wantErr: true,
		},
		{
			name:    "non-semver token rejected",
			input:   "rungvx not-a-version\n",
			wantErr: true,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			got, err := ParseRungvxVersion(tc.input)
			if tc.wantErr {
				if err == nil {
					t.Fatalf("ParseRungvxVersion(%q) = %q, want error", tc.input, got)
				}
				return
			}
			if err != nil {
				t.Fatalf("ParseRungvxVersion(%q) unexpected error: %v", tc.input, err)
			}
			if got != tc.want {
				t.Fatalf("ParseRungvxVersion(%q) = %q, want %q", tc.input, got, tc.want)
			}
		})
	}
}

func TestCheckVersionSemver14Digit(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name     string
		ver      string
		allowDev bool
		wantErr  bool
	}{
		{name: "exact minimum", ver: MinRungvxVersion, wantErr: false},
		{name: "patch plus one", ver: "v0.44.10022026122601", wantErr: false},
		{name: "later 14-digit patch", ver: "v0.44.10022026122999", wantErr: false},
		{name: "minor bump", ver: "v0.45.0", wantErr: false},
		{name: "major bump", ver: "v1.0.0", wantErr: false},
		{name: "patch minus one rejected", ver: "v0.44.10022026122599", wantErr: true},
		{name: "13-digit patch rejected", ver: "v0.44.9999999999999", wantErr: true},
		{name: "small patch rejected", ver: "v0.44.99", wantErr: true},
		{name: "prerelease of min rejected", ver: MinRungvxVersion + "-rc.1", wantErr: true},
		{name: "prerelease of next patch accepted", ver: "v0.44.10022026122601-rc.1", wantErr: false},
		{name: "devel rejected by default", ver: "(devel)", allowDev: false, wantErr: true},
		{name: "devel allowed when opted in", ver: "(devel)", allowDev: true, wantErr: false},
		{name: "missing v prefix rejected", ver: "0.44.10022026122600", wantErr: true},
		{name: "empty rejected", ver: "", wantErr: true},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			err := CheckVersion(tc.ver, tc.allowDev)
			if tc.wantErr && err == nil {
				t.Fatalf("CheckVersion(%q, %v) = nil, want error", tc.ver, tc.allowDev)
			}
			if !tc.wantErr && err != nil {
				t.Fatalf("CheckVersion(%q, %v) unexpected error: %v", tc.ver, tc.allowDev, err)
			}
		})
	}
}

func TestProbeAndFindRungvx(t *testing.T) {
	t.Parallel()
	if runtime.GOOS == "windows" {
		t.Skip("shell script fixture requires unix")
	}

	dir := t.TempDir()
	writeScript := func(name, body string, mode os.FileMode) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte(body), mode); err != nil {
			t.Fatalf("write script %s: %v", name, err)
		}
		return p
	}

	validBin := writeScript("rungvx-ok", "#!/bin/sh\necho 'rungvx v0.44.10022026122600'\n", 0o755)
	oldBin := writeScript("rungvx-old", "#!/bin/sh\necho 'rungvx v0.44.10022026122500'\n", 0o755)
	devBin := writeScript("rungvx-dev", "#!/bin/sh\necho 'rungvx (devel)'\n", 0o755)
	nonExec := writeScript("rungvx-noexec", "#!/bin/sh\necho 'rungvx v0.44.10022026122600'\n", 0o644)

	if found, err := FindRungvx(validBin); err != nil || found != validBin {
		t.Fatalf("FindRungvx(validBin) = (%q, %v), want (%q, nil)", found, err, validBin)
	}
	if _, err := FindRungvx(dir); err == nil {
		t.Fatal("FindRungvx(dir) = nil, want error")
	}
	if _, err := FindRungvx(nonExec); err == nil {
		t.Fatal("FindRungvx(nonExec) = nil, want error")
	}

	ctx := context.Background()
	ver, err := ProbeRungvx(ctx, validBin, false)
	if err != nil || ver != MinRungvxVersion {
		t.Fatalf("ProbeRungvx(validBin) = (%q, %v), want (%q, nil)", ver, err, MinRungvxVersion)
	}
	if _, err := ProbeRungvx(ctx, oldBin, false); err == nil {
		t.Fatal("ProbeRungvx(oldBin) = nil, want version error")
	}
	if _, err := ProbeRungvx(ctx, devBin, false); err == nil {
		t.Fatal("ProbeRungvx(devBin, false) = nil, want devel rejection")
	}
	ver, err = ProbeRungvx(ctx, devBin, true)
	if err != nil || ver != "(devel)" {
		t.Fatalf("ProbeRungvx(devBin, true) = (%q, %v), want (\"(devel)\", nil)", ver, err)
	}
}

func TestAssetName(t *testing.T) {
	t.Parallel()

	ver := MinRungvxVersion
	good := []struct {
		goos, goarch string
		want         string
	}{
		{"linux", "amd64", "rungvx-" + ver + "-linux-amd64.tar.gz"},
		{"linux", "arm64", "rungvx-" + ver + "-linux-arm64.tar.gz"},
		{"darwin", "arm64", "rungvx-" + ver + "-darwin-arm64.tar.gz"},
		{"windows", "amd64", "rungvx-" + ver + "-windows-amd64.zip"},
		{"windows", "arm64", "rungvx-" + ver + "-windows-arm64.zip"},
	}
	for _, tc := range good {
		got, err := AssetName(ver, tc.goos, tc.goarch)
		if err != nil {
			t.Fatalf("AssetName(%s, %s, %s) error: %v", ver, tc.goos, tc.goarch, err)
		}
		if got != tc.want {
			t.Fatalf("AssetName(%s, %s, %s) = %q, want %q", ver, tc.goos, tc.goarch, got, tc.want)
		}
	}

	bad := []struct {
		ver, goos, goarch string
	}{
		{ver, "darwin", "amd64"},
		{ver, "linux", "386"},
		{ver, "freebsd", "amd64"},
		{"../v1.0.0", "linux", "amd64"},
		{"", "linux", "amd64"},
	}
	for _, tc := range bad {
		if got, err := AssetName(tc.ver, tc.goos, tc.goarch); err == nil {
			t.Fatalf("AssetName(%q, %q, %q) = %q, want error", tc.ver, tc.goos, tc.goarch, got)
		}
	}
}

func TestParseSHA256SUMS(t *testing.T) {
	t.Parallel()

	hexOne := "00112233445566778899bbccddeeff0000112233445566778899bbccddeeff00"
	hexTwo := "ffeeddccbb99887766554433221100ffffeeddccbb99887766554433221100ff"
	wantOne, _ := hex.DecodeString(hexOne)
	wantTwo, _ := hex.DecodeString(hexTwo)

	sums := fmt.Sprintf("# release checksums\r\n\r\n%s  rungvx-v0.44.10022026122600-linux-amd64.tar.gz\r\n%s *rungvx-v0.44.10022026122600-windows-amd64.zip\n", hexOne, hexTwo)

	got, err := ParseSHA256SUMS([]byte(sums), "rungvx-v0.44.10022026122600-linux-amd64.tar.gz")
	if err != nil || !bytes.Equal(got, wantOne) {
		t.Fatalf("ParseSHA256SUMS(linux) = (%x, %v), want (%x, nil)", got, err, wantOne)
	}

	got, err = ParseSHA256SUMS([]byte(sums), "rungvx-v0.44.10022026122600-windows-amd64.zip")
	if err != nil || !bytes.Equal(got, wantTwo) {
		t.Fatalf("ParseSHA256SUMS(windows) = (%x, %v), want (%x, nil)", got, err, wantTwo)
	}

	if _, err := ParseSHA256SUMS([]byte(sums), "missing.tar.gz"); err == nil {
		t.Fatal("ParseSHA256SUMS(missing) = nil, want error")
	}

	badLen := "001122  target.tar.gz\n"
	if _, err := ParseSHA256SUMS([]byte(badLen), "target.tar.gz"); err == nil {
		t.Fatal("ParseSHA256SUMS(short hex) = nil, want error")
	}

	conflict := hexOne + "  dup.tar.gz\n" + hexTwo + "  dup.tar.gz\n"
	if _, err := ParseSHA256SUMS([]byte(conflict), "dup.tar.gz"); err == nil {
		t.Fatal("ParseSHA256SUMS(conflict) = nil, want error")
	}
}

func TestVerifySLSAProvenance(t *testing.T) {
	t.Parallel()

	ver := MinRungvxVersion
	stdArchive := fmt.Sprintf("rungvx-%s-darwin-arm64.tar.gz", ver)
	extArchive := fmt.Sprintf("rungvx-%s-darwin-arm64-ext.tar.gz", ver)
	stdDigest := sha256.Sum256([]byte("standard-rungvx-archive-payload"))
	extDigest := sha256.Sum256([]byte("extended-rungvx-archive-payload"))
	wrongDigest := sha256.Sum256([]byte("tampered-payload"))

	defaultOpts := func() syntheticBundleOpts {
		san := fmt.Sprintf("%s@refs/tags/%s", gvxReleaseWorkflowURI, ver)
		return syntheticBundleOpts{
			sanURI:         san,
			issuer:         githubOIDCIssuer,
			buildSignerURI: san,
			sourceRepoURI:  gvxRepoURI,
			sourceRepoRef:  "refs/tags/" + ver,
			runnerEnv:      githubHostedRunner,
			predicateType:  slsaV1PredicateType,
			subjects: []syntheticSubject{
				{Name: "dist/" + stdArchive, SHA256: hex.EncodeToString(stdDigest[:])},
				{Name: "dist/" + extArchive, SHA256: hex.EncodeToString(extDigest[:])},
			},
		}
	}

	t.Run("valid multi-subject SLSA v1 provenance passes", func(t *testing.T) {
		t.Parallel()
		bundlePath, tm := writeSyntheticSigstoreBundle(t, defaultOpts())
		if err := VerifySLSAProvenance(bundlePath, stdArchive, stdDigest[:], ver, tm); err != nil {
			t.Fatalf("VerifySLSAProvenance(valid) unexpected error: %v", err)
		}
	})

	t.Run("multi-subject archiveName substitution attack rejected", func(t *testing.T) {
		t.Parallel()
		bundlePath, tm := writeSyntheticSigstoreBundle(t, defaultOpts())
		// Supply the -ext archive's valid digest while requesting the standard archive name.
		err := VerifySLSAProvenance(bundlePath, stdArchive, extDigest[:], ver, tm)
		if err == nil || !strings.Contains(err.Error(), "no statement subject matches archive") {
			t.Fatalf("expected subject name mismatch error, got: %v", err)
		}
	})

	t.Run("wrong predicateType rejected", func(t *testing.T) {
		t.Parallel()
		opts := defaultOpts()
		opts.predicateType = "https://slsa.dev/provenance/v0.2"
		bundlePath, tm := writeSyntheticSigstoreBundle(t, opts)
		err := VerifySLSAProvenance(bundlePath, stdArchive, stdDigest[:], ver, tm)
		if err == nil || !strings.Contains(err.Error(), "unexpected predicateType") {
			t.Fatalf("expected predicateType rejection, got: %v", err)
		}
	})

	t.Run("PR dry-run SourceRepositoryRef mismatch rejected", func(t *testing.T) {
		t.Parallel()
		opts := defaultOpts()
		opts.sourceRepoRef = "refs/pull/42/merge"
		bundlePath, tm := writeSyntheticSigstoreBundle(t, opts)
		if err := VerifySLSAProvenance(bundlePath, stdArchive, stdDigest[:], ver, tm); err == nil {
			t.Fatal("expected rejection for PR dry-run SourceRepositoryRef")
		}
	})

	t.Run("self-hosted RunnerEnvironment rejected", func(t *testing.T) {
		t.Parallel()
		opts := defaultOpts()
		opts.runnerEnv = "self-hosted"
		bundlePath, tm := writeSyntheticSigstoreBundle(t, opts)
		if err := VerifySLSAProvenance(bundlePath, stdArchive, stdDigest[:], ver, tm); err == nil {
			t.Fatal("expected rejection for self-hosted runner environment")
		}
	})

	t.Run("BuildSignerURI mismatch rejected", func(t *testing.T) {
		t.Parallel()
		opts := defaultOpts()
		opts.buildSignerURI = "https://github.com/gfire-sigs/gvx/.github/workflows/ci.yml@refs/tags/" + ver
		bundlePath, tm := writeSyntheticSigstoreBundle(t, opts)
		if err := VerifySLSAProvenance(bundlePath, stdArchive, stdDigest[:], ver, tm); err == nil {
			t.Fatal("expected rejection for BuildSignerURI mismatch")
		}
	})

	t.Run("digest mismatch rejected", func(t *testing.T) {
		t.Parallel()
		bundlePath, tm := writeSyntheticSigstoreBundle(t, defaultOpts())
		if err := VerifySLSAProvenance(bundlePath, stdArchive, wrongDigest[:], ver, tm); err == nil {
			t.Fatal("expected rejection for wrong archive digest")
		}
	})

	t.Run("input validation rejects malformed parameters", func(t *testing.T) {
		t.Parallel()
		bundlePath, tm := writeSyntheticSigstoreBundle(t, defaultOpts())
		if err := VerifySLSAProvenance("", stdArchive, stdDigest[:], ver, tm); err == nil {
			t.Fatal("expected error for empty bundlePath")
		}
		if err := VerifySLSAProvenance(bundlePath, "dist/"+stdArchive, stdDigest[:], ver, tm); err == nil {
			t.Fatal("expected error for archiveName with path separator")
		}
		if err := VerifySLSAProvenance(bundlePath, stdArchive, []byte("short"), ver, tm); err == nil {
			t.Fatal("expected error for wrong digest length")
		}
		if err := VerifySLSAProvenance(bundlePath, stdArchive, stdDigest[:], "invalid", tm); err == nil {
			t.Fatal("expected error for invalid version")
		}
	})
}

func TestInstallRungvxEndToEnd(t *testing.T) {
	t.Parallel()

	validTag := "v0.44.10022026122600"
	newerTag := "v0.44.10022026122605"
	oldTag := "v0.44.10022026122599"
	fakeBinary := []byte("#!/bin/sh\necho 'rungvx v0.44.10022026122600'\n")
	fakeBundle := []byte(`{"mediaType":"application/vnd.dev.sigstore.bundle.v0.3+json"}`)

	t.Run("happy path tar.gz", func(t *testing.T) {
		t.Parallel()
		assetName := fmt.Sprintf("rungvx-%s-linux-amd64.tar.gz", validTag)
		archiveBytes := buildTestTarGz(t, []tarEntry{
			{name: "rungvx-" + validTag + "-linux-amd64/", isDir: true},
			{name: "rungvx-" + validTag + "-linux-amd64/README.md", body: []byte("readme")},
			{name: "rungvx-" + validTag + "-linux-amd64/rungvx", body: fakeBinary},
		})
		sum := sha256.Sum256(archiveBytes)
		sumsBody := fmt.Sprintf("%x  %s\n", sum, assetName)

		srv := newFakeReleaseServer(t, validTag, map[string][]byte{
			assetName:                                archiveBytes,
			"SHA256SUMS":                             []byte(sumsBody),
			fmt.Sprintf("rungvx-%s.sigstore.json", validTag): fakeBundle,
		})
		defer srv.Close()

		destPath := filepath.Join(t.TempDir(), "bin", "rungvx")
		var verifierCalled bool
		var gotArchiveName string
		var gotHash []byte
		var gotVersion string
		var gotBundleContent []byte

		tag, err := InstallRungvx(context.Background(), InstallOptions{
			DestPath:       destPath,
			GOOS:           "linux",
			GOARCH:         "amd64",
			ReleaseAPIBase: srv.URL + "/releases",
			HTTPClient:     srv.Client(),
			VerifierFunc: func(bundlePath, archiveName string, archiveSHA256 []byte, version string) error {
				verifierCalled = true
				gotArchiveName = archiveName
				gotHash = append([]byte(nil), archiveSHA256...)
				gotVersion = version
				var readErr error
				gotBundleContent, readErr = os.ReadFile(bundlePath)
				return readErr
			},
		})
		if err != nil {
			t.Fatalf("InstallRungvx() unexpected error: %v", err)
		}
		if tag != validTag {
			t.Fatalf("InstallRungvx() tag = %q, want %q", tag, validTag)
		}
		if !verifierCalled {
			t.Fatal("expected VerifierFunc to be invoked")
		}
		if gotArchiveName != assetName {
			t.Fatalf("verifier received archiveName %q, want %q", gotArchiveName, assetName)
		}
		if !bytes.Equal(gotHash, sum[:]) {
			t.Fatalf("verifier received digest %x, want %x", gotHash, sum)
		}
		if gotVersion != validTag {
			t.Fatalf("verifier received version %q, want %q", gotVersion, validTag)
		}
		if !bytes.Equal(gotBundleContent, fakeBundle) {
			t.Fatalf("verifier bundle mismatch: got %q", string(gotBundleContent))
		}
		installed, err := os.ReadFile(destPath)
		if err != nil {
			t.Fatalf("read installed binary: %v", err)
		}
		if !bytes.Equal(installed, fakeBinary) {
			t.Fatalf("installed binary content mismatch")
		}
		if runtime.GOOS != "windows" {
			fi, err := os.Stat(destPath)
			if err != nil {
				t.Fatalf("stat installed binary: %v", err)
			}
			if fi.Mode().Perm() != 0o755 {
				t.Fatalf("installed binary mode = %o, want 0755", fi.Mode().Perm())
			}
		}
	})

	t.Run("happy path windows zip", func(t *testing.T) {
		t.Parallel()
		assetName := fmt.Sprintf("rungvx-%s-windows-amd64.zip", validTag)
		winBin := []byte("MZ-fake-windows-binary")
		archiveBytes := buildTestZip(t, []zipEntry{
			{name: "rungvx-" + validTag + "-windows-amd64/rungvx.exe", body: winBin},
			{name: "rungvx-" + validTag + "-windows-amd64/LICENSE", body: []byte("Apache-2.0")},
		})
		sum := sha256.Sum256(archiveBytes)
		sumsBody := fmt.Sprintf("%x  %s\n", sum, assetName)

		srv := newFakeReleaseServer(t, validTag, map[string][]byte{
			assetName:                                archiveBytes,
			"SHA256SUMS":                             []byte(sumsBody),
			fmt.Sprintf("rungvx-%s.sigstore.json", validTag): fakeBundle,
		})
		defer srv.Close()

		destPath := filepath.Join(t.TempDir(), "rungvx.exe")
		tag, err := InstallRungvx(context.Background(), InstallOptions{
			Version:        validTag,
			DestPath:       destPath,
			GOOS:           "windows",
			GOARCH:         "amd64",
			ReleaseAPIBase: srv.URL + "/releases",
			HTTPClient:     srv.Client(),
			VerifierFunc:   func(string, string, []byte, string) error { return nil },
		})
		if err != nil {
			t.Fatalf("InstallRungvx(zip) unexpected error: %v", err)
		}
		if tag != validTag {
			t.Fatalf("tag = %q, want %q", tag, validTag)
		}
		got, err := os.ReadFile(destPath)
		if err != nil || !bytes.Equal(got, winBin) {
			t.Fatalf("installed windows binary mismatch: err=%v", err)
		}
	})

	t.Run("sha256 mismatch refused", func(t *testing.T) {
		t.Parallel()
		assetName := fmt.Sprintf("rungvx-%s-linux-amd64.tar.gz", validTag)
		archiveBytes := buildTestTarGz(t, []tarEntry{
			{name: "rungvx", body: fakeBinary},
		})
		wrongSums := fmt.Sprintf("00112233445566778899bbccddeeff0000112233445566778899bbccddeeff00  %s\n", assetName)

		srv := newFakeReleaseServer(t, validTag, map[string][]byte{
			assetName:                                archiveBytes,
			"SHA256SUMS":                             []byte(wrongSums),
			fmt.Sprintf("rungvx-%s.sigstore.json", validTag): fakeBundle,
		})
		defer srv.Close()

		destPath := filepath.Join(t.TempDir(), "rungvx")
		verifierCalled := false
		_, err := InstallRungvx(context.Background(), InstallOptions{
			DestPath:       destPath,
			GOOS:           "linux",
			GOARCH:         "amd64",
			ReleaseAPIBase: srv.URL + "/releases",
			HTTPClient:     srv.Client(),
			VerifierFunc: func(string, string, []byte, string) error {
				verifierCalled = true
				return nil
			},
		})
		if err == nil || !strings.Contains(err.Error(), "SHA256 mismatch") {
			t.Fatalf("expected SHA256 mismatch error, got: %v", err)
		}
		if verifierCalled {
			t.Fatal("verifier must not be called when SHA256SUMS fails")
		}
		if _, statErr := os.Stat(destPath); !errors.Is(statErr, os.ErrNotExist) {
			t.Fatal("destination binary must not exist after SHA256 mismatch")
		}
	})

	t.Run("slsa provenance failure refused", func(t *testing.T) {
		t.Parallel()
		assetName := fmt.Sprintf("rungvx-%s-linux-amd64.tar.gz", validTag)
		archiveBytes := buildTestTarGz(t, []tarEntry{
			{name: "rungvx", body: fakeBinary},
		})
		sum := sha256.Sum256(archiveBytes)
		sumsBody := fmt.Sprintf("%x  %s\n", sum, assetName)

		srv := newFakeReleaseServer(t, validTag, map[string][]byte{
			assetName:                                archiveBytes,
			"SHA256SUMS":                             []byte(sumsBody),
			fmt.Sprintf("rungvx-%s.sigstore.json", validTag): fakeBundle,
		})
		defer srv.Close()

		destPath := filepath.Join(t.TempDir(), "rungvx")
		_, err := InstallRungvx(context.Background(), InstallOptions{
			DestPath:       destPath,
			GOOS:           "linux",
			GOARCH:         "amd64",
			ReleaseAPIBase: srv.URL + "/releases",
			HTTPClient:     srv.Client(),
			VerifierFunc: func(string, string, []byte, string) error {
				return errors.New("signature identity mismatch")
			},
		})
		if err == nil || !strings.Contains(err.Error(), "provenance verification failed") {
			t.Fatalf("expected provenance verification error, got: %v", err)
		}
		if _, statErr := os.Stat(destPath); !errors.Is(statErr, os.ErrNotExist) {
			t.Fatal("destination binary must not exist after provenance failure")
		}
	})

	t.Run("downgrade refused via latest", func(t *testing.T) {
		t.Parallel()
		srv := newFakeReleaseServer(t, oldTag, map[string][]byte{})
		defer srv.Close()

		destPath := filepath.Join(t.TempDir(), "rungvx")
		_, err := InstallRungvx(context.Background(), InstallOptions{
			DestPath:       destPath,
			GOOS:           "linux",
			GOARCH:         "amd64",
			ReleaseAPIBase: srv.URL + "/releases",
			HTTPClient:     srv.Client(),
			VerifierFunc:   func(string, string, []byte, string) error { return nil },
		})
		if err == nil || !strings.Contains(err.Error(), "older than minimum") {
			t.Fatalf("expected downgrade rejection, got: %v", err)
		}
	})

	t.Run("downgrade refused via explicit version", func(t *testing.T) {
		t.Parallel()
		destPath := filepath.Join(t.TempDir(), "rungvx")
		_, err := InstallRungvx(context.Background(), InstallOptions{
			Version:        oldTag,
			DestPath:       destPath,
			GOOS:           "linux",
			GOARCH:         "amd64",
			ReleaseAPIBase: "http://127.0.0.1:1/releases",
			VerifierFunc:   func(string, string, []byte, string) error { return nil },
		})
		if err == nil || !strings.Contains(err.Error(), "older than minimum") {
			t.Fatalf("expected immediate downgrade rejection, got: %v", err)
		}
	})

	t.Run("upgrade anti-rollback refuses downgrade below installed binary", func(t *testing.T) {
		t.Parallel()
		if runtime.GOOS == "windows" {
			t.Skip("shell script fixture requires unix")
		}
		dir := t.TempDir()
		destPath := filepath.Join(dir, "rungvx")
		installedScript := fmt.Sprintf("#!/bin/sh\necho 'rungvx %s'\n", newerTag)
		if err := os.WriteFile(destPath, []byte(installedScript), 0o755); err != nil {
			t.Fatal(err)
		}

		srv := newFakeReleaseServer(t, validTag, map[string][]byte{})
		defer srv.Close()

		_, err := InstallRungvx(context.Background(), InstallOptions{
			DestPath:       destPath,
			GOOS:           "linux",
			GOARCH:         "amd64",
			ReleaseAPIBase: srv.URL + "/releases",
			HTTPClient:     srv.Client(),
			VerifierFunc:   func(string, string, []byte, string) error { return nil },
		})
		if err == nil || !strings.Contains(err.Error(), "refusing upgrade downgrade") {
			t.Fatalf("expected upgrade anti-rollback error, got: %v", err)
		}
	})

	t.Run("https release API rejects http asset URL", func(t *testing.T) {
		t.Parallel()
		assetName := fmt.Sprintf("rungvx-%s-linux-amd64.tar.gz", validTag)
		tlsSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			rel := githubRelease{
				TagName: validTag,
				Assets: []githubAsset{
					{Name: assetName, BrowserDownloadURL: "http://127.0.0.1:80/" + assetName},
					{Name: "SHA256SUMS", BrowserDownloadURL: "https://127.0.0.1/SHA256SUMS"},
					{Name: fmt.Sprintf("rungvx-%s.sigstore.json", validTag), BrowserDownloadURL: "https://127.0.0.1/bundle"},
				},
			}
			_ = json.NewEncoder(w).Encode(rel)
		}))
		defer tlsSrv.Close()

		destPath := filepath.Join(t.TempDir(), "rungvx")
		_, err := InstallRungvx(context.Background(), InstallOptions{
			DestPath:       destPath,
			GOOS:           "linux",
			GOARCH:         "amd64",
			ReleaseAPIBase: tlsSrv.URL + "/releases",
			HTTPClient:     tlsSrv.Client(),
			VerifierFunc:   func(string, string, []byte, string) error { return nil },
		})
		if err == nil || !strings.Contains(err.Error(), "must use https scheme") {
			t.Fatalf("expected https scheme error, got: %v", err)
		}
	})

	t.Run("https release API blocks redirect downgrade to http", func(t *testing.T) {
		t.Parallel()
		plainSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			_, _ = w.Write([]byte("insecure-content"))
		}))
		defer plainSrv.Close()

		assetName := fmt.Sprintf("rungvx-%s-linux-amd64.tar.gz", validTag)
		var tlsSrv *httptest.Server
		tlsSrv = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch r.URL.Path {
			case "/releases/latest":
				rel := githubRelease{
					TagName: validTag,
					Assets: []githubAsset{
						{Name: assetName, BrowserDownloadURL: tlsSrv.URL + "/dl/" + assetName},
						{Name: "SHA256SUMS", BrowserDownloadURL: tlsSrv.URL + "/dl/SHA256SUMS"},
						{Name: fmt.Sprintf("rungvx-%s.sigstore.json", validTag), BrowserDownloadURL: tlsSrv.URL + "/dl/bundle"},
					},
				}
				_ = json.NewEncoder(w).Encode(rel)
			default:
				http.Redirect(w, r, plainSrv.URL+"/downgraded", http.StatusFound)
			}
		}))
		defer tlsSrv.Close()

		destPath := filepath.Join(t.TempDir(), "rungvx")
		_, err := InstallRungvx(context.Background(), InstallOptions{
			DestPath:       destPath,
			GOOS:           "linux",
			GOARCH:         "amd64",
			ReleaseAPIBase: tlsSrv.URL + "/releases",
			HTTPClient:     tlsSrv.Client(),
			VerifierFunc:   func(string, string, []byte, string) error { return nil },
		})
		if err == nil || !strings.Contains(err.Error(), "redirect blocked") {
			t.Fatalf("expected redirect downgrade rejection, got: %v", err)
		}
	})

	t.Run("validateDownloadURL enforces trusted GitHub hosts", func(t *testing.T) {
		t.Parallel()
		for _, okURL := range []string{
			"https://api.github.com/repos/gfire-sigs/gvx/releases/latest",
			"https://github.com/gfire-sigs/gvx/releases/download/v1/asset.tar.gz",
			"https://objects.githubusercontent.com/github-production-release-asset/foo",
			"https://release-assets.githubusercontent.com/bar",
		} {
			if err := validateDownloadURL(okURL, true, true); err != nil {
				t.Fatalf("validateDownloadURL(%q) unexpected error: %v", okURL, err)
			}
		}
		for _, badURL := range []string{
			"http://github.com/gfire-sigs/gvx/releases/download/v1/asset.tar.gz",
			"https://evil.example/asset.tar.gz",
			"https://evilgithubusercontent.com/asset.tar.gz",
			"ftp://github.com/asset.tar.gz",
		} {
			if err := validateDownloadURL(badURL, true, true); err == nil {
				t.Fatalf("validateDownloadURL(%q) = nil, want error", badURL)
			}
		}
	})

	t.Run("tar-slip traversal refused", func(t *testing.T) {
		t.Parallel()
		assetName := fmt.Sprintf("rungvx-%s-linux-amd64.tar.gz", validTag)
		archiveBytes := buildTestTarGz(t, []tarEntry{
			{name: "rungvx-" + validTag + "-linux-amd64/rungvx", body: fakeBinary},
			{name: "../../escape", body: []byte("pwn")},
		})
		sum := sha256.Sum256(archiveBytes)
		sumsBody := fmt.Sprintf("%x  %s\n", sum, assetName)

		srv := newFakeReleaseServer(t, validTag, map[string][]byte{
			assetName:                                archiveBytes,
			"SHA256SUMS":                             []byte(sumsBody),
			fmt.Sprintf("rungvx-%s.sigstore.json", validTag): fakeBundle,
		})
		defer srv.Close()

		destPath := filepath.Join(t.TempDir(), "rungvx")
		_, err := InstallRungvx(context.Background(), InstallOptions{
			DestPath:       destPath,
			GOOS:           "linux",
			GOARCH:         "amd64",
			ReleaseAPIBase: srv.URL + "/releases",
			HTTPClient:     srv.Client(),
			VerifierFunc:   func(string, string, []byte, string) error { return nil },
		})
		if err == nil || !strings.Contains(err.Error(), "path traversal") {
			t.Fatalf("expected tar-slip rejection, got: %v", err)
		}
		if _, statErr := os.Stat(destPath); !errors.Is(statErr, os.ErrNotExist) {
			t.Fatal("destination binary must not exist after tar-slip rejection")
		}
	})

	t.Run("tar symlink refused", func(t *testing.T) {
		t.Parallel()
		assetName := fmt.Sprintf("rungvx-%s-linux-amd64.tar.gz", validTag)
		archiveBytes := buildTestTarGz(t, []tarEntry{
			{name: "rungvx", linkTarget: "/bin/sh"},
		})
		sum := sha256.Sum256(archiveBytes)
		sumsBody := fmt.Sprintf("%x  %s\n", sum, assetName)

		srv := newFakeReleaseServer(t, validTag, map[string][]byte{
			assetName:                                archiveBytes,
			"SHA256SUMS":                             []byte(sumsBody),
			fmt.Sprintf("rungvx-%s.sigstore.json", validTag): fakeBundle,
		})
		defer srv.Close()

		destPath := filepath.Join(t.TempDir(), "rungvx")
		_, err := InstallRungvx(context.Background(), InstallOptions{
			DestPath:       destPath,
			GOOS:           "linux",
			GOARCH:         "amd64",
			ReleaseAPIBase: srv.URL + "/releases",
			HTTPClient:     srv.Client(),
			VerifierFunc:   func(string, string, []byte, string) error { return nil },
		})
		if err == nil || !strings.Contains(err.Error(), "disallowed link") {
			t.Fatalf("expected tar symlink rejection, got: %v", err)
		}
	})

	t.Run("zip-slip traversal refused", func(t *testing.T) {
		t.Parallel()
		assetName := fmt.Sprintf("rungvx-%s-windows-amd64.zip", validTag)
		archiveBytes := buildTestZip(t, []zipEntry{
			{name: `..\..\evil.exe`, body: []byte("bad")},
			{name: "rungvx.exe", body: []byte("MZ")},
		})
		sum := sha256.Sum256(archiveBytes)
		sumsBody := fmt.Sprintf("%x  %s\n", sum, assetName)

		srv := newFakeReleaseServer(t, validTag, map[string][]byte{
			assetName:                                archiveBytes,
			"SHA256SUMS":                             []byte(sumsBody),
			fmt.Sprintf("rungvx-%s.sigstore.json", validTag): fakeBundle,
		})
		defer srv.Close()

		destPath := filepath.Join(t.TempDir(), "rungvx.exe")
		_, err := InstallRungvx(context.Background(), InstallOptions{
			DestPath:       destPath,
			GOOS:           "windows",
			GOARCH:         "amd64",
			ReleaseAPIBase: srv.URL + "/releases",
			HTTPClient:     srv.Client(),
			VerifierFunc:   func(string, string, []byte, string) error { return nil },
		})
		if err == nil || !strings.Contains(err.Error(), "path traversal") {
			t.Fatalf("expected zip-slip rejection, got: %v", err)
		}
	})
}

func TestBuildRunArgsAllModes(t *testing.T) {
	t.Parallel()

	baseSpec := func() RunSpec {
		return RunSpec{
			RungvxBin:     "/usr/local/bin/rungvx",
			ImageRef:      "ghcr.io/gosuda/cohotfs-baseimages/dev-cli@sha256:00112233445566778899bbccddeeff0000112233445566778899bbccddeeff00",
			CacheDir:      "/var/cache/gvx-layers",
			VolumeDir:     "/var/lib/cohotfs/volumes",
			ControlSock:   "/tmp/cohotfs-1000/ws01/ctrl.sock",
			WSID:          "k7m2p9q4r8x1",
			RootVolume:    "k7m2p9q4r8x1-root",
			HomeVolume:    "k7m2p9q4r8x1-home",
			HomeSize:      "8GiB",
			WorkVolume:    "k7m2p9q4r8x1-work",
			WorkSize:      "32GiB",
			TmpSize:       "1GiB",
			CPUs:          4,
			Memory:        "8GiB",
			PIDsLimit:     4096,
			AuthMode:      "broker",
			L3SockPath:    "/tmp/cohotfs-1000/ws01/l3.sock",
			NATPolicyPath: "/tmp/cohotfs-1000/ws01/nat-policy.json",
			HostDNS:       []string{"1.1.1.1", "8.8.8.8"},
			EnvFile:       "/tmp/cohotfs-1000/ws01/env",
			ShimHostPath:  "/var/lib/cohotfs/shims/cohotfs-shim-v2",
			BootJSONPath:  "/tmp/cohotfs-1000/ws01/boot.json",
			ProfileCAPath: "/tmp/cohotfs-1000/ws01/profile-ca.crt",
			Hostname:      "ws-backend",
			Workdir:       "/workspace",
		}
	}

	t.Run("broker active with explicit -image and normalized sizes", func(t *testing.T) {
		t.Parallel()
		spec := baseSpec()
		args, err := BuildRunArgs(spec, 8)
		if err != nil {
			t.Fatalf("BuildRunArgs(broker) error: %v", err)
		}

		assertHasSeq(t, args, "run", "--pull=never", "-u", "0:0")
		assertHasSeq(t, args, "-cache-dir", spec.CacheDir)
		assertHasSeq(t, args, "-volume-dir", spec.VolumeDir)
		assertHasSeq(t, args, "-S", spec.ControlSock)
		assertHasSeq(t, args, "-rootfs-volume", spec.RootVolume)
		assertHasSeq(t, args, "--tmpfs", "/run:size=64m")
		assertHasSeq(t, args, "--tmpfs", "/tmp:size=1g")
		assertHasSeq(t, args, "--tmpfs", "/var/tmp:size=1g")
		assertHasSeq(t, args, "--mount", "type=volume,src=k7m2p9q4r8x1-home,dst=/home/dev,size=8g,noatime")
		assertHasSeq(t, args, "--mount", "type=volume,src=k7m2p9q4r8x1-work,dst=/workspace,size=32g,noatime")
		assertHasSeq(t, args, "--mount", "type=bind,src="+spec.ShimHostPath+",dst=/run/cohotfs/bin/cohotfs-shim,readonly")
		assertHasSeq(t, args, "--mount", "type=bind,src="+spec.BootJSONPath+",dst=/run/cohotfs/boot.json,readonly")
		assertHasSeq(t, args, "--mount", "type=bind,src="+spec.ProfileCAPath+",dst=/run/cohotfs/profile-ca.crt,readonly")
		assertHasSeq(t, args, "--env-file", spec.EnvFile)
		assertHasSeq(t, args, "--privileged=false", "--allow-suid=true")
		assertHasSeq(t, args, "-net=link,layer=l3,socket="+spec.L3SockPath)
		assertHasSeq(t, args, "--cpus", "4")
		assertHasSeq(t, args, "--memory", "8g")
		assertHasSeq(t, args, "--pids-limit", "4096")
		assertHasSeq(t, args, "--entrypoint", "/run/cohotfs/bin/cohotfs-shim", "-image", spec.ImageRef, "--", "init")

		if slices.Contains(args, "--host-dns") {
			t.Fatalf("broker L3 mode must not pass --host-dns: %v", args)
		}

		// Verify /run tmpfs precedes all /run/cohotfs/* bind mounts.
		runTmpfsIdx := slices.Index(args, "/run:size=64m")
		shimBindIdx := slices.Index(args, "type=bind,src="+spec.ShimHostPath+",dst=/run/cohotfs/bin/cohotfs-shim,readonly")
		bootBindIdx := slices.Index(args, "type=bind,src="+spec.BootJSONPath+",dst=/run/cohotfs/boot.json,readonly")
		caBindIdx := slices.Index(args, "type=bind,src="+spec.ProfileCAPath+",dst=/run/cohotfs/profile-ca.crt,readonly")
		if !(runTmpfsIdx >= 0 && runTmpfsIdx < shimBindIdx && shimBindIdx < bootBindIdx && bootBindIdx < caBindIdx) {
			t.Fatalf("unexpected mount order: runTmpfs=%d shim=%d boot=%d ca=%d", runTmpfsIdx, shimBindIdx, bootBindIdx, caBindIdx)
		}

		// Verify every bind mount in args is strictly readonly.
		for _, a := range args {
			if strings.HasPrefix(a, "type=bind,") && !strings.HasSuffix(a, ",readonly") {
				t.Fatalf("bind mount missing readonly: %q", a)
			}
		}
	})

	t.Run("broker detached keeps L3 but drops CA and env-file", func(t *testing.T) {
		t.Parallel()
		spec := baseSpec()
		spec.Detached = true
		spec.ProfileCAPath = ""
		spec.EnvFile = ""
		args, err := BuildRunArgs(spec, 8)
		if err != nil {
			t.Fatalf("BuildRunArgs(broker detached) error: %v", err)
		}
		assertHasSeq(t, args, "-net=link,layer=l3,socket="+spec.L3SockPath)
		assertHasSeq(t, args, "--privileged=false", "--allow-suid=true")
		if slices.Contains(args, "--env-file") {
			t.Fatalf("detached broker must not include --env-file: %v", args)
		}
		for _, a := range args {
			if strings.Contains(a, "profile-ca.crt") {
				t.Fatalf("detached broker must not mount profile-ca.crt: %v", args)
			}
		}
	})

	t.Run("broker detached and network_cut uses -net=none", func(t *testing.T) {
		t.Parallel()
		spec := baseSpec()
		spec.Detached = true
		spec.NetworkCut = true
		spec.L3SockPath = ""
		spec.ProfileCAPath = ""
		spec.EnvFile = ""
		args, err := BuildRunArgs(spec, 8)
		if err != nil {
			t.Fatalf("BuildRunArgs(broker network_cut) error: %v", err)
		}
		assertHasSeq(t, args, "-net=none")
		if slices.Contains(args, "--env-file") {
			t.Fatalf("network_cut broker must not include --env-file")
		}
	})

	t.Run("broker network_cut without detached rejected", func(t *testing.T) {
		t.Parallel()
		spec := baseSpec()
		spec.Detached = false
		spec.NetworkCut = true
		if _, err := BuildRunArgs(spec, 8); err == nil {
			t.Fatal("expected error for broker network_cut=true with detached=false")
		}
	})

	t.Run("self mode default isolates LAN and applies NAT policy and host-dns", func(t *testing.T) {
		t.Parallel()
		spec := baseSpec()
		spec.AuthMode = "self"
		args, err := BuildRunArgs(spec, 8)
		if err != nil {
			t.Fatalf("BuildRunArgs(self) error: %v", err)
		}
		assertHasSeq(t, args, "-net=nat,isolate-lan,policy="+spec.NATPolicyPath)
		assertHasSeq(t, args, "--host-dns", "1.1.1.1", "--host-dns", "8.8.8.8")
		assertHasSeq(t, args, "--privileged=false", "--allow-suid=true")
		if slices.Contains(args, "--env-file") {
			t.Fatalf("self mode must not pass --env-file")
		}
		for _, a := range args {
			if strings.Contains(a, "profile-ca.crt") {
				t.Fatalf("self mode must not mount profile-ca.crt")
			}
		}
	})

	t.Run("self mode allow-lan without custom policy", func(t *testing.T) {
		t.Parallel()
		spec := baseSpec()
		spec.AuthMode = "self"
		spec.AllowLAN = true
		spec.NATPolicyPath = ""
		args, err := BuildRunArgs(spec, 8)
		if err != nil {
			t.Fatalf("BuildRunArgs(self allow-lan) error: %v", err)
		}
		assertHasSeq(t, args, "-net=nat")
	})

	t.Run("self mode missing nat-policy without allow-lan rejected", func(t *testing.T) {
		t.Parallel()
		spec := baseSpec()
		spec.AuthMode = "self"
		spec.AllowLAN = false
		spec.NATPolicyPath = ""
		if _, err := BuildRunArgs(spec, 8); err == nil {
			t.Fatal("expected error when NATPolicyPath missing in self mode with AllowLAN=false")
		}
	})

	t.Run("none mode default blocks net and suid", func(t *testing.T) {
		t.Parallel()
		spec := baseSpec()
		spec.AuthMode = "none"
		args, err := BuildRunArgs(spec, 8)
		if err != nil {
			t.Fatalf("BuildRunArgs(none) error: %v", err)
		}
		assertHasSeq(t, args, "-net=none")
		assertHasSeq(t, args, "--privileged=false")
		if slices.Contains(args, "--allow-suid=true") {
			t.Fatalf("none mode must not pass --allow-suid=true: %v", args)
		}
		if slices.Contains(args, "--host-dns") {
			t.Fatalf("none mode without allow-net must not pass --host-dns")
		}
	})

	t.Run("none mode allow-net enables NAT policy but keeps suid blocked", func(t *testing.T) {
		t.Parallel()
		spec := baseSpec()
		spec.AuthMode = "none"
		spec.AllowNet = true
		args, err := BuildRunArgs(spec, 8)
		if err != nil {
			t.Fatalf("BuildRunArgs(none allow-net) error: %v", err)
		}
		assertHasSeq(t, args, "-net=nat,isolate-lan,policy="+spec.NATPolicyPath)
		assertHasSeq(t, args, "--host-dns", "1.1.1.1")
		if slices.Contains(args, "--allow-suid=true") {
			t.Fatalf("none mode with allow-net must not pass --allow-suid=true")
		}
	})

	t.Run("cpu clamping and negative CPU rejection", func(t *testing.T) {
		t.Parallel()
		clampCases := []struct {
			cfgCPUs  int
			hostCPUs int
			want     string
		}{
			{cfgCPUs: 8, hostCPUs: 4, want: "4"},
			{cfgCPUs: 0, hostCPUs: 8, want: "4"},
			{cfgCPUs: 0, hostCPUs: 2, want: "2"},
			{cfgCPUs: 2, hostCPUs: 8, want: "2"},
		}
		for _, tc := range clampCases {
			spec := baseSpec()
			spec.CPUs = tc.cfgCPUs
			args, err := BuildRunArgs(spec, tc.hostCPUs)
			if err != nil {
				t.Fatalf("BuildRunArgs(cpus=%d, host=%d) error: %v", tc.cfgCPUs, tc.hostCPUs, err)
			}
			assertHasSeq(t, args, "--cpus", tc.want)
		}

		neg := baseSpec()
		neg.CPUs = -1
		if _, err := BuildRunArgs(neg, 8); err == nil {
			t.Fatal("expected error for negative CPUs")
		}
	})

	t.Run("validation errors and injection defenses", func(t *testing.T) {
		t.Parallel()
		mutations := []struct {
			name   string
			mutate func(*RunSpec)
		}{
			{"home size not multiple of 16 MiB", func(s *RunSpec) { s.HomeSize = "24m" }},
			{"work size not multiple of 16 MiB", func(s *RunSpec) { s.WorkSize = "10m" }},
			{"work size exceeds 64 TiB", func(s *RunSpec) { s.WorkSize = "65t" }},
			{"memory below 6 MiB", func(s *RunSpec) { s.Memory = "4m" }},
			{"root volume with .ext4 suffix", func(s *RunSpec) { s.RootVolume = "ws-root.ext4" }},
			{"root volume with leading dash", func(s *RunSpec) { s.RootVolume = "-evil" }},
			{"root volume with path separator", func(s *RunSpec) { s.RootVolume = "/tmp/ws-root" }},
			{"shim path comma injection", func(s *RunSpec) { s.ShimHostPath = "/tmp/shim,readonly=false" }},
			{"shim path equals injection", func(s *RunSpec) { s.ShimHostPath = "/tmp/shim=bad" }},
			{"shim path double-quote injection", func(s *RunSpec) { s.ShimHostPath = `/tmp/"shim"` }},
			{"shim path single-quote injection", func(s *RunSpec) { s.ShimHostPath = `/tmp/'shim'` }},
			{"shim path control char", func(s *RunSpec) { s.ShimHostPath = "/tmp/shim\x07" }},
			{"boot json DEL char", func(s *RunSpec) { s.BootJSONPath = "/tmp/boot\x7f.json" }},
			{"nat policy wrong extension", func(s *RunSpec) { s.AuthMode = "self"; s.NATPolicyPath = "/tmp/nat-policy.txt" }},
			{"hostname literal double dash", func(s *RunSpec) { s.Hostname = "--" }},
			{"workdir literal double dash", func(s *RunSpec) { s.Workdir = "--" }},
			{"control sock literal double dash", func(s *RunSpec) { s.ControlSock = "--" }},
			{"host DNS literal double dash", func(s *RunSpec) { s.HostDNS = []string{"--"} }},
			{"host DNS non-IP value", func(s *RunSpec) { s.HostDNS = []string{"dns.example.com"} }},
			{"image ref flag injection", func(s *RunSpec) { s.ImageRef = "--privileged" }},
			{"negative pids limit", func(s *RunSpec) { s.PIDsLimit = -1 }},
			{"unsupported auth mode", func(s *RunSpec) { s.AuthMode = "magic" }},
		}
		for _, tc := range mutations {
			t.Run(tc.name, func(t *testing.T) {
				t.Parallel()
				spec := baseSpec()
				tc.mutate(&spec)
				if _, err := BuildRunArgs(spec, 8); err == nil {
					t.Fatalf("BuildRunArgs(%s) succeeded, want error", tc.name)
				}
			})
		}
	})
}

func TestBuildOtherRungvxCommandArgs(t *testing.T) {
	t.Parallel()

	got, err := BuildImageInspectArgs("/cache", "alpine:3.20")
	if err != nil {
		t.Fatalf("BuildImageInspectArgs error: %v", err)
	}
	if want := []string{"image", "inspect", "-cache-dir", "/cache", "--", "alpine:3.20"}; !reflect.DeepEqual(got, want) {
		t.Fatalf("BuildImageInspectArgs = %v, want %v", got, want)
	}
	if _, err := BuildImageInspectArgs("/cache", "-flag"); err == nil {
		t.Fatal("BuildImageInspectArgs must reject leading '-' image ref")
	}

	got, err = BuildPullArgs("/cache", "alpine:3.20", []string{"1.1.1.1", "8.8.8.8:53"})
	if err != nil {
		t.Fatalf("BuildPullArgs error: %v", err)
	}
	if want := []string{"pull", "-cache-dir", "/cache", "--host-dns", "1.1.1.1", "--host-dns", "8.8.8.8:53", "--", "alpine:3.20"}; !reflect.DeepEqual(got, want) {
		t.Fatalf("BuildPullArgs = %v, want %v", got, want)
	}
	if _, err := BuildPullArgs("/cache", "--bad", nil); err == nil {
		t.Fatal("BuildPullArgs must reject leading '-' image ref")
	}
	if _, err := BuildPullArgs("/cache", "alpine:3.20", []string{"--"}); err == nil {
		t.Fatal("BuildPullArgs must reject literal '--' host DNS")
	}
	if _, err := BuildPullArgs("/cache", "alpine:3.20", []string{"not-an-ip"}); err == nil {
		t.Fatal("BuildPullArgs must reject non-IP host DNS")
	}

	got, err = BuildExecArgs("/rt/ctrl.sock", "dev", "/workspace", true, true, []string{"ls", "-la"})
	if err != nil {
		t.Fatalf("BuildExecArgs error: %v", err)
	}
	if want := []string{"exec", "-S", "/rt/ctrl.sock", "-i", "-t", "-u", "dev", "-w", "/workspace", "--", "ls", "-la"}; !reflect.DeepEqual(got, want) {
		t.Fatalf("BuildExecArgs = %v, want %v", got, want)
	}
	if _, err := BuildExecArgs("--", "dev", "/workspace", false, false, []string{"id"}); err == nil {
		t.Fatal("BuildExecArgs must reject literal '--' ctrlSock")
	}
	if _, err := BuildExecArgs("/rt/ctrl.sock", "--", "/workspace", false, false, []string{"id"}); err == nil {
		t.Fatal("BuildExecArgs must reject literal '--' user")
	}
	if _, err := BuildExecArgs("/rt/ctrl.sock", "dev", "--", false, false, []string{"id"}); err == nil {
		t.Fatal("BuildExecArgs must reject literal '--' workdir")
	}

	got, err = BuildPortForwardArgs("/rt/ctrl.sock", []string{"127.0.0.1:8080:3000"})
	if err != nil {
		t.Fatalf("BuildPortForwardArgs error: %v", err)
	}
	if want := []string{"port-forward", "-S", "/rt/ctrl.sock", "--", "127.0.0.1:8080:3000"}; !reflect.DeepEqual(got, want) {
		t.Fatalf("BuildPortForwardArgs = %v, want %v", got, want)
	}
	if _, err := BuildPortForwardArgs("/rt/ctrl.sock", []string{"--address=0.0.0.0"}); err == nil {
		t.Fatal("BuildPortForwardArgs must reject leading '-' spec")
	}

	got, err = BuildStopArgs("/rt/ctrl.sock", 15)
	if err != nil {
		t.Fatalf("BuildStopArgs(15) error: %v", err)
	}
	if want := []string{"stop", "-S", "/rt/ctrl.sock", "-t", "15s"}; !reflect.DeepEqual(got, want) {
		t.Fatalf("BuildStopArgs(15) = %v, want %v", got, want)
	}
	got, err = BuildStopArgs("/rt/ctrl.sock", 0)
	if err != nil {
		t.Fatalf("BuildStopArgs(0) error: %v", err)
	}
	if want := []string{"stop", "-S", "/rt/ctrl.sock"}; !reflect.DeepEqual(got, want) {
		t.Fatalf("BuildStopArgs(0) = %v, want %v", got, want)
	}
	if _, err := BuildStopArgs("/rt/ctrl.sock", -1); err == nil {
		t.Fatal("BuildStopArgs must reject negative timeout")
	}

	got, err = BuildVolumeCompactArgs("/vols", "ws-home", "ws-work")
	if err != nil {
		t.Fatalf("BuildVolumeCompactArgs error: %v", err)
	}
	if want := []string{"volume", "compact", "-volume-dir", "/vols", "--", "ws-home", "ws-work"}; !reflect.DeepEqual(got, want) {
		t.Fatalf("BuildVolumeCompactArgs = %v, want %v", got, want)
	}
	if _, err := BuildVolumeCompactArgs("/vols", "-bad-vol"); err == nil {
		t.Fatal("BuildVolumeCompactArgs must reject leading '-' volume name")
	}

	got, err = BuildVolumeRmArgs("/vols", true, "ws-root")
	if err != nil {
		t.Fatalf("BuildVolumeRmArgs(force) error: %v", err)
	}
	if want := []string{"volume", "rm", "-volume-dir", "/vols", "-f", "--", "ws-root"}; !reflect.DeepEqual(got, want) {
		t.Fatalf("BuildVolumeRmArgs(force) = %v, want %v", got, want)
	}
	got, err = BuildVolumeRmArgs("/vols", false, "ws-root")
	if err != nil {
		t.Fatalf("BuildVolumeRmArgs(no-force) error: %v", err)
	}
	if want := []string{"volume", "rm", "-volume-dir", "/vols", "--", "ws-root"}; !reflect.DeepEqual(got, want) {
		t.Fatalf("BuildVolumeRmArgs(no-force) = %v, want %v", got, want)
	}
	if _, err := BuildVolumeRmArgs("/vols", false, "--all"); err == nil {
		t.Fatal("BuildVolumeRmArgs must reject leading '-' volume name")
	}
}

func TestEnsureImageCached(t *testing.T) {
	t.Parallel()
	if runtime.GOOS == "windows" {
		t.Skip("shell script fixture requires unix")
	}

	digest := "sha256:00112233445566778899bbccddeeff0000112233445566778899bbccddeeff00"
	repo := "ghcr.io/gosuda/cohotfs-baseimages/dev-cli"
	ref := repo + ":stable"
	wantCanonical := repo + "@" + digest

	t.Run("cache hit skips pull", func(t *testing.T) {
		t.Parallel()
		dir := t.TempDir()
		bin := filepath.Join(dir, "rungvx")
		script := fmt.Sprintf(`#!/bin/sh
if [ "$1" = "image" ] && [ "$2" = "inspect" ]; then
  printf '[{"Id":"%s","RepoTags":["%s"],"RepoDigests":["%s"]}]\n'
  exit 0
fi
echo "unexpected pull" >&2
exit 1
`, digest, ref, wantCanonical)
		if err := os.WriteFile(bin, []byte(script), 0o755); err != nil {
			t.Fatal(err)
		}

		pullStarted := false
		got, err := EnsureImageCached(context.Background(), bin, dir, ref, []string{"1.1.1.1"}, func() {
			pullStarted = true
		})
		if err != nil {
			t.Fatalf("EnsureImageCached() error: %v", err)
		}
		if pullStarted {
			t.Fatal("onPullStart must not be called on cache hit")
		}
		if got != wantCanonical {
			t.Fatalf("EnsureImageCached() = %q, want %q", got, wantCanonical)
		}
	})

	t.Run("cache miss pulls then inspects", func(t *testing.T) {
		t.Parallel()
		dir := t.TempDir()
		marker := filepath.Join(dir, "pulled")
		argsLog := filepath.Join(dir, "pull-args.txt")
		bin := filepath.Join(dir, "rungvx")
		script := fmt.Sprintf(`#!/bin/sh
if [ "$1" = "image" ] && [ "$2" = "inspect" ]; then
  if [ -f "%s" ]; then
    printf '[{"Id":"%s","RepoTags":["%s"],"RepoDigests":["%s"]}]\n'
    exit 0
  fi
  echo "not cached" >&2
  exit 1
fi
if [ "$1" = "pull" ]; then
  printf '%%s\n' "$@" > "%s"
  touch "%s"
  exit 0
fi
exit 2
`, marker, digest, ref, wantCanonical, argsLog, marker)
		if err := os.WriteFile(bin, []byte(script), 0o755); err != nil {
			t.Fatal(err)
		}

		pullCount := 0
		got, err := EnsureImageCached(context.Background(), bin, dir, ref, []string{"1.1.1.1", "8.8.8.8"}, func() {
			pullCount++
		})
		if err != nil {
			t.Fatalf("EnsureImageCached() error: %v", err)
		}
		if pullCount != 1 {
			t.Fatalf("onPullStart count = %d, want 1", pullCount)
		}
		if got != wantCanonical {
			t.Fatalf("EnsureImageCached() = %q, want %q", got, wantCanonical)
		}
		logged, err := os.ReadFile(argsLog)
		if err != nil {
			t.Fatalf("read pull args log: %v", err)
		}
		if !strings.Contains(string(logged), "--host-dns\n1.1.1.1\n--host-dns\n8.8.8.8\n--\n"+ref+"\n") {
			t.Fatalf("pull args missing expected flags and -- separator: %q", string(logged))
		}
	})
}

func TestExtractCanonicalDigestRef(t *testing.T) {
	t.Parallel()

	digestOne := "sha256:00112233445566778899bbccddeeff0000112233445566778899bbccddeeff00"
	digestTwo := "sha256:ffeeddccbb99887766554433221100ffffeeddccbb99887766554433221100ff"

	t.Run("symmetric Docker Hub familiar name normalization", func(t *testing.T) {
		t.Parallel()
		// Inspect emits short familiar name while caller requests fully qualified index.docker.io or registry-1.docker.io name.
		raw := fmt.Sprintf(`[{"Id":"%s","RepoDigests":["alpine@%s"]}]`, digestOne, digestTwo)
		got, err := extractCanonicalDigestRef([]byte(raw), "index.docker.io/library/alpine:3.20")
		if err != nil {
			t.Fatalf("extractCanonicalDigestRef(index.docker.io) error: %v", err)
		}
		if want := "docker.io/library/alpine@" + digestTwo; got != want {
			t.Fatalf("got %q, want %q", got, want)
		}

		got, err = extractCanonicalDigestRef([]byte(raw), "registry-1.docker.io/library/alpine:3.20")
		if err != nil {
			t.Fatalf("extractCanonicalDigestRef(registry-1.docker.io) error: %v", err)
		}
		if want := "docker.io/library/alpine@" + digestTwo; got != want {
			t.Fatalf("got %q, want %q", got, want)
		}

		rawReg1 := fmt.Sprintf(`[{"Id":"%s","RepoDigests":["registry-1.docker.io/library/alpine@%s"]}]`, digestOne, digestTwo)
		got, err = extractCanonicalDigestRef([]byte(rawReg1), "alpine:3.20")
		if err != nil {
			t.Fatalf("extractCanonicalDigestRef(alpine vs registry-1.docker.io) error: %v", err)
		}
		if want := "docker.io/library/alpine@" + digestTwo; got != want {
			t.Fatalf("got %q, want %q", got, want)
		}

		// Two-segment Docker Hub user/repo normalization.
		rawTwo := fmt.Sprintf(`{"Id":"%s","RepoDigests":["index.docker.io/myorg/app@%s"]}`, digestOne, digestTwo)
		got, err = extractCanonicalDigestRef([]byte(rawTwo), "myorg/app:v1")
		if err != nil {
			t.Fatalf("extractCanonicalDigestRef(single object) error: %v", err)
		}
		if want := "docker.io/myorg/app@" + digestTwo; got != want {
			t.Fatalf("got %q, want %q", got, want)
		}
	})

	t.Run("pinned digest verified and never overwritten by RepoDigests[0]", func(t *testing.T) {
		t.Parallel()
		raw := fmt.Sprintf(`[{"Id":"%s","RepoDigests":["ghcr.io/org/app@%s","ghcr.io/org/app@%s"]}]`, digestOne, digestOne, digestTwo)
		got, err := extractCanonicalDigestRef([]byte(raw), "ghcr.io/org/app@"+digestTwo)
		if err != nil {
			t.Fatalf("extractCanonicalDigestRef(pinned match) error: %v", err)
		}
		if want := "ghcr.io/org/app@" + digestTwo; got != want {
			t.Fatalf("got %q, want %q", got, want)
		}

		rawOnlyOne := fmt.Sprintf(`[{"Id":"%s","RepoDigests":["ghcr.io/org/app@%s"]}]`, digestOne, digestOne)
		if got, err := extractCanonicalDigestRef([]byte(rawOnlyOne), "ghcr.io/org/app@"+digestTwo); err == nil {
			t.Fatalf("expected error when pinned digest absent from RepoDigests, got %q", got)
		}
	})

	t.Run("never fabricates repo@Id when RepoDigests is empty or mismatched", func(t *testing.T) {
		t.Parallel()
		rawEmpty := fmt.Sprintf(`[{"Id":"%s","RepoDigests":[]}]`, digestTwo)
		if got, err := extractCanonicalDigestRef([]byte(rawEmpty), "localhost:5000/org/app:v2"); err == nil {
			t.Fatalf("expected error instead of fabricating repo@Id, got %q", got)
		}

		rawUnrelated := fmt.Sprintf(`[{"Id":"%s","RepoDigests":["other.registry/other@%s"]}]`, digestOne, digestTwo)
		if got, err := extractCanonicalDigestRef([]byte(rawUnrelated), "ghcr.io/org/app:latest"); err == nil {
			t.Fatalf("expected error for unrelated RepoDigests, got %q", got)
		}
	})

	t.Run("strict sha256 lowercase 64-hex validation", func(t *testing.T) {
		t.Parallel()
		upperHex := strings.ToUpper(strings.TrimPrefix(digestTwo, "sha256:"))
		rawUpper := fmt.Sprintf(`[{"Id":"%s","RepoDigests":["ghcr.io/org/app@sha256:%s"]}]`, digestOne, upperHex)
		if got, err := extractCanonicalDigestRef([]byte(rawUpper), "ghcr.io/org/app:latest"); err == nil {
			t.Fatalf("expected uppercase sha256 digest rejection, got %q", got)
		}
		rawShort := fmt.Sprintf(`[{"Id":"%s","RepoDigests":["ghcr.io/org/app@sha256:00112233"]}]`, digestOne)
		if got, err := extractCanonicalDigestRef([]byte(rawShort), "ghcr.io/org/app:latest"); err == nil {
			t.Fatalf("expected short sha256 digest rejection, got %q", got)
		}
	})
}

func TestDNSResolutionAndMagicDNSFallback(t *testing.T) {
	t.Parallel()

	conf := `
# generated resolv.conf
search tailnet.ts.net
nameserver 100.100.100.100 ; MagicDNS
nameserver 100.100.100.100 # duplicate
nameserver ::ffff:1.1.1.1
nameserver 2606:4700:4700::1111
nameserver invalid-ip
`
	parsed := ParseResolvConf(strings.NewReader(conf))
	wantParsed := []netip.Addr{
		netip.MustParseAddr("100.100.100.100"),
		netip.MustParseAddr("1.1.1.1"),
		netip.MustParseAddr("2606:4700:4700::1111"),
	}
	if !reflect.DeepEqual(parsed, wantParsed) {
		t.Fatalf("ParseResolvConf = %v, want %v", parsed, wantParsed)
	}

	// Tailscale MagicDNS alone triggers fallback to DefaultPublicDNS.
	got := SelectHostDNSForNAT([]netip.Addr{netip.MustParseAddr("100.100.100.100")}, nil)
	if !reflect.DeepEqual(got, DefaultPublicDNS) {
		t.Fatalf("SelectHostDNSForNAT(MagicDNS) = %v, want %v", got, DefaultPublicDNS)
	}

	// Private, loopback, and NAT64 resolvers all blocked -> uses safe custom fallback.
	blockedOnly := []netip.Addr{
		netip.MustParseAddr("127.0.0.53"),
		netip.MustParseAddr("192.168.1.1"),
		netip.MustParseAddr("64:ff9b::1"),
	}
	got = SelectHostDNSForNAT(blockedOnly, []string{"100.100.100.100", "9.9.9.9"})
	if !reflect.DeepEqual(got, []string{"9.9.9.9"}) {
		t.Fatalf("SelectHostDNSForNAT(all blocked, custom fallback) = %v, want [9.9.9.9]", got)
	}

	// Empty resolvers with blocked-only custom fallback -> DefaultPublicDNS.
	got = SelectHostDNSForNAT(nil, []string{"127.0.0.1", "10.0.0.1"})
	if !reflect.DeepEqual(got, DefaultPublicDNS) {
		t.Fatalf("SelectHostDNSForNAT(nil, blocked fallback) = %v, want %v", got, DefaultPublicDNS)
	}

	// Mixed MagicDNS + public resolver -> returns only safe public resolver.
	mixed := []netip.Addr{
		netip.MustParseAddr("100.100.100.100"),
		netip.MustParseAddr("9.9.9.9"),
	}
	got = SelectHostDNSForNAT(mixed, nil)
	if !reflect.DeepEqual(got, []string{"9.9.9.9"}) {
		t.Fatalf("SelectHostDNSForNAT(mixed) = %v, want [9.9.9.9]", got)
	}

	// Public-only host resolvers -> returns nil (let rungvx use host discovery).
	publicOnly := []netip.Addr{
		netip.MustParseAddr("1.1.1.1"),
		netip.MustParseAddr("8.8.8.8"),
	}
	got = SelectHostDNSForNAT(publicOnly, nil)
	if got != nil {
		t.Fatalf("SelectHostDNSForNAT(public only) = %v, want nil", got)
	}

	// ResolveWorkerUpstreamDNS prefers safe configured entries, then safe host, then default.
	got = ResolveWorkerUpstreamDNS([]string{"100.100.100.100", "9.9.9.9:53"}, publicOnly)
	if !reflect.DeepEqual(got, []string{"9.9.9.9:53"}) {
		t.Fatalf("ResolveWorkerUpstreamDNS(configured) = %v, want [9.9.9.9:53]", got)
	}
	got = ResolveWorkerUpstreamDNS([]string{"127.0.0.53", "169.254.169.254"}, mixed)
	if !reflect.DeepEqual(got, []string{"9.9.9.9"}) {
		t.Fatalf("ResolveWorkerUpstreamDNS(host fallback) = %v, want [9.9.9.9]", got)
	}
	got = ResolveWorkerUpstreamDNS(nil, blockedOnly)
	if !reflect.DeepEqual(got, DefaultPublicDNS) {
		t.Fatalf("ResolveWorkerUpstreamDNS(default fallback) = %v, want %v", got, DefaultPublicDNS)
	}

	// systemd-resolved: /etc/resolv.conf has 127.0.0.53 and /run/systemd/resolve/resolv.conf
	// has 1.1.1.1. Combining both lets SelectHostDNSForNAT detect the blocked stub AND
	// return ["1.1.1.1"] via --host-dns instead of nil.
	dir := t.TempDir()
	primary := filepath.Join(dir, "resolv.conf")
	secondary := filepath.Join(dir, "systemd-resolv.conf")
	if err := os.WriteFile(primary, []byte("nameserver 127.0.0.53\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(secondary, []byte("nameserver 1.1.1.1\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	addrs := readHostResolversFrom(primary, secondary)
	wantCombined := []netip.Addr{
		netip.MustParseAddr("127.0.0.53"),
		netip.MustParseAddr("1.1.1.1"),
	}
	if !reflect.DeepEqual(addrs, wantCombined) {
		t.Fatalf("readHostResolversFrom = %v, want %v", addrs, wantCombined)
	}
	if natDNS := SelectHostDNSForNAT(addrs, nil); !reflect.DeepEqual(natDNS, []string{"1.1.1.1"}) {
		t.Fatalf("SelectHostDNSForNAT(systemd-resolved) = %v, want [1.1.1.1]", natDNS)
	}
	if workerDNS := ResolveWorkerUpstreamDNS(nil, addrs); !reflect.DeepEqual(workerDNS, []string{"1.1.1.1"}) {
		t.Fatalf("ResolveWorkerUpstreamDNS(systemd-resolved) = %v, want [1.1.1.1]", workerDNS)
	}
}

func TestStorageByteSizeAndExt4Validation(t *testing.T) {
	t.Parallel()

	goodSizes := []struct {
		in   string
		want int64
	}{
		{"0", 0},
		{"512", 512},
		{"512b", 512},
		{"512B", 512},
		{"1k", 1 << 10},
		{"2KB", 2 << 10},
		{"4kib", 4 << 10},
		{"16m", 16 << 20},
		{"16M", 16 << 20},
		{"32MiB", 32 << 20},
		{"8g", 8 << 30},
		{"32GB", 32 << 30},
		{"1t", 1 << 40},
		{"1TiB", 1 << 40},
	}
	for _, tc := range goodSizes {
		got, err := ParseByteSize(tc.in)
		if err != nil {
			t.Fatalf("ParseByteSize(%q) error: %v", tc.in, err)
		}
		if got != tc.want {
			t.Fatalf("ParseByteSize(%q) = %d, want %d", tc.in, got, tc.want)
		}
	}

	badSizes := []string{"", "   ", "-16m", "1.5g", "16x", "abc", "99999999999999t"}
	for _, in := range badSizes {
		if got, err := ParseByteSize(in); err == nil {
			t.Fatalf("ParseByteSize(%q) = %d, want error", in, got)
		}
	}

	for _, valid := range []string{"16m", "32M", "8g", "32g", "64t", "16777216"} {
		n, err := ValidateExt4Size(valid)
		if err != nil || n <= 0 || n > MaxExt4SizeBytes || n%Ext4AlignmentBytes != 0 {
			t.Fatalf("ValidateExt4Size(%q) = (%d, %v), want valid multiple of 16 MiB <= 64 TiB", valid, n, err)
		}
	}
	for _, invalid := range []string{"", "0", "1m", "15m", "24m", "65t", "16777217", "-16m"} {
		if n, err := ValidateExt4Size(invalid); err == nil {
			t.Fatalf("ValidateExt4Size(%q) = %d, want error", invalid, n)
		}
	}

	// Verify real filesystem queries on regular, sparse, and symlink files.
	dir := t.TempDir()
	sample := filepath.Join(dir, "sample.bin")
	payload := make([]byte, 16384)
	for i := range payload {
		payload[i] = byte(i*31 + 7)
	}
	if err := os.WriteFile(sample, payload, 0o600); err != nil {
		t.Fatal(err)
	}
	alloc, err := FileAllocatedBytes(sample)
	if err != nil {
		t.Fatalf("FileAllocatedBytes() error: %v", err)
	}
	if alloc <= 0 {
		t.Fatalf("FileAllocatedBytes() = %d, want > 0 for 16 KiB file", alloc)
	}

	sparse := filepath.Join(dir, "sparse.ext4")
	f, err := os.OpenFile(sparse, os.O_CREATE|os.O_RDWR|os.O_TRUNC, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	markSparseForTest(t, f)
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
	if err := os.Truncate(sparse, 64<<20); err != nil {
		t.Fatalf("truncate sparse file: %v", err)
	}
	sparseAlloc, err := FileAllocatedBytes(sparse)
	if err != nil {
		t.Fatalf("FileAllocatedBytes(sparse) error: %v", err)
	}
	if sparseAlloc >= 1<<20 {
		t.Fatalf("FileAllocatedBytes(64 MiB sparse) = %d, want < 1 MiB", sparseAlloc)
	}

	if runtime.GOOS != "windows" {
		linkPath := filepath.Join(dir, "sample.link")
		if err := os.Symlink(sample, linkPath); err != nil {
			t.Fatalf("create symlink: %v", err)
		}
		if _, err := FileAllocatedBytes(linkPath); err == nil {
			t.Fatal("FileAllocatedBytes(symlink) = nil, want error rejecting non-regular file")
		}
	}

	pct, err := DiskFreePercent(dir)
	if err != nil {
		t.Fatalf("DiskFreePercent() error: %v", err)
	}
	if pct <= 0 || pct > 100 {
		t.Fatalf("DiskFreePercent() = %f, want in (0, 100]", pct)
	}
}

func TestLinuxPreflightEvaluation(t *testing.T) {
	t.Parallel()

	t.Run("linger disabled produces error", func(t *testing.T) {
		t.Parallel()
		res := evaluateLinuxPreflight(linuxPreflightInput{
			systemdAvailable: true,
			linger:           "no",
			dbusEnv:          "",
			userBusSocket:    "/run/user/1000/bus",
			userBusExists:    true,
			landlockOK:       true,
			ptraceScope:      1,
		})
		if len(res.Errors) == 0 {
			t.Fatal("expected error when Linger=no")
		}
		if res.SuggestedDBUSAddr != "unix:path=/run/user/1000/bus" {
			t.Fatalf("SuggestedDBUSAddr = %q, want unix:path=/run/user/1000/bus", res.SuggestedDBUSAddr)
		}
	})

	t.Run("healthy systemd host has no errors or warnings", func(t *testing.T) {
		t.Parallel()
		res := evaluateLinuxPreflight(linuxPreflightInput{
			systemdAvailable: true,
			linger:           "yes",
			dbusEnv:          "unix:path=/run/user/1000/bus",
			landlockOK:       true,
			ptraceScope:      1,
			appArmorEnabled:  true,
			appArmorProfile:  "unconfined",
		})
		if len(res.Errors) != 0 || len(res.Warnings) != 0 {
			t.Fatalf("expected clean preflight, got errors=%v warnings=%v", res.Errors, res.Warnings)
		}
	})

	t.Run("non-systemd with degraded LSM and enforcing AppArmor warns without error", func(t *testing.T) {
		t.Parallel()
		res := evaluateLinuxPreflight(linuxPreflightInput{
			systemdAvailable: false,
			landlockOK:       false,
			ptraceScope:      2,
			appArmorEnabled:  true,
			appArmorProfile:  "custom-profile (enforce)",
		})
		if len(res.Errors) != 0 {
			t.Fatalf("non-systemd should warn, not error: %v", res.Errors)
		}
		if len(res.Warnings) < 4 {
			t.Fatalf("expected warnings for non-systemd, landlock, ptrace_scope, and AppArmor; got %v", res.Warnings)
		}
	})

	if !parseLSMLandlock("lockdown,capability,landlock,yama,apparmor") {
		t.Fatal("parseLSMLandlock should detect landlock")
	}
	if parseLSMLandlock("capability,yama,apparmor") {
		t.Fatal("parseLSMLandlock should return false when absent")
	}
	if v, ok := parsePtraceScope("1\n"); !ok || v != 1 {
		t.Fatalf("parsePtraceScope(\"1\\n\") = (%d, %v), want (1, true)", v, ok)
	}
	if !parseAppArmorEnabled("Y\n") || parseAppArmorEnabled("N\n") {
		t.Fatal("parseAppArmorEnabled mismatch")
	}
}

type syntheticSubject struct {
	Name   string
	SHA256 string
}

type syntheticBundleOpts struct {
	sanURI         string
	issuer         string
	buildSignerURI string
	sourceRepoURI  string
	sourceRepoRef  string
	runnerEnv      string
	predicateType  string
	subjects       []syntheticSubject
}

type syntheticTrustedMaterial struct {
	root.BaseTrustedMaterial
	fulcioCA *root.FulcioCertificateAuthority
	rekor    map[string]*root.TransparencyLog
	ct       map[string]*root.TransparencyLog
}

func (m *syntheticTrustedMaterial) FulcioCertificateAuthorities() []root.CertificateAuthority {
	return []root.CertificateAuthority{m.fulcioCA}
}

func (m *syntheticTrustedMaterial) RekorLogs() map[string]*root.TransparencyLog {
	return m.rekor
}

func (m *syntheticTrustedMaterial) CTLogs() map[string]*root.TransparencyLog {
	return m.ct
}

func writeSyntheticSigstoreBundle(t *testing.T, opts syntheticBundleOpts) (string, root.TrustedMaterial) {
	t.Helper()

	now := time.Now().UTC().Truncate(time.Second)

	rootKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate root key: %v", err)
	}
	ctKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate CT key: %v", err)
	}
	rekorKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate Rekor key: %v", err)
	}
	leafKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate leaf key: %v", err)
	}

	rootPKIX, err := x509.MarshalPKIXPublicKey(&rootKey.PublicKey)
	if err != nil {
		t.Fatalf("marshal root pub: %v", err)
	}
	rootSKID := sha256.Sum256(rootPKIX)

	rootTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "test-fulcio-root"},
		NotBefore:             now.Add(-2 * time.Hour),
		NotAfter:              now.Add(2 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
		SubjectKeyId:          rootSKID[:20],
	}
	rootDER, err := x509.CreateCertificate(rand.Reader, rootTmpl, rootTmpl, &rootKey.PublicKey, rootKey)
	if err != nil {
		t.Fatalf("create root cert: %v", err)
	}
	rootCert, err := x509.ParseCertificate(rootDER)
	if err != nil {
		t.Fatalf("parse root cert: %v", err)
	}

	sanURL, err := url.Parse(opts.sanURI)
	if err != nil {
		t.Fatalf("parse sanURI: %v", err)
	}
	leafPKIX, err := x509.MarshalPKIXPublicKey(&leafKey.PublicKey)
	if err != nil {
		t.Fatalf("marshal leaf pub: %v", err)
	}
	leafSKID := sha256.Sum256(leafPKIX)

	derUTF8 := func(val string) []byte {
		b, err := asn1.MarshalWithParams(val, "utf8")
		if err != nil {
			t.Fatalf("marshal utf8 %q: %v", val, err)
		}
		return b
	}

	baseExts := []pkix.Extension{
		{Id: certificate.OIDIssuerV2, Value: derUTF8(opts.issuer)},
		{Id: certificate.OIDBuildSignerURI, Value: derUTF8(opts.buildSignerURI)},
		{Id: certificate.OIDRunnerEnvironment, Value: derUTF8(opts.runnerEnv)},
		{Id: certificate.OIDSourceRepositoryURI, Value: derUTF8(opts.sourceRepoURI)},
		{Id: certificate.OIDSourceRepositoryRef, Value: derUTF8(opts.sourceRepoRef)},
	}

	makeLeafTemplate := func(exts []pkix.Extension) *x509.Certificate {
		return &x509.Certificate{
			SerialNumber:    big.NewInt(42),
			URIs:            []*url.URL{sanURL},
			NotBefore:       now.Add(-5 * time.Minute),
			NotAfter:        now.Add(10 * time.Minute),
			KeyUsage:        x509.KeyUsageDigitalSignature,
			ExtKeyUsage:     []x509.ExtKeyUsage{x509.ExtKeyUsageCodeSigning},
			SubjectKeyId:    leafSKID[:20],
			ExtraExtensions: exts,
		}
	}

	preCertDER, err := x509.CreateCertificate(rand.Reader, makeLeafTemplate(baseExts), rootCert, &leafKey.PublicKey, rootKey)
	if err != nil {
		t.Fatalf("create precert: %v", err)
	}
	preCert, err := x509.ParseCertificate(preCertDER)
	if err != nil {
		t.Fatalf("parse precert: %v", err)
	}

	ctPKIX, err := x509.MarshalPKIXPublicKey(&ctKey.PublicKey)
	if err != nil {
		t.Fatalf("marshal CT pub: %v", err)
	}
	ctLogID := sha256.Sum256(ctPKIX)
	issuerKeyHash := sha256.Sum256(rootCert.RawSubjectPublicKeyInfo)
	sctTimestamp := uint64(now.UnixMilli())

	var sctInputBuilder cryptobyte.Builder
	sctInputBuilder.AddUint8(0) // SCT v1
	sctInputBuilder.AddUint8(0) // certificate_timestamp
	sctInputBuilder.AddUint64(sctTimestamp)
	sctInputBuilder.AddUint16(1) // precert_entry
	sctInputBuilder.AddBytes(issuerKeyHash[:])
	sctInputBuilder.AddUint24LengthPrefixed(func(b *cryptobyte.Builder) {
		b.AddBytes(preCert.RawTBSCertificate)
	})
	sctInputBuilder.AddUint16LengthPrefixed(func(_ *cryptobyte.Builder) {})
	sctInput, err := sctInputBuilder.Bytes()
	if err != nil {
		t.Fatalf("build SCT signature input: %v", err)
	}
	sctDigest := sha256.Sum256(sctInput)
	sctSig, err := ecdsa.SignASN1(rand.Reader, ctKey, sctDigest[:])
	if err != nil {
		t.Fatalf("sign SCT: %v", err)
	}

	var sctBuilder cryptobyte.Builder
	sctBuilder.AddUint8(0) // SCT v1
	sctBuilder.AddBytes(ctLogID[:])
	sctBuilder.AddUint64(sctTimestamp)
	sctBuilder.AddUint16LengthPrefixed(func(_ *cryptobyte.Builder) {})
	sctBuilder.AddUint8(4) // SHA256
	sctBuilder.AddUint8(3) // ECDSA
	sctBuilder.AddUint16LengthPrefixed(func(b *cryptobyte.Builder) {
		b.AddBytes(sctSig)
	})
	rawSCT, err := sctBuilder.Bytes()
	if err != nil {
		t.Fatalf("serialize SCT: %v", err)
	}

	var sctListBuilder cryptobyte.Builder
	sctListBuilder.AddUint16LengthPrefixed(func(b *cryptobyte.Builder) {
		b.AddUint16LengthPrefixed(func(b *cryptobyte.Builder) {
			b.AddBytes(rawSCT)
		})
	})
	rawSCTList, err := sctListBuilder.Bytes()
	if err != nil {
		t.Fatalf("serialize SCT list: %v", err)
	}
	sctExtVal, err := asn1.Marshal(rawSCTList)
	if err != nil {
		t.Fatalf("marshal SCT ASN.1 octet string: %v", err)
	}

	leafExts := append(slices.Clone(baseExts), pkix.Extension{
		Id:    asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 11129, 2, 4, 2},
		Value: sctExtVal,
	})
	leafDER, err := x509.CreateCertificate(rand.Reader, makeLeafTemplate(leafExts), rootCert, &leafKey.PublicKey, rootKey)
	if err != nil {
		t.Fatalf("create leaf cert: %v", err)
	}
	leafPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: leafDER})

	type stmtSubject struct {
		Name   string            `json:"name"`
		Digest map[string]string `json:"digest"`
	}
	subjList := make([]stmtSubject, 0, len(opts.subjects))
	for _, s := range opts.subjects {
		subjList = append(subjList, stmtSubject{
			Name:   s.Name,
			Digest: map[string]string{"sha256": s.SHA256},
		})
	}
	stmtDoc := map[string]any{
		"_type":         "https://in-toto.io/Statement/v1",
		"predicateType": opts.predicateType,
		"subject":       subjList,
		"predicate":     map[string]any{},
	}
	stmtBytes, err := json.Marshal(stmtDoc)
	if err != nil {
		t.Fatalf("marshal in-toto statement: %v", err)
	}

	const payloadType = "application/vnd.in-toto+json"
	pae := append([]byte(fmt.Sprintf("DSSEv1 %d %s %d ", len(payloadType), payloadType, len(stmtBytes))), stmtBytes...)
	paeHash := sha256.Sum256(pae)
	dsseSig, err := ecdsa.SignASN1(rand.Reader, leafKey, paeHash[:])
	if err != nil {
		t.Fatalf("sign DSSE PAE: %v", err)
	}

	dsseEnvForHash, err := json.Marshal(map[string]any{
		"payload":     base64.StdEncoding.EncodeToString(stmtBytes),
		"payloadType": payloadType,
		"signatures":  []map[string]string{{"sig": base64.StdEncoding.EncodeToString(dsseSig)}},
	})
	if err != nil {
		t.Fatalf("marshal DSSE envelope: %v", err)
	}
	envHash := sha256.Sum256(dsseEnvForHash)
	payloadHash := sha256.Sum256(stmtBytes)

	rekorBodyDoc := map[string]any{
		"apiVersion": "0.0.1",
		"kind":       "dsse",
		"spec": map[string]any{
			"envelopeHash": map[string]string{
				"algorithm": "sha256",
				"value":     hex.EncodeToString(envHash[:]),
			},
			"payloadHash": map[string]string{
				"algorithm": "sha256",
				"value":     hex.EncodeToString(payloadHash[:]),
			},
			"signatures": []map[string]string{
				{
					"signature": base64.StdEncoding.EncodeToString(dsseSig),
					"verifier":  base64.StdEncoding.EncodeToString(leafPEM),
				},
			},
		},
	}
	canonicalBody, err := json.Marshal(rekorBodyDoc)
	if err != nil {
		t.Fatalf("marshal Rekor body: %v", err)
	}

	rekorPKIX, err := x509.MarshalPKIXPublicKey(&rekorKey.PublicKey)
	if err != nil {
		t.Fatalf("marshal Rekor pub: %v", err)
	}
	rekorLogID := sha256.Sum256(rekorPKIX)
	rekorLogIDHex := hex.EncodeToString(rekorLogID[:])
	integratedTime := now.Unix()

	// Keys in Rekor SET canonical JSON are strictly sorted: body, integratedTime, logID, logIndex.
	setPayload := fmt.Sprintf(
		`{"body":%q,"integratedTime":%d,"logID":%q,"logIndex":0}`,
		base64.StdEncoding.EncodeToString(canonicalBody),
		integratedTime,
		rekorLogIDHex,
	)
	setHash := sha256.Sum256([]byte(setPayload))
	setSig, err := ecdsa.SignASN1(rand.Reader, rekorKey, setHash[:])
	if err != nil {
		t.Fatalf("sign Rekor SET: %v", err)
	}

	bundleDoc := map[string]any{
		"mediaType": "application/vnd.dev.sigstore.bundle+json;version=0.1",
		"verificationMaterial": map[string]any{
			"x509CertificateChain": map[string]any{
				"certificates": []map[string]string{
					{"rawBytes": base64.StdEncoding.EncodeToString(leafDER)},
				},
			},
			"tlogEntries": []map[string]any{
				{
					"logIndex": "0",
					"logId": map[string]string{
						"keyId": base64.StdEncoding.EncodeToString(rekorLogID[:]),
					},
					"kindVersion": map[string]string{
						"kind":    "dsse",
						"version": "0.0.1",
					},
					"integratedTime": strconv.FormatInt(integratedTime, 10),
					"inclusionPromise": map[string]string{
						"signedEntryTimestamp": base64.StdEncoding.EncodeToString(setSig),
					},
					"canonicalizedBody": base64.StdEncoding.EncodeToString(canonicalBody),
				},
			},
		},
		"dsseEnvelope": map[string]any{
			"payloadType": payloadType,
			"payload":     base64.StdEncoding.EncodeToString(stmtBytes),
			"signatures": []map[string]string{
				{"sig": base64.StdEncoding.EncodeToString(dsseSig)},
			},
		},
	}

	bundleBytes, err := json.Marshal(bundleDoc)
	if err != nil {
		t.Fatalf("marshal bundle JSON: %v", err)
	}
	bundlePath := filepath.Join(t.TempDir(), "rungvx.sigstore.json")
	if err := os.WriteFile(bundlePath, bundleBytes, 0o600); err != nil {
		t.Fatalf("write bundle file: %v", err)
	}

	tm := &syntheticTrustedMaterial{
		fulcioCA: &root.FulcioCertificateAuthority{
			Root:                rootCert,
			URI:                 "https://fulcio.test",
			ValidityPeriodStart: now.Add(-2 * time.Hour),
			ValidityPeriodEnd:   now.Add(2 * time.Hour),
		},
		rekor: map[string]*root.TransparencyLog{
			rekorLogIDHex: {
				BaseURL:             "https://rekor.test",
				ID:                  rekorLogID[:],
				ValidityPeriodStart: now.Add(-2 * time.Hour),
				ValidityPeriodEnd:   now.Add(2 * time.Hour),
				HashFunc:            crypto.SHA256,
				PublicKey:           &rekorKey.PublicKey,
				SignatureHashFunc:   crypto.SHA256,
			},
		},
		ct: map[string]*root.TransparencyLog{
			hex.EncodeToString(ctLogID[:]): {
				BaseURL:             "https://ctfe.test",
				ID:                  ctLogID[:],
				ValidityPeriodStart: now.Add(-2 * time.Hour),
				ValidityPeriodEnd:   now.Add(2 * time.Hour),
				HashFunc:            crypto.SHA256,
				PublicKey:           &ctKey.PublicKey,
			},
		},
	}
	return bundlePath, tm
}

type tarEntry struct {
	name       string
	body       []byte
	isDir      bool
	linkTarget string
}

func buildTestTarGz(t *testing.T, entries []tarEntry) []byte {
	t.Helper()
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	for _, e := range entries {
		var hdr *tar.Header
		switch {
		case e.isDir:
			hdr = &tar.Header{Name: e.name, Mode: 0o755, Typeflag: tar.TypeDir}
		case e.linkTarget != "":
			hdr = &tar.Header{Name: e.name, Mode: 0o777, Typeflag: tar.TypeSymlink, Linkname: e.linkTarget}
		default:
			hdr = &tar.Header{Name: e.name, Mode: 0o755, Size: int64(len(e.body)), Typeflag: tar.TypeReg}
		}
		if err := tw.WriteHeader(hdr); err != nil {
			t.Fatalf("write tar header %q: %v", e.name, err)
		}
		if len(e.body) > 0 {
			if _, err := tw.Write(e.body); err != nil {
				t.Fatalf("write tar body %q: %v", e.name, err)
			}
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatalf("close tar writer: %v", err)
	}
	if err := gz.Close(); err != nil {
		t.Fatalf("close gzip writer: %v", err)
	}
	return buf.Bytes()
}

type zipEntry struct {
	name string
	body []byte
}

func buildTestZip(t *testing.T, entries []zipEntry) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	for _, e := range entries {
		w, err := zw.Create(e.name)
		if err != nil {
			t.Fatalf("create zip entry %q: %v", e.name, err)
		}
		if _, err := w.Write(e.body); err != nil {
			t.Fatalf("write zip entry %q: %v", e.name, err)
		}
	}
	if err := zw.Close(); err != nil {
		t.Fatalf("close zip writer: %v", err)
	}
	return buf.Bytes()
}

func newFakeReleaseServer(t *testing.T, tag string, files map[string][]byte) *httptest.Server {
	t.Helper()
	var srv *httptest.Server
	srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/releases/latest" || r.URL.Path == "/releases/tags/"+tag:
			rel := githubRelease{TagName: tag}
			for name := range files {
				rel.Assets = append(rel.Assets, githubAsset{
					Name:               name,
					BrowserDownloadURL: srv.URL + "/download/" + name,
				})
			}
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(rel)
		case strings.HasPrefix(r.URL.Path, "/download/"):
			name := strings.TrimPrefix(r.URL.Path, "/download/")
			data, ok := files[name]
			if !ok {
				http.NotFound(w, r)
				return
			}
			_, _ = w.Write(data)
		default:
			http.NotFound(w, r)
		}
	}))
	return srv
}

func assertHasSeq(t *testing.T, args []string, seq ...string) {
	t.Helper()
	if len(seq) == 0 {
		return
	}
	for i := 0; i <= len(args)-len(seq); i++ {
		if reflect.DeepEqual(args[i:i+len(seq)], seq) {
			return
		}
	}
	t.Fatalf("args %v do not contain sequence %v", args, seq)
}
