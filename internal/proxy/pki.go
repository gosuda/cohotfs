package proxy

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/gosuda/cohotfs/internal/policy"
	"github.com/gosuda/cohotfs/internal/store"
)

const (
	rootCAValidity   = 10 * 365 * 24 * time.Hour
	interCAValidity  = 5 * 365 * 24 * time.Hour
	caClockSkew      = 5 * time.Minute
	caRenewThreshold = 24 * time.Hour

	leafCertTTL     = 24 * time.Hour
	leafClockSkew   = 2 * time.Minute
	leafRenewMargin = 1 * time.Hour

	maxPKIFileBytes int64 = 1 << 20
)

var excludedAllIPRanges = []*net.IPNet{
	{IP: net.IPv4zero.To4(), Mask: net.CIDRMask(0, 32)},
	{IP: net.IPv6zero, Mask: net.CIDRMask(0, 128)},
}

type cachedLeaf struct {
	cert      *tls.Certificate
	notBefore time.Time
	notAfter  time.Time
}

// ProfileCA manages a per-profile, per-generation self-signed Root CA,
// persistent Intermediate CA (both restricted by critical X.509
// NameConstraints), and on-the-fly cached 24h leaf certificates.
type ProfileCA struct {
	profile        string
	domains        []string
	allowedDomains map[string]struct{}

	rootKey  *ecdsa.PrivateKey
	rootCert *x509.Certificate
	rootPEM  []byte

	interKey  *ecdsa.PrivateKey
	interCert *x509.Certificate
	interDER  []byte

	mu        sync.Mutex
	leafCache map[string]*cachedLeaf
	nowFunc   func() time.Time
}

// LoadOrCreateProfileCA loads a valid Root and Intermediate CA pair from caDir
// matching the normalized domain set, or generates and atomically persists a
// new ECDSA P-256 Root CA (MaxPathLen=1) and Intermediate CA (MaxPathLen=0),
// both constrained by critical PermittedDNSDomains.
func LoadOrCreateProfileCA(caDir, profile string, domains []string) (*ProfileCA, error) {
	if strings.TrimSpace(caDir) == "" {
		return nil, errors.New("proxy: CA directory must not be empty")
	}
	if strings.TrimSpace(profile) == "" {
		return nil, errors.New("proxy: profile name must not be empty")
	}

	sortedDomains, allowedSet, err := normalizeCADomains(domains)
	if err != nil {
		return nil, err
	}

	caDir = filepath.Clean(caDir)
	if err := store.EnsurePrivateDir(caDir); err != nil {
		return nil, fmt.Errorf("proxy: ensure CA dir %q: %w", caDir, err)
	}

	lock, err := store.AcquireFileLock(filepath.Join(caDir, ".lock"))
	if err != nil {
		return nil, fmt.Errorf("proxy: acquire CA lock in %q: %w", caDir, err)
	}
	defer func() { _ = lock.Release() }()

	now := time.Now().UTC()
	loaded, ok, err := tryLoadProfileCA(caDir, profile, sortedDomains, allowedSet, now)
	if err != nil {
		return nil, err
	}
	if ok {
		return loaded, nil
	}

	return createAndPersistProfileCA(caDir, profile, sortedDomains, allowedSet, now)
}

func normalizeCADomains(domains []string) ([]string, map[string]struct{}, error) {
	if len(domains) == 0 {
		return nil, nil, errors.New("proxy: CA domains list must not be empty")
	}
	seen := make(map[string]struct{}, len(domains))
	out := make([]string, 0, len(domains))
	for _, raw := range domains {
		trimmed := strings.ToLower(strings.TrimSuffix(raw, "."))
		norm, err := policy.NormalizeHostKey(trimmed)
		if err != nil {
			return nil, nil, fmt.Errorf("proxy: invalid CA domain %q: %w", raw, err)
		}
		if _, dup := seen[norm]; dup {
			continue
		}
		seen[norm] = struct{}{}
		out = append(out, norm)
	}
	if len(out) == 0 {
		return nil, nil, errors.New("proxy: CA domains list must not be empty")
	}
	slices.Sort(out)
	return out, seen, nil
}

func tryLoadProfileCA(caDir, profile string, sortedDomains []string, allowedSet map[string]struct{}, now time.Time) (*ProfileCA, bool, error) {
	rootKeyPath := filepath.Join(caDir, "root.key")
	rootCrtPath := filepath.Join(caDir, "root.crt")
	interKeyPath := filepath.Join(caDir, "intermediate.key")
	interCrtPath := filepath.Join(caDir, "intermediate.crt")

	files := []string{rootKeyPath, rootCrtPath, interKeyPath, interCrtPath}
	blobs := make([][]byte, len(files))
	presentCount := 0
	for i, p := range files {
		data, err := store.ReadFileNoFollow(p, maxPKIFileBytes)
		if err != nil {
			if errors.Is(err, os.ErrNotExist) {
				continue
			}
			return nil, false, fmt.Errorf("proxy: read CA file %q: %w", p, err)
		}
		blobs[i] = data
		presentCount++
	}
	if presentCount == 0 {
		return nil, false, nil
	}
	if presentCount < len(files) {
		return nil, false, fmt.Errorf("proxy: incomplete CA state in %q (%d of %d files present); refusing to overwrite", caDir, presentCount, len(files))
	}

	rootKey, err := parseECDSAPrivateKeyPEM(blobs[0])
	if err != nil {
		return nil, false, fmt.Errorf("proxy: parse root.key in %q: %w", caDir, err)
	}
	rootCert, _, err := parseCertificatePEM(blobs[1])
	if err != nil {
		return nil, false, fmt.Errorf("proxy: parse root.crt in %q: %w", caDir, err)
	}
	interKey, err := parseECDSAPrivateKeyPEM(blobs[2])
	if err != nil {
		return nil, false, fmt.Errorf("proxy: parse intermediate.key in %q: %w", caDir, err)
	}
	interCert, interDER, err := parseCertificatePEM(blobs[3])
	if err != nil {
		return nil, false, fmt.Errorf("proxy: parse intermediate.crt in %q: %w", caDir, err)
	}

	if err := validateLoadedCA(rootKey, rootCert, interKey, interCert, sortedDomains, now); err != nil {
		return nil, false, fmt.Errorf("proxy: invalid persisted CA in %q: %w", caDir, err)
	}

	return &ProfileCA{
		profile:        profile,
		domains:        sortedDomains,
		allowedDomains: allowedSet,
		rootKey:        rootKey,
		rootCert:       rootCert,
		rootPEM:        blobs[1],
		interKey:       interKey,
		interCert:      interCert,
		interDER:       interDER,
		leafCache:      make(map[string]*cachedLeaf),
		nowFunc:        time.Now,
	}, true, nil
}

func validateLoadedCA(rootKey *ecdsa.PrivateKey, rootCert *x509.Certificate, interKey *ecdsa.PrivateKey, interCert *x509.Certificate, sortedDomains []string, now time.Time) error {
	if !ecdsaPubEqual(rootKey, rootCert.PublicKey) {
		return errors.New("root private key does not match root certificate")
	}
	if !ecdsaPubEqual(interKey, interCert.PublicKey) {
		return errors.New("intermediate private key does not match intermediate certificate")
	}
	if !rootCert.BasicConstraintsValid || !rootCert.IsCA || rootCert.MaxPathLen != 1 || rootCert.MaxPathLenZero {
		return errors.New("root certificate basic constraints are invalid")
	}
	if !interCert.BasicConstraintsValid || !interCert.IsCA || interCert.MaxPathLen != 0 || !interCert.MaxPathLenZero {
		return errors.New("intermediate certificate basic constraints are invalid")
	}
	if !rootCert.PermittedDNSDomainsCritical || !interCert.PermittedDNSDomainsCritical {
		return errors.New("CA name constraints extension is not marked critical")
	}
	if !sameSortedStrings(rootCert.PermittedDNSDomains, sortedDomains) {
		return errors.New("root certificate permitted DNS domains do not match profile")
	}
	if !sameSortedStrings(interCert.PermittedDNSDomains, sortedDomains) {
		return errors.New("intermediate certificate permitted DNS domains do not match profile")
	}
	if !hasExcludedAllIPRanges(rootCert.ExcludedIPRanges) {
		return errors.New("root certificate missing excluded IP ranges")
	}
	if !hasExcludedAllIPRanges(interCert.ExcludedIPRanges) {
		return errors.New("intermediate certificate missing excluded IP ranges")
	}
	if now.Before(rootCert.NotBefore) || !now.Add(caRenewThreshold).Before(rootCert.NotAfter) {
		return errors.New("root certificate is outside valid time window")
	}
	if now.Before(interCert.NotBefore) || !now.Add(caRenewThreshold).Before(interCert.NotAfter) {
		return errors.New("intermediate certificate is outside valid time window")
	}
	if err := rootCert.CheckSignatureFrom(rootCert); err != nil {
		return fmt.Errorf("root certificate self-signature invalid: %w", err)
	}
	if err := interCert.CheckSignatureFrom(rootCert); err != nil {
		return fmt.Errorf("intermediate certificate signature invalid: %w", err)
	}
	return nil
}

func createAndPersistProfileCA(caDir, profile string, sortedDomains []string, allowedSet map[string]struct{}, now time.Time) (*ProfileCA, error) {
	rootKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("proxy: generate root CA key: %w", err)
	}
	rootSerial, err := randomSerialNumber()
	if err != nil {
		return nil, err
	}
	rootSKI, err := computeSubjectKeyID(&rootKey.PublicKey)
	if err != nil {
		return nil, err
	}

	rootTmpl := &x509.Certificate{
		SerialNumber: rootSerial,
		Subject: pkix.Name{
			CommonName:   fmt.Sprintf("cohotfs %s root CA", profile),
			Organization: []string{"cohotfs"},
		},
		NotBefore:                   now.Add(-caClockSkew),
		NotAfter:                    now.Add(rootCAValidity),
		KeyUsage:                    x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid:       true,
		IsCA:                        true,
		MaxPathLen:                  1,
		MaxPathLenZero:              false,
		SubjectKeyId:                rootSKI,
		PermittedDNSDomainsCritical: true,
		PermittedDNSDomains:         slices.Clone(sortedDomains),
		ExcludedIPRanges:            cloneIPNets(excludedAllIPRanges),
	}

	rootDER, err := x509.CreateCertificate(rand.Reader, rootTmpl, rootTmpl, &rootKey.PublicKey, rootKey)
	if err != nil {
		return nil, fmt.Errorf("proxy: sign root CA certificate: %w", err)
	}
	rootCert, err := x509.ParseCertificate(rootDER)
	if err != nil {
		return nil, fmt.Errorf("proxy: parse generated root CA certificate: %w", err)
	}

	interKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("proxy: generate intermediate CA key: %w", err)
	}
	interSerial, err := randomSerialNumber()
	if err != nil {
		return nil, err
	}
	interSKI, err := computeSubjectKeyID(&interKey.PublicKey)
	if err != nil {
		return nil, err
	}

	interTmpl := &x509.Certificate{
		SerialNumber: interSerial,
		Subject: pkix.Name{
			CommonName:   fmt.Sprintf("cohotfs %s intermediate CA", profile),
			Organization: []string{"cohotfs"},
		},
		NotBefore:                   now.Add(-caClockSkew),
		NotAfter:                    now.Add(interCAValidity),
		KeyUsage:                    x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid:       true,
		IsCA:                        true,
		MaxPathLen:                  0,
		MaxPathLenZero:              true,
		SubjectKeyId:                interSKI,
		AuthorityKeyId:              rootSKI,
		PermittedDNSDomainsCritical: true,
		PermittedDNSDomains:         slices.Clone(sortedDomains),
		ExcludedIPRanges:            cloneIPNets(excludedAllIPRanges),
	}

	interDER, err := x509.CreateCertificate(rand.Reader, interTmpl, rootCert, &interKey.PublicKey, rootKey)
	if err != nil {
		return nil, fmt.Errorf("proxy: sign intermediate CA certificate: %w", err)
	}
	interCert, err := x509.ParseCertificate(interDER)
	if err != nil {
		return nil, fmt.Errorf("proxy: parse generated intermediate CA certificate: %w", err)
	}

	rootKeyPEM, err := marshalECDSAPrivateKeyPEM(rootKey)
	if err != nil {
		return nil, err
	}
	interKeyPEM, err := marshalECDSAPrivateKeyPEM(interKey)
	if err != nil {
		return nil, err
	}
	rootCertPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: rootDER})
	interCertPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: interDER})

	if err := store.WriteFileAtomic(filepath.Join(caDir, "root.key"), rootKeyPEM, 0o600); err != nil {
		return nil, fmt.Errorf("proxy: persist root.key: %w", err)
	}
	if err := store.WriteFileAtomic(filepath.Join(caDir, "root.crt"), rootCertPEM, 0o600); err != nil {
		return nil, fmt.Errorf("proxy: persist root.crt: %w", err)
	}
	if err := store.WriteFileAtomic(filepath.Join(caDir, "intermediate.key"), interKeyPEM, 0o600); err != nil {
		return nil, fmt.Errorf("proxy: persist intermediate.key: %w", err)
	}
	if err := store.WriteFileAtomic(filepath.Join(caDir, "intermediate.crt"), interCertPEM, 0o600); err != nil {
		return nil, fmt.Errorf("proxy: persist intermediate.crt: %w", err)
	}

	return &ProfileCA{
		profile:        profile,
		domains:        sortedDomains,
		allowedDomains: allowedSet,
		rootKey:        rootKey,
		rootCert:       rootCert,
		rootPEM:        rootCertPEM,
		interKey:       interKey,
		interCert:      interCert,
		interDER:       interDER,
		leafCache:      make(map[string]*cachedLeaf),
		nowFunc:        time.Now,
	}, nil
}

// RootCertPEM returns a defensive copy of the PEM-encoded Root CA certificate.
func (ca *ProfileCA) RootCertPEM() []byte {
	if ca == nil {
		return nil
	}
	return slices.Clone(ca.rootPEM)
}

// GetLeafCertificate returns a cached 24-hour ECDSA P-256 leaf certificate
// for host (case-insensitive exact match against the CA's domain allowlist),
// automatically renewing with margin before expiry. The returned certificate
// chain contains [leafDER, intermediateDER].
func (ca *ProfileCA) GetLeafCertificate(host string) (*tls.Certificate, error) {
	if ca == nil {
		return nil, errors.New("proxy: profile CA is nil")
	}
	normHost := strings.ToLower(host)
	if _, ok := ca.allowedDomains[normHost]; !ok {
		return nil, fmt.Errorf("proxy: host %q is not in profile CA %q allowed domains", host, ca.profile)
	}

	now := ca.now()

	ca.mu.Lock()
	defer ca.mu.Unlock()

	if cached, ok := ca.leafCache[normHost]; ok {
		if !now.Before(cached.notBefore) && now.Before(cached.notAfter) {
			if now.Add(leafRenewMargin).Before(cached.notAfter) || !cached.notAfter.Before(ca.interCert.NotAfter) {
				return cached.cert, nil
			}
		}
	}

	notBefore := now.Add(-leafClockSkew)
	notAfter := now.Add(leafCertTTL - leafClockSkew)
	if notAfter.After(ca.interCert.NotAfter) {
		notAfter = ca.interCert.NotAfter
	}
	if !notAfter.After(now) {
		return nil, fmt.Errorf("proxy: intermediate CA for profile %q has expired", ca.profile)
	}

	leafKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("proxy: generate leaf key for %q: %w", normHost, err)
	}
	serial, err := randomSerialNumber()
	if err != nil {
		return nil, err
	}
	ski, err := computeSubjectKeyID(&leafKey.PublicKey)
	if err != nil {
		return nil, err
	}

	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject: pkix.Name{
			CommonName: normHost,
		},
		DNSNames:              []string{normHost},
		NotBefore:             notBefore,
		NotAfter:              notAfter,
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		IsCA:                  false,
		SubjectKeyId:          ski,
		AuthorityKeyId:        ca.interCert.SubjectKeyId,
	}

	leafDER, err := x509.CreateCertificate(rand.Reader, tmpl, ca.interCert, &leafKey.PublicKey, ca.interKey)
	if err != nil {
		return nil, fmt.Errorf("proxy: sign leaf certificate for %q: %w", normHost, err)
	}
	leafCert, err := x509.ParseCertificate(leafDER)
	if err != nil {
		return nil, fmt.Errorf("proxy: parse generated leaf certificate for %q: %w", normHost, err)
	}

	tlsCert := &tls.Certificate{
		Certificate: [][]byte{leafDER, slices.Clone(ca.interDER)},
		PrivateKey:  leafKey,
		Leaf:        leafCert,
	}

	ca.leafCache[normHost] = &cachedLeaf{
		cert:      tlsCert,
		notBefore: notBefore,
		notAfter:  notAfter,
	}
	return tlsCert, nil
}

func (ca *ProfileCA) now() time.Time {
	if ca.nowFunc != nil {
		return ca.nowFunc().UTC()
	}
	return time.Now().UTC()
}

func randomSerialNumber() (*big.Int, error) {
	limit := new(big.Int).Lsh(big.NewInt(1), 128)
	for {
		n, err := rand.Int(rand.Reader, limit)
		if err != nil {
			return nil, fmt.Errorf("proxy: generate certificate serial: %w", err)
		}
		if n.Sign() > 0 {
			return n, nil
		}
	}
}

func computeSubjectKeyID(pub *ecdsa.PublicKey) ([]byte, error) {
	spki, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		return nil, fmt.Errorf("proxy: marshal public key for SKI: %w", err)
	}
	sum := sha256.Sum256(spki)
	return sum[:20], nil
}

func marshalECDSAPrivateKeyPEM(key *ecdsa.PrivateKey) ([]byte, error) {
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return nil, fmt.Errorf("proxy: marshal ECDSA private key: %w", err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}), nil
}

func parseECDSAPrivateKeyPEM(data []byte) (*ecdsa.PrivateKey, error) {
	block, _ := pem.Decode(data)
	if block == nil {
		return nil, errors.New("proxy: invalid private key PEM")
	}
	if k, err := x509.ParsePKCS8PrivateKey(block.Bytes); err == nil {
		ecKey, ok := k.(*ecdsa.PrivateKey)
		if !ok {
			return nil, errors.New("proxy: private key is not ECDSA")
		}
		return ecKey, nil
	}
	if ecKey, err := x509.ParseECPrivateKey(block.Bytes); err == nil {
		return ecKey, nil
	}
	return nil, errors.New("proxy: unable to parse ECDSA private key")
}

func parseCertificatePEM(data []byte) (*x509.Certificate, []byte, error) {
	block, _ := pem.Decode(data)
	if block == nil || block.Type != "CERTIFICATE" {
		return nil, nil, errors.New("proxy: invalid certificate PEM")
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return nil, nil, err
	}
	return cert, block.Bytes, nil
}

func ecdsaPubEqual(priv *ecdsa.PrivateKey, pub any) bool {
	ecPub, ok := pub.(*ecdsa.PublicKey)
	if !ok || priv == nil {
		return false
	}
	return priv.PublicKey.Equal(ecPub)
}

func sameSortedStrings(got, want []string) bool {
	if len(got) != len(want) {
		return false
	}
	cp := slices.Clone(got)
	slices.Sort(cp)
	return slices.Equal(cp, want)
}

func cloneIPNets(in []*net.IPNet) []*net.IPNet {
	out := make([]*net.IPNet, len(in))
	for i, n := range in {
		out[i] = &net.IPNet{
			IP:   slices.Clone(n.IP),
			Mask: slices.Clone(n.Mask),
		}
	}
	return out
}

func hasExcludedAllIPRanges(ranges []*net.IPNet) bool {
	var hasV4, hasV6 bool
	for _, r := range ranges {
		if r == nil {
			continue
		}
		ones, bits := r.Mask.Size()
		if ones == 0 && bits == 32 && r.IP.Equal(net.IPv4zero) {
			hasV4 = true
		}
		if ones == 0 && bits == 128 && r.IP.Equal(net.IPv6zero) {
			hasV6 = true
		}
	}
	return hasV4 && hasV6
}
