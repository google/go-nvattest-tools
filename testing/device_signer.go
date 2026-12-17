// Copyright 2026 Google LLC
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//      http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package testing

import (
	"bytes"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/pem"
	"errors"
	"fmt"
)

const p384SignatureSize = 96

var (
	oidSubjectKeyID   = asn1.ObjectIdentifier{2, 5, 29, 14}
	oidAuthorityKeyID = asn1.ObjectIdentifier{2, 5, 29, 35}
)

// DeviceSigner holds an ephemeral ECDSA P-384 device certificate chain and its
// leaf signing key.
type DeviceSigner struct {
	certChainPEM []byte
	rootCertPool *x509.CertPool
	leafKey      *ecdsa.PrivateKey
}

// NewDeviceSigner re-signs a parsed leaf-to-root certificate chain with fresh
// ECDSA P-384 keys. Each certificate keeps its serial number, subject
// (re-encoded from Subject), validity window, and X.509 extensions. Existing
// subject and authority key identifiers are replaced to match the new keys. An
// absent SKI or root AKI is omitted; if the parent has a non-empty SKI,
// x509.CreateCertificate still populates the child AKI.
func NewDeviceSigner(chain []*x509.Certificate) (*DeviceSigner, error) {
	if len(chain) == 0 {
		return nil, errors.New("certificate chain is empty")
	}

	keys := make([]*ecdsa.PrivateKey, len(chain))
	resigned := make([]*x509.Certificate, len(chain))

	for i := len(chain) - 1; i >= 0; i-- {
		orig := chain[i]
		if orig == nil {
			return nil, fmt.Errorf("certificate %d is nil", i)
		}

		key, pubBytes, err := generateP384Key()
		if err != nil {
			return nil, fmt.Errorf("generating P-384 key for certificate %d: %w", i, err)
		}
		sum := sha256.Sum256(pubBytes)
		ski := sum[:20]
		keys[i] = key

		tmpl := &x509.Certificate{
			SerialNumber:       orig.SerialNumber,
			Subject:            orig.Subject,
			NotBefore:          orig.NotBefore,
			NotAfter:           orig.NotAfter,
			SignatureAlgorithm: x509.ECDSAWithSHA384,
			// ExtraExtensions retains KeyUsage, BasicConstraints, SANs, and FWIDs verbatim.
			ExtraExtensions: preservedExtensions(orig.Extensions),
		}
		if len(orig.SubjectKeyId) > 0 {
			tmpl.SubjectKeyId = ski
		}

		parent, signerKey := tmpl, key
		if i < len(chain)-1 {
			parent, signerKey = resigned[i+1], keys[i+1]
		} else if len(orig.AuthorityKeyId) > 0 {
			tmpl.AuthorityKeyId = ski
		}

		der, err := x509.CreateCertificate(rand.Reader, tmpl, parent, &key.PublicKey, signerKey)
		if err != nil {
			return nil, fmt.Errorf("re-signing certificate %d: %w", i, err)
		}
		cert, err := x509.ParseCertificate(der)
		if err != nil {
			return nil, fmt.Errorf("parsing re-signed certificate %d: %w", i, err)
		}
		resigned[i] = cert
	}

	var pemBuf bytes.Buffer
	for i, c := range resigned {
		if err := pem.Encode(&pemBuf, &pem.Block{Type: "CERTIFICATE", Bytes: c.Raw}); err != nil {
			return nil, fmt.Errorf("encoding re-signed certificate %d: %w", i, err)
		}
	}

	rootPool := x509.NewCertPool()
	rootPool.AddCert(resigned[len(resigned)-1])

	return &DeviceSigner{
		certChainPEM: pemBuf.Bytes(),
		rootCertPool: rootPool,
		leafKey:      keys[0],
	}, nil
}

// CertChainPEM returns a copy of the re-signed leaf-to-root PEM certificate chain.
func (s *DeviceSigner) CertChainPEM() []byte {
	return bytes.Clone(s.certChainPEM)
}

// RootCertPool returns a copy of the pool containing the ephemeral root certificate.
func (s *DeviceSigner) RootCertPool() *x509.CertPool {
	return s.rootCertPool.Clone()
}

// SignReport returns a copy of report with its trailing 96 bytes replaced by a
// raw ECDSA P-384 (r || s) signature over the SHA-384 digest of the preceding
// bytes. It returns an error if report is shorter than 96 bytes.
func (s *DeviceSigner) SignReport(report []byte) ([]byte, error) {
	if len(report) < p384SignatureSize {
		return nil, fmt.Errorf("report length %d is shorter than %d-byte P-384 signature", len(report), p384SignatureSize)
	}

	signed := bytes.Clone(report)
	payloadLen := len(signed) - p384SignatureSize
	digest := sha512.Sum384(signed[:payloadLen])
	r, sVal, err := ecdsa.Sign(rand.Reader, s.leafKey, digest[:])
	if err != nil {
		return nil, fmt.Errorf("signing attestation report: %w", err)
	}

	half := p384SignatureSize / 2
	r.FillBytes(signed[payloadLen : payloadLen+half])
	sVal.FillBytes(signed[payloadLen+half:])
	return signed, nil
}

// generateP384Key returns a fresh ECDSA P-384 signing key and its uncompressed
// SEC 1 public key encoding. It converts a crypto/ecdh key through PKCS #8
// instead of calling ecdsa.GenerateKey with crypto/elliptic because some
// downstream static checks disallow importing crypto/elliptic outside *_test.go
// files.
func generateP384Key() (*ecdsa.PrivateKey, []byte, error) {
	ecdhKey, err := ecdh.P384().GenerateKey(rand.Reader)
	if err != nil {
		return nil, nil, err
	}
	der, err := x509.MarshalPKCS8PrivateKey(ecdhKey)
	if err != nil {
		return nil, nil, fmt.Errorf("marshaling PKCS #8 key: %w", err)
	}
	parsed, err := x509.ParsePKCS8PrivateKey(der)
	if err != nil {
		return nil, nil, fmt.Errorf("parsing PKCS #8 key: %w", err)
	}
	key, ok := parsed.(*ecdsa.PrivateKey)
	if !ok {
		return nil, nil, fmt.Errorf("parsed PKCS #8 key type = %T, want *ecdsa.PrivateKey", parsed)
	}
	return key, ecdhKey.PublicKey().Bytes(), nil
}

func preservedExtensions(exts []pkix.Extension) []pkix.Extension {
	kept := make([]pkix.Extension, 0, len(exts))
	for _, ext := range exts {
		// Strip SKI/AKI so ExtraExtensions does not override the new key identifiers.
		if ext.Id.Equal(oidSubjectKeyID) || ext.Id.Equal(oidAuthorityKeyID) {
			continue
		}
		kept = append(kept, ext)
	}
	return kept
}
