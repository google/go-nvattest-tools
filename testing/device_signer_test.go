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

package testing_test

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/sha512"
	"crypto/x509"
	"errors"
	"math/big"
	"slices"
	"testing"

	"github.com/google/go-nvattest-tools/abi"
	pb "github.com/google/go-nvattest-tools/proto/nvattest"
	"github.com/google/go-nvattest-tools/server/verify"
	nvtest "github.com/google/go-nvattest-tools/testing"
	"github.com/google/go-nvattest-tools/testing/testdata"
)

const firstMeasurementDigestOffset = abi.SpdmRequestSize + abi.SpdmMeasurementResponseHeaderSize + abi.MeasurementBlockHeaderSize + abi.DmtfMeasurementHeaderSize

func parseChain(t *testing.T, pemBytes []byte) []*x509.Certificate {
	t.Helper()
	chain, err := verify.ParsePEMCertificateChain(pemBytes)
	if err != nil {
		t.Fatalf("verify.ParsePEMCertificateChain() failed: %v", err)
	}
	return chain
}

func newTestSigner(t *testing.T, chain []*x509.Certificate) *nvtest.DeviceSigner {
	t.Helper()
	signer, err := nvtest.NewDeviceSigner(chain)
	if err != nil {
		t.Fatalf("NewDeviceSigner() failed: %v", err)
	}
	return signer
}

func gpuVerifyInput(uuid, driverVersion, vbiosVersion string, arch pb.GpuArchitectureType, certChainPEM, report []byte, rootPool *x509.CertPool) (*pb.GpuInfo, verify.Options) {
	info := &pb.GpuInfo{
		Uuid:                        uuid,
		DriverVersion:               driverVersion,
		VbiosVersion:                vbiosVersion,
		GpuArchitecture:             arch,
		AttestationCertificateChain: certChainPEM,
		AttestationReport:           report,
	}
	opts := verify.Options{
		DisableOCSPCheck:   true,
		DisableRIMCheck:    true,
		DeviceRootCertPool: rootPool,
		GpuOpts: verify.GPUOpts{
			GPUArch:            arch,
			MaxCertChainLength: 5,
		},
	}
	return info, opts
}

func TestDeviceSignerVerifyGPU(t *testing.T) {
	blackwell := testdata.MptAttestationDataSet.GpuAttestationQuote.GetGpuInfos()[0]
	for _, tc := range []struct {
		name          string
		uuid          string
		driverVersion string
		vbiosVersion  string
		arch          pb.GpuArchitectureType
		certChainPEM  []byte
		report        []byte
	}{
		{
			name:          "hopper",
			uuid:          "gpu-0",
			driverVersion: testdata.RawGpuAttestationReportTestData.DriverVersion,
			vbiosVersion:  testdata.RawGpuAttestationReportTestData.VBiosVersion,
			arch:          pb.GpuArchitectureType_GPU_ARCHITECTURE_HOPPER,
			certChainPEM:  testdata.GpuAttestationCertificateChain,
			report:        testdata.RawGpuAttestationReportTestData.RawAttestationReport,
		},
		{
			name:          "blackwell",
			uuid:          blackwell.GetUuid(),
			driverVersion: blackwell.GetDriverVersion(),
			vbiosVersion:  blackwell.GetVbiosVersion(),
			arch:          pb.GpuArchitectureType_GPU_ARCHITECTURE_BLACKWELL,
			certChainPEM:  blackwell.GetAttestationCertificateChain(),
			report:        blackwell.GetAttestationReport(),
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			signer := newTestSigner(t, parseChain(t, tc.certChainPEM))
			mutated := slices.Clone(tc.report)
			mutated[firstMeasurementDigestOffset] ^= 1

			gpuInfo, opts := gpuVerifyInput(tc.uuid, tc.driverVersion, tc.vbiosVersion, tc.arch, signer.CertChainPEM(), mutated, signer.RootCertPool())
			if _, err := verify.GpuInfo(t.Context(), gpuInfo, opts); !errors.Is(err, verify.ErrSignatureVerificationFailed) {
				t.Fatalf("verify.GpuInfo(unsigned mutation) error = %v, want %v", err, verify.ErrSignatureVerificationFailed)
			}

			signed, err := signer.SignReport(mutated)
			if err != nil {
				t.Fatalf("SignReport() failed: %v", err)
			}
			gpuInfo.AttestationReport = signed
			state, err := verify.GpuInfo(t.Context(), gpuInfo, opts)
			if err != nil {
				t.Fatalf("verify.GpuInfo(signed mutation) failed: %v", err)
			}
			if !state.GetSignatureVerified() {
				t.Errorf("verify.GpuInfo(signed mutation) SignatureVerified = false, want true")
			}
		})
	}
}

func TestDeviceSignerVerifySwitch(t *testing.T) {
	signer := newTestSigner(t, parseChain(t, testdata.SwitchAttestationCertificateChain))
	mutated := slices.Clone(testdata.RawSwitchAttestationReportTestData.RawAttestationReport)
	mutated[firstMeasurementDigestOffset] ^= 1

	switchInfo := &pb.SwitchInfo{
		Uuid:                        "switch-0",
		AttestationCertificateChain: signer.CertChainPEM(),
		AttestationReport:           mutated,
	}
	opts := verify.Options{
		DisableOCSPCheck:   true,
		DisableRIMCheck:    true,
		DeviceRootCertPool: signer.RootCertPool(),
		SwitchOpts:         verify.SwitchOpts{MaxCertChainLength: 5},
	}
	if _, err := verify.SwitchInfo(t.Context(), switchInfo, opts); !errors.Is(err, verify.ErrSignatureVerificationFailed) {
		t.Fatalf("verify.SwitchInfo(unsigned mutation) error = %v, want %v", err, verify.ErrSignatureVerificationFailed)
	}

	signed, err := signer.SignReport(mutated)
	if err != nil {
		t.Fatalf("SignReport() failed: %v", err)
	}
	switchInfo.AttestationReport = signed
	state, err := verify.SwitchInfo(t.Context(), switchInfo, opts)
	if err != nil {
		t.Fatalf("verify.SwitchInfo(signed mutation) failed: %v", err)
	}
	if !state.GetSignatureVerified() {
		t.Errorf("verify.SwitchInfo(signed mutation) SignatureVerified = false, want true")
	}
}

func TestDeviceSignerDefaultRootRejectsChain(t *testing.T) {
	td := testdata.RawGpuAttestationReportTestData
	signer := newTestSigner(t, parseChain(t, testdata.GpuAttestationCertificateChain))
	signed, err := signer.SignReport(td.RawAttestationReport)
	if err != nil {
		t.Fatalf("SignReport() failed: %v", err)
	}

	gpuInfo, opts := gpuVerifyInput("gpu-0", td.DriverVersion, td.VBiosVersion, pb.GpuArchitectureType_GPU_ARCHITECTURE_HOPPER, signer.CertChainPEM(), signed, nil)
	_, err = verify.GpuInfo(t.Context(), gpuInfo, opts)
	var unknownAuth x509.UnknownAuthorityError
	if !errors.As(err, &unknownAuth) {
		t.Fatalf("verify.GpuInfo() with default root error = %v, want %T", err, unknownAuth)
	}
}

func TestDeviceSignerReplacesKeyIdentifiers(t *testing.T) {
	origChain := parseChain(t, testdata.GpuAttestationCertificateChain)
	signer := newTestSigner(t, origChain)
	resigned := parseChain(t, signer.CertChainPEM())
	if len(resigned) != len(origChain) {
		t.Fatalf("len(resigned) = %d, want %d", len(resigned), len(origChain))
	}
	for i, c := range resigned {
		if len(c.SubjectKeyId) == 0 {
			t.Errorf("cert %d SubjectKeyId is empty", i)
		}
		if bytes.Equal(c.SubjectKeyId, origChain[i].SubjectKeyId) {
			t.Errorf("cert %d SubjectKeyId reused original identifier", i)
		}
		issuerIdx := i + 1
		if i == len(resigned)-1 {
			issuerIdx = i
		}
		if !bytes.Equal(c.AuthorityKeyId, resigned[issuerIdx].SubjectKeyId) {
			t.Errorf("cert %d AuthorityKeyId = %x, want issuer %d SubjectKeyId %x", i, c.AuthorityKeyId, issuerIdx, resigned[issuerIdx].SubjectKeyId)
		}
	}
}

func TestDeviceSignerUsesP384Keys(t *testing.T) {
	signer := newTestSigner(t, parseChain(t, testdata.GpuAttestationCertificateChain))
	for i, c := range parseChain(t, signer.CertChainPEM()) {
		pub, ok := c.PublicKey.(*ecdsa.PublicKey)
		if !ok {
			t.Fatalf("cert %d public key type = %T, want *ecdsa.PublicKey", i, c.PublicKey)
		}
		if pub.Curve != elliptic.P384() {
			t.Errorf("cert %d curve = %v, want P-384", i, pub.Curve)
		}
		if c.SignatureAlgorithm != x509.ECDSAWithSHA384 {
			t.Errorf("cert %d SignatureAlgorithm = %v, want %v", i, c.SignatureAlgorithm, x509.ECDSAWithSHA384)
		}
	}
}

func TestDeviceSignerReturnsCopies(t *testing.T) {
	origChain := parseChain(t, testdata.GpuAttestationCertificateChain)
	signer := newTestSigner(t, origChain)

	t.Run("cert_chain_pem", func(t *testing.T) {
		got := signer.CertChainPEM()
		before := bytes.Clone(got)
		got[0] ^= 0xFF
		if !bytes.Equal(signer.CertChainPEM(), before) {
			t.Errorf("mutating CertChainPEM() affected subsequent calls")
		}
	})

	t.Run("root_cert_pool", func(t *testing.T) {
		pool := signer.RootCertPool()
		pool.AddCert(origChain[len(origChain)-1])
		if signer.RootCertPool().Equal(pool) {
			t.Errorf("mutating RootCertPool() affected subsequent calls")
		}
	})

	t.Run("sign_report_input", func(t *testing.T) {
		input := slices.Clone(testdata.RawGpuAttestationReportTestData.RawAttestationReport)
		before := slices.Clone(input)
		if _, err := signer.SignReport(input); err != nil {
			t.Fatalf("SignReport() failed: %v", err)
		}
		if !bytes.Equal(input, before) {
			t.Errorf("SignReport() mutated caller input slice")
		}
	})
}

func TestDeviceSignerSignReportRejectsShortInput(t *testing.T) {
	signer := newTestSigner(t, parseChain(t, testdata.GpuAttestationCertificateChain))
	for _, tc := range []struct {
		name  string
		input []byte
	}{
		{name: "nil", input: nil},
		{name: "empty", input: []byte{}},
		{name: "one_byte_short", input: bytes.Repeat([]byte{0xAB}, abi.GpuAttestationReportSignatureFieldSize-1)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := signer.SignReport(tc.input); err == nil {
				t.Errorf("SignReport(%s) succeeded, want error", tc.name)
			}
		})
	}
}

func TestDeviceSignerSignReportEmptyPayload(t *testing.T) {
	signer := newTestSigner(t, parseChain(t, testdata.GpuAttestationCertificateChain))
	got, err := signer.SignReport(make([]byte, abi.GpuAttestationReportSignatureFieldSize))
	if err != nil {
		t.Fatalf("SignReport() failed: %v", err)
	}
	leaf := parseChain(t, signer.CertChainPEM())[0]
	pub, ok := leaf.PublicKey.(*ecdsa.PublicKey)
	if !ok {
		t.Fatalf("leaf public key type = %T, want *ecdsa.PublicKey", leaf.PublicKey)
	}
	half := abi.GpuAttestationReportSignatureFieldSize / 2
	digest := sha512.Sum384(nil)
	r := new(big.Int).SetBytes(got[:half])
	s := new(big.Int).SetBytes(got[half:])
	if !ecdsa.Verify(pub, digest[:], r, s) {
		t.Errorf("SignReport() produced invalid ECDSA signature over empty payload")
	}
}

func TestNewDeviceSignerErrors(t *testing.T) {
	for _, tc := range []struct {
		name  string
		chain []*x509.Certificate
	}{
		{name: "nil", chain: nil},
		{name: "empty", chain: []*x509.Certificate{}},
		{name: "nil_entry", chain: []*x509.Certificate{nil}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := nvtest.NewDeviceSigner(tc.chain); err == nil {
				t.Errorf("NewDeviceSigner(%s) succeeded, want error", tc.name)
			}
		})
	}
}
