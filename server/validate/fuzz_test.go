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

package validate

import (
	"errors"
	"slices"
	"testing"
	"time"

	"github.com/google/go-nvattest-tools/abi"
	pb "github.com/google/go-nvattest-tools/proto/nvattest"
	"github.com/google/go-nvattest-tools/server/verify"
	"github.com/google/go-nvattest-tools/testing/testdata"
)

func hopperValidateOptions(tb testing.TB) Options {
	tb.Helper()
	validTime, err := time.Parse(time.RFC3339, "2025-09-21T00:00:00Z")
	if err != nil {
		tb.Fatalf("time.Parse() failed: %v", err)
	}
	verifyOpts := verify.Options{
		DisableOCSPCheck: true,
		Now: &verify.TimeSet{
			RIMCertChain:     validTime,
			RIMOCSPCertChain: validTime,
		},
	}
	driverRIM, err := testdata.ReadXMLFile("rim/NV_GPU_DRIVER_GH100_550.90.07.xml")
	if err != nil {
		tb.Fatalf("testdata.ReadXMLFile(driver RIM) failed: %v", err)
	}
	vbiosRIM, err := testdata.ReadXMLFile("rim/NV_GPU_VBIOS_1010_0200_882_96009F0001.xml")
	if err != nil {
		tb.Fatalf("testdata.ReadXMLFile(vbios RIM) failed: %v", err)
	}
	td := testdata.RawGpuAttestationReportTestData
	_, verifiedDriverRIM, err := verify.RIM(tb.Context(), testdata.ExpectedGpuDriverRimFileID, driverRIM, td.DriverVersion, verifyOpts)
	if err != nil {
		tb.Fatalf("verify.RIM(driver RIM) failed: %v", err)
	}
	_, verifiedVbiosRIM, err := verify.RIM(tb.Context(), testdata.ExpectedGpuVbiosRimFileID, vbiosRIM, td.VBiosVersion, verifyOpts)
	if err != nil {
		tb.Fatalf("verify.RIM(vbios RIM) failed: %v", err)
	}
	return Options{
		Nonce:             td.Nonce,
		DriverVersion:     td.DriverVersion,
		VBiosVersion:      td.VBiosVersion,
		AttestationType:   abi.GPU,
		GpuArch:           pb.GpuArchitectureType_GPU_ARCHITECTURE_HOPPER,
		VerifiedDriverRIM: verifiedDriverRIM,
		VerifiedVbiosRIM:  verifiedVbiosRIM,
	}
}

func TestHopperValidateOptionsAcceptsSeed(t *testing.T) {
	opts := hopperValidateOptions(t)
	if err := AttestationReport(t.Context(), testdata.RawGpuAttestationReportTestData.RawAttestationReport, opts); err != nil {
		t.Errorf("AttestationReport(valid seed) = %v, want nil", err)
	}
}

func TestHopperValidateOptionsRejectsMutatedMeasurement(t *testing.T) {
	opts := hopperValidateOptions(t)
	mutated := slices.Clone(testdata.RawGpuAttestationReportTestData.RawAttestationReport)
	digestOffset := abi.SpdmRequestSize + abi.SpdmMeasurementResponseHeaderSize + abi.MeasurementBlockHeaderSize + abi.DmtfMeasurementHeaderSize
	mutated[digestOffset] ^= 1

	err := AttestationReport(t.Context(), mutated, opts)
	var mismatchErr *MismatchedMeasurementsError
	if !errors.As(err, &mismatchErr) {
		t.Errorf("AttestationReport(corrupted measurement) error = %v, want *MismatchedMeasurementsError", err)
	}
}

// FuzzAttestationReport uses the sample Hopper GPU RIMs (measurements only, no opaque records).
func FuzzAttestationReport(f *testing.F) {
	opts := hopperValidateOptions(f)
	f.Add(testdata.RawGpuAttestationReportTestData.RawAttestationReport)

	f.Fuzz(func(t *testing.T, rawReport []byte) {
		_ = AttestationReport(t.Context(), rawReport, opts)
	})
}
