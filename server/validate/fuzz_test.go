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
	"encoding/base64"
	"errors"
	"slices"
	"testing"

	"github.com/google/go-nvattest-tools/abi"
	pb "github.com/google/go-nvattest-tools/proto/nvattest"
	nvrimpb "github.com/google/go-nvattest-tools/proto/nvrim"
	"github.com/google/go-nvattest-tools/server/rim/nvidiarim"
	"github.com/google/go-nvattest-tools/testing/testdata"
)

func hopperValidateOptions(tb testing.TB) Options {
	tb.Helper()
	driverRIM, err := testdata.ReadXMLFile("rim/NV_GPU_DRIVER_GH100_550.90.07.xml")
	if err != nil {
		tb.Fatalf("testdata.ReadXMLFile(driver RIM) failed: %v", err)
	}
	vbiosRIM, err := testdata.ReadXMLFile("rim/NV_GPU_VBIOS_1010_0200_882_96009F0001.xml")
	if err != nil {
		tb.Fatalf("testdata.ReadXMLFile(vbios RIM) failed: %v", err)
	}
	rims := nvrimpb.NvidiaRims_builder{
		RimsData: map[string]string{
			testdata.ExpectedGpuDriverRimFileID: base64.StdEncoding.EncodeToString(driverRIM),
			testdata.ExpectedGpuVbiosRimFileID:  base64.StdEncoding.EncodeToString(vbiosRIM),
		},
	}.Build()
	td := testdata.RawGpuAttestationReportTestData
	return Options{
		Nonce:           td.Nonce,
		DriverVersion:   td.DriverVersion,
		VBiosVersion:    td.VBiosVersion,
		AttestationType: abi.GPU,
		GpuArch:         pb.GpuArchitectureType_GPU_ARCHITECTURE_HOPPER,
		RimClient:       nvidiarim.NewClient(rims),
	}
}

func TestHopperValidateOptions(t *testing.T) {
	opts := hopperValidateOptions(t)
	seed := testdata.RawGpuAttestationReportTestData.RawAttestationReport

	t.Run("valid_seed", func(t *testing.T) {
		if err := AttestationReport(t.Context(), seed, opts); err != nil {
			t.Fatalf("AttestationReport(valid seed) = %v, want nil", err)
		}
	})

	t.Run("corrupted_first_measurement_digest", func(t *testing.T) {
		mutated := slices.Clone(seed)
		digestOffset := abi.SpdmRequestSize + abi.SpdmMeasurementResponseHeaderSize + abi.MeasurementBlockHeaderSize + abi.DmtfMeasurementHeaderSize
		mutated[digestOffset] ^= 1

		err := AttestationReport(t.Context(), mutated, opts)
		var mismatchErr *MismatchedMeasurementsError
		if !errors.As(err, &mismatchErr) {
			t.Fatalf("AttestationReport(corrupted measurement) error = %v, want *MismatchedMeasurementsError", err)
		}
	})
}

// FuzzAttestationReport feeds raw reports to AttestationReport against the
// sample Hopper GPU RIMs (which contain measurements only, no opaque records).
func FuzzAttestationReport(f *testing.F) {
	opts := hopperValidateOptions(f)
	f.Add(testdata.RawGpuAttestationReportTestData.RawAttestationReport)
	f.Add([]byte{})

	ctx := f.Context()
	f.Fuzz(func(t *testing.T, rawReport []byte) {
		_ = AttestationReport(ctx, rawReport, opts)
	})
}
