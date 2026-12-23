// Copyright 2026 Google LLC
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package bmsai

import (
	"context"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/google/go-cmp/cmp"
	"github.com/google/go-nvattest-tools/abi"
	"github.com/google/go-nvattest-tools/server/rim"
	"github.com/google/go-nvattest-tools/server/validate"
	"github.com/google/go-nvattest-tools/server/verify"
	testmock "github.com/google/go-nvattest-tools/testing"
	"github.com/google/go-nvattest-tools/testing/testdata"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/testing/protocmp"

	pb "github.com/google/go-nvattest-tools/proto/nvattest"
)

// newMockRIMClient returns a shared MockRimClient backed by rims and errByID,
// optionally recording requested RIM IDs into requestedIDs.
func newMockRIMClient(rims map[string][]byte, errByID map[string]error, requestedIDs *[]string) *testmock.MockRimClient {
	return &testmock.MockRimClient{
		FetchRIMFunc: func(_ context.Context, rimID string) ([]byte, error) {
			if requestedIDs != nil {
				*requestedIDs = append(*requestedIDs, rimID)
			}
			if err, ok := errByID[rimID]; ok {
				return nil, err
			}
			if data, ok := rims[rimID]; ok {
				return data, nil
			}
			return nil, fmt.Errorf("RIM %q: %w", rimID, rim.ErrRIMNotFound)
		},
	}
}

// buildMockRIMXML builds a minimal offline RIM XML matching one measurement block from report,
// optionally including an active opaque minSvn record for raw field 37 (index 4133).
func buildMockRIMXML(report *pb.AttestationReport, certChainPEM []byte, colloquialVersion string, resourceIndex int, includeMinSVN bool, minSVN uint64) ([]byte, error) {
	block, _ := pem.Decode(certChainPEM)
	if block == nil {
		return nil, fmt.Errorf("failed to decode PEM block from cert chain")
	}
	certB64 := base64.StdEncoding.EncodeToString(block.Bytes)

	var hashHex string
	for _, measurementBlock := range report.GetSpdmMeasurementResponse().GetMeasurementRecord().GetMeasurementBlocks() {
		if int(measurementBlock.GetIndex())-1 == resourceIndex {
			hashHex = hex.EncodeToString(measurementBlock.GetDmtfMeasurement().GetValue())
			break
		}
	}
	if hashHex == "" {
		return nil, fmt.Errorf("measurement block for resource index %d not found in report", resourceIndex)
	}

	var opaqueTag string
	if includeMinSVN {
		opaqueTag = fmt.Sprintf(`    <Resource index="4133" name="FSP_UCODE_SVN" ns3:minSvn="%d" ns3:includeInResult="True" active="True"/>`, minSVN)
	}

	xmlDocument := fmt.Sprintf(`<SoftwareIdentity xmlns="http://standards.iso.org/iso/19770/-2/2015/schema.xsd" xmlns:ns2="http://www.w3.org/2001/04/xmlenc#sha384" xmlns:ns3="https://docs.nvidia.com/attestation/specs/latest/opaque-data.html">
  <Meta colloquialVersion=%q/>
  <Payload>
    <Resource index="%d" alternatives="1" active="True" name="MSR_%d" size="48" ns2:Hash0=%q/>
%s
  </Payload>
  <Signature>
    <KeyInfo>
      <X509Data>
        <X509Certificate>%s</X509Certificate>
      </X509Data>
    </KeyInfo>
  </Signature>
</SoftwareIdentity>`, colloquialVersion, resourceIndex, resourceIndex, hashHex, opaqueTag, certB64)
	return []byte(xmlDocument), nil
}

// makeSyntheticReportProto builds an AttestationReport proto with the specified opaque data version,
// feature flag, optional NVLE status bytes, and optional chip info.
func makeSyntheticReportProto(majorVersion uint32, featureFlag []byte, nvleStatus []byte, chipInfo string) *pb.AttestationReport {
	var fields []*pb.OpaqueFieldData
	if featureFlag != nil {
		fields = append(fields, &pb.OpaqueFieldData{
			DataType:    pb.OpaqueDataType_OPAQUE_FIELD_ID_FEATURE_FLAG,
			RawDataType: 36,
			Data:        &pb.OpaqueFieldData_Value{Value: featureFlag},
		})
	}
	if nvleStatus != nil {
		fields = append(fields, &pb.OpaqueFieldData{
			DataType:    pb.OpaqueDataType_OPAQUE_FIELD_ID_UNSPECIFIED,
			RawDataType: abi.OpaqueFieldIDNVLEStatus,
			Data:        &pb.OpaqueFieldData_Value{Value: nvleStatus},
		})
	}
	if chipInfo != "" {
		fields = append(fields, &pb.OpaqueFieldData{
			DataType:    pb.OpaqueDataType_OPAQUE_FIELD_ID_CHIP_INFO,
			RawDataType: 35,
			Data:        &pb.OpaqueFieldData_Value{Value: []byte(chipInfo)},
		})
	}
	return &pb.AttestationReport{
		SpdmMeasurementResponse: &pb.SpdmMeasurementResponse{
			OpaqueData: &pb.OpaqueData{
				FormatVersion:   &pb.OpaqueDataFormatVersion{Major: majorVersion, Minor: 0},
				OpaqueFieldData: fields,
			},
		},
	}
}

// realSampleOptions constructs offline verification and validation options for the real BMSAI samples.
func realSampleOptions(nonce []byte, rimClient rim.Client, requireNVLE bool) Options {
	fixedTime := time.Date(2025, 6, 1, 0, 0, 0, 0, time.UTC)
	return Options{
		RequireNVLE: requireNVLE,
		Verification: verify.Options{
			DisableOCSPCheck: true,
			DisableRIMCheck:  true,
			RimClient:        rimClient,
			Now: &verify.TimeSet{
				GPUCertChain: fixedTime,
			},
			GpuOpts: verify.GPUOpts{
				GPUArch:            pb.GpuArchitectureType_GPU_ARCHITECTURE_BLACKWELL,
				MaxCertChainLength: 5,
			},
		},
		Validation: validate.Options{
			Nonce:           nonce,
			AttestationType: abi.GPU,
			RimClient:       rimClient,
			GpuArch:         pb.GpuArchitectureType_GPU_ARCHITECTURE_BLACKWELL,
		},
	}
}

// TestVerifyGpuQuotePolicyAndInputs tests input validation, BMSAI mode enforcement, NVLE policy,
// verification ordering, and option handling on VerifyGpuQuote.
func TestVerifyGpuQuotePolicyAndInputs(t *testing.T) {
	verifyErr := errors.New("signature verification failed")
	validateErr := errors.New("measurement validation failed")
	parseErr := errors.New("parse failed")

	validGpuInfo := &pb.GpuInfo{
		Uuid:              "GPU-bmsai-0",
		DriverVersion:     "620.51",
		VbiosVersion:      "97.10.8b.00.09",
		GpuArchitecture:   pb.GpuArchitectureType_GPU_ARCHITECTURE_BLACKWELL,
		AttestationReport: []byte("dummy-report"),
	}

	tests := []struct {
		name                      string
		gpuInfo                   *pb.GpuInfo
		requireNVLE               bool
		disableRefCheck           bool
		allowOCSPCertHold         bool
		validationAttestationType abi.AttestationType
		validationGpuArch         pb.GpuArchitectureType
		report                    *pb.AttestationReport
		verifyErr                 error
		parseErr                  error
		validateErr               error
		wantState                 *pb.GpuInfoState
		wantErr                   bool
		wantIsErr                 error
		wantErrSubstring          string
		wantParseCalled           bool
		wantValidateCalled        bool
		wantValidationArch        pb.GpuArchitectureType
	}{
		{
			name:             "nil_gpu_info",
			gpuInfo:          nil,
			wantErr:          true,
			wantErrSubstring: "cannot be nil",
		},
		{
			name:             "empty_attestation_report",
			gpuInfo:          &pb.GpuInfo{Uuid: "GPU-empty"},
			wantErr:          true,
			wantErrSubstring: "attestation report is empty",
		},
		{
			name:            "verify_error_stops_before_parsing_report",
			gpuInfo:         validGpuInfo,
			report:          makeSyntheticReportProto(3, []byte{1}, []byte{0x55}, "GB110"),
			verifyErr:       verifyErr,
			wantErr:         true,
			wantIsErr:       verifyErr,
			wantParseCalled: false,
		},
		{
			name:            "parse_error_after_verify",
			gpuInfo:         validGpuInfo,
			parseErr:        parseErr,
			wantErr:         true,
			wantIsErr:       parseErr,
			wantParseCalled: true,
		},
		{
			name:             "wrong_mode_mpt_rejected_on_single_gpu",
			gpuInfo:          validGpuInfo,
			report:           makeSyntheticReportProto(3, []byte{1}, []byte{0xAA}, "GB110"),
			wantErr:          true,
			wantErrSubstring: `is not in BMSAI mode (found "MPT")`,
			wantParseCalled:  true,
		},
		{
			name:             "wrong_mode_legacy_v0_rejected",
			gpuInfo:          validGpuInfo,
			report:           makeSyntheticReportProto(0, nil, nil, "GB110"),
			wantErr:          true,
			wantErrSubstring: `is not in BMSAI mode (found "Legacy")`,
			wantParseCalled:  true,
		},
		{
			name:             "nvle_required_but_disabled",
			gpuInfo:          validGpuInfo,
			requireNVLE:      true,
			report:           makeSyntheticReportProto(3, []byte{5}, []byte{0x55}, "GB110"),
			wantErr:          true,
			wantErrSubstring: "NVLink encryption (NVLE) is required",
			wantParseCalled:  true,
		},
		{
			name:             "nvle_required_but_absent",
			gpuInfo:          validGpuInfo,
			requireNVLE:      true,
			report:           makeSyntheticReportProto(3, []byte{5}, nil, "GB110"),
			wantErr:          true,
			wantErrSubstring: "NVLink encryption (NVLE) is required",
			wantParseCalled:  true,
		},
		{
			name:             "nvle_invalid_value_rejected_even_when_not_required",
			gpuInfo:          validGpuInfo,
			requireNVLE:      false,
			report:           makeSyntheticReportProto(3, []byte{5}, []byte{0x01}, "GB110"),
			wantErr:          true,
			wantErrSubstring: "invalid NVLE status value",
			wantParseCalled:  true,
		},
		{
			name:               "nvle_not_required_and_disabled_succeeds",
			gpuInfo:            validGpuInfo,
			requireNVLE:        false,
			report:             makeSyntheticReportProto(3, []byte{5}, []byte{0x55}, "GB110"),
			wantParseCalled:    true,
			wantValidateCalled: true,
			wantValidationArch: pb.GpuArchitectureType_GPU_ARCHITECTURE_BLACKWELL,
			wantState: &pb.GpuInfoState{
				GpuUuid:             "GPU-bmsai-0",
				SignatureVerified:   true,
				MeasurementsMatched: true,
				Mode:                abi.BMSAIMode,
				NvleEnabled:         proto.Bool(false),
			},
		},
		{
			name:               "nvle_not_required_and_absent_leaves_nvle_nil",
			gpuInfo:            validGpuInfo,
			requireNVLE:        false,
			report:             makeSyntheticReportProto(3, []byte{5}, nil, "GB110"),
			wantParseCalled:    true,
			wantValidateCalled: true,
			wantValidationArch: pb.GpuArchitectureType_GPU_ARCHITECTURE_BLACKWELL,
			wantState: &pb.GpuInfoState{
				GpuUuid:             "GPU-bmsai-0",
				SignatureVerified:   true,
				MeasurementsMatched: true,
				Mode:                abi.BMSAIMode,
			},
		},
		{
			name:                      "nvle_required_and_enabled_forces_gpu_attestation_type",
			gpuInfo:                   validGpuInfo,
			requireNVLE:               true,
			allowOCSPCertHold:         true,
			validationAttestationType: abi.SWITCH,
			report:                    makeSyntheticReportProto(3, []byte{5}, []byte{0xAA}, "GB110"),
			wantParseCalled:           true,
			wantValidateCalled:        true,
			wantValidationArch:        pb.GpuArchitectureType_GPU_ARCHITECTURE_BLACKWELL,
			wantState: &pb.GpuInfoState{
				GpuUuid:             "GPU-bmsai-0",
				SignatureVerified:   true,
				MeasurementsMatched: true,
				Mode:                abi.BMSAIMode,
				NvleEnabled:         proto.Bool(true),
			},
		},
		{
			name:               "disable_ref_check_leaves_measurements_matched_false",
			gpuInfo:            validGpuInfo,
			requireNVLE:        true,
			disableRefCheck:    true,
			report:             makeSyntheticReportProto(3, []byte{5}, []byte{0xAA}, "GB110"),
			wantParseCalled:    true,
			wantValidateCalled: true,
			wantValidationArch: pb.GpuArchitectureType_GPU_ARCHITECTURE_BLACKWELL,
			wantState: &pb.GpuInfoState{
				GpuUuid:             "GPU-bmsai-0",
				SignatureVerified:   true,
				MeasurementsMatched: false,
				Mode:                abi.BMSAIMode,
				NvleEnabled:         proto.Bool(true),
			},
		},
		{
			name:               "explicit_validation_arch_preserved",
			gpuInfo:            validGpuInfo,
			validationGpuArch:  pb.GpuArchitectureType_GPU_ARCHITECTURE_HOPPER,
			report:             makeSyntheticReportProto(3, []byte{5}, []byte{0xAA}, "GB110"),
			wantParseCalled:    true,
			wantValidateCalled: true,
			wantValidationArch: pb.GpuArchitectureType_GPU_ARCHITECTURE_HOPPER,
			wantState: &pb.GpuInfoState{
				GpuUuid:             "GPU-bmsai-0",
				SignatureVerified:   true,
				MeasurementsMatched: true,
				Mode:                abi.BMSAIMode,
				NvleEnabled:         proto.Bool(true),
			},
		},
		{
			name:               "validation_error_returns_nil_state_from_single_gpu_api",
			gpuInfo:            validGpuInfo,
			report:             makeSyntheticReportProto(3, []byte{5}, []byte{0xAA}, "GB110"),
			validateErr:        validateErr,
			wantErr:            true,
			wantIsErr:          validateErr,
			wantParseCalled:    true,
			wantValidateCalled: true,
			wantValidationArch: pb.GpuArchitectureType_GPU_ARCHITECTURE_BLACKWELL,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			var parseCalled bool
			var validateCalled bool
			var gotAllowOCSPCertHold bool
			var gotValidationOpts validate.Options

			opts := Options{
				RequireNVLE: tc.requireNVLE,
				Verification: verify.Options{
					AllowOCSPCertHold: tc.allowOCSPCertHold,
				},
				Validation: validate.Options{
					AttestationType: tc.validationAttestationType,
					DisableRefCheck: tc.disableRefCheck,
					GpuArch:         tc.validationGpuArch,
				},
				verifyGpuInfo: func(_ context.Context, info *pb.GpuInfo, verifyOpts verify.Options) (*pb.GpuInfoState, error) {
					gotAllowOCSPCertHold = verifyOpts.AllowOCSPCertHold
					if tc.verifyErr != nil {
						return nil, tc.verifyErr
					}
					return &pb.GpuInfoState{
						GpuUuid:           info.GetUuid(),
						SignatureVerified: true,
					}, nil
				},
				parseAttestationReport: func([]byte, abi.AttestationType) (*pb.AttestationReport, error) {
					parseCalled = true
					if tc.parseErr != nil {
						return nil, tc.parseErr
					}
					return tc.report, nil
				},
				validateAttestationReport: func(_ context.Context, _ []byte, validationOpts validate.Options) error {
					validateCalled = true
					gotValidationOpts = validationOpts
					return tc.validateErr
				},
			}

			gotState, err := VerifyGpuQuote(t.Context(), tc.gpuInfo, opts)
			if (err != nil) != tc.wantErr {
				t.Fatalf("VerifyGpuQuote() error = %v, wantErr %t", err, tc.wantErr)
			}
			if tc.wantIsErr != nil && !errors.Is(err, tc.wantIsErr) {
				t.Errorf("VerifyGpuQuote() error = %v, want errors.Is(_, %v) = true", err, tc.wantIsErr)
			}
			if tc.wantErrSubstring != "" && (err == nil || !strings.Contains(err.Error(), tc.wantErrSubstring)) {
				t.Errorf("VerifyGpuQuote() error = %v, want substring %q", err, tc.wantErrSubstring)
			}
			if parseCalled != tc.wantParseCalled {
				t.Errorf("parseAttestationReport called = %t, want %t", parseCalled, tc.wantParseCalled)
			}
			if validateCalled != tc.wantValidateCalled {
				t.Errorf("validateAttestationReport called = %t, want %t", validateCalled, tc.wantValidateCalled)
			}
			if tc.gpuInfo != nil && len(tc.gpuInfo.GetAttestationReport()) > 0 && gotAllowOCSPCertHold != tc.allowOCSPCertHold {
				t.Errorf("verifyGpuInfo received AllowOCSPCertHold = %t, want %t", gotAllowOCSPCertHold, tc.allowOCSPCertHold)
			}
			if validateCalled {
				if gotValidationOpts.AttestationType != abi.GPU {
					t.Errorf("Validation.AttestationType = %v, want GPU", gotValidationOpts.AttestationType)
				}
				if gotValidationOpts.DriverVersion != tc.gpuInfo.GetDriverVersion() {
					t.Errorf("Validation.DriverVersion = %q, want %q", gotValidationOpts.DriverVersion, tc.gpuInfo.GetDriverVersion())
				}
				if gotValidationOpts.VBiosVersion != tc.gpuInfo.GetVbiosVersion() {
					t.Errorf("Validation.VBiosVersion = %q, want %q", gotValidationOpts.VBiosVersion, tc.gpuInfo.GetVbiosVersion())
				}
				if gotValidationOpts.GpuArch != tc.wantValidationArch {
					t.Errorf("Validation.GpuArch = %v, want %v", gotValidationOpts.GpuArch, tc.wantValidationArch)
				}
			}
			if tc.wantErr {
				if gotState != nil {
					t.Errorf("VerifyGpuQuote() on error returned non-nil state: %+v", gotState)
				}
				return
			}
			if diff := cmp.Diff(tc.wantState, gotState, protocmp.Transform()); diff != "" {
				t.Errorf("VerifyGpuQuote() state diff (-want +got):\n%s", diff)
			}
		})
	}
}

// TestVerifySystemQuotesEmptyAndNilInputs verifies that VerifySystemQuotes rejects nil or empty quotes.
func TestVerifySystemQuotesEmptyAndNilInputs(t *testing.T) {
	tests := []struct {
		name  string
		quote *pb.GpuAttestationQuote
	}{
		{name: "nil_quote", quote: nil},
		{name: "empty_gpu_list", quote: &pb.GpuAttestationQuote{}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			state, err := VerifySystemQuotes(t.Context(), tc.quote, Options{})
			if err == nil {
				t.Fatalf("VerifySystemQuotes() got nil error, want non-nil error")
			}
			if state != nil {
				t.Errorf("VerifySystemQuotes() returned non-nil state %+v, want nil", state)
			}
		})
	}
}

// TestVerifySystemQuotesPartialStatesAndMixedInputs verifies per-GPU state preservation when
// individual GPUs fail BMSAI mode or NVLE policy after verification, as well as mixed-mode
// quotes and quotes containing nil or empty GpuInfo entries.
func TestVerifySystemQuotesPartialStatesAndMixedInputs(t *testing.T) {
	bmsaiGPU0 := &pb.GpuInfo{
		Uuid:              "GPU-bmsai-0",
		DriverVersion:     "620.51",
		VbiosVersion:      "97.10.8b.00.09",
		GpuArchitecture:   pb.GpuArchitectureType_GPU_ARCHITECTURE_BLACKWELL,
		AttestationReport: []byte("bmsai-valid"),
	}
	bmsaiGPU1 := &pb.GpuInfo{
		Uuid:              "GPU-bmsai-1",
		DriverVersion:     "620.51",
		VbiosVersion:      "97.10.8b.00.09",
		GpuArchitecture:   pb.GpuArchitectureType_GPU_ARCHITECTURE_BLACKWELL,
		AttestationReport: []byte("bmsai-bad"),
	}

	t.Run("one_gpu_fails_bmsai_mode_after_verify_preserves_states", func(t *testing.T) {
		reports := map[string]*pb.AttestationReport{
			"bmsai-valid": makeSyntheticReportProto(3, []byte{5}, []byte{0xAA}, "GB110"),
			"bmsai-bad":   makeSyntheticReportProto(3, []byte{1}, []byte{0xAA}, "GB110"),
		}
		opts := Options{
			RequireNVLE: true,
			verifyGpuInfo: func(_ context.Context, info *pb.GpuInfo, _ verify.Options) (*pb.GpuInfoState, error) {
				return &pb.GpuInfoState{GpuUuid: info.GetUuid(), SignatureVerified: true}, nil
			},
			parseAttestationReport: func(raw []byte, _ abi.AttestationType) (*pb.AttestationReport, error) {
				return reports[string(raw)], nil
			},
			validateAttestationReport: func(context.Context, []byte, validate.Options) error {
				return nil
			},
		}

		quoteState, err := VerifySystemQuotes(t.Context(), &pb.GpuAttestationQuote{
			GpuInfos: []*pb.GpuInfo{bmsaiGPU0, bmsaiGPU1},
		}, opts)
		if err == nil || !strings.Contains(err.Error(), `is not in BMSAI mode (found "MPT")`) {
			t.Fatalf("VerifySystemQuotes() error = %v, want BMSAI mode mismatch error", err)
		}
		wantState := &pb.GpuQuoteState{
			GpuInfoStates: []*pb.GpuInfoState{
				{
					GpuUuid:             "GPU-bmsai-0",
					SignatureVerified:   true,
					MeasurementsMatched: true,
					Mode:                abi.BMSAIMode,
					NvleEnabled:         proto.Bool(true),
				},
				{
					GpuUuid:             "GPU-bmsai-1",
					SignatureVerified:   true,
					MeasurementsMatched: false,
				},
			},
		}
		if diff := cmp.Diff(wantState, quoteState, protocmp.Transform()); diff != "" {
			t.Errorf("VerifySystemQuotes() state diff (-want +got):\n%s", diff)
		}
	})

	t.Run("one_gpu_fails_require_nvle_after_verify_preserves_states", func(t *testing.T) {
		reports := map[string]*pb.AttestationReport{
			"bmsai-valid": makeSyntheticReportProto(3, []byte{5}, []byte{0xAA}, "GB110"),
			"bmsai-bad":   makeSyntheticReportProto(3, []byte{5}, []byte{0x55}, "GB110"),
		}
		opts := Options{
			RequireNVLE: true,
			verifyGpuInfo: func(_ context.Context, info *pb.GpuInfo, _ verify.Options) (*pb.GpuInfoState, error) {
				return &pb.GpuInfoState{GpuUuid: info.GetUuid(), SignatureVerified: true}, nil
			},
			parseAttestationReport: func(raw []byte, _ abi.AttestationType) (*pb.AttestationReport, error) {
				return reports[string(raw)], nil
			},
			validateAttestationReport: func(context.Context, []byte, validate.Options) error {
				return nil
			},
		}

		quoteState, err := VerifySystemQuotes(t.Context(), &pb.GpuAttestationQuote{
			GpuInfos: []*pb.GpuInfo{bmsaiGPU0, bmsaiGPU1},
		}, opts)
		if err == nil || !strings.Contains(err.Error(), "NVLink encryption (NVLE) is required") {
			t.Fatalf("VerifySystemQuotes() error = %v, want RequireNVLE error", err)
		}
		wantState := &pb.GpuQuoteState{
			GpuInfoStates: []*pb.GpuInfoState{
				{
					GpuUuid:             "GPU-bmsai-0",
					SignatureVerified:   true,
					MeasurementsMatched: true,
					Mode:                abi.BMSAIMode,
					NvleEnabled:         proto.Bool(true),
				},
				{
					GpuUuid:             "GPU-bmsai-1",
					SignatureVerified:   true,
					MeasurementsMatched: false,
					Mode:                abi.BMSAIMode,
					NvleEnabled:         proto.Bool(false),
				},
			},
		}
		if diff := cmp.Diff(wantState, quoteState, protocmp.Transform()); diff != "" {
			t.Errorf("VerifySystemQuotes() state diff (-want +got):\n%s", diff)
		}
	})

	t.Run("mixed_real_bmsai_and_mpt_gpus_fails", func(t *testing.T) {
		bmsaiSample := testdata.BmsaiSingleGpuAttestationDataSet.GpuAttestationQuote.GetGpuInfos()[0]
		mptSample := testdata.MptAttestationDataSet.GpuAttestationQuote.GetGpuInfos()[0]
		opts := Options{
			Validation: validate.Options{
				Nonce:           testdata.BmsaiSingleGpuAttestationDataSet.Nonce,
				DisableRefCheck: true,
			},
			verifyGpuInfo: func(_ context.Context, info *pb.GpuInfo, _ verify.Options) (*pb.GpuInfoState, error) {
				return &pb.GpuInfoState{GpuUuid: info.GetUuid(), SignatureVerified: true}, nil
			},
		}

		quoteState, err := VerifySystemQuotes(t.Context(), &pb.GpuAttestationQuote{
			GpuInfos: []*pb.GpuInfo{bmsaiSample, mptSample},
		}, opts)
		if err == nil || !strings.Contains(err.Error(), `is not in BMSAI mode (found "MPT")`) {
			t.Fatalf("VerifySystemQuotes(mixed BMSAI+MPT) error = %v, want BMSAI mode mismatch error", err)
		}
		if len(quoteState.GetGpuInfoStates()) != 2 {
			t.Fatalf("len(GpuInfoStates) = %d, want 2", len(quoteState.GetGpuInfoStates()))
		}
		if quoteState.GetGpuInfoStates()[0].GetMode() != abi.BMSAIMode {
			t.Errorf("GPU 0 Mode = %q, want %q", quoteState.GetGpuInfoStates()[0].GetMode(), abi.BMSAIMode)
		}
		if quoteState.GetGpuInfoStates()[1].GetMode() != "" {
			t.Errorf("GPU 1 Mode = %q, want empty string on mode mismatch", quoteState.GetGpuInfoStates()[1].GetMode())
		}
	})

	t.Run("valid_nil_and_empty_gpu_entries_reports_valid_state_and_errors", func(t *testing.T) {
		opts := Options{
			RequireNVLE: true,
			verifyGpuInfo: func(_ context.Context, info *pb.GpuInfo, _ verify.Options) (*pb.GpuInfoState, error) {
				return &pb.GpuInfoState{GpuUuid: info.GetUuid(), SignatureVerified: true}, nil
			},
			parseAttestationReport: func([]byte, abi.AttestationType) (*pb.AttestationReport, error) {
				return makeSyntheticReportProto(3, []byte{5}, []byte{0xAA}, "GB110"), nil
			},
			validateAttestationReport: func(context.Context, []byte, validate.Options) error {
				return nil
			},
		}

		quoteState, err := VerifySystemQuotes(t.Context(), &pb.GpuAttestationQuote{
			GpuInfos: []*pb.GpuInfo{bmsaiGPU0, nil, {Uuid: "GPU-empty"}},
		}, opts)
		if err == nil {
			t.Fatalf("VerifySystemQuotes([valid, nil, empty]) got nil error, want non-nil error")
		}
		if !strings.Contains(err.Error(), "gpuInfo cannot be nil") || !strings.Contains(err.Error(), "attestation report is empty") {
			t.Errorf("VerifySystemQuotes() error = %v, want both nil and empty report errors", err)
		}
		wantState := &pb.GpuQuoteState{
			GpuInfoStates: []*pb.GpuInfoState{
				{
					GpuUuid:             "GPU-bmsai-0",
					SignatureVerified:   true,
					MeasurementsMatched: true,
					Mode:                abi.BMSAIMode,
					NvleEnabled:         proto.Bool(true),
				},
			},
		}
		if diff := cmp.Diff(wantState, quoteState, protocmp.Transform()); diff != "" {
			t.Errorf("VerifySystemQuotes() state diff (-want +got):\n%s", diff)
		}
	})

	t.Run("one_gpu_fails_parse_after_verify_preserves_states", func(t *testing.T) {
		parseErr := errors.New("corrupted opaque data after verification")
		opts := Options{
			verifyGpuInfo: func(_ context.Context, info *pb.GpuInfo, _ verify.Options) (*pb.GpuInfoState, error) {
				return &pb.GpuInfoState{GpuUuid: info.GetUuid(), SignatureVerified: true}, nil
			},
			parseAttestationReport: func(raw []byte, _ abi.AttestationType) (*pb.AttestationReport, error) {
				if string(raw) == "bmsai-bad" {
					return nil, parseErr
				}
				return makeSyntheticReportProto(3, []byte{5}, []byte{0xAA}, "GB110"), nil
			},
			validateAttestationReport: func(context.Context, []byte, validate.Options) error {
				return nil
			},
		}

		quoteState, err := VerifySystemQuotes(t.Context(), &pb.GpuAttestationQuote{
			GpuInfos: []*pb.GpuInfo{bmsaiGPU0, bmsaiGPU1},
		}, opts)
		if !errors.Is(err, parseErr) {
			t.Fatalf("VerifySystemQuotes() error = %v, want errors.Is(_, %v)", err, parseErr)
		}
		wantState := &pb.GpuQuoteState{
			GpuInfoStates: []*pb.GpuInfoState{
				{
					GpuUuid:             "GPU-bmsai-0",
					SignatureVerified:   true,
					MeasurementsMatched: true,
					Mode:                abi.BMSAIMode,
					NvleEnabled:         proto.Bool(true),
				},
				{
					GpuUuid:             "GPU-bmsai-1",
					SignatureVerified:   true,
					MeasurementsMatched: false,
				},
			},
		}
		if diff := cmp.Diff(wantState, quoteState, protocmp.Transform()); diff != "" {
			t.Errorf("VerifySystemQuotes() state diff (-want +got):\n%s", diff)
		}
	})

	t.Run("one_gpu_fails_invalid_nvle_after_verify_preserves_states", func(t *testing.T) {
		reports := map[string]*pb.AttestationReport{
			"bmsai-valid": makeSyntheticReportProto(3, []byte{5}, []byte{0xAA}, "GB110"),
			"bmsai-bad":   makeSyntheticReportProto(3, []byte{5}, []byte{0x12}, "GB110"),
		}
		opts := Options{
			verifyGpuInfo: func(_ context.Context, info *pb.GpuInfo, _ verify.Options) (*pb.GpuInfoState, error) {
				return &pb.GpuInfoState{GpuUuid: info.GetUuid(), SignatureVerified: true}, nil
			},
			parseAttestationReport: func(raw []byte, _ abi.AttestationType) (*pb.AttestationReport, error) {
				return reports[string(raw)], nil
			},
			validateAttestationReport: func(context.Context, []byte, validate.Options) error {
				return nil
			},
		}

		quoteState, err := VerifySystemQuotes(t.Context(), &pb.GpuAttestationQuote{
			GpuInfos: []*pb.GpuInfo{bmsaiGPU0, bmsaiGPU1},
		}, opts)
		if err == nil || !strings.Contains(err.Error(), "invalid NVLE status value") {
			t.Fatalf("VerifySystemQuotes() error = %v, want invalid NVLE status error", err)
		}
		wantState := &pb.GpuQuoteState{
			GpuInfoStates: []*pb.GpuInfoState{
				{
					GpuUuid:             "GPU-bmsai-0",
					SignatureVerified:   true,
					MeasurementsMatched: true,
					Mode:                abi.BMSAIMode,
					NvleEnabled:         proto.Bool(true),
				},
				{
					GpuUuid:             "GPU-bmsai-1",
					SignatureVerified:   true,
					MeasurementsMatched: false,
					Mode:                abi.BMSAIMode,
				},
			},
		}
		if diff := cmp.Diff(wantState, quoteState, protocmp.Transform()); diff != "" {
			t.Errorf("VerifySystemQuotes() state diff (-want +got):\n%s", diff)
		}
	})
}

// TestVerifyRealSingleGpuBmsaiSample exercises the real 1-GPU legacy-TLV Blackwell BMSAI sample
// end-to-end through real certificate chain, ECDSA signature, nonce, board-ID VBIOS fallback,
// and legacy minSvn fail-closed validation.
func TestVerifyRealSingleGpuBmsaiSample(t *testing.T) {
	dataset := testdata.BmsaiSingleGpuAttestationDataSet
	gpuInfo := dataset.GpuAttestationQuote.GetGpuInfos()[0]

	parsedReport, err := abi.RawAttestationReportToProto(gpuInfo.GetAttestationReport(), abi.GPU)
	if err != nil {
		t.Fatalf("RawAttestationReportToProto() failed: %v", err)
	}
	driverRIM, err := buildMockRIMXML(parsedReport, gpuInfo.GetAttestationCertificateChain(), dataset.DriverVersion, 0, false, 0)
	if err != nil {
		t.Fatalf("buildMockRIMXML(driver) failed: %v", err)
	}
	driverRIMWithMinSVN, err := buildMockRIMXML(parsedReport, gpuInfo.GetAttestationCertificateChain(), dataset.DriverVersion, 0, true, 0)
	if err != nil {
		t.Fatalf("buildMockRIMXML(driver with minSvn) failed: %v", err)
	}
	vbiosRIM, err := buildMockRIMXML(parsedReport, gpuInfo.GetAttestationCertificateChain(), dataset.VBiosVersion, 1, false, 0)
	if err != nil {
		t.Fatalf("buildMockRIMXML(vbios) failed: %v", err)
	}

	const (
		driverRIMID     = "NV_GPU_BMSAI_DRIVER_GB100_620.06"
		plainVbiosRIMID = "NV_GPU_VBIOS_G548_0201_892_9700FC0008"
		boardVbiosRIMID = "NV_GPU_VBIOS_G548_0201_892_065C_9700FC0008"
	)

	t.Run("verify_gpu_quote_and_system_quotes_succeed_with_board_id_fallback", func(t *testing.T) {
		var requestedIDs []string
		rimClient := newMockRIMClient(
			map[string][]byte{
				driverRIMID:     driverRIM,
				boardVbiosRIMID: vbiosRIM,
			},
			nil,
			&requestedIDs,
		)
		opts := realSampleOptions(dataset.Nonce, rimClient, true)

		singleState, err := VerifyGpuQuote(t.Context(), gpuInfo, opts)
		if err != nil {
			t.Fatalf("VerifyGpuQuote() unexpected error: %v", err)
		}
		wantState := &pb.GpuInfoState{
			GpuUuid:                     gpuInfo.GetUuid(),
			DriverVersion:               dataset.DriverVersion,
			VbiosVersion:                dataset.VBiosVersion,
			SignatureVerified:           true,
			MeasurementsMatched:         true,
			AttestationCertificateChain: gpuInfo.GetAttestationCertificateChain(),
			Mode:                        abi.BMSAIMode,
			NvleEnabled:                 proto.Bool(true),
		}
		if diff := cmp.Diff(wantState, singleState, protocmp.Transform()); diff != "" {
			t.Errorf("VerifyGpuQuote() state diff (-want +got):\n%s", diff)
		}

		wantRequested := []string{driverRIMID, plainVbiosRIMID, boardVbiosRIMID}
		if diff := cmp.Diff(wantRequested, requestedIDs); diff != "" {
			t.Errorf("RIM requested IDs diff (-want +got):\n%s", diff)
		}

		quoteState, err := VerifySystemQuotes(t.Context(), dataset.GpuAttestationQuote, opts)
		if err != nil {
			t.Fatalf("VerifySystemQuotes() unexpected error: %v", err)
		}
		if diff := cmp.Diff(&pb.GpuQuoteState{GpuInfoStates: []*pb.GpuInfoState{wantState}}, quoteState, protocmp.Transform()); diff != "" {
			t.Errorf("VerifySystemQuotes() state diff (-want +got):\n%s", diff)
		}
	})

	t.Run("legacy_sample_fails_closed_when_rim_demands_min_svn", func(t *testing.T) {
		rimClient := newMockRIMClient(
			map[string][]byte{
				driverRIMID:     driverRIMWithMinSVN,
				boardVbiosRIMID: vbiosRIM,
			},
			nil,
			nil,
		)
		opts := realSampleOptions(dataset.Nonce, rimClient, true)

		_, err := VerifyGpuQuote(t.Context(), gpuInfo, opts)
		if err == nil {
			t.Fatalf("VerifyGpuQuote() got nil error on legacy report with minSvn, want *validate.MismatchedOpaqueRecordsError")
		}
		var opaqueErr *validate.MismatchedOpaqueRecordsError
		if !errors.As(err, &opaqueErr) {
			t.Errorf("VerifyGpuQuote() error = %v, want *validate.MismatchedOpaqueRecordsError", err)
		}
	})

	t.Run("board_id_fallback_not_attempted_on_non_not_found_error", func(t *testing.T) {
		serverErr := errors.New("HTTP 500 internal error")
		var requestedIDs []string
		rimClient := newMockRIMClient(
			map[string][]byte{
				driverRIMID:     driverRIM,
				boardVbiosRIMID: vbiosRIM,
			},
			map[string]error{
				plainVbiosRIMID: serverErr,
			},
			&requestedIDs,
		)
		opts := realSampleOptions(dataset.Nonce, rimClient, true)

		_, err := VerifyGpuQuote(t.Context(), gpuInfo, opts)
		if !errors.Is(err, serverErr) {
			t.Fatalf("VerifyGpuQuote() error = %v, want errors.Is(_, %v)", err, serverErr)
		}
		wantRequested := []string{driverRIMID, plainVbiosRIMID}
		if diff := cmp.Diff(wantRequested, requestedIDs); diff != "" {
			t.Errorf("RIM requested IDs diff (-want +got):\n%s", diff)
		}
	})

	t.Run("tampered_signature_rejected", func(t *testing.T) {
		tampered := proto.Clone(gpuInfo).(*pb.GpuInfo)
		tampered.AttestationReport[len(tampered.AttestationReport)-1] ^= 0xFF
		rimClient := newMockRIMClient(
			map[string][]byte{
				driverRIMID:     driverRIM,
				boardVbiosRIMID: vbiosRIM,
			},
			nil,
			nil,
		)
		opts := realSampleOptions(dataset.Nonce, rimClient, true)

		_, err := VerifyGpuQuote(t.Context(), tampered, opts)
		if !errors.Is(err, verify.ErrSignatureVerificationFailed) {
			t.Errorf("VerifyGpuQuote(tampered sig) error = %v, want errors.Is(_, ErrSignatureVerificationFailed)", err)
		}
	})

	t.Run("wrong_nonce_rejected", func(t *testing.T) {
		badNonce := make([]byte, len(dataset.Nonce))
		copy(badNonce, dataset.Nonce)
		badNonce[0] ^= 0xFF
		rimClient := newMockRIMClient(
			map[string][]byte{
				driverRIMID:     driverRIM,
				boardVbiosRIMID: vbiosRIM,
			},
			nil,
			nil,
		)
		opts := realSampleOptions(badNonce, rimClient, true)

		_, err := VerifyGpuQuote(t.Context(), gpuInfo, opts)
		var nonceErr *validate.NonceMismatchError
		if !errors.As(err, &nonceErr) {
			t.Errorf("VerifyGpuQuote(wrong nonce) error = %v, want *validate.NonceMismatchError", err)
		}
	})
}

// TestVerifyRealMultiGpuBmsaiSample exercises the real 4-GPU NVDAOD Blackwell BMSAI sample
// end-to-end including minSvn pass/fail and one bad GPU among four.
func TestVerifyRealMultiGpuBmsaiSample(t *testing.T) {
	dataset := testdata.BmsaiMultiGpuAttestationDataSet
	gpuInfos := dataset.GpuAttestationQuote.GetGpuInfos()
	if len(gpuInfos) != 4 {
		t.Fatalf("len(gpuInfos) = %d in multi-GPU BMSAI dataset, want 4", len(gpuInfos))
	}

	parsedGPU0, err := abi.RawAttestationReportToProto(gpuInfos[0].GetAttestationReport(), abi.GPU)
	if err != nil {
		t.Fatalf("RawAttestationReportToProto(GPU 0) failed: %v", err)
	}
	parsedGPU1, err := abi.RawAttestationReportToProto(gpuInfos[1].GetAttestationReport(), abi.GPU)
	if err != nil {
		t.Fatalf("RawAttestationReportToProto(GPU 1) failed: %v", err)
	}

	driverRIMMinSvn3, err := buildMockRIMXML(parsedGPU0, gpuInfos[0].GetAttestationCertificateChain(), dataset.DriverVersion, 0, true, 3)
	if err != nil {
		t.Fatalf("buildMockRIMXML(driver minSvn=3) failed: %v", err)
	}
	driverRIMMinSvn10, err := buildMockRIMXML(parsedGPU0, gpuInfos[0].GetAttestationCertificateChain(), dataset.DriverVersion, 0, true, 10)
	if err != nil {
		t.Fatalf("buildMockRIMXML(driver minSvn=10) failed: %v", err)
	}
	vbiosRIM076D, err := buildMockRIMXML(parsedGPU0, gpuInfos[0].GetAttestationCertificateChain(), dataset.VBiosVersion, 1, false, 0)
	if err != nil {
		t.Fatalf("buildMockRIMXML(vbios 076D) failed: %v", err)
	}
	vbiosRIM076C, err := buildMockRIMXML(parsedGPU1, gpuInfos[1].GetAttestationCertificateChain(), dataset.VBiosVersion, 1, false, 0)
	if err != nil {
		t.Fatalf("buildMockRIMXML(vbios 076C) failed: %v", err)
	}

	const (
		driverRIMID    = "NV_GPU_BMSAI_DRIVER_GB110_620.51"
		vbiosRIM076DID = "NV_GPU_VBIOS_G548_0301_893_076D_97108B0009"
		vbiosRIM076CID = "NV_GPU_VBIOS_G548_0301_893_076C_97108B0009"
	)

	t.Run("all_four_gpus_pass_with_min_svn_3", func(t *testing.T) {
		rimClient := newMockRIMClient(
			map[string][]byte{
				driverRIMID:    driverRIMMinSvn3,
				vbiosRIM076DID: vbiosRIM076D,
				vbiosRIM076CID: vbiosRIM076C,
			},
			nil,
			nil,
		)
		opts := realSampleOptions(dataset.Nonce, rimClient, true)

		quoteState, err := VerifySystemQuotes(t.Context(), dataset.GpuAttestationQuote, opts)
		if err != nil {
			t.Fatalf("VerifySystemQuotes() unexpected error: %v", err)
		}
		if len(quoteState.GetGpuInfoStates()) != 4 {
			t.Fatalf("len(GpuInfoStates) = %d, want 4", len(quoteState.GetGpuInfoStates()))
		}
		for index, state := range quoteState.GetGpuInfoStates() {
			wantState := &pb.GpuInfoState{
				GpuUuid:                     gpuInfos[index].GetUuid(),
				DriverVersion:               dataset.DriverVersion,
				VbiosVersion:                dataset.VBiosVersion,
				SignatureVerified:           true,
				MeasurementsMatched:         true,
				AttestationCertificateChain: gpuInfos[index].GetAttestationCertificateChain(),
				Mode:                        abi.BMSAIMode,
				NvleEnabled:                 proto.Bool(true),
			}
			if diff := cmp.Diff(wantState, state, protocmp.Transform()); diff != "" {
				t.Errorf("GPU %d state diff (-want +got):\n%s", index, diff)
			}
		}
	})

	t.Run("min_svn_10_fails_with_mismatched_opaque_records_and_reports_states", func(t *testing.T) {
		rimClient := newMockRIMClient(
			map[string][]byte{
				driverRIMID:    driverRIMMinSvn10,
				vbiosRIM076DID: vbiosRIM076D,
				vbiosRIM076CID: vbiosRIM076C,
			},
			nil,
			nil,
		)
		opts := realSampleOptions(dataset.Nonce, rimClient, true)

		quoteState, err := VerifySystemQuotes(t.Context(), dataset.GpuAttestationQuote, opts)
		if err == nil {
			t.Fatalf("VerifySystemQuotes() got nil error for minSvn=10, want *validate.MismatchedOpaqueRecordsError")
		}
		var opaqueErr *validate.MismatchedOpaqueRecordsError
		if !errors.As(err, &opaqueErr) {
			t.Errorf("VerifySystemQuotes() error = %v, want *validate.MismatchedOpaqueRecordsError", err)
		}
		if len(quoteState.GetGpuInfoStates()) != 4 {
			t.Fatalf("len(GpuInfoStates) = %d, want 4", len(quoteState.GetGpuInfoStates()))
		}
		for index, state := range quoteState.GetGpuInfoStates() {
			if !state.GetSignatureVerified() {
				t.Errorf("GPU %d SignatureVerified = false, want true", index)
			}
			if state.GetMeasurementsMatched() {
				t.Errorf("GPU %d MeasurementsMatched = true, want false", index)
			}
			if state.GetMode() != abi.BMSAIMode {
				t.Errorf("GPU %d Mode = %q, want %q", index, state.GetMode(), abi.BMSAIMode)
			}
		}
	})

	t.Run("one_bad_signature_among_four_fails_quote_and_reports_three_valid_states", func(t *testing.T) {
		quoteCopy := proto.Clone(dataset.GpuAttestationQuote).(*pb.GpuAttestationQuote)
		badReport := quoteCopy.GpuInfos[2].AttestationReport
		badReport[len(badReport)-1] ^= 0xFF

		rimClient := newMockRIMClient(
			map[string][]byte{
				driverRIMID:    driverRIMMinSvn3,
				vbiosRIM076DID: vbiosRIM076D,
				vbiosRIM076CID: vbiosRIM076C,
			},
			nil,
			nil,
		)
		opts := realSampleOptions(dataset.Nonce, rimClient, true)

		quoteState, err := VerifySystemQuotes(t.Context(), quoteCopy, opts)
		if !errors.Is(err, verify.ErrSignatureVerificationFailed) {
			t.Fatalf("VerifySystemQuotes() error = %v, want errors.Is(_, ErrSignatureVerificationFailed)", err)
		}
		if len(quoteState.GetGpuInfoStates()) != 3 {
			t.Fatalf("len(GpuInfoStates) = %d, want 3 (one GPU failed signature verification)", len(quoteState.GetGpuInfoStates()))
		}
		gotUUIDs := make([]string, 0, len(quoteState.GetGpuInfoStates()))
		for _, state := range quoteState.GetGpuInfoStates() {
			gotUUIDs = append(gotUUIDs, state.GetGpuUuid())
			if !state.GetMeasurementsMatched() {
				t.Errorf("GPU %q MeasurementsMatched = false, want true", state.GetGpuUuid())
			}
		}
		wantUUIDs := []string{"GPU-bmsai-multi-0", "GPU-bmsai-multi-1", "GPU-bmsai-multi-3"}
		if diff := cmp.Diff(wantUUIDs, gotUUIDs); diff != "" {
			t.Errorf("reported GPU UUIDs diff (-want +got):\n%s", diff)
		}
	})

	t.Run("one_bad_validation_among_four_fails_quote_and_reports_all_four_states", func(t *testing.T) {
		quoteCopy := proto.Clone(dataset.GpuAttestationQuote).(*pb.GpuAttestationQuote)
		quoteCopy.GpuInfos[1].DriverVersion = "999.99"

		rimClient := newMockRIMClient(
			map[string][]byte{
				driverRIMID:    driverRIMMinSvn3,
				vbiosRIM076DID: vbiosRIM076D,
				vbiosRIM076CID: vbiosRIM076C,
			},
			nil,
			nil,
		)
		opts := realSampleOptions(dataset.Nonce, rimClient, true)

		quoteState, err := VerifySystemQuotes(t.Context(), quoteCopy, opts)
		var driverErr *validate.DriverVersionMismatchError
		if !errors.As(err, &driverErr) {
			t.Fatalf("VerifySystemQuotes() error = %v, want *validate.DriverVersionMismatchError", err)
		}
		if len(quoteState.GetGpuInfoStates()) != 4 {
			t.Fatalf("len(GpuInfoStates) = %d, want 4", len(quoteState.GetGpuInfoStates()))
		}
		wantMatched := []bool{true, false, true, true}
		for index, want := range wantMatched {
			if got := quoteState.GetGpuInfoStates()[index].GetMeasurementsMatched(); got != want {
				t.Errorf("GPU %d MeasurementsMatched = %t, want %t", index, got, want)
			}
		}
	})
}

// buildRawBmsaiReportWithoutChipInfo constructs a parseable raw SPDM GPU attestation report
// in BMSAI mode with NVLE enabled but no OPAQUE_FIELD_ID_CHIP_INFO field.
func buildRawBmsaiReportWithoutChipInfo(nonce []byte) []byte {
	var raw []byte
	// SPDM measurement request (37 bytes): version, code, param1, param2, 32-byte nonce, slot ID.
	request := make([]byte, abi.SpdmRequestSize)
	request[0] = 0x11
	request[1] = 0xE0
	copy(request[4:36], nonce)
	raw = append(raw, request...)

	// One minimal DMTF measurement block (4-byte block header + 3-byte DMTF header + 48-byte hash).
	hashValue := make([]byte, 48)
	dmtf := make([]byte, abi.DmtfMeasurementHeaderSize+len(hashValue))
	dmtf[0] = 0x01
	binary.LittleEndian.PutUint16(dmtf[1:3], uint16(len(hashValue)))
	copy(dmtf[3:], hashValue)

	block := make([]byte, abi.MeasurementBlockHeaderSize+len(dmtf))
	block[0] = 1
	block[1] = abi.DmtfMeasurementSpecificationValue
	binary.LittleEndian.PutUint16(block[2:4], uint16(len(dmtf)))
	copy(block[4:], dmtf)

	// SPDM measurement response header (8 bytes): version, code, param1, param2, numBlocks, 3-byte recordLen.
	respHeader := make([]byte, abi.SpdmMeasurementResponseHeaderSize)
	respHeader[0] = 0x11
	respHeader[1] = 0x60
	respHeader[4] = 1
	respHeader[5] = byte(len(block))
	respHeader[6] = byte(len(block) >> 8)
	respHeader[7] = byte(len(block) >> 16)
	raw = append(raw, respHeader...)
	raw = append(raw, block...)

	// Response nonce (32 bytes).
	raw = append(raw, make([]byte, abi.NonceFieldSize)...)

	// NVDAOD opaque data header (v3.0) + typed TLVs (driver version, VBIOS version, BMSAI flag, NVLE on; no chip info).
	var opaque []byte
	nvdaodHeader := make([]byte, abi.NVDAODContainerHeaderSize)
	copy(nvdaodHeader[:abi.NVDAODContainerMagicSize], abi.NVDAODContainerMagic)
	nvdaodHeader[abi.NVDAODContainerMajorOffset] = 3
	opaque = append(opaque, nvdaodHeader...)

	appendTypedTLV := func(dataType, valueType uint16, value []byte) {
		tlv := make([]byte, abi.TypedTLVHeaderSize+len(value))
		binary.LittleEndian.PutUint16(tlv[0:2], dataType)
		binary.LittleEndian.PutUint16(tlv[2:4], valueType)
		binary.LittleEndian.PutUint16(tlv[4:6], uint16(len(value)))
		copy(tlv[6:], value)
		opaque = append(opaque, tlv...)
	}
	appendTypedTLV(3, 0x0086, []byte("620.51\x00"))
	appendTypedTLV(6, 0x0086, []byte{0x00, 0x8b, 0x10, 0x97, 0x09, 0x00, 0x00, 0x00})
	appendTypedTLV(36, 0x0085, []byte{5})
	appendTypedTLV(abi.OpaqueFieldIDNVLEStatus, 0x0085, []byte{abi.NVLEStatusEnabled})

	opaqueLen := make([]byte, abi.OpaqueLengthFieldSize)
	binary.LittleEndian.PutUint16(opaqueLen, uint16(len(opaque)))
	raw = append(raw, opaqueLen...)
	raw = append(raw, opaque...)

	// Placeholder 96-byte signature (verifyGpuInfo is stubbed for this synthetic report).
	raw = append(raw, make([]byte, abi.GpuAttestationReportSignatureFieldSize)...)
	return raw
}

// TestVerifyGpuQuoteMissingChipInfo verifies that a BMSAI report without chip info fails
// during real validate.AttestationReport driver RIM ID construction.
func TestVerifyGpuQuoteMissingChipInfo(t *testing.T) {
	nonce := make([]byte, 32)
	nonce[0] = 0x42
	rawReport := buildRawBmsaiReportWithoutChipInfo(nonce)

	gpuInfo := &pb.GpuInfo{
		Uuid:              "GPU-no-chip-info",
		DriverVersion:     "620.51",
		VbiosVersion:      "97.10.8b.00.09",
		GpuArchitecture:   pb.GpuArchitectureType_GPU_ARCHITECTURE_BLACKWELL,
		AttestationReport: rawReport,
	}
	rimClient := newMockRIMClient(nil, nil, nil)
	opts := Options{
		RequireNVLE: true,
		Validation: validate.Options{
			Nonce:           nonce,
			AttestationType: abi.GPU,
			RimClient:       rimClient,
			GpuArch:         pb.GpuArchitectureType_GPU_ARCHITECTURE_BLACKWELL,
		},
		verifyGpuInfo: func(_ context.Context, info *pb.GpuInfo, _ verify.Options) (*pb.GpuInfoState, error) {
			return &pb.GpuInfoState{GpuUuid: info.GetUuid(), SignatureVerified: true}, nil
		},
	}

	_, err := VerifyGpuQuote(t.Context(), gpuInfo, opts)
	if err == nil || !strings.Contains(err.Error(), "missing chip info") {
		t.Errorf("VerifyGpuQuote(missing chip info) error = %v, want error containing %q", err, "missing chip info")
	}
}
