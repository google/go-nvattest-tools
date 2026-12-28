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

// Package bmsai provides GPU attestation verification for Blackwell GPUs in
// Bare-Metal Secure AI (BMSAI) mode.
package bmsai

import (
	"context"
	"fmt"

	"github.com/google/go-nvattest-tools/abi"
	"github.com/google/go-nvattest-tools/server/utility"
	"github.com/google/go-nvattest-tools/server/validate"
	"github.com/google/go-nvattest-tools/server/verify"
	"go.uber.org/multierr"
	"google.golang.org/protobuf/proto"

	pb "github.com/google/go-nvattest-tools/proto/nvattest"
)

// Options holds configuration parameters for BMSAI GPU attestation verification.
type Options struct {
	// Validation configures measurement, nonce, version, and minSvn validation.
	Validation validate.Options
	// Verification configures certificate chain, OCSP, signature, and RIM verification.
	Verification verify.Options
	// RequireNVLE requires the NVLink Encryption (NVLE) opaque field to be present and enabled.
	RequireNVLE bool

	verifyGpuInfo             func(context.Context, *pb.GpuInfo, verify.Options) (*pb.GpuInfoState, error)
	validateAttestationReport func(context.Context, []byte, validate.Options) error
	parseAttestationReport    func([]byte, abi.AttestationType) (*pb.AttestationReport, error)
}

// verifySingleGPU verifies certificate chains and report signature first, then enforces
// BMSAI mode and optional NVLE policy on the authenticated report, and finally validates
// runtime measurements and opaque minSvn records.
func verifySingleGPU(ctx context.Context, gpuInfo *pb.GpuInfo, opts Options) (*pb.GpuInfoState, error) {
	if gpuInfo == nil {
		return nil, fmt.Errorf("gpuInfo cannot be nil")
	}
	if len(gpuInfo.GetAttestationReport()) == 0 {
		return nil, fmt.Errorf("GPU UUID %q: attestation report is empty", gpuInfo.GetUuid())
	}

	if opts.verifyGpuInfo == nil {
		opts.verifyGpuInfo = verify.GpuInfo
	}
	if opts.validateAttestationReport == nil {
		opts.validateAttestationReport = validate.AttestationReport
	}
	if opts.parseAttestationReport == nil {
		opts.parseAttestationReport = abi.RawAttestationReportToProto
	}

	// 1. Verify certificate chain, OCSP, report signature, and RIMs before trusting report fields.
	gpuInfoState, err := opts.verifyGpuInfo(ctx, gpuInfo, opts.Verification)
	if err != nil {
		return nil, fmt.Errorf("GPU UUID %q: %w", gpuInfo.GetUuid(), err)
	}

	// 2. Parse the authenticated report and enforce BMSAI mode and optional NVLE policy.
	report, err := opts.parseAttestationReport(gpuInfo.GetAttestationReport(), abi.GPU)
	if err != nil {
		return gpuInfoState, fmt.Errorf("GPU UUID %q: %w", gpuInfo.GetUuid(), err)
	}
	if err := utility.ValidateReportMode(report, gpuInfo.GetUuid(), abi.BMSAIMode); err != nil {
		return gpuInfoState, err
	}
	gpuInfoState.Mode = abi.BMSAIMode

	nvleEnabled, nvlePresent, err := abi.ParseNVLEStatus(report.GetSpdmMeasurementResponse().GetOpaqueData().GetOpaqueFieldData())
	if err != nil {
		return gpuInfoState, fmt.Errorf("GPU UUID %q: %w", gpuInfo.GetUuid(), err)
	}
	if nvlePresent {
		gpuInfoState.NvleEnabled = proto.Bool(nvleEnabled)
	}
	if opts.RequireNVLE && (!nvlePresent || !nvleEnabled) {
		return gpuInfoState, fmt.Errorf("GPU UUID %q: NVLink encryption (NVLE) is required in BMSAI mode but is not enabled", gpuInfo.GetUuid())
	}

	// 3. Validate nonce, versions, golden measurements, and RIM opaque minSvn records.
	validationOpts := opts.Validation
	validationOpts.AttestationType = abi.GPU
	validationOpts.DriverVersion = gpuInfo.GetDriverVersion()
	validationOpts.VBiosVersion = gpuInfo.GetVbiosVersion()
	if validationOpts.GpuArch == pb.GpuArchitectureType_GPU_ARCHITECTURE_UNSPECIFIED &&
		gpuInfo.GetGpuArchitecture() != pb.GpuArchitectureType_GPU_ARCHITECTURE_UNSPECIFIED {
		validationOpts.GpuArch = gpuInfo.GetGpuArchitecture()
	}
	if err := opts.validateAttestationReport(ctx, gpuInfo.GetAttestationReport(), validationOpts); err != nil {
		return gpuInfoState, fmt.Errorf("GPU UUID %q: %w", gpuInfo.GetUuid(), err)
	}

	if !validationOpts.DisableRefCheck {
		gpuInfoState.MeasurementsMatched = true
	}
	return gpuInfoState, nil
}

// VerifyGpuQuote verifies and validates a single GPU device in BMSAI mode.
//
// It verifies the GPU certificate chain, OCSP status, report signature, and RIMs using
// opts.Verification without modifying caller-supplied options, requires the report to be
// in BMSAI mode, optionally requires NVLink Encryption when opts.RequireNVLE is true, and
// validates runtime measurements and opaque minSvn records using opts.Validation.
//
// It returns the populated GpuInfoState (including Mode and NvleEnabled when present) on
// success, or (nil, err) if gpuInfo is nil, the attestation report is empty, or any
// verification, policy, or validation check fails. Underlying errors are wrapped so
// errors.Is and errors.As work with verify.ErrSignatureVerificationFailed,
// verify.ErrGPUArchitectureMismatch, verify.ErrOCSPRevoked, verify.ErrRimVerificationFailed,
// rim.ErrRIMNotFound, *validate.NonceMismatchError, *validate.DriverVersionMismatchError,
// *validate.VBiosVersionMismatchError, *validate.MismatchedMeasurementsError, and
// *validate.MismatchedOpaqueRecordsError.
func VerifyGpuQuote(ctx context.Context, gpuInfo *pb.GpuInfo, opts Options) (*pb.GpuInfoState, error) {
	state, err := verifySingleGPU(ctx, gpuInfo, opts)
	if err != nil {
		return nil, err
	}
	return state, nil
}

// VerifySystemQuotes verifies and validates all GPU devices in a BMSAI system quote.
//
// Every GPU in quote must pass certificate chain, OCSP status, signature, BMSAI mode,
// optional NVLE, measurement, and opaque minSvn validation. Like mpt.VerifySystemQuotes,
// VerifySystemQuotes does not deduplicate GPUs in quote. If one or more GPUs fail,
// VerifySystemQuotes returns all non-nil per-GPU GpuInfoStates collected for the quote
// alongside a combined error built with multierr.Combine, preserving errors.Is and
// errors.As matching for underlying errors such as verify.ErrSignatureVerificationFailed,
// verify.ErrGPUArchitectureMismatch, verify.ErrOCSPRevoked, verify.ErrRimVerificationFailed,
// rim.ErrRIMNotFound, *validate.NonceMismatchError, *validate.DriverVersionMismatchError,
// *validate.VBiosVersionMismatchError, *validate.MismatchedMeasurementsError, and
// *validate.MismatchedOpaqueRecordsError. It returns (nil, err) if quote is nil or
// contains no GPUs.
func VerifySystemQuotes(ctx context.Context, quote *pb.GpuAttestationQuote, opts Options) (*pb.GpuQuoteState, error) {
	if len(quote.GetGpuInfos()) == 0 {
		return nil, fmt.Errorf("empty BMSAI attestation")
	}

	var allErrs []error
	quoteState := &pb.GpuQuoteState{
		GpuInfoStates: make([]*pb.GpuInfoState, 0, len(quote.GetGpuInfos())),
	}

	for _, gpuInfo := range quote.GetGpuInfos() {
		gpuInfoState, err := verifySingleGPU(ctx, gpuInfo, opts)
		if err != nil {
			allErrs = append(allErrs, err)
		}
		if gpuInfoState != nil {
			quoteState.GpuInfoStates = append(quoteState.GpuInfoStates, gpuInfoState)
		}
	}

	return quoteState, multierr.Combine(allErrs...)
}
