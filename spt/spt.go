// Package spt provides the implementation for SPT verification.
package spt

import (
	"context"
	"fmt"

	pb "github.com/google/go-nvattest-tools/proto/nvattest"
	"github.com/google/go-nvattest-tools/server/validate"
	"github.com/google/go-nvattest-tools/server/verify"
)

// Options holds the options for the SPT.
type Options struct {
	Validation   validate.Options
	Verification verify.Options

	verifyGpuInfo             func(context.Context, *pb.GpuInfo, verify.Options) (*pb.GpuInfoState, *verify.VerifiedGpuRIMs, error)
	validateAttestationReport func(context.Context, []byte, validate.Options) error
}

// VerifyGpuQuote verifies and validates a single GPU device.
func VerifyGpuQuote(ctx context.Context, gpuInfo *pb.GpuInfo, opts Options) (*pb.GpuInfoState, error) {
	if opts.verifyGpuInfo == nil {
		opts.verifyGpuInfo = verify.GpuInfoWithRIMs
	}
	if opts.validateAttestationReport == nil {
		opts.validateAttestationReport = validate.AttestationReport
	}

	// 1. verify the GPU info.
	gpuInfoState, verifiedRIMs, err := opts.verifyGpuInfo(ctx, gpuInfo, opts.Verification)
	if err != nil {
		return nil, fmt.Errorf("GPU UUID %q: %w", gpuInfo.GetUuid(), err)
	}

	// 2. validate the attestation report using the exact RIMs verified above.
	// Set the driver and VBIOS versions based on the GPU info.
	valOpts := opts.Validation
	valOpts.DriverVersion = gpuInfo.GetDriverVersion()
	valOpts.VBiosVersion = gpuInfo.GetVbiosVersion()
	if !opts.Verification.DisableRIMCheck {
		if verifiedRIMs != nil {
			valOpts.VerifiedDriverRIM = verifiedRIMs.Driver
			valOpts.VerifiedVbiosRIM = verifiedRIMs.Vbios
		} else {
			valOpts.VerifiedDriverRIM = nil
			valOpts.VerifiedVbiosRIM = nil
		}
	}
	err = opts.validateAttestationReport(ctx, gpuInfo.GetAttestationReport(), valOpts)
	if err != nil {
		return nil, fmt.Errorf("GPU UUID %q: %w", gpuInfo.GetUuid(), err)
	}

	if !valOpts.DisableRefCheck {
		gpuInfoState.MeasurementsMatched = true
	}
	return gpuInfoState, nil
}
