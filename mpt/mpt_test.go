package mpt

import (
	"context"
	"errors"
	"fmt"
	"testing"
	"time"

	"github.com/google/go-cmp/cmp"
	nvattestpb "github.com/google/go-nvattest-tools/proto/nvattest"
	"github.com/google/go-nvattest-tools/server/validate"
	"github.com/google/go-nvattest-tools/server/verify"
	testmock "github.com/google/go-nvattest-tools/testing"
	"github.com/google/go-nvattest-tools/testing/testdata"
)

func TestVerifySystemQuotes_Success(t *testing.T) {
	quote := testdata.MptAttestationDataSet.GpuAttestationQuote

	if len(quote.GetGpuInfos()) == 0 {
		t.Fatalf("Expected at least one GPU quote in the dataset")
	}

	opts := Options{
		Validation: validate.Options{
			DisableRefCheck: true,
			Nonce:           testdata.MptAttestationDataSet.Nonce,
			GpuArch:         nvattestpb.GpuArchitectureType_GPU_ARCHITECTURE_BLACKWELL,
		},
		Verification: verify.Options{
			DisableOCSPCheck: true,
			DisableRIMCheck:  true,
			GpuOpts: verify.GPUOpts{
				GPUArch:            nvattestpb.GpuArchitectureType_GPU_ARCHITECTURE_BLACKWELL,
				MaxCertChainLength: 5,
			},
		},
	}

	quoteState, err := VerifySystemQuotes(t.Context(), quote, opts)
	if err != nil {
		t.Errorf("VerifySystemQuotes failed: %v", err)
	}

	if quoteState == nil {
		t.Errorf("Expected non-nil quoteState, got nil")
	} else if len(quoteState.GpuInfoStates) != len(quote.GetGpuInfos()) {
		t.Errorf("Expected %d GPU states, got %d", len(quote.GetGpuInfos()), len(quoteState.GpuInfoStates))
	}
}

func TestVerifySystemQuotes_DisableRIMCheckWithRefCheckFailsClosed(t *testing.T) {
	quote := testdata.MptAttestationDataSet.GpuAttestationQuote

	opts := Options{
		Validation: validate.Options{
			DisableRefCheck: false,
			Nonce:           testdata.MptAttestationDataSet.Nonce,
			GpuArch:         nvattestpb.GpuArchitectureType_GPU_ARCHITECTURE_BLACKWELL,
		},
		Verification: verify.Options{
			DisableOCSPCheck: true,
			DisableRIMCheck:  true,
			GpuOpts: verify.GPUOpts{
				GPUArch:            nvattestpb.GpuArchitectureType_GPU_ARCHITECTURE_BLACKWELL,
				MaxCertChainLength: 5,
			},
		},
	}

	_, err := VerifySystemQuotes(t.Context(), quote, opts)
	if !errors.Is(err, validate.ErrUnverifiedRIM) {
		t.Errorf("VerifySystemQuotes(DisableRIMCheck=true, DisableRefCheck=false) err = %v, want %v", err, validate.ErrUnverifiedRIM)
	}
}

func TestVerifySystemQuotes_ReusesVerifiedRIMsWithoutRefetch(t *testing.T) {
	validTime, err := time.Parse(time.RFC3339, "2025-09-21T00:00:00Z")
	if err != nil {
		t.Fatalf("time.Parse failed: %v", err)
	}
	driverRimXML, err := testdata.ReadXMLFile("rim/NV_GPU_DRIVER_GH100_550.90.07.xml")
	if err != nil {
		t.Fatalf("ReadXMLFile(driver) failed: %v", err)
	}
	vbiosRimXML, err := testdata.ReadXMLFile("rim/NV_GPU_VBIOS_1010_0200_882_96009F0001.xml")
	if err != nil {
		t.Fatalf("ReadXMLFile(vbios) failed: %v", err)
	}

	fetchCounts := make(map[string]int)
	rimClient := &testmock.MockRimClient{
		FetchRIMFunc: func(_ context.Context, rimID string) ([]byte, error) {
			fetchCounts[rimID]++
			if fetchCounts[rimID] > 1 {
				return []byte("<SoftwareIdentity><Payload/></SoftwareIdentity>"), nil
			}
			switch rimID {
			case testdata.ExpectedGpuDriverRimFileID:
				return []byte(driverRimXML), nil
			case testdata.ExpectedGpuVbiosRimFileID:
				return []byte(vbiosRimXML), nil
			default:
				return nil, fmt.Errorf("unexpected rimID %q", rimID)
			}
		},
	}

	quote := &nvattestpb.GpuAttestationQuote{
		GpuInfos: []*nvattestpb.GpuInfo{
			{
				Uuid:                        "gpu-uuid-1",
				DriverVersion:               testdata.RawGpuAttestationReportTestData.DriverVersion,
				VbiosVersion:                testdata.RawGpuAttestationReportTestData.VBiosVersion,
				GpuArchitecture:             nvattestpb.GpuArchitectureType_GPU_ARCHITECTURE_HOPPER,
				AttestationCertificateChain: testdata.GpuAttestationCertificateChain,
				AttestationReport:           testdata.RawGpuAttestationReportTestData.RawAttestationReport,
			},
		},
	}
	opts := Options{
		Validation: validate.Options{
			Nonce:     testdata.RawGpuAttestationReportTestData.Nonce,
			GpuArch:   nvattestpb.GpuArchitectureType_GPU_ARCHITECTURE_HOPPER,
			RimClient: rimClient,
		},
		Verification: verify.Options{
			DisableOCSPCheck: true,
			GpuOpts: verify.GPUOpts{
				GPUArch:            nvattestpb.GpuArchitectureType_GPU_ARCHITECTURE_HOPPER,
				MaxCertChainLength: 5,
			},
			Now: &verify.TimeSet{
				GPUCertChain:     validTime,
				RIMCertChain:     validTime,
				RIMOCSPCertChain: validTime,
			},
			RimClient: rimClient,
		},
	}

	quoteState, err := VerifySystemQuotes(t.Context(), quote, opts)
	if err != nil {
		t.Fatalf("VerifySystemQuotes() unexpected error: %v", err)
	}
	if len(quoteState.GetGpuInfoStates()) != 1 {
		t.Fatalf("len(GpuInfoStates) = %d, want 1", len(quoteState.GetGpuInfoStates()))
	}
	if !quoteState.GetGpuInfoStates()[0].GetMeasurementsMatched() {
		t.Errorf("GpuInfoStates[0].GetMeasurementsMatched() = false, want true")
	}
	wantFetchCounts := map[string]int{
		testdata.ExpectedGpuDriverRimFileID: 1,
		testdata.ExpectedGpuVbiosRimFileID:  1,
	}
	if diff := cmp.Diff(wantFetchCounts, fetchCounts); diff != "" {
		t.Errorf("RIM fetch counts mismatch (-want +got):\n%s", diff)
	}
}
