package mpt

import (
	"errors"
	"strings"
	"testing"
	"time"

	nvattestpb "github.com/google/go-nvattest-tools/proto/nvattest"
	"github.com/google/go-nvattest-tools/server/utility"
	"github.com/google/go-nvattest-tools/server/validate"
	"github.com/google/go-nvattest-tools/server/verify"
	"github.com/google/go-nvattest-tools/testing/testdata"
	"go.uber.org/multierr"
	"google.golang.org/protobuf/proto"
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

// TestVerifySystemQuotes_RejectsBMSAI verifies that mpt.VerifySystemQuotes rejects both 1-GPU
// and 4-GPU real BMSAI quotes while reporting verified per-GPU states without marking measurements matched.
func TestVerifySystemQuotes_RejectsBMSAI(t *testing.T) {
	fixedTime := time.Date(2025, 6, 1, 0, 0, 0, 0, time.UTC)

	tests := []struct {
		name           string
		quote          *nvattestpb.GpuAttestationQuote
		nonce          []byte
		wantStateCount int
	}{
		{
			name:           "single_gpu_bmsai",
			quote:          testdata.BmsaiSingleGpuAttestationDataSet.GpuAttestationQuote,
			nonce:          testdata.BmsaiSingleGpuAttestationDataSet.Nonce,
			wantStateCount: 1,
		},
		{
			name:           "four_gpu_bmsai",
			quote:          testdata.BmsaiMultiGpuAttestationDataSet.GpuAttestationQuote,
			nonce:          testdata.BmsaiMultiGpuAttestationDataSet.Nonce,
			wantStateCount: 4,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			opts := Options{
				Validation: validate.Options{
					DisableRefCheck: true,
					Nonce:           tc.nonce,
					GpuArch:         nvattestpb.GpuArchitectureType_GPU_ARCHITECTURE_BLACKWELL,
				},
				Verification: verify.Options{
					DisableOCSPCheck: true,
					DisableRIMCheck:  true,
					Now:              &verify.TimeSet{GPUCertChain: fixedTime},
					GpuOpts: verify.GPUOpts{
						GPUArch:            nvattestpb.GpuArchitectureType_GPU_ARCHITECTURE_BLACKWELL,
						MaxCertChainLength: 5,
					},
				},
			}

			quoteState, err := VerifySystemQuotes(t.Context(), tc.quote, opts)
			if !errors.Is(err, utility.ErrBMSAIModeUnsupported) {
				t.Fatalf("VerifySystemQuotes(%s) error = %v, want errors.Is(_, utility.ErrBMSAIModeUnsupported)", tc.name, err)
			}
			for _, gpuInfo := range tc.quote.GetGpuInfos() {
				if !strings.Contains(err.Error(), gpuInfo.GetUuid()) {
					t.Errorf("VerifySystemQuotes(%s) error = %q, want GPU UUID %q", tc.name, err.Error(), gpuInfo.GetUuid())
				}
			}
			if len(quoteState.GetGpuInfoStates()) != tc.wantStateCount {
				t.Fatalf("len(GpuInfoStates) = %d, want %d", len(quoteState.GetGpuInfoStates()), tc.wantStateCount)
			}
			for index, state := range quoteState.GetGpuInfoStates() {
				if !state.GetSignatureVerified() {
					t.Errorf("GPU %d SignatureVerified = false, want true", index)
				}
				if state.GetMeasurementsMatched() {
					t.Errorf("GPU %d MeasurementsMatched = true, want false", index)
				}
			}
		})
	}

	t.Run("single_gpu_bmsai_skips_validation", func(t *testing.T) {
		dataset := testdata.BmsaiSingleGpuAttestationDataSet
		wrongNonce := make([]byte, len(dataset.Nonce))
		opts := Options{
			Validation: validate.Options{
				DisableRefCheck: false,
				Nonce:           wrongNonce,
				GpuArch:         nvattestpb.GpuArchitectureType_GPU_ARCHITECTURE_BLACKWELL,
			},
			Verification: verify.Options{
				DisableOCSPCheck: true,
				DisableRIMCheck:  true,
				Now:              &verify.TimeSet{GPUCertChain: fixedTime},
				GpuOpts: verify.GPUOpts{
					GPUArch:            nvattestpb.GpuArchitectureType_GPU_ARCHITECTURE_BLACKWELL,
					MaxCertChainLength: 5,
				},
			},
		}

		quoteState, err := VerifySystemQuotes(t.Context(), dataset.GpuAttestationQuote, opts)
		if !errors.Is(err, utility.ErrBMSAIModeUnsupported) {
			t.Fatalf("VerifySystemQuotes(BMSAI wrong nonce) error = %v, want errors.Is(_, utility.ErrBMSAIModeUnsupported)", err)
		}
		if errs := multierr.Errors(err); len(errs) != 1 {
			t.Errorf("len(multierr.Errors(err)) = %d (%v), want 1 (validation must not run after BMSAI rejection)", len(errs), errs)
		}
		var nonceErr *validate.NonceMismatchError
		if errors.As(err, &nonceErr) {
			t.Errorf("VerifySystemQuotes(BMSAI wrong nonce) error = %v, want validation skipped (no NonceMismatchError)", err)
		}
		if len(quoteState.GetGpuInfoStates()) != 1 {
			t.Fatalf("len(GpuInfoStates) = %d, want 1", len(quoteState.GetGpuInfoStates()))
		}
		if !quoteState.GetGpuInfoStates()[0].GetSignatureVerified() {
			t.Errorf("GPU 0 SignatureVerified = false, want true")
		}
		if quoteState.GetGpuInfoStates()[0].GetMeasurementsMatched() {
			t.Errorf("GPU 0 MeasurementsMatched = true, want false")
		}
	})

	t.Run("tampered_bmsai_fails_signature_before_mode_check", func(t *testing.T) {
		dataset := testdata.BmsaiSingleGpuAttestationDataSet
		tamperedQuote := proto.Clone(dataset.GpuAttestationQuote).(*nvattestpb.GpuAttestationQuote)
		rawReport := tamperedQuote.GetGpuInfos()[0].GetAttestationReport()
		rawReport[len(rawReport)-1] ^= 0xFF

		opts := Options{
			Validation: validate.Options{
				DisableRefCheck: true,
				Nonce:           dataset.Nonce,
				GpuArch:         nvattestpb.GpuArchitectureType_GPU_ARCHITECTURE_BLACKWELL,
			},
			Verification: verify.Options{
				DisableOCSPCheck: true,
				DisableRIMCheck:  true,
				Now:              &verify.TimeSet{GPUCertChain: fixedTime},
				GpuOpts: verify.GPUOpts{
					GPUArch:            nvattestpb.GpuArchitectureType_GPU_ARCHITECTURE_BLACKWELL,
					MaxCertChainLength: 5,
				},
			},
		}

		quoteState, err := VerifySystemQuotes(t.Context(), tamperedQuote, opts)
		if !errors.Is(err, verify.ErrSignatureVerificationFailed) {
			t.Fatalf("VerifySystemQuotes(tampered BMSAI) error = %v, want ErrSignatureVerificationFailed", err)
		}
		if errors.Is(err, utility.ErrBMSAIModeUnsupported) {
			t.Errorf("VerifySystemQuotes(tampered BMSAI) error = %v, want signature error before mode rejection", err)
		}
		if len(quoteState.GetGpuInfoStates()) != 0 {
			t.Errorf("len(GpuInfoStates) = %d, want 0 when signature verification fails", len(quoteState.GetGpuInfoStates()))
		}
	})
}
