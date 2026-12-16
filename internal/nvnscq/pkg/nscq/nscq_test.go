package nscq

import (
	"bytes"
	"runtime/cgo"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestAttestationReportCallback(t *testing.T) {
	t.Run("copies_off_c_stack_before_return", func(t *testing.T) {
		l := newTestLibrary(&dynamicLibraryMock{})
		require.Equal(t, Success, l.Init())
		defer l.Shutdown()

		const reportLen = 256
		invokeReportCallbackCAndClobber(Success, reportLen, 0xAA, l.handle)

		require.Equal(t, Success, l.lastRC)
		require.Equal(t, bytes.Repeat([]byte{0xAA}, reportLen), l.lastAttestationReport)
	})

	t.Run("exact_max_size_succeeds", func(t *testing.T) {
		l := newTestLibrary(&dynamicLibraryMock{})
		require.Equal(t, Success, l.Init())
		defer l.Shutdown()

		invokeReportCallbackCAndClobber(Success, maxAttestationReportSize, 0xAB, l.handle)

		require.Equal(t, Success, l.lastRC)
		require.Equal(t, bytes.Repeat([]byte{0xAB}, int(maxAttestationReportSize)), l.lastAttestationReport)
	})

	t.Run("zero_size_succeeds", func(t *testing.T) {
		l := newTestLibrary(&dynamicLibraryMock{})
		require.Equal(t, Success, l.Init())
		defer l.Shutdown()

		invokeReportCallbackCAndClobber(Success, 0, 0xAA, l.handle)

		require.Equal(t, Success, l.lastRC)
		require.Empty(t, l.lastAttestationReport)
	})

	t.Run("oversized_report_returns_overflow_and_clears_slice", func(t *testing.T) {
		for _, size := range []uint32{maxAttestationReportSize + 1, 0xFFFFFFFF} {
			l := newTestLibrary(&dynamicLibraryMock{})
			require.Equal(t, Success, l.Init())
			l.lastAttestationReport = []uint8{1, 2, 3}

			invokeReportCallbackCAndClobber(Success, size, 0xAA, l.handle)

			require.Equal(t, ErrorOverflow, l.lastRC)
			require.Nil(t, l.lastAttestationReport)
			l.Shutdown()
		}
	})

	t.Run("error_rc_from_c_wrapper_updates_lastRC_and_clears_slice", func(t *testing.T) {
		l := newTestLibrary(&dynamicLibraryMock{})
		require.Equal(t, Success, l.Init())
		defer l.Shutdown()
		l.lastAttestationReport = []uint8{1, 2, 3}
		l.lastRC = Success

		// Exercises the rc != NSCQ_RC_SUCCESS -> NULL path in device_attestation_report_callback_c.
		invokeReportCallbackCAndClobber(Return(-8), 16, 0xAA, l.handle)

		require.Equal(t, Return(-8), l.lastRC)
		require.Nil(t, l.lastAttestationReport)
	})

	t.Run("nil_report_with_success_rc_returns_unexpected_value", func(t *testing.T) {
		l := newTestLibrary(&dynamicLibraryMock{})
		require.Equal(t, Success, l.Init())
		defer l.Shutdown()
		l.lastAttestationReport = []uint8{1, 2, 3}

		invokeReportCallbackNil(Success, l.handle)

		require.Equal(t, ErrorUnexpectedValue, l.lastRC)
		require.Nil(t, l.lastAttestationReport)
	})

	t.Run("wrong_handle_type_is_ignored", func(t *testing.T) {
		h := cgo.NewHandle("not-a-library")
		defer h.Delete()
		invokeReportCallbackNil(ErrorUnspecified, uintptr(h))
	})
}

func TestAttestationCertificateChainCallback(t *testing.T) {
	t.Run("copies_off_c_stack_before_return", func(t *testing.T) {
		l := newTestLibrary(&dynamicLibraryMock{})
		require.Equal(t, Success, l.Init())
		defer l.Shutdown()

		const certLen = 256
		invokeCertCallbackCAndClobber(Success, certLen, 0xBB, l.handle)

		require.Equal(t, Success, l.lastRC)
		require.Equal(t, bytes.Repeat([]byte{0xBB}, certLen), l.lastAttestationCertChain)
	})

	t.Run("exact_max_size_succeeds", func(t *testing.T) {
		l := newTestLibrary(&dynamicLibraryMock{})
		require.Equal(t, Success, l.Init())
		defer l.Shutdown()

		invokeCertCallbackCAndClobber(Success, maxAttestationCertChainSize, 0xBC, l.handle)

		require.Equal(t, Success, l.lastRC)
		require.Equal(t, bytes.Repeat([]byte{0xBC}, int(maxAttestationCertChainSize)), l.lastAttestationCertChain)
	})

	t.Run("zero_size_succeeds", func(t *testing.T) {
		l := newTestLibrary(&dynamicLibraryMock{})
		require.Equal(t, Success, l.Init())
		defer l.Shutdown()

		invokeCertCallbackCAndClobber(Success, 0, 0xBB, l.handle)

		require.Equal(t, Success, l.lastRC)
		require.Empty(t, l.lastAttestationCertChain)
	})

	t.Run("oversized_cert_chain_returns_overflow_and_clears_slice", func(t *testing.T) {
		for _, size := range []uint32{maxAttestationCertChainSize + 1, 0xFFFFFFFF} {
			l := newTestLibrary(&dynamicLibraryMock{})
			require.Equal(t, Success, l.Init())
			l.lastAttestationCertChain = []uint8{1, 2, 3}

			invokeCertCallbackCAndClobber(Success, size, 0xBB, l.handle)

			require.Equal(t, ErrorOverflow, l.lastRC)
			require.Nil(t, l.lastAttestationCertChain)
			l.Shutdown()
		}
	})

	t.Run("error_rc_from_c_wrapper_updates_lastRC_and_clears_slice", func(t *testing.T) {
		l := newTestLibrary(&dynamicLibraryMock{})
		require.Equal(t, Success, l.Init())
		defer l.Shutdown()
		l.lastAttestationCertChain = []uint8{1, 2, 3}
		l.lastRC = Success

		// Exercises the rc != NSCQ_RC_SUCCESS -> NULL path in device_attestation_certificate_chain_callback_c.
		invokeCertCallbackCAndClobber(Return(-8), 16, 0xBB, l.handle)

		require.Equal(t, Return(-8), l.lastRC)
		require.Nil(t, l.lastAttestationCertChain)
	})

	t.Run("nil_cert_with_success_rc_returns_unexpected_value", func(t *testing.T) {
		l := newTestLibrary(&dynamicLibraryMock{})
		require.Equal(t, Success, l.Init())
		defer l.Shutdown()
		l.lastAttestationCertChain = []uint8{1, 2, 3}

		invokeCertCallbackNil(Success, l.handle)

		require.Equal(t, ErrorUnexpectedValue, l.lastRC)
		require.Nil(t, l.lastAttestationCertChain)
	})

	t.Run("wrong_handle_type_is_ignored", func(t *testing.T) {
		h := cgo.NewHandle("not-a-library")
		defer h.Delete()
		invokeCertCallbackNil(ErrorUnspecified, uintptr(h))
	})
}
