package nscq

/*
#include <stdint.h>
#include <string.h>
#include "nscq.h"

extern void nscqDeviceAttestationReportCallback(nscq_attestation_report_t* report, nscq_rc_t rc, void* user_data);
extern void nscqDeviceAttestationCertificateChainCallback(nscq_attestation_certificate_t* certificate, nscq_rc_t rc, void* user_data);

static void invoke_attestation_report_callback_c_for_test(const uint8_t* data, uint32_t data_len, uint32_t reported_size, nscq_rc_t rc, uintptr_t handle) {
	nscq_attestation_report_t report;
	memset(&report, 0, sizeof(report));
	report.report_size = reported_size;
	if (data != NULL && data_len > 0) {
		uint32_t copy_len = data_len < NSCQ_ATTESTATION_REPORT_SIZE ? data_len : NSCQ_ATTESTATION_REPORT_SIZE;
		memcpy(report.report, data, copy_len);
	}
	if (rc != NSCQ_RC_SUCCESS) {
		nscqDeviceAttestationReportCallback(NULL, rc, (void*)handle);
	} else {
		nscqDeviceAttestationReportCallback(&report, rc, (void*)handle);
	}
	// Overwrite stack buffer via volatile pointer to detect use-after-return.
	volatile uint8_t* p = report.report;
	for (uint32_t i = 0; i < NSCQ_ATTESTATION_REPORT_SIZE; i++) {
		p[i] = 0xAA;
	}
}

static void invoke_attestation_cert_chain_callback_c_for_test(const uint8_t* data, uint32_t data_len, uint32_t reported_size, nscq_rc_t rc, uintptr_t handle) {
	nscq_attestation_certificate_t cert;
	memset(&cert, 0, sizeof(cert));
	cert.cert_chain_size = reported_size;
	if (data != NULL && data_len > 0) {
		uint32_t copy_len = data_len < NSCQ_CERTIFICATE_CERT_CHAIN_MAX_SIZE ? data_len : NSCQ_CERTIFICATE_CERT_CHAIN_MAX_SIZE;
		memcpy(cert.cert_chain, data, copy_len);
	}
	if (rc != NSCQ_RC_SUCCESS) {
		nscqDeviceAttestationCertificateChainCallback(NULL, rc, (void*)handle);
	} else {
		nscqDeviceAttestationCertificateChainCallback(&cert, rc, (void*)handle);
	}
	// Overwrite stack buffer via volatile pointer to detect use-after-return.
	volatile uint8_t* p = cert.cert_chain;
	for (uint32_t i = 0; i < NSCQ_CERTIFICATE_CERT_CHAIN_MAX_SIZE; i++) {
		p[i] = 0xAA;
	}
}
*/
import "C"

import "unsafe"

func invokeAttestationReportCallbackForTest(data []uint8, reportedSize uint32, rc Return, handle uintptr) {
	var ptr *C.uint8_t
	if len(data) > 0 {
		ptr = (*C.uint8_t)(unsafe.Pointer(&data[0]))
	}
	C.invoke_attestation_report_callback_c_for_test(ptr, C.uint32_t(len(data)), C.uint32_t(reportedSize), C.nscq_rc_t(rc), C.uintptr_t(handle))
}

func invokeAttestationCertChainCallbackForTest(data []uint8, reportedSize uint32, rc Return, handle uintptr) {
	var ptr *C.uint8_t
	if len(data) > 0 {
		ptr = (*C.uint8_t)(unsafe.Pointer(&data[0]))
	}
	C.invoke_attestation_cert_chain_callback_c_for_test(ptr, C.uint32_t(len(data)), C.uint32_t(reportedSize), C.nscq_rc_t(rc), C.uintptr_t(handle))
}
