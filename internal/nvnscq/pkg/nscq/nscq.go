// Package nscq provides bindings for the libnvidia-nscq library.
package nscq

/*
#cgo linux LDFLAGS: -Wl,--export-dynamic -Wl,--unresolved-symbols=ignore-in-object-files
#cgo darwin LDFLAGS: -Wl,-undefined,dynamic_lookup
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include "nscq.h"

// Forward declarations now point to Go functions that will handle the result.
extern void nscqPcieModeCallback(nscq_tnvl_status_t status, nscq_rc_t rc, uintptr_t user_data);
extern void nscqDeviceUUIDCallback(char* uuid_str, nscq_rc_t rc, uintptr_t user_data);
extern void nscqDeviceArchitectureCallback(nscq_arch_t arch, nscq_rc_t rc, uintptr_t user_data);
extern void nscqDeviceAttestationReportCallback(nscq_attestation_report_t* report, nscq_rc_t rc, uintptr_t user_data);
extern void nscqDeviceAttestationCertificateChainCallback(nscq_attestation_certificate_t* certificate, nscq_rc_t rc, uintptr_t user_data);

// This is the static C callback function. The `data` parameter for this path is a pointer to the status byte.
static void pcie_mode_callback_c(nscq_uuid_t* device, nscq_rc_t rc, nscq_tnvl_status_t status, void* user_data) {
	// Call the exported Go function.
	nscqPcieModeCallback(status, rc, (uintptr_t)user_data);
}

// C callback function for observing device UUIDs.
// The `data` here will be a `nscq_uuid_t*`.
static void uuid_callback_c(nscq_uuid_t* device, nscq_rc_t rc, void* data, void* user_data) {
	if (rc != NSCQ_RC_SUCCESS) {
		nscqDeviceUUIDCallback(NULL, rc, (uintptr_t)user_data);
		return;
	}
	// The data is a UUID, not a label.
	nscq_uuid_t* uuid = (nscq_uuid_t*)data;
	nscq_label_t label;

	// Convert the UUID to a human-readable string label.
	rc = nscq_uuid_to_label(uuid, &label, 0);
	if (rc != NSCQ_RC_SUCCESS) {
		nscqDeviceUUIDCallback(NULL, rc, (uintptr_t)user_data);
		return;
	}
	nscqDeviceUUIDCallback(label.data, rc, (uintptr_t)user_data);
}

static void device_architecture_callback_c(nscq_uuid_t* device, nscq_rc_t rc, nscq_arch_t arch, void* user_data) {
  nscqDeviceArchitectureCallback(arch, rc, (uintptr_t)user_data);
}

// Non-zero NSCQ return codes (both errors and warnings) fail closed.
static void device_attestation_report_callback_c(nscq_uuid_t* device, nscq_rc_t rc, nscq_attestation_report_t report, void* user_data) {
	if (rc != NSCQ_RC_SUCCESS) {
    nscqDeviceAttestationReportCallback(NULL, rc, (uintptr_t)user_data);
    return;
  }
  nscqDeviceAttestationReportCallback(&report, rc, (uintptr_t)user_data);
}

static void device_attestation_certificate_chain_callback_c(nscq_uuid_t* device, nscq_rc_t rc, nscq_attestation_certificate_t certificate, void* user_data) {
	if (rc != NSCQ_RC_SUCCESS) {
    nscqDeviceAttestationCertificateChainCallback(NULL, rc, (uintptr_t)user_data);
    return;
  }
  nscqDeviceAttestationCertificateChainCallback(&certificate, rc, (uintptr_t)user_data);
}

// Passes our C callback and cgo.Handle (as uintptr_t user_data) to the library.
static nscq_rc_t nscq_session_path_observe_pcie_mode(nscq_session_t session, const char* path, uintptr_t user_data) {
	// We pass our C callback 'pcie_mode_callback_c'.
	return nscq_session_path_observe(session, path, (nscq_fn_t)pcie_mode_callback_c, (void*)user_data, 0);
}

// C helper function to call the observer with our specific UUID callback.
static nscq_rc_t nscq_session_path_observe_uuid(nscq_session_t session, const char* path, uintptr_t user_data) {
	return nscq_session_path_observe(session, path, (nscq_fn_t)uuid_callback_c, (void*)user_data, 0);
}

static nscq_rc_t nscq_session_path_observe_architecture(nscq_session_t session, const char* path, uintptr_t user_data) {
  return nscq_session_path_observe(session, path, (nscq_fn_t)device_architecture_callback_c, (void*)user_data, 0);
}

static nscq_rc_t nscq_session_path_observe_attestation_report(nscq_session_t session, const char* path, uintptr_t user_data) {
  return nscq_session_path_observe(session, path, (nscq_fn_t)device_attestation_report_callback_c, (void*)user_data, 0);
}

static nscq_rc_t nscq_session_path_observe_attestation_certificate_chain(nscq_session_t session, const char* path, uintptr_t user_data) {
	return nscq_session_path_observe(session, path, (nscq_fn_t)device_attestation_certificate_chain_callback_c, (void*)user_data, 0);
}

// Test-only hooks: Go forbids `import "C"` in *_test.go files, and the static
// C callback wrappers above must share this cgo preamble; used by nscq_test.go.
static __attribute__((noinline)) void clobber_c_stack(uint8_t fill) {
	volatile uint8_t buf[16384];
	for (size_t i = 0; i < sizeof(buf); i++) {
		buf[i] = fill;
	}
}

static __attribute__((noinline)) void call_report_callback_c(nscq_rc_t rc, uint32_t size, uint8_t fill, uintptr_t user_data) {
	nscq_attestation_report_t report;
	memset(&report, 0, sizeof(report));
	report.report_size = size;
	size_t copy_len = size < NSCQ_ATTESTATION_REPORT_SIZE ? size : NSCQ_ATTESTATION_REPORT_SIZE;
	memset(report.report, fill, copy_len);
	device_attestation_report_callback_c(NULL, rc, report, (void*)user_data);
}

static void call_report_callback_c_and_clobber(nscq_rc_t rc, uint32_t size, uint8_t fill, uintptr_t user_data) {
	call_report_callback_c(rc, size, fill, user_data);
	clobber_c_stack(0x55);
}

static __attribute__((noinline)) void call_cert_callback_c(nscq_rc_t rc, uint32_t size, uint8_t fill, uintptr_t user_data) {
	nscq_attestation_certificate_t cert;
	memset(&cert, 0, sizeof(cert));
	cert.cert_chain_size = size;
	size_t copy_len = size < NSCQ_CERTIFICATE_CERT_CHAIN_MAX_SIZE ? size : NSCQ_CERTIFICATE_CERT_CHAIN_MAX_SIZE;
	memset(cert.cert_chain, fill, copy_len);
	device_attestation_certificate_chain_callback_c(NULL, rc, cert, (void*)user_data);
}

static void call_cert_callback_c_and_clobber(nscq_rc_t rc, uint32_t size, uint8_t fill, uintptr_t user_data) {
	call_cert_callback_c(rc, size, fill, user_data);
	clobber_c_stack(0x55);
}
*/
import "C"

import (
	"runtime/cgo"
	"unsafe"
)

//export nscqPcieModeCallback
func nscqPcieModeCallback(status C.nscq_tnvl_status_t, rc C.nscq_rc_t, userData C.uintptr_t) {
	l := lookupHandle(uintptr(userData))
	if l != nil {
		l.handlePcieModeCallback(int8(status), Return(rc))
	}
}

//export nscqDeviceUUIDCallback
func nscqDeviceUUIDCallback(uuidCStr *C.char, rc C.nscq_rc_t, userData C.uintptr_t) {
	l := lookupHandle(uintptr(userData))
	if l != nil {
		var uuid string
		if uuidCStr != nil {
			uuid = C.GoString(uuidCStr)
		}
		l.handleUUIDCallback(uuid, Return(rc))
	}
}

//export nscqDeviceArchitectureCallback
func nscqDeviceArchitectureCallback(arch C.nscq_arch_t, rc C.nscq_rc_t, userData C.uintptr_t) {
	l := lookupHandle(uintptr(userData))
	if l != nil {
		l.handleArchitectureCallback(int8(arch), Return(rc))
	}
}

//export nscqDeviceAttestationReportCallback
func nscqDeviceAttestationReportCallback(reportData *C.nscq_attestation_report_t, rc C.nscq_rc_t, userData C.uintptr_t) {
	l := lookupHandle(uintptr(userData))
	if l == nil {
		return
	}
	retCode := Return(rc)
	if retCode != Success {
		l.handleAttestationReportCallback(nil, retCode)
		return
	}
	if reportData == nil {
		l.handleAttestationReportCallback(nil, ErrorUnexpectedValue)
		return
	}
	reportSize := uint32(reportData.report_size)
	if reportSize > maxAttestationReportSize {
		l.handleAttestationReportCallback(nil, ErrorOverflow)
		return
	}
	// Copy out of C stack memory before the C callback returns.
	report := C.GoBytes(unsafe.Pointer(&reportData.report[0]), C.int(reportSize))
	l.handleAttestationReportCallback(report, retCode)
}

//export nscqDeviceAttestationCertificateChainCallback
func nscqDeviceAttestationCertificateChainCallback(certificateData *C.nscq_attestation_certificate_t, rc C.nscq_rc_t, userData C.uintptr_t) {
	l := lookupHandle(uintptr(userData))
	if l == nil {
		return
	}
	retCode := Return(rc)
	if retCode != Success {
		l.handleAttestationCertificateChainCallback(nil, retCode)
		return
	}
	if certificateData == nil {
		l.handleAttestationCertificateChainCallback(nil, ErrorUnexpectedValue)
		return
	}
	certChainSize := uint32(certificateData.cert_chain_size)
	if certChainSize > maxAttestationCertChainSize {
		l.handleAttestationCertificateChainCallback(nil, ErrorOverflow)
		return
	}
	// Copy out of C stack memory before the C callback returns.
	certChain := C.GoBytes(unsafe.Pointer(&certificateData.cert_chain[0]), C.int(certChainSize))
	l.handleAttestationCertificateChainCallback(certChain, retCode)
}

// sessionCreate creates a new session. This function is a binding mapped to the C-function declared in nscq2/nscq.h:358
func sessionCreate(Arg0 uint32) (*Session, Return) {
	cArg0 := (C.uint32_t)(Arg0)
	ret := C.nscq_session_create(cArg0)
	return (*Session)(unsafe.Pointer(ret.session)), Return(ret.rc)
}

// sessionDestroy destroys a session. This function is a binding mapped to the C-function declared in nscq2/nscq.h:359
func sessionDestroy(Arg0 *Session) {
	cArg0 := *(*C.nscq_session_t)(unsafe.Pointer(&Arg0))
	C.nscq_session_destroy(cArg0)
}

// setInput function as declared in nscq/nscq.h:166
func setInput(Arg0 *Session, Arg1 uint32, Arg2 string, Arg3 uint32) Return {
	cArg0 := *(*C.nscq_session_t)(unsafe.Pointer(&Arg0))
	cArg1 := (C.uint32_t)(Arg1)
	cArg2 := C.CString(Arg2)
	defer C.free(unsafe.Pointer(cArg2))
	cArg3 := (C.uint32_t)(Arg3)
	ret := C.nscq_session_set_input(cArg0, cArg1, unsafe.Pointer(cArg2), cArg3)
	return Return(ret)
}

// sessionPathObservePCIEModeBinding is the Go function that calls our C helper.
func sessionPathObservePCIEModeImpl(session *Session, path string, l *library) Return {
	cPath := C.CString(path)
	defer C.free(unsafe.Pointer(cPath))

	cSession := *(*C.nscq_session_t)(unsafe.Pointer(&session))

	// Call our C wrapper function defined in the preamble.
	ret := C.nscq_session_path_observe_pcie_mode(cSession, cPath, C.uintptr_t(l.handle))
	return Return(ret)
}

// sessionPathObserveUUIDBinding is a Go binding for our C helper.
func sessionPathObserveUUIDImpl(session *Session, path string, l *library) Return {
	cPath := C.CString(path)
	defer C.free(unsafe.Pointer(cPath))
	cSession := *(*C.nscq_session_t)(unsafe.Pointer(&session))
	ret := C.nscq_session_path_observe_uuid(cSession, cPath, C.uintptr_t(l.handle))
	return Return(ret)
}

// sessionPathObserveArchitectureBinding is a Go binding for our C helper.
func sessionPathObserveArchitectureImpl(session *Session, path string, l *library) Return {
	cPath := C.CString(path)
	defer C.free(unsafe.Pointer(cPath))
	cSession := *(*C.nscq_session_t)(unsafe.Pointer(&session))
	ret := C.nscq_session_path_observe_architecture(cSession, cPath, C.uintptr_t(l.handle))
	return Return(ret)
}

// sessionPathObserveAttestationReportBinding is a Go binding for our C helper.
func sessionPathObserveAttestationReportImpl(session *Session, path string, l *library) Return {
	cPath := C.CString(path)
	defer C.free(unsafe.Pointer(cPath))
	cSession := *(*C.nscq_session_t)(unsafe.Pointer(&session))
	ret := C.nscq_session_path_observe_attestation_report(cSession, cPath, C.uintptr_t(l.handle))
	return Return(ret)
}

// sessionPathObserveAttestationCertificateChainBinding is a Go binding for our C helper.
func sessionPathObserveAttestationCertificateChainImpl(session *Session, path string, l *library) Return {
	cPath := C.CString(path)
	defer C.free(unsafe.Pointer(cPath))
	cSession := *(*C.nscq_session_t)(unsafe.Pointer(&session))
	ret := C.nscq_session_path_observe_attestation_certificate_chain(cSession, cPath, C.uintptr_t(l.handle))
	return Return(ret)
}

func lookupHandle(h uintptr) *library {
	// Guard against NULL user_data from C; cgo.Handle(0).Value() panics.
	// Callbacks are synchronous, so deleted non-zero handles are unreachable while active.
	if h == 0 {
		return nil
	}
	handle := cgo.Handle(h)

	l, ok := handle.Value().(*library)
	if !ok {
		return nil
	}
	return l
}

const (
	maxAttestationReportSize    = uint32(C.NSCQ_ATTESTATION_REPORT_SIZE)
	maxAttestationCertChainSize = uint32(C.NSCQ_CERTIFICATE_CERT_CHAIN_MAX_SIZE)
)

// Test-only hooks: Go forbids `import "C"` in *_test.go files; used by nscq_test.go.
func invokeReportCallbackCAndClobber(rc Return, size uint32, fill uint8, handle uintptr) {
	C.call_report_callback_c_and_clobber(C.nscq_rc_t(rc), C.uint32_t(size), C.uint8_t(fill), C.uintptr_t(handle))
}

func invokeCertCallbackCAndClobber(rc Return, size uint32, fill uint8, handle uintptr) {
	C.call_cert_callback_c_and_clobber(C.nscq_rc_t(rc), C.uint32_t(size), C.uint8_t(fill), C.uintptr_t(handle))
}

func invokeReportCallbackNil(rc Return, handle uintptr) {
	nscqDeviceAttestationReportCallback(nil, C.nscq_rc_t(rc), C.uintptr_t(handle))
}

func invokeCertCallbackNil(rc Return, handle uintptr) {
	nscqDeviceAttestationCertificateChainCallback(nil, C.nscq_rc_t(rc), C.uintptr_t(handle))
}
