package validate

import (
	"errors"
	"fmt"
	"strings"
)

// ErrUnverifiedRIM is returned when reference measurement validation is requested
// without verified RIMs and AllowUnverifiedRIM is false.
var ErrUnverifiedRIM = errors.New("unverified RIM")

// RIMFileIDMismatchError is returned when a supplied VerifiedRIM does not match
// the RIM file ID expected for the attestation report being validated.
type RIMFileIDMismatchError struct {
	rimType  string
	actual   string
	expected string
}

func (e *RIMFileIDMismatchError) Error() string {
	return fmt.Sprintf("%s RIM file ID mismatch: got %q, expected %q", e.rimType, e.actual, e.expected)
}

type mismatchedMeasurement struct {
	index                   int
	goldenMeasurementValues []string
	runtimeMeasurementValue string
}

// MismatchedMeasurementsError is returned when the golden and runtime measurements do not match.
type MismatchedMeasurementsError struct {
	mismatchedMeasurements []mismatchedMeasurement
}

func (e *MismatchedMeasurementsError) Error() string {
	return fmt.Sprintf("mismatched measurements at indices: %v", e.mismatchedMeasurements)
}

// NoMeasurementsError is returned when no measurements are found in a data source.
type NoMeasurementsError struct {
	measurementType string
	dataSource      string
}

func (e *NoMeasurementsError) Error() string {
	return fmt.Sprintf("no %s measurements found in %s", e.measurementType, e.dataSource)
}

// InvalidComparisonError is returned when golden measurements in RIM are more than runtime measurements in attestation report.
type InvalidComparisonError struct{}

func (e *InvalidComparisonError) Error() string {
	return "golden measurements in RIM are more than runtime measurements in attestation report"
}

// MultipleMeasurementsWithSameIndexError is returned when there are multiple measurements with the same index in RIM.
type MultipleMeasurementsWithSameIndexError struct {
	index int
}

func (e *MultipleMeasurementsWithSameIndexError) Error() string {
	return fmt.Sprintf("invalid measurement index: multiple measurements have the same index %d", e.index)
}

// NonceMismatchError is returned when the nonce in the attestation report does not match the expected nonce.
type NonceMismatchError struct {
	actual   []byte
	expected []byte
}

func (e *NonceMismatchError) Error() string {
	return fmt.Sprintf("nonce mismatch: got %x, expected %x", e.actual, e.expected)
}

// DriverVersionMismatchError is returned when the driver version in the attestation report does not match the expected driver version.
type DriverVersionMismatchError struct {
	actual   string
	expected string
}

func (e *DriverVersionMismatchError) Error() string {
	return fmt.Sprintf("driver version mismatch: got %s, expected %s", e.actual, e.expected)
}

// VBiosVersionMismatchError is returned when the vbios version in the attestation report does not match the expected vbios version.
type VBiosVersionMismatchError struct {
	actual   string
	expected string
}

func (e *VBiosVersionMismatchError) Error() string {
	return fmt.Sprintf("vbios version mismatch: got %s, expected %s", strings.ToLower(e.actual), e.expected)
}

// OpaqueRecordConflictError is returned when driver and VBIOS RIMs define conflicting opaque records.
type OpaqueRecordConflictError struct {
	typeID uint16
	name   string
}

func (e *OpaqueRecordConflictError) Error() string {
	return fmt.Sprintf("conflicting opaque record in RIMs for type %d (%s)", e.typeID, e.name)
}

type mismatchedOpaqueRecord struct {
	typeID       uint16
	name         string
	expectedSvn  uint64
	runtimeValue []byte
	reason       string
}

// MismatchedOpaqueRecordsError is returned when golden opaque records in RIM are not satisfied by runtime opaque data.
type MismatchedOpaqueRecordsError struct {
	mismatchedRecords []mismatchedOpaqueRecord
}

func (e *MismatchedOpaqueRecordsError) Error() string {
	return fmt.Sprintf("mismatched opaque records: %v", e.mismatchedRecords)
}
