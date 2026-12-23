// Copyright 2025 Google LLC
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

package abi

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"strings"
	"testing"

	"github.com/google/go-cmp/cmp"
	pb "github.com/google/go-nvattest-tools/proto/nvattest"
	testdata "github.com/google/go-nvattest-tools/testing/testdata"
	"google.golang.org/protobuf/testing/protocmp"
)

func ExampleRawAttestationReportToProto() {
	data := testdata.RawGpuAttestationReportTestData.RawAttestationReport
	attestationType := GPU

	report, err := RawAttestationReportToProto(data, attestationType)
	if err != nil {
		fmt.Printf("Error: %v\n", err)
		return
	}

	// Output some fields to demonstrate successful parsing.
	fmt.Printf("Attestation Type: %s\n", attestationType)
	fmt.Printf("SPDM Version: %x\n", report.GetSpdmMeasurementRequest().GetSpdmVersion())
	fmt.Printf("Nonce: %x\n", report.GetSpdmMeasurementResponse().GetNonce())
	fmt.Printf("Opaque Data Fields: %d\n", len(report.GetSpdmMeasurementResponse().GetOpaqueData().GetOpaqueFieldData()))

	// Output:
	// Attestation Type: GPU
	// SPDM Version: 11
	// Nonce: b4b8a06aaaa35542839388e159d447a5d6f6194998fd86513e2d591ccf640985
	// Opaque Data Fields: 14
}

type TestCase struct {
	name       string
	dataLength int
	data       []byte
	wantErr    error
}

func TestAttestationReportToProto(t *testing.T) {
	testcases := []struct {
		name            string
		data            []byte
		attestationType AttestationType
		wantErr         error
	}{
		{
			name:            "valid_attestation_report_gpu",
			data:            testdata.RawGpuAttestationReportTestData.RawAttestationReport,
			attestationType: GPU,
			wantErr:         nil,
		},
		{
			name:            "valid_attestation_report_switch",
			data:            testdata.RawSwitchAttestationReportTestData.RawAttestationReport,
			attestationType: SWITCH,
			wantErr:         nil,
		},
		{
			name:            "invalid_attestation_report_spdm_measurement_request_length",
			data:            make([]byte, 0),
			attestationType: GPU,
			wantErr:         &IncorrectLengthError{Context: "raw attestation report SPDM measurement request size", Expected: SpdmRequestSize, Actual: 0},
		},
		{
			name:            "invalid_attestation_report_spdm_measurement_response_length",
			data:            testdata.RawGpuAttestationReportTestData.RawAttestationReport[:SpdmRequestSize],
			attestationType: GPU,
			wantErr:         &IncorrectLengthError{Context: "spdm measurement response header", Expected: SpdmMeasurementResponseHeaderSize, Actual: 0},
		},
		{
			name:            "invalid_attestation_report_spdm_measurement_response_length_switch",
			data:            testdata.RawSwitchAttestationReportTestData.RawAttestationReport[:SpdmRequestSize+SpdmMeasurementResponseHeaderSize-1],
			attestationType: SWITCH,
			wantErr:         &IncorrectLengthError{Context: "spdm measurement response header", Expected: SpdmMeasurementResponseHeaderSize, Actual: SpdmMeasurementResponseHeaderSize - 1},
		},
		{
			name:            "unsupported_attestation_type",
			data:            testdata.RawGpuAttestationReportTestData.RawAttestationReport,
			attestationType: -1,
			wantErr:         &UnsupportedAttestationTypeError{AttestationType: -1},
		},
	}

	for _, testcase := range testcases {
		t.Run(testcase.name, func(t *testing.T) {
			_, err := RawAttestationReportToProto(testcase.data, testcase.attestationType)
			if diff := cmp.Diff(testcase.wantErr, err); diff != "" {
				t.Errorf("returned err: %v, wantErr %v (diff -wantErr, +got): %v", err, testcase.wantErr, diff)
			}
		})
	}
}

func TestParseSpdmMeasurementRequest(t *testing.T) {
	testcases := []struct {
		name    string
		data    []byte
		wantErr error
	}{
		{
			name:    "valid_spdm_measurement_request_gpu",
			data:    testdata.RawGpuAttestationReportTestData.RawAttestationReport,
			wantErr: nil,
		},
		{
			name:    "invalid_attestation_report_spdm_measurement_request_length",
			data:    make([]byte, 0),
			wantErr: &IncorrectLengthError{Context: "raw attestation report SPDM measurement request size", Expected: SpdmRequestSize, Actual: 0},
		},
	}

	for _, testcase := range testcases {
		t.Run(testcase.name, func(t *testing.T) {
			request, err := parseSpdmMeasurementRequest(testcase.data)
			if diff := cmp.Diff(testcase.wantErr, err); diff != "" {
				t.Errorf("returned err: %v, wantErr %v (diff -wantErr, +got): %v", err, testcase.wantErr, diff)
			}
			if err == nil {
				if len(request.GetSpdmVersion()) != SpdmVersionFieldSize {
					t.Errorf("returned spdm version length: %d, want %d", len(request.GetSpdmVersion()), SpdmVersionFieldSize)
				}
				if len(request.GetRequestResponseCode()) != RequestResponseCodeFieldSize {
					t.Errorf("returned request response code length: %d, want %d", len(request.GetRequestResponseCode()), RequestResponseCodeFieldSize)
				}
				if len(request.GetParam1()) != Param1FieldSize {
					t.Errorf("returned param1 length: %d, want %d", len(request.GetParam1()), Param1FieldSize)
				}
				if len(request.GetParam2()) != Param2FieldSize {
					t.Errorf("returned param2 length: %d, want %d", len(request.GetParam2()), Param2FieldSize)
				}
				if len(request.GetNonce()) != NonceFieldSize {
					t.Errorf("returned nonce length: %d, want %d", len(request.GetNonce()), NonceFieldSize)
				}
				if len(request.GetSlotIdParam()) != SlotIDParamFieldSize {
					t.Errorf("returned slot id param length: %d, want %d", len(request.GetSlotIdParam()), SlotIDParamFieldSize)
				}
			}
		})
	}
}

func TestParseSpdmMeasurementResponse(t *testing.T) {
	testcases := []struct {
		name             string
		data             []byte
		opaqueDataParser opaqueDataParser
		signatureLength  int
		parsedLength     int
		wantErr          error
	}{
		{
			name:             "valid_spdm_measurement_response_gpu",
			data:             testdata.RawGpuAttestationReportTestData.RawAttestationReport[SpdmRequestSize:],
			opaqueDataParser: &gpuOpaqueDataParser{},
			signatureLength:  GpuAttestationReportSignatureFieldSize,
			parsedLength:     testdata.RawGpuAttestationReportTestData.SpdmMeasurementResponseDataLength,
			wantErr:          nil,
		},
		{
			name:             "parsing_error_in_spdm_measurement_response_gpu",
			data:             make([]byte, 0),
			opaqueDataParser: &gpuOpaqueDataParser{},
			signatureLength:  GpuAttestationReportSignatureFieldSize,
			wantErr:          &IncorrectLengthError{Context: "spdm measurement response header", Expected: SpdmMeasurementResponseHeaderSize, Actual: 0},
		},
		{
			name:             "truncated_nonce_in_spdm_measurement_response_gpu",
			data:             testdata.RawGpuAttestationReportTestData.RawAttestationReport[SpdmRequestSize : SpdmRequestSize+testdata.RawGpuAttestationReportTestData.MeasurementRecordOffset+testdata.RawGpuAttestationReportTestData.MeasurementRecordLength+10],
			opaqueDataParser: &gpuOpaqueDataParser{},
			signatureLength:  GpuAttestationReportSignatureFieldSize,
			wantErr:          &IncorrectLengthError{Context: "nonce", Expected: NonceFieldSize, Actual: 10},
		},
		{
			name:             "truncated_measurement_record_in_spdm_measurement_response_gpu",
			data:             testdata.RawGpuAttestationReportTestData.RawAttestationReport[SpdmRequestSize : SpdmRequestSize+SpdmMeasurementResponseHeaderSize],
			opaqueDataParser: &gpuOpaqueDataParser{},
			signatureLength:  GpuAttestationReportSignatureFieldSize,
			wantErr:          &IncorrectLengthError{Context: "measurement record", Expected: testdata.RawGpuAttestationReportTestData.MeasurementRecordLength, Actual: 0},
		},
		{
			name:             "truncated_opaque_data_in_spdm_measurement_response_gpu",
			data:             testdata.RawGpuAttestationReportTestData.RawAttestationReport[SpdmRequestSize : SpdmRequestSize+testdata.RawGpuAttestationReportTestData.OpaqueDataOffset],
			opaqueDataParser: &gpuOpaqueDataParser{},
			signatureLength:  GpuAttestationReportSignatureFieldSize,
			wantErr:          &IncorrectLengthError{Context: "opaque data", Expected: testdata.RawGpuAttestationReportTestData.OpaqueDataLength, Actual: 0},
		},
		{
			name:             "truncated_opaque_length_in_spdm_measurement_response_gpu",
			data:             testdata.RawGpuAttestationReportTestData.RawAttestationReport[SpdmRequestSize : SpdmRequestSize+testdata.RawGpuAttestationReportTestData.OpaqueDataOffset-1],
			opaqueDataParser: &gpuOpaqueDataParser{},
			signatureLength:  GpuAttestationReportSignatureFieldSize,
			wantErr:          &IncorrectLengthError{Context: "opaque length", Expected: OpaqueLengthFieldSize, Actual: 1},
		},
		{
			name:             "truncated_signature_in_spdm_measurement_response_gpu",
			data:             testdata.RawGpuAttestationReportTestData.RawAttestationReport[SpdmRequestSize : SpdmRequestSize+testdata.RawGpuAttestationReportTestData.OpaqueDataOffset+testdata.RawGpuAttestationReportTestData.OpaqueDataLength+GpuAttestationReportSignatureFieldSize-1],
			opaqueDataParser: &gpuOpaqueDataParser{},
			signatureLength:  GpuAttestationReportSignatureFieldSize,
			wantErr:          &IncorrectLengthError{Context: "signature", Expected: GpuAttestationReportSignatureFieldSize, Actual: GpuAttestationReportSignatureFieldSize - 1},
		},
		{
			name:             "valid_spdm_measurement_response_switch",
			data:             testdata.RawSwitchAttestationReportTestData.RawAttestationReport[SpdmRequestSize:],
			opaqueDataParser: &switchOpaqueDataParser{},
			signatureLength:  SwitchAttestationReportSignatureFieldSize,
			parsedLength:     testdata.RawSwitchAttestationReportTestData.SpdmMeasurementResponseDataLength,
			wantErr:          nil,
		},
	}

	for _, testcase := range testcases {
		t.Run(testcase.name, func(t *testing.T) {
			response, parsedLength, err := parseSpdmMeasurementResponse(testcase.data, testcase.opaqueDataParser, testcase.signatureLength)
			if diff := cmp.Diff(testcase.wantErr, err); diff != "" {
				t.Errorf("returned err: %v, wantErr %v (diff -wantErr, +got): %v", err, testcase.wantErr, diff)
			}
			if response != nil {
				if len(response.GetSpdmVersion()) != SpdmVersionFieldSize {
					t.Errorf("returned spdm version length: %d, want %d", len(response.GetSpdmVersion()), SpdmVersionFieldSize)
				}
				if len(response.GetRequestResponseCode()) != RequestResponseCodeFieldSize {
					t.Errorf("returned request response code length: %d, want %d", len(response.GetRequestResponseCode()), RequestResponseCodeFieldSize)
				}
				if len(response.GetParam1()) != Param1FieldSize {
					t.Errorf("returned param1 length: %d, want %d", len(response.GetParam1()), Param1FieldSize)
				}
				if len(response.GetParam2()) != Param2FieldSize {
					t.Errorf("returned param2 length: %d, want %d", len(response.GetParam2()), Param2FieldSize)
				}
				if len(response.GetNonce()) != NonceFieldSize {
					t.Errorf("returned nonce length: %d, want %d", len(response.GetNonce()), NonceFieldSize)
				}
				if parsedLength != testcase.parsedLength {
					t.Errorf("returned bytes covered: %d, want %d", parsedLength, testcase.parsedLength)
				}
			}
		})
	}
}

func TestParseMeasurementRecord(t *testing.T) {
	start := SpdmRequestSize + testdata.RawGpuAttestationReportTestData.MeasurementRecordOffset
	defaultData := func() []byte {
		return testdata.RawGpuAttestationReportTestData.RawAttestationReport[start:]
	}
	unsupportedDmtfMeasurementSpecificationData := func() []byte {
		data := clone(testdata.RawGpuAttestationReportTestData.RawAttestationReport[start:])
		data[1] = 0 // corrupting the first measurement block's specification byte
		return data
	}
	invalidDmtfMeasurementRecordData := func() []byte {
		data := clone(testdata.RawGpuAttestationReportTestData.RawAttestationReport[start:])
		data[3] = 255 // corrupting the first measurement block's measurement size to cause panic
		return data
	}
	offsetMismatchInMeasurementRecordData := func() []byte {
		data := clone(testdata.RawGpuAttestationReportTestData.RawAttestationReport[start:])
		offset := testdata.RawGpuAttestationReportTestData.MeasurementRecordLength - testdata.RawGpuAttestationReportTestData.DmtfMeasurementLength
		data[offset-2 /*3467*/] = 4 // corrupting the last measurement block's measurement size to cause offset mismatch
		data[offset+1 /*3470*/] = 1 // corrupting the last measurement block's DMTF measurement value size to not throw a panic in parseDmtfMeasurement() function
		return data
	}
	outOfRangeMeasurementRecordData := func() []byte {
		data := make([]byte, 1)
		return data
	}

	testcases := []struct {
		name                    string
		data                    func() []byte
		numberOfBlocks          int
		measurementRecordLength int
		wantErr                 error
	}{
		{
			name:                    "valid_measurement_record",
			data:                    defaultData,
			numberOfBlocks:          testdata.RawGpuAttestationReportTestData.NumberOfBlocks,
			measurementRecordLength: testdata.RawGpuAttestationReportTestData.MeasurementRecordLength,
			wantErr:                 nil,
		},
		{
			name:                    "no_measurement_blocks",
			data:                    defaultData,
			numberOfBlocks:          0,
			measurementRecordLength: testdata.RawGpuAttestationReportTestData.MeasurementRecordLength,
			wantErr:                 &NoMeasurementBlocksError{},
		},
		{
			name:                    "unsupported_dmtf_measurement_specification",
			data:                    unsupportedDmtfMeasurementSpecificationData,
			numberOfBlocks:          testdata.RawGpuAttestationReportTestData.NumberOfBlocks,
			measurementRecordLength: testdata.RawGpuAttestationReportTestData.MeasurementRecordLength,
			wantErr:                 &UnsupportedDmtfMeasurementSpecificationError{Index: 1},
		},
		{
			name:                    "invalid_dmtf_measurement",
			data:                    invalidDmtfMeasurementRecordData,
			numberOfBlocks:          testdata.RawGpuAttestationReportTestData.NumberOfBlocks,
			measurementRecordLength: testdata.RawGpuAttestationReportTestData.MeasurementRecordLength,
			wantErr:                 &IncorrectLengthError{Context: "dmtf measurement", Expected: 65331, Actual: 3516},
		},
		{
			name:                    "offset_mismatch_in_measurement_record",
			data:                    offsetMismatchInMeasurementRecordData,
			numberOfBlocks:          testdata.RawGpuAttestationReportTestData.NumberOfBlocks,
			measurementRecordLength: testdata.RawGpuAttestationReportTestData.MeasurementRecordLength,
			wantErr:                 &ParsingError{Context: "parseMeasurementRecord(...)", Info: fmt.Sprintf("something went wrong while parsing measurement record. Measurement record bytes length is 3473 bytes, expected 3520 bytes")},
		},
		{
			name:                    "out_of_range_data",
			data:                    outOfRangeMeasurementRecordData,
			numberOfBlocks:          2,
			measurementRecordLength: 1,
			wantErr:                 &IncorrectLengthError{Context: "measurement block header", Expected: MeasurementBlockHeaderSize, Actual: 1},
		},
		{
			name:                    "invalid_measurement_record_length",
			data:                    func() []byte { return make([]byte, 0) },
			numberOfBlocks:          testdata.RawGpuAttestationReportTestData.NumberOfBlocks,
			measurementRecordLength: testdata.RawGpuAttestationReportTestData.MeasurementRecordLength,
			wantErr:                 &IncorrectLengthError{Context: "measurement record", Expected: testdata.RawGpuAttestationReportTestData.MeasurementRecordLength, Actual: 0},
		},
		{
			name:                    "negative_measurement_record_length",
			data:                    func() []byte { return make([]byte, 10) },
			numberOfBlocks:          1,
			measurementRecordLength: -1,
			wantErr:                 &IncorrectLengthError{Context: "measurement record", Expected: -1, Actual: 10},
		},
	}

	for _, testcase := range testcases {
		t.Run(testcase.name, func(t *testing.T) {
			_, err := parseMeasurementRecord(testcase.data(), testcase.numberOfBlocks, testcase.measurementRecordLength)
			if diff := cmp.Diff(testcase.wantErr, err); diff != "" {
				t.Errorf("returned err: %v, wantErr %v (diff -wantErr, +got): %v", err, testcase.wantErr, diff)
			}
		})
	}
}

func TestParseDmtfMeasurement(t *testing.T) {
	start := SpdmRequestSize + testdata.RawGpuAttestationReportTestData.MeasurementRecordOffset + MeasurementBlockIndexFieldSize + MeasurementBlockSpecificationFieldSize + MeasurementBlockSizeFieldSize
	testcases := []TestCase{
		{
			name:       "valid_dmtf_measurement",
			dataLength: testdata.RawGpuAttestationReportTestData.DmtfMeasurementLength,
			data:       testdata.RawGpuAttestationReportTestData.RawAttestationReport[start:],
			wantErr:    nil,
		},
		{
			name:       "invalid_dmtf_measurement_length",
			dataLength: testdata.RawGpuAttestationReportTestData.DmtfMeasurementLength,
			data:       make([]byte, 0),
			wantErr:    &IncorrectLengthError{Context: "dmtf measurement", Expected: 51, Actual: 0},
		},
		{
			name:       "negative_dmtf_measurement_length",
			dataLength: -1,
			data:       []byte{1, 2, 0, 0},
			wantErr:    &IncorrectLengthError{Context: "dmtf measurement", Expected: -1, Actual: 4},
		},
		{
			name:       "parsing_error_in_dmtf_measurement",
			dataLength: 4,
			data:       []byte{1, 2, 0, 0},
			wantErr:    &IncorrectLengthError{Context: "dmtf measurement value", Expected: 2, Actual: 1},
		},
		{
			name:       "truncated_header_in_dmtf_measurement",
			dataLength: 2,
			data:       []byte{1, 2},
			wantErr:    &IncorrectLengthError{Context: "dmtf measurement header", Expected: DmtfMeasurementHeaderSize, Actual: 2},
		},
		{
			name:       "trailing_slack_bytes_in_dmtf_measurement",
			dataLength: 10,
			data:       []byte{1, 1, 0, 0xaa, 0, 0, 0, 0, 0, 0},
			wantErr:    &ParsingError{Context: "parseDmtfMeasurement(...)", Info: "something went wrong while parsing dmtf measurement. DMTF measurement bytes length is 4 bytes, expected 10 bytes"},
		},
	}

	for _, testcase := range testcases {
		t.Run(testcase.name, func(t *testing.T) {
			dmtfMeasurement, parsedLength, err := parseDmtfMeasurement(testcase.data, testcase.dataLength)
			if diff := cmp.Diff(testcase.wantErr, err); diff != "" {
				t.Errorf("returned err: %v, wantErr %v (diff -wantErr, +got): %v", err, testcase.wantErr, diff)
			}
			if dmtfMeasurement != nil {
				if len(dmtfMeasurement.GetValueType()) != DmtfSpecMeasurementValueTypeFieldSize {
					t.Errorf("returned value type length: %d, want %d", len(dmtfMeasurement.GetValueType()), DmtfSpecMeasurementValueTypeFieldSize)
				}
				if len(dmtfMeasurement.GetValue()) != int(dmtfMeasurement.GetValueSize()) {
					t.Errorf("returned value length: %d, want %d", len(dmtfMeasurement.GetValue()), int(dmtfMeasurement.GetValueSize()))
				}
				if parsedLength != testcase.dataLength {
					t.Errorf("returned bytes covered: %d, want %d", parsedLength, testcase.dataLength)
				}
			}
		})
	}
}

func TestParseOpaqueData(t *testing.T) {
	testcases := []struct {
		name       string
		parser     opaqueDataParser
		data       []byte
		start      int
		dataLength int
		wantErr    error
	}{
		{
			name:       "valid_opaque_data_gpu",
			parser:     &gpuOpaqueDataParser{},
			data:       testdata.RawGpuAttestationReportTestData.RawAttestationReport,
			start:      SpdmRequestSize + testdata.RawGpuAttestationReportTestData.OpaqueDataOffset,
			dataLength: testdata.RawGpuAttestationReportTestData.OpaqueDataLength,
			wantErr:    nil,
		},
		{
			name:       "check_measurement_counts_gpu",
			parser:     &gpuOpaqueDataParser{},
			data:       []byte{12, 0, OpaqueDataMsrCountSize, 0, 0, 0, 0, 0},
			dataLength: 8,
			wantErr:    nil,
		},
		{
			name:       "check_switch_pdis_gpu",
			parser:     &gpuOpaqueDataParser{},
			data:       []byte{22, 0, OpaquePdiDataSizeFieldSize, 0, 0, 0, 0, 0, 0, 0, 0, 0},
			dataLength: 12,
			wantErr:    nil,
		},
		{
			name:       "invalid_measurement_counts_gpu",
			parser:     &gpuOpaqueDataParser{},
			data:       []byte{12, 0, OpaqueDataMsrCountSize - 1, 0, 0, 0, 0},
			dataLength: 7,
			wantErr:    &InvalidSizeMeasurementCountsError{Expected: OpaqueDataMsrCountSize, Actual: OpaqueDataMsrCountSize - 1},
		},
		{
			name:       "invalid_measurement_counts_switch",
			parser:     &switchOpaqueDataParser{},
			data:       []byte{12, 0, OpaqueDataMsrCountSize + 1, 0, 0, 0, 0, 0, 0},
			dataLength: 9,
			wantErr:    &InvalidSizeMeasurementCountsError{Expected: OpaqueDataMsrCountSize, Actual: OpaqueDataMsrCountSize + 1},
		},
		{
			name:       "invalid_switch_pdis_gpu",
			parser:     &gpuOpaqueDataParser{},
			data:       []byte{22, 0, OpaquePdiDataSizeFieldSize - 1, 0, 0, 0, 0, 0, 0, 0, 0},
			dataLength: 11,
			wantErr:    &InvalidSizeSwitchPdisError{Expected: OpaquePdiDataSizeFieldSize, Actual: OpaquePdiDataSizeFieldSize - 1},
		},
		{
			name:       "invalid_opaque_data_length_gpu",
			parser:     &gpuOpaqueDataParser{},
			data:       []byte{},
			dataLength: testdata.RawGpuAttestationReportTestData.OpaqueDataLength,
			wantErr:    &IncorrectLengthError{Context: "opaque data", Expected: testdata.RawGpuAttestationReportTestData.OpaqueDataLength, Actual: 0},
		},
		{
			name:       "parsing_error_in_opaque_data_gpu",
			parser:     &gpuOpaqueDataParser{},
			data:       []byte{1, 0, 2, 0},
			dataLength: 4,
			wantErr:    &IncorrectLengthError{Context: "opaque field value", Expected: 2, Actual: 0},
		},
		{
			name:       "truncated_header_in_opaque_data_gpu",
			parser:     &gpuOpaqueDataParser{},
			data:       []byte{1, 0, 2},
			dataLength: 3,
			wantErr:    &IncorrectLengthError{Context: "opaque field header", Expected: OpaqueDataHeaderSize, Actual: 3},
		},
		{
			name:       "negative_opaque_data_length_gpu",
			parser:     &gpuOpaqueDataParser{},
			data:       []byte{1, 0, 2, 0},
			dataLength: -1,
			wantErr:    &IncorrectLengthError{Context: "opaque data", Expected: -1, Actual: 4},
		},
		{
			name:       "valid_opaque_data_switch",
			parser:     &switchOpaqueDataParser{},
			data:       testdata.RawSwitchAttestationReportTestData.RawAttestationReport,
			start:      SpdmRequestSize + testdata.RawSwitchAttestationReportTestData.OpaqueDataOffset,
			dataLength: testdata.RawSwitchAttestationReportTestData.OpaqueDataLength,
			wantErr:    nil,
		},
		{
			name:       "check_measurement_counts_switch",
			parser:     &switchOpaqueDataParser{},
			data:       []byte{12, 0, OpaqueDataMsrCountSize, 0, 0, 0, 0, 1},
			dataLength: 8,
			wantErr:    nil,
		},
		{
			name:       "check_switch_gpu_pdis_switch",
			parser:     &switchOpaqueDataParser{},
			data:       []byte{26, 0, 65, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1},
			dataLength: 69,
			wantErr:    nil,
		},
		{
			name:       "check_floorswept_ports_switch",
			parser:     &switchOpaqueDataParser{},
			data:       []byte{23, 0, 1, 0, 0},
			dataLength: 5,
			wantErr:    nil,
		},
		{
			name:       "check_floorswept_ports_switch",
			parser:     &switchOpaqueDataParser{},
			data:       []byte{23, 0, 1, 0, 0},
			dataLength: 5,
			wantErr:    nil,
		},
		{
			name:       "check_value_switch",
			parser:     &switchOpaqueDataParser{},
			data:       []byte{1, 0, 1, 0, 0},
			dataLength: 5,
			wantErr:    nil,
		},
		{
			name:       "check_switch_gpu_pdis_error",
			parser:     &switchOpaqueDataParser{},
			data:       []byte{26, 0, 1, 0, 0},
			dataLength: 5,
			wantErr:    &IncorrectLengthError{Context: "switch gpu pdis", Expected: OpaquePdiDataSizeFieldSize * TotalNumberOfPdis, Actual: 1},
		},
		{
			name:       "check_floorswept_ports_switch_error",
			parser:     &switchOpaqueDataParser{},
			data:       []byte{23, 0, 0, 0},
			dataLength: 4,
			wantErr:    &ParsingError{Context: "parseFloorsweptPorts(...)", Info: "failed to parse hex string"},
		},
		{
			name:       "invalid_opaque_data_length_switch",
			parser:     &switchOpaqueDataParser{},
			data:       []byte{},
			dataLength: testdata.RawSwitchAttestationReportTestData.OpaqueDataLength,
			wantErr:    &IncorrectLengthError{Context: "opaque data", Expected: testdata.RawSwitchAttestationReportTestData.OpaqueDataLength, Actual: 0},
		},
		{
			name:       "parsing_error_in_opaque_data_switch",
			parser:     &switchOpaqueDataParser{},
			data:       []byte{1, 0, 2, 0},
			dataLength: 4,
			wantErr:    &IncorrectLengthError{Context: "opaque field value", Expected: 2, Actual: 0},
		},
		{
			name:       "truncated_header_in_opaque_data_switch",
			parser:     &switchOpaqueDataParser{},
			data:       []byte{1, 0, 2},
			dataLength: 3,
			wantErr:    &IncorrectLengthError{Context: "opaque field header", Expected: OpaqueDataHeaderSize, Actual: 3},
		},
		{
			name:       "negative_opaque_data_length_switch",
			parser:     &switchOpaqueDataParser{},
			data:       []byte{1, 0, 2, 0},
			dataLength: -1,
			wantErr:    &IncorrectLengthError{Context: "opaque data", Expected: -1, Actual: 4},
		},
	}

	for _, testcase := range testcases {
		t.Run(testcase.name, func(t *testing.T) {
			opaqueData, err := testcase.parser.ParseOpaqueData(testcase.data[testcase.start:], testcase.dataLength)
			if diff := cmp.Diff(testcase.wantErr, err); diff != "" {
				t.Errorf("returned err: %v, wantErr %v (diff -wantErr, +got): %v", err, testcase.wantErr, diff)
			}
			if opaqueData != nil {
				if len(opaqueData.GetOpaqueFieldData()) == 0 {
					t.Error("returned empty opaque field data")
				}
			}
		})
	}
}

func TestParseMeasurementCounts(t *testing.T) {
	testcases := []TestCase{
		{
			name:    "valid_measurement_counts",
			data:    make([]uint8, OpaqueDataMsrCountSize),
			wantErr: nil,
		},
		{
			name:    "invalid_measurement_counts_length",
			data:    make([]uint8, OpaqueDataMsrCountSize-1),
			wantErr: &InvalidSizeMeasurementCountsError{Expected: OpaqueDataMsrCountSize, Actual: OpaqueDataMsrCountSize - 1},
		},
	}

	for _, testcase := range testcases {
		t.Run(testcase.name, func(t *testing.T) {
			msrCounts, err := parseMeasurementCounts(testcase.data)
			if diff := cmp.Diff(testcase.wantErr, err); diff != "" {
				t.Errorf("returned err: %v, wantErr %v (diff -wantErr, +got): %v", err, testcase.wantErr, diff)
			}
			if msrCounts != nil {
				if len(msrCounts.GetValues()) != 1 {
					t.Errorf("returned measurement counts: %d, want %d", len(msrCounts.GetValues()), 1)
				}
			}
		})
	}
}

func TestParseSwitchPdis(t *testing.T) {
	testcases := []TestCase{
		{
			name:    "valid_switch_pdis",
			data:    make([]uint8, OpaquePdiDataSizeFieldSize),
			wantErr: nil,
		},
		{
			name:    "invalid_switch_pdis_length",
			data:    make([]uint8, OpaquePdiDataSizeFieldSize-1),
			wantErr: &InvalidSizeSwitchPdisError{Expected: OpaquePdiDataSizeFieldSize, Actual: OpaquePdiDataSizeFieldSize - 1},
		},
	}

	for _, testcase := range testcases {
		t.Run(testcase.name, func(t *testing.T) {
			gpuOpaqueDataParser := &gpuOpaqueDataParser{}
			switchPdis, err := gpuOpaqueDataParser.parseSwitchPdis(testcase.data)
			if diff := cmp.Diff(testcase.wantErr, err); diff != "" {
				t.Errorf("returned err: %v, wantErr %v (diff -wantErr, +got): %v", err, testcase.wantErr, diff)
			}
			if switchPdis != nil {
				if len(switchPdis.GetValues()[0]) != OpaquePdiDataSizeFieldSize {
					t.Errorf("returned switch pdis length: %d, want %d", len(switchPdis.GetValues()[0]), OpaquePdiDataSizeFieldSize)
				}
			}
		})
	}
}

func TestParseSwitchGpuPdis(t *testing.T) {
	const numberOfSwitchPorts = 8
	testcases := []TestCase{
		{
			name:    "valid_switch_gpu_pdis",
			data:    make([]uint8, OpaquePdiDataSizeFieldSize*TotalNumberOfPdis+numberOfSwitchPorts),
			wantErr: nil,
		},
		{
			name:    "invalid_switch_gpu_pdis_length",
			data:    make([]uint8, 0),
			wantErr: &IncorrectLengthError{Context: "switch gpu pdis", Expected: OpaquePdiDataSizeFieldSize * TotalNumberOfPdis, Actual: 0},
		},
	}

	for _, testcase := range testcases {
		t.Run(testcase.name, func(t *testing.T) {
			switchOpaqueDataParser := &switchOpaqueDataParser{}
			switchTopology, err := switchOpaqueDataParser.parseSwitchGpuPdis(testcase.data)
			if diff := cmp.Diff(testcase.wantErr, err); diff != "" {
				t.Errorf("returned err: %v, wantErr %v (diff -wantErr, +got): %v", err, testcase.wantErr, diff)
			}
			if switchTopology != nil {
				if len(switchTopology.GetSwitchGpuPdis()) != TotalNumberOfPdis {
					t.Errorf("returned switch gpu pdis length: %d, want %d", len(switchTopology.GetSwitchGpuPdis()), TotalNumberOfPdis)
				}
				if len(switchTopology.GetSwitchGpuPdis()[0]) != OpaquePdiDataSizeFieldSize {
					t.Errorf("returned switch gpu pdis' value length: %d, want %d", len(switchTopology.GetSwitchGpuPdis()[0]), OpaquePdiDataSizeFieldSize)
				}
				if len(switchTopology.GetSwitchPorts()) != numberOfSwitchPorts {
					t.Errorf("returned switch ports length: %d, want %d", len(switchTopology.GetSwitchPorts()), numberOfSwitchPorts)
				}
				if len(switchTopology.GetSwitchPorts()[0]) != OpaquePortIDSizeFieldSize {
					t.Errorf("returned switch ports' value length: %d, want %d", len(switchTopology.GetSwitchPorts()[0]), OpaquePdiDataSizeFieldSize)
				}
			}
		})
	}
}

func TestParseFloorsweptPorts(t *testing.T) {
	const numberOfFloorsweptPorts = 2
	testcases := []TestCase{
		{
			name:    "valid_floorswept_ports",
			data:    make([]uint8, numberOfFloorsweptPorts),
			wantErr: nil,
		},
	}

	for _, testcase := range testcases {
		t.Run(testcase.name, func(t *testing.T) {
			switchOpaqueDataParser := &switchOpaqueDataParser{}
			floorsweptPorts, _ := switchOpaqueDataParser.parseFloorsweptPorts(testcase.data)
			expected := []int32{0, 0, 0, 0}
			if diff := cmp.Diff(expected, floorsweptPorts.GetValues()); diff != "" {
				t.Errorf("returned floorsweptPorts values: %v, want %v (diff -want, +got): %v", floorsweptPorts, expected, diff)
			}
		})
	}
}

func TestParseSignature(t *testing.T) {
	testcases := []TestCase{
		{
			name:       "valid_signature",
			data:       make([]uint8, GpuAttestationReportSignatureFieldSize),
			dataLength: GpuAttestationReportSignatureFieldSize,
			wantErr:    nil,
		},
		{
			name:       "invalid_signature_length",
			data:       make([]byte, 0),
			dataLength: GpuAttestationReportSignatureFieldSize,
			wantErr:    &IncorrectLengthError{Context: "signature", Expected: GpuAttestationReportSignatureFieldSize, Actual: 0},
		},
		{
			name:       "negative_signature_length",
			data:       make([]byte, 10),
			dataLength: -1,
			wantErr:    &IncorrectLengthError{Context: "signature", Expected: -1, Actual: 10},
		},
	}

	for _, testcase := range testcases {
		t.Run(testcase.name, func(t *testing.T) {
			_, err := parseSignature(testcase.data, testcase.dataLength)
			if diff := cmp.Diff(testcase.wantErr, err); diff != "" {
				t.Errorf("returned err: %v, wantErr %v (diff -wantErr, +got): %v", err, testcase.wantErr, diff)
			}
		})
	}
}

func TestExtractOpaqueValue(t *testing.T) {
	tests := []struct {
		name                string
		opaqueFieldDataList []*pb.OpaqueFieldData
		dataType            pb.OpaqueDataType
		want                []byte
	}{
		{
			name: "DataTypePresent",
			opaqueFieldDataList: []*pb.OpaqueFieldData{
				{
					DataType: pb.OpaqueDataType_OPAQUE_FIELD_ID_DRIVER_VERSION,
					Data:     &pb.OpaqueFieldData_Value{Value: []byte("driver_val")},
				},
				{
					DataType: pb.OpaqueDataType_OPAQUE_FIELD_ID_VBIOS_VERSION,
					Data:     &pb.OpaqueFieldData_Value{Value: []byte("vbios_val")},
				},
			},
			dataType: pb.OpaqueDataType_OPAQUE_FIELD_ID_VBIOS_VERSION,
			want:     []byte("vbios_val"),
		},
		{
			name: "DataTypeNotPresent",
			opaqueFieldDataList: []*pb.OpaqueFieldData{
				{
					DataType: pb.OpaqueDataType_OPAQUE_FIELD_ID_DRIVER_VERSION,
					Data:     &pb.OpaqueFieldData_Value{Value: []byte("driver_val")},
				},
			},
			dataType: pb.OpaqueDataType_OPAQUE_FIELD_ID_GPU_INFO,
			want:     nil,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got := ExtractOpaqueValue(tc.opaqueFieldDataList, tc.dataType)
			if !bytes.Equal(got, tc.want) {
				t.Errorf("ExtractOpaqueValue(%v, %v) = %v, want %v", tc.opaqueFieldDataList, tc.dataType, got, tc.want)
			}
		})
	}
}

func TestParseFeatureFlag(t *testing.T) {
	testcases := []struct {
		name              string
		attestationReport *pb.AttestationReport
		want              string
		wantErr           bool
	}{
		{
			name: "legacy_mode",
			attestationReport: &pb.AttestationReport{
				SpdmMeasurementResponse: &pb.SpdmMeasurementResponse{
					OpaqueData: &pb.OpaqueData{
						OpaqueFieldData: []*pb.OpaqueFieldData{},
					},
				},
			},
			want: LegacyMode,
		},
		{
			name: "spt_mode",
			attestationReport: &pb.AttestationReport{
				SpdmMeasurementResponse: &pb.SpdmMeasurementResponse{
					OpaqueData: &pb.OpaqueData{
						OpaqueFieldData: []*pb.OpaqueFieldData{
							{
								DataType: pb.OpaqueDataType_OPAQUE_FIELD_ID_FEATURE_FLAG,
								Data:     &pb.OpaqueFieldData_Value{Value: []byte{0}},
							},
						},
					},
				},
			},
			want: SPTMode,
		},
		{
			name: "mpt_mode",
			attestationReport: &pb.AttestationReport{
				SpdmMeasurementResponse: &pb.SpdmMeasurementResponse{
					OpaqueData: &pb.OpaqueData{
						OpaqueFieldData: []*pb.OpaqueFieldData{
							{
								DataType: pb.OpaqueDataType_OPAQUE_FIELD_ID_FEATURE_FLAG,
								Data:     &pb.OpaqueFieldData_Value{Value: []byte{1}},
							},
						},
					},
				},
			},
			want: MPTMode,
		},
		{
			name: "ppcie_mode",
			attestationReport: &pb.AttestationReport{
				SpdmMeasurementResponse: &pb.SpdmMeasurementResponse{
					OpaqueData: &pb.OpaqueData{
						OpaqueFieldData: []*pb.OpaqueFieldData{
							{
								DataType: pb.OpaqueDataType_OPAQUE_FIELD_ID_FEATURE_FLAG,
								Data:     &pb.OpaqueFieldData_Value{Value: []byte{2}},
							},
						},
					},
				},
			},
			want: PPCIEMode,
		},
		{
			name: "thv_mode",
			attestationReport: &pb.AttestationReport{
				SpdmMeasurementResponse: &pb.SpdmMeasurementResponse{
					OpaqueData: &pb.OpaqueData{
						OpaqueFieldData: []*pb.OpaqueFieldData{
							{
								DataType: pb.OpaqueDataType_OPAQUE_FIELD_ID_FEATURE_FLAG,
								Data:     &pb.OpaqueFieldData_Value{Value: []byte{3}},
							},
						},
					},
				},
			},
			want: "THV",
		},
		{
			name: "tdisp_spt_mode",
			attestationReport: &pb.AttestationReport{
				SpdmMeasurementResponse: &pb.SpdmMeasurementResponse{
					OpaqueData: &pb.OpaqueData{
						OpaqueFieldData: []*pb.OpaqueFieldData{
							{
								DataType: pb.OpaqueDataType_OPAQUE_FIELD_ID_FEATURE_FLAG,
								Data:     &pb.OpaqueFieldData_Value{Value: []byte{4}},
							},
						},
					},
				},
			},
			want: "TDISP_SPT",
		},
		{
			name: "bmsai_mode",
			attestationReport: &pb.AttestationReport{
				SpdmMeasurementResponse: &pb.SpdmMeasurementResponse{
					OpaqueData: &pb.OpaqueData{
						OpaqueFieldData: []*pb.OpaqueFieldData{
							{
								DataType: pb.OpaqueDataType_OPAQUE_FIELD_ID_FEATURE_FLAG,
								Data:     &pb.OpaqueFieldData_Value{Value: []byte{5}},
							},
						},
					},
				},
			},
			want: "BMSAI",
		},
		{
			name: "unknown_mode",
			attestationReport: &pb.AttestationReport{
				SpdmMeasurementResponse: &pb.SpdmMeasurementResponse{
					OpaqueData: &pb.OpaqueData{
						OpaqueFieldData: []*pb.OpaqueFieldData{
							{
								DataType: pb.OpaqueDataType_OPAQUE_FIELD_ID_FEATURE_FLAG,
								Data:     &pb.OpaqueFieldData_Value{Value: []byte{6}},
							},
						},
					},
				},
			},
			wantErr: true,
		},
		{
			name: "flag_too_long",
			attestationReport: &pb.AttestationReport{
				SpdmMeasurementResponse: &pb.SpdmMeasurementResponse{
					OpaqueData: &pb.OpaqueData{
						OpaqueFieldData: []*pb.OpaqueFieldData{
							{
								DataType: pb.OpaqueDataType_OPAQUE_FIELD_ID_FEATURE_FLAG,
								Data:     &pb.OpaqueFieldData_Value{Value: []byte{1, 2, 3, 4, 5, 6, 7, 8, 9}},
							},
						},
					},
				},
			},
			wantErr: true,
		},
		{
			name: "mpt_mode_with_padding",
			attestationReport: &pb.AttestationReport{
				SpdmMeasurementResponse: &pb.SpdmMeasurementResponse{
					OpaqueData: &pb.OpaqueData{
						OpaqueFieldData: []*pb.OpaqueFieldData{
							{
								DataType: pb.OpaqueDataType_OPAQUE_FIELD_ID_FEATURE_FLAG,
								Data:     &pb.OpaqueFieldData_Value{Value: []byte{1, 0, 0, 0}},
							},
						},
					},
				},
			},
			want: MPTMode,
		},
		{
			name: "mpt_mode_8_bytes",
			attestationReport: &pb.AttestationReport{
				SpdmMeasurementResponse: &pb.SpdmMeasurementResponse{
					OpaqueData: &pb.OpaqueData{
						OpaqueFieldData: []*pb.OpaqueFieldData{
							{
								DataType: pb.OpaqueDataType_OPAQUE_FIELD_ID_FEATURE_FLAG,
								Data:     &pb.OpaqueFieldData_Value{Value: []byte{1, 0, 0, 0, 0, 0, 0, 0}},
							},
						},
					},
				},
			},
			want: MPTMode,
		},
	}

	for _, tc := range testcases {
		t.Run(tc.name, func(t *testing.T) {
			got, err := ParseFeatureFlag(tc.attestationReport)
			if (err != nil) != tc.wantErr {
				t.Errorf("ParseFeatureFlag(%v) returned error: %v, wantErr: %t", tc.attestationReport, err, tc.wantErr)
			}
			if err == nil && got != tc.want {
				t.Errorf("ParseFeatureFlag(%v) = %q, want: %q", tc.attestationReport, got, tc.want)
			}
		})
	}
}

func makeNVDAODContainerHeader(profile uint16, major, minor uint8) []byte {
	hdr := make([]byte, NVDAODContainerHeaderSize)
	copy(hdr[:NVDAODContainerMagicSize], NVDAODContainerMagic)
	binary.LittleEndian.PutUint16(hdr[NVDAODContainerProfileOffset:NVDAODContainerProfileOffset+NVDAODContainerProfileSize], profile)
	hdr[NVDAODContainerMajorOffset] = major
	hdr[NVDAODContainerMinorOffset] = minor
	return hdr
}

func makeTypedTLV(dataType, valueType uint16, payload []byte) []byte {
	buf := make([]byte, TypedTLVHeaderSize+len(payload))
	binary.LittleEndian.PutUint16(buf[0:2], dataType)
	binary.LittleEndian.PutUint16(buf[2:4], valueType)
	binary.LittleEndian.PutUint16(buf[4:6], uint16(len(payload)))
	copy(buf[6:], payload)
	return buf
}

func makeLegacyTLV(dataType uint16, payload []byte) []byte {
	buf := make([]byte, OpaqueDataHeaderSize+len(payload))
	binary.LittleEndian.PutUint16(buf[0:2], dataType)
	binary.LittleEndian.PutUint16(buf[2:4], uint16(len(payload)))
	copy(buf[4:], payload)
	return buf
}

func TestParseOpaqueDataNvdaodHeaderAndVersioning(t *testing.T) {
	parser := &gpuOpaqueDataParser{}

	t.Run("valid_nvdaod_with_known_and_unknown_typed_fields", func(t *testing.T) {
		var blob []byte
		blob = append(blob, makeNVDAODContainerHeader(0, 2, 0)...)
		blob = append(blob, makeTypedTLV(3, 0x0086, []byte("620.12\x00"))...)
		blob = append(blob, makeTypedTLV(37, MinSvnOpaqueValueType, []byte{0x03, 0x00})...)
		// Legacy field 34 with value > 2 is ignored when NVDAOD header is present.
		blob = append(blob, makeTypedTLV(34, 0x0086, []byte{0x99, 0x00})...)

		od, err := parser.ParseOpaqueData(blob, len(blob))
		if err != nil {
			t.Fatalf("ParseOpaqueData() unexpected error: %v", err)
		}
		if diff := cmp.Diff(&pb.OpaqueDataFormatVersion{Major: 2, Minor: 0}, od.GetFormatVersion(), protocmp.Transform()); diff != "" {
			t.Errorf("FormatVersion diff (-want +got):\n%s", diff)
		}
		if len(od.GetOpaqueFieldData()) != 3 {
			t.Fatalf("len(OpaqueFieldData) = %d, want 3", len(od.GetOpaqueFieldData()))
		}

		driverField := od.GetOpaqueFieldData()[0]
		if driverField.GetDataType() != pb.OpaqueDataType_OPAQUE_FIELD_ID_DRIVER_VERSION || driverField.GetRawDataType() != 3 || driverField.GetValueType() != 0x0086 {
			t.Errorf("driverField = %+v, want DataType=DRIVER_VERSION, RawDataType=3, ValueType=0x86", driverField)
		}

		unknownField := od.GetOpaqueFieldData()[1]
		if unknownField.GetDataType() != pb.OpaqueDataType_OPAQUE_FIELD_ID_UNSPECIFIED || unknownField.GetRawDataType() != 37 || unknownField.GetValueType() != MinSvnOpaqueValueType || !bytes.Equal(unknownField.GetValue(), []byte{0x03, 0x00}) {
			t.Errorf("unknownField = %+v, want DataType=UNSPECIFIED, RawDataType=37, ValueType=0x87, Value=[3 0]", unknownField)
		}
	})

	t.Run("nvdaod_unsupported_profile", func(t *testing.T) {
		blob := makeNVDAODContainerHeader(1, 2, 0)
		_, err := parser.ParseOpaqueData(blob, len(blob))
		wantErr := &UnsupportedOpaqueDataProfileError{Profile: 1}
		if diff := cmp.Diff(wantErr, err); diff != "" {
			t.Errorf("ParseOpaqueData() error diff (-want +got): %s", diff)
		}
	})

	t.Run("nvdaod_major_version_3", func(t *testing.T) {
		blob := makeNVDAODContainerHeader(0, 3, 0)
		opaqueData, err := parser.ParseOpaqueData(blob, len(blob))
		if err != nil {
			t.Fatalf("ParseOpaqueData() unexpected error: %v", err)
		}
		if diff := cmp.Diff(&pb.OpaqueDataFormatVersion{Major: 3, Minor: 0}, opaqueData.GetFormatVersion(), protocmp.Transform()); diff != "" {
			t.Errorf("FormatVersion diff (-want +got):\n%s", diff)
		}
	})

	t.Run("nvdaod_unsupported_major_version", func(t *testing.T) {
		blob := makeNVDAODContainerHeader(0, 4, 0)
		_, err := parser.ParseOpaqueData(blob, len(blob))
		wantErr := &UnsupportedOpaqueDataVersionError{Version: 4, Max: MaxOpaqueDataVersion}
		if diff := cmp.Diff(wantErr, err); diff != "" {
			t.Errorf("ParseOpaqueData() error diff (-want +got): %s", diff)
		}
	})

	t.Run("nvdaod_truncated_typed_tlv_header", func(t *testing.T) {
		blob := append(makeNVDAODContainerHeader(0, 2, 0), 0x03, 0x00, 0x86, 0x00)
		_, err := parser.ParseOpaqueData(blob, len(blob))
		wantErr := &IncorrectLengthError{Context: "opaque field header", Expected: TypedTLVHeaderSize, Actual: 4}
		if diff := cmp.Diff(wantErr, err); diff != "" {
			t.Errorf("ParseOpaqueData() error diff (-want +got): %s", diff)
		}
	})

	t.Run("nvdaod_header_with_version_0_and_no_fields", func(t *testing.T) {
		blob := makeNVDAODContainerHeader(0, 0, 0)
		od, err := parser.ParseOpaqueData(blob, len(blob))
		if err != nil {
			t.Fatalf("ParseOpaqueData() unexpected error: %v", err)
		}
		// The format version must be set even if all of its fields are zero, because its
		// presence is what marks the NVDAOD format.
		if od.GetFormatVersion() == nil {
			t.Errorf("FormatVersion = nil, want non-nil")
		}
	})

	t.Run("nvdaod_duplicate_type_id", func(t *testing.T) {
		// A second copy with a lower SVN must not be accepted: a reader that takes the first
		// copy and a reader that takes the last copy would see different SVNs.
		var blob []byte
		blob = append(blob, makeNVDAODContainerHeader(0, 2, 0)...)
		blob = append(blob, makeTypedTLV(37, MinSvnOpaqueValueType, []byte{0x05, 0x00})...)
		blob = append(blob, makeTypedTLV(3, 0x0086, []byte("620.12\x00"))...)
		blob = append(blob, makeTypedTLV(37, MinSvnOpaqueValueType, []byte{0x01, 0x00})...)
		_, err := parser.ParseOpaqueData(blob, len(blob))
		wantErr := &DuplicateOpaqueDataTypeError{DataType: 37}
		if diff := cmp.Diff(wantErr, err); diff != "" {
			t.Errorf("ParseOpaqueData() error diff (-want +got): %s", diff)
		}
	})

	t.Run("legacy_duplicate_version_first_unsupported", func(t *testing.T) {
		blob := append(makeLegacyTLV(34, []byte{0x99, 0x00}), makeLegacyTLV(34, []byte{0x01, 0x00})...)
		_, err := parser.ParseOpaqueData(blob, len(blob))
		wantErr := &DuplicateOpaqueDataTypeError{DataType: 34}
		if diff := cmp.Diff(wantErr, err); diff != "" {
			t.Errorf("ParseOpaqueData() error diff (-want +got): %s", diff)
		}
	})

	t.Run("legacy_duplicate_version_last_unsupported", func(t *testing.T) {
		blob := append(makeLegacyTLV(34, []byte{0x01, 0x00}), makeLegacyTLV(34, []byte{0x99, 0x00})...)
		_, err := parser.ParseOpaqueData(blob, len(blob))
		wantErr := &DuplicateOpaqueDataTypeError{DataType: 34}
		if diff := cmp.Diff(wantErr, err); diff != "" {
			t.Errorf("ParseOpaqueData() error diff (-want +got): %s", diff)
		}
	})

	t.Run("legacy_duplicate_unknown_type_id", func(t *testing.T) {
		blob := append(makeLegacyTLV(999, []byte{0x01}), makeLegacyTLV(999, []byte{0x01})...)
		_, err := parser.ParseOpaqueData(blob, len(blob))
		wantErr := &DuplicateOpaqueDataTypeError{DataType: 999}
		if diff := cmp.Diff(wantErr, err); diff != "" {
			t.Errorf("ParseOpaqueData() error diff (-want +got): %s", diff)
		}
	})

	t.Run("legacy_version_within_bounds", func(t *testing.T) {
		blob := makeLegacyTLV(34, []byte{0x02, 0x00})
		od, err := parser.ParseOpaqueData(blob, len(blob))
		if err != nil {
			t.Fatalf("ParseOpaqueData() unexpected error: %v", err)
		}
		if od.GetFormatVersion() != nil {
			t.Errorf("FormatVersion = %+v, want nil for the legacy format", od.GetFormatVersion())
		}
	})

	t.Run("legacy_version_3", func(t *testing.T) {
		blob := makeLegacyTLV(34, []byte{0x03, 0x00})
		opaqueData, err := parser.ParseOpaqueData(blob, len(blob))
		if err != nil {
			t.Fatalf("ParseOpaqueData() unexpected error: %v", err)
		}
		if opaqueData.GetFormatVersion() != nil {
			t.Errorf("FormatVersion = %+v, want nil for the legacy format", opaqueData.GetFormatVersion())
		}
	})

	t.Run("legacy_unsupported_version", func(t *testing.T) {
		blob := makeLegacyTLV(34, []byte{0x04, 0x00})
		_, err := parser.ParseOpaqueData(blob, len(blob))
		wantErr := &UnsupportedOpaqueDataVersionError{Version: 4, Max: MaxOpaqueDataVersion}
		if diff := cmp.Diff(wantErr, err); diff != "" {
			t.Errorf("ParseOpaqueData() error diff (-want +got): %s", diff)
		}
	})

	t.Run("legacy_version_too_long", func(t *testing.T) {
		blob := makeLegacyTLV(34, make([]byte, MaxOpaqueDataVersionSize+1))
		_, err := parser.ParseOpaqueData(blob, len(blob))
		wantErr := &IncorrectLengthError{Context: "opaque data version", Expected: MaxOpaqueDataVersionSize, Actual: MaxOpaqueDataVersionSize + 1}
		if diff := cmp.Diff(wantErr, err); diff != "" {
			t.Errorf("ParseOpaqueData() error diff (-want +got): %s", diff)
		}
	})
}

func TestOpaqueDataVersion(t *testing.T) {
	versionField := func(value []byte) *pb.OpaqueFieldData {
		return &pb.OpaqueFieldData{
			DataType:    pb.OpaqueDataType_OPAQUE_FIELD_ID_OPAQUE_DATA_VERSION,
			RawDataType: 34,
			Data:        &pb.OpaqueFieldData_Value{Value: value},
		}
	}

	testcases := []struct {
		name    string
		od      *pb.OpaqueData
		want    uint64
		wantErr error
	}{
		{
			name: "nil_opaque_data",
			od:   nil,
			want: 0,
		},
		{
			name: "legacy_without_version_field",
			od: &pb.OpaqueData{OpaqueFieldData: []*pb.OpaqueFieldData{
				{DataType: pb.OpaqueDataType_OPAQUE_FIELD_ID_DRIVER_VERSION, RawDataType: 3, Data: &pb.OpaqueFieldData_Value{Value: []byte("620.12")}},
			}},
			want: 0,
		},
		{
			name: "legacy_version_field",
			od:   &pb.OpaqueData{OpaqueFieldData: []*pb.OpaqueFieldData{versionField([]byte{0x01, 0x00})}},
			want: 1,
		},
		{
			name: "legacy_version_field_is_little_endian",
			od:   &pb.OpaqueData{OpaqueFieldData: []*pb.OpaqueFieldData{versionField([]byte{0x02, 0x01})}},
			want: 0x0102,
		},
		{
			name: "legacy_version_field_empty",
			od:   &pb.OpaqueData{OpaqueFieldData: []*pb.OpaqueFieldData{versionField(nil)}},
			want: 0,
		},
		{
			name: "legacy_version_field_max_size_does_not_wrap",
			od:   &pb.OpaqueData{OpaqueFieldData: []*pb.OpaqueFieldData{versionField([]byte{0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff})}},
			want: 0xffffffffffffffff,
		},
		{
			name:    "legacy_version_field_too_long",
			od:      &pb.OpaqueData{OpaqueFieldData: []*pb.OpaqueFieldData{versionField(make([]byte, MaxOpaqueDataVersionSize+1))}},
			wantErr: &IncorrectLengthError{Context: "opaque data version", Expected: MaxOpaqueDataVersionSize, Actual: MaxOpaqueDataVersionSize + 1},
		},
		{
			name: "header_version",
			od:   &pb.OpaqueData{FormatVersion: &pb.OpaqueDataFormatVersion{Major: 2, Minor: 1}},
			want: 2,
		},
		{
			name: "header_version_takes_priority_over_version_field",
			od: &pb.OpaqueData{
				FormatVersion:   &pb.OpaqueDataFormatVersion{Major: 2},
				OpaqueFieldData: []*pb.OpaqueFieldData{versionField([]byte{0x99, 0x00})},
			},
			want: 2,
		},
		{
			name: "header_version_0_takes_priority_over_version_field",
			od: &pb.OpaqueData{
				FormatVersion:   &pb.OpaqueDataFormatVersion{},
				OpaqueFieldData: []*pb.OpaqueFieldData{versionField([]byte{0x01, 0x00})},
			},
			want: 0,
		},
	}

	for _, tc := range testcases {
		t.Run(tc.name, func(t *testing.T) {
			got, err := OpaqueDataVersion(tc.od)
			if diff := cmp.Diff(tc.wantErr, err); diff != "" {
				t.Fatalf("OpaqueDataVersion() error diff (-want +got): %s", diff)
			}
			if got != tc.want {
				t.Errorf("OpaqueDataVersion() = %d, want %d", got, tc.want)
			}
		})
	}
}

func TestOpaqueDataVersionRealReports(t *testing.T) {
	testcases := []struct {
		name string
		data []byte
		want uint64
	}{
		{name: "legacy_spt_report_without_version_field", data: testdata.RawGpuAttestationReportTestData.RawAttestationReport, want: 0},
		{name: "legacy_mpt_report_with_version_field", data: testdata.MptAttestationDataSet.GpuAttestationQuote.GetGpuInfos()[0].GetAttestationReport(), want: 1},
		{name: "nvdaod_report", data: testdata.NvdaodGpuAttestationReport, want: 2},
	}
	for _, tc := range testcases {
		t.Run(tc.name, func(t *testing.T) {
			report, err := RawAttestationReportToProto(tc.data, GPU)
			if err != nil {
				t.Fatalf("RawAttestationReportToProto() unexpected error: %v", err)
			}
			got, err := OpaqueDataVersion(report.GetSpdmMeasurementResponse().GetOpaqueData())
			if err != nil {
				t.Fatalf("OpaqueDataVersion() unexpected error: %v", err)
			}
			if got != tc.want {
				t.Errorf("OpaqueDataVersion() = %d, want %d", got, tc.want)
			}
		})
	}
}

func TestExtractOpaqueFieldByRawType(t *testing.T) {
	fields := []*pb.OpaqueFieldData{
		{
			DataType:    pb.OpaqueDataType_OPAQUE_FIELD_ID_DRIVER_VERSION,
			RawDataType: 3,
			ValueType:   0x0086,
			Data:        &pb.OpaqueFieldData_Value{Value: []byte("620.12")},
		},
		{
			DataType:    pb.OpaqueDataType_OPAQUE_FIELD_ID_UNSPECIFIED,
			RawDataType: 37,
			ValueType:   MinSvnOpaqueValueType,
			Data:        &pb.OpaqueFieldData_Value{Value: []byte{0x05, 0x00}},
		},
	}
	rawZeroField := &pb.OpaqueFieldData{
		DataType:    pb.OpaqueDataType_OPAQUE_FIELD_ID_UNSPECIFIED,
		RawDataType: 0,
		ValueType:   MinSvnOpaqueValueType,
		Data:        &pb.OpaqueFieldData_Value{Value: []byte{0x07, 0x00}},
	}

	if got := ExtractOpaqueFieldByRawType(fields, 37); got == nil || !bytes.Equal(got.GetValue(), []byte{0x05, 0x00}) {
		t.Errorf("ExtractOpaqueFieldByRawType(fields, 37) = %v, want [5 0]", got)
	}
	if got := ExtractOpaqueFieldByRawType(fields, 3); got == nil || !bytes.Equal(got.GetValue(), []byte("620.12")) {
		t.Errorf("ExtractOpaqueFieldByRawType(fields, 3) = %v, want \"620.12\"", got)
	}
	// Type ID 6 maps to VBIOS_VERSION, but no field has the raw type ID 6.
	if got := ExtractOpaqueFieldByRawType(fields, 6); got != nil {
		t.Errorf("ExtractOpaqueFieldByRawType(fields, 6) = %v, want nil", got)
	}
	if got := ExtractOpaqueFieldByRawType(fields, 999); got != nil {
		t.Errorf("ExtractOpaqueFieldByRawType(fields, 999) = %v, want nil", got)
	}
	if got := ExtractOpaqueFieldByRawType(nil, 37); got != nil {
		t.Errorf("ExtractOpaqueFieldByRawType(nil, 37) = %v, want nil", got)
	}
	// Type ID 0 is matched like any other type ID.
	if got := ExtractOpaqueFieldByRawType(fields, 0); got != nil {
		t.Errorf("ExtractOpaqueFieldByRawType(fields, 0) = %v, want nil", got)
	}
	if got := ExtractOpaqueFieldByRawType(append(fields, rawZeroField), 0); got != rawZeroField {
		t.Errorf("ExtractOpaqueFieldByRawType(fields with raw type 0, 0) = %v, want %v", got, rawZeroField)
	}
}

func TestRawAttestationReportToProtoNvdaodTranscript(t *testing.T) {
	report, err := RawAttestationReportToProto(testdata.NvdaodGpuAttestationReport, GPU)
	if err != nil {
		t.Fatalf("RawAttestationReportToProto() unexpected error: %v", err)
	}

	od := report.GetSpdmMeasurementResponse().GetOpaqueData()
	if diff := cmp.Diff(&pb.OpaqueDataFormatVersion{Major: 2, Minor: 0}, od.GetFormatVersion(), protocmp.Transform()); diff != "" {
		t.Errorf("FormatVersion diff (-want +got):\n%s", diff)
	}

	fields := od.GetOpaqueFieldData()
	if len(fields) != 17 {
		t.Fatalf("len(OpaqueFieldData) = %d, want 17", len(fields))
	}

	driverVer := ExtractOpaqueValue(fields, pb.OpaqueDataType_OPAQUE_FIELD_ID_DRIVER_VERSION)
	if !bytes.Equal(driverVer, []byte("620.12\x00")) {
		t.Errorf("driver version = %q, want \"620.12\\x00\"", driverVer)
	}

	fspSvn := ExtractOpaqueFieldByRawType(fields, 37)
	if fspSvn == nil || fspSvn.GetValueType() != MinSvnOpaqueValueType || !bytes.Equal(fspSvn.GetValue(), []byte{0x00, 0x00}) {
		t.Errorf("FSP_UCODE_SVN (type 37) = %+v, want ValueType=0x87, Value=[0 0]", fspSvn)
	}

	mode, err := ParseFeatureFlag(report)
	if err != nil || mode != SPTMode {
		t.Errorf("ParseFeatureFlag() = %q, %v; want %q, nil", mode, err, SPTMode)
	}
}

// TestRawAttestationReportToProtoBmsaiSamples verifies that all five real Blackwell BMSAI
// sample reports parse cleanly and report opaque data version 3 and BMSAI mode.
func TestRawAttestationReportToProtoBmsaiSamples(t *testing.T) {
	singleGPUs := testdata.BmsaiSingleGpuAttestationDataSet.GpuAttestationQuote.GetGpuInfos()
	multiGPUs := testdata.BmsaiMultiGpuAttestationDataSet.GpuAttestationQuote.GetGpuInfos()

	testcases := []struct {
		name              string
		rawReport         []byte
		wantFormatVersion *pb.OpaqueDataFormatVersion
		wantVersion       uint64
		wantMode          string
	}{
		{
			name:              "single_gpu_legacy_tlv",
			rawReport:         singleGPUs[0].GetAttestationReport(),
			wantFormatVersion: nil,
			wantVersion:       3,
			wantMode:          BMSAIMode,
		},
		{
			name:              "multi_gpu_0_nvdaod",
			rawReport:         multiGPUs[0].GetAttestationReport(),
			wantFormatVersion: &pb.OpaqueDataFormatVersion{Major: 3, Minor: 0},
			wantVersion:       3,
			wantMode:          BMSAIMode,
		},
		{
			name:              "multi_gpu_1_nvdaod",
			rawReport:         multiGPUs[1].GetAttestationReport(),
			wantFormatVersion: &pb.OpaqueDataFormatVersion{Major: 3, Minor: 0},
			wantVersion:       3,
			wantMode:          BMSAIMode,
		},
		{
			name:              "multi_gpu_2_nvdaod",
			rawReport:         multiGPUs[2].GetAttestationReport(),
			wantFormatVersion: &pb.OpaqueDataFormatVersion{Major: 3, Minor: 0},
			wantVersion:       3,
			wantMode:          BMSAIMode,
		},
		{
			name:              "multi_gpu_3_nvdaod",
			rawReport:         multiGPUs[3].GetAttestationReport(),
			wantFormatVersion: &pb.OpaqueDataFormatVersion{Major: 3, Minor: 0},
			wantVersion:       3,
			wantMode:          BMSAIMode,
		},
	}

	for _, tc := range testcases {
		t.Run(tc.name, func(t *testing.T) {
			report, err := RawAttestationReportToProto(tc.rawReport, GPU)
			if err != nil {
				t.Fatalf("RawAttestationReportToProto() unexpected error: %v", err)
			}
			opaqueData := report.GetSpdmMeasurementResponse().GetOpaqueData()
			if diff := cmp.Diff(tc.wantFormatVersion, opaqueData.GetFormatVersion(), protocmp.Transform()); diff != "" {
				t.Errorf("FormatVersion diff (-want +got):\n%s", diff)
			}
			version, err := OpaqueDataVersion(opaqueData)
			if err != nil {
				t.Fatalf("OpaqueDataVersion() unexpected error: %v", err)
			}
			if version != tc.wantVersion {
				t.Errorf("OpaqueDataVersion() = %d, want %d", version, tc.wantVersion)
			}
			mode, err := ParseFeatureFlag(report)
			if err != nil {
				t.Fatalf("ParseFeatureFlag() unexpected error: %v", err)
			}
			if mode != tc.wantMode {
				t.Errorf("ParseFeatureFlag() = %q, want %q", mode, tc.wantMode)
			}
		})
	}
}

// TestParseNVLEStatus tests NVLink Encryption status parsing across valid, invalid, and absent inputs.
func TestParseNVLEStatus(t *testing.T) {
	testcases := []struct {
		name             string
		fields           []*pb.OpaqueFieldData
		wantEnabled      bool
		wantPresent      bool
		wantErr          bool
		wantErrSubstring string
	}{
		{
			name:        "nil_fields",
			fields:      nil,
			wantEnabled: false,
			wantPresent: false,
		},
		{
			name: "absent_other_fields_only",
			fields: []*pb.OpaqueFieldData{
				{
					DataType:    pb.OpaqueDataType_OPAQUE_FIELD_ID_UNSPECIFIED,
					RawDataType: 37,
					Data:        &pb.OpaqueFieldData_Value{Value: []byte{0xAA}},
				},
			},
			wantEnabled: false,
			wantPresent: false,
		},
		{
			name: "enabled_1_byte",
			fields: []*pb.OpaqueFieldData{
				{
					DataType:    pb.OpaqueDataType_OPAQUE_FIELD_ID_UNSPECIFIED,
					RawDataType: 38,
					Data:        &pb.OpaqueFieldData_Value{Value: []byte{0xAA}},
				},
			},
			wantEnabled: true,
			wantPresent: true,
		},
		{
			name: "enabled_4_bytes_little_endian",
			fields: []*pb.OpaqueFieldData{
				{
					DataType:    pb.OpaqueDataType_OPAQUE_FIELD_ID_UNSPECIFIED,
					RawDataType: 38,
					Data:        &pb.OpaqueFieldData_Value{Value: []byte{0xAA, 0x00, 0x00, 0x00}},
				},
			},
			wantEnabled: true,
			wantPresent: true,
		},
		{
			name: "enabled_8_bytes_little_endian",
			fields: []*pb.OpaqueFieldData{
				{
					DataType:    pb.OpaqueDataType_OPAQUE_FIELD_ID_UNSPECIFIED,
					RawDataType: 38,
					Data:        &pb.OpaqueFieldData_Value{Value: []byte{0xAA, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00}},
				},
			},
			wantEnabled: true,
			wantPresent: true,
		},
		{
			name: "disabled_1_byte",
			fields: []*pb.OpaqueFieldData{
				{
					DataType:    pb.OpaqueDataType_OPAQUE_FIELD_ID_UNSPECIFIED,
					RawDataType: 38,
					Data:        &pb.OpaqueFieldData_Value{Value: []byte{0x55}},
				},
			},
			wantEnabled: false,
			wantPresent: true,
		},
		{
			name: "disabled_4_bytes_little_endian",
			fields: []*pb.OpaqueFieldData{
				{
					DataType:    pb.OpaqueDataType_OPAQUE_FIELD_ID_UNSPECIFIED,
					RawDataType: 38,
					Data:        &pb.OpaqueFieldData_Value{Value: []byte{0x55, 0x00, 0x00, 0x00}},
				},
			},
			wantEnabled: false,
			wantPresent: true,
		},
		{
			name: "empty_value_error",
			fields: []*pb.OpaqueFieldData{
				{
					DataType:    pb.OpaqueDataType_OPAQUE_FIELD_ID_UNSPECIFIED,
					RawDataType: 38,
					Data:        &pb.OpaqueFieldData_Value{Value: []byte{}},
				},
			},
			wantEnabled:      false,
			wantPresent:      true,
			wantErr:          true,
			wantErrSubstring: "length",
		},
		{
			name: "too_long_9_bytes_error",
			fields: []*pb.OpaqueFieldData{
				{
					DataType:    pb.OpaqueDataType_OPAQUE_FIELD_ID_UNSPECIFIED,
					RawDataType: 38,
					Data:        &pb.OpaqueFieldData_Value{Value: []byte{0xAA, 0, 0, 0, 0, 0, 0, 0, 0}},
				},
			},
			wantEnabled:      false,
			wantPresent:      true,
			wantErr:          true,
			wantErrSubstring: "length",
		},
		{
			name: "unknown_value_zero_error",
			fields: []*pb.OpaqueFieldData{
				{
					DataType:    pb.OpaqueDataType_OPAQUE_FIELD_ID_UNSPECIFIED,
					RawDataType: 38,
					Data:        &pb.OpaqueFieldData_Value{Value: []byte{0x00}},
				},
			},
			wantEnabled:      false,
			wantPresent:      true,
			wantErr:          true,
			wantErrSubstring: "value",
		},
		{
			name: "unknown_value_nonzero_high_byte_error",
			fields: []*pb.OpaqueFieldData{
				{
					DataType:    pb.OpaqueDataType_OPAQUE_FIELD_ID_UNSPECIFIED,
					RawDataType: 38,
					Data:        &pb.OpaqueFieldData_Value{Value: []byte{0xAA, 0x01}},
				},
			},
			wantEnabled:      false,
			wantPresent:      true,
			wantErr:          true,
			wantErrSubstring: "value",
		},
		{
			name: "unknown_value_msb_byte_error",
			fields: []*pb.OpaqueFieldData{
				{
					DataType:    pb.OpaqueDataType_OPAQUE_FIELD_ID_UNSPECIFIED,
					RawDataType: 38,
					Data:        &pb.OpaqueFieldData_Value{Value: []byte{0xAA, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01}},
				},
			},
			wantEnabled:      false,
			wantPresent:      true,
			wantErr:          true,
			wantErrSubstring: "value",
		},
		{
			name: "unknown_value_big_endian_enabled_error",
			fields: []*pb.OpaqueFieldData{
				{
					DataType:    pb.OpaqueDataType_OPAQUE_FIELD_ID_UNSPECIFIED,
					RawDataType: 38,
					Data:        &pb.OpaqueFieldData_Value{Value: []byte{0x00, 0xAA}},
				},
			},
			wantEnabled:      false,
			wantPresent:      true,
			wantErr:          true,
			wantErrSubstring: "value",
		},
		{
			name: "unknown_value_subset_bits_high_byte_error",
			fields: []*pb.OpaqueFieldData{
				{
					DataType:    pb.OpaqueDataType_OPAQUE_FIELD_ID_UNSPECIFIED,
					RawDataType: 38,
					Data:        &pb.OpaqueFieldData_Value{Value: []byte{0xAA, 0x02}},
				},
			},
			wantEnabled:      false,
			wantPresent:      true,
			wantErr:          true,
			wantErrSubstring: "value",
		},
	}

	for _, tc := range testcases {
		t.Run(tc.name, func(t *testing.T) {
			enabled, present, err := ParseNVLEStatus(tc.fields)
			if (err != nil) != tc.wantErr {
				t.Errorf("ParseNVLEStatus() error = %v, wantErr %t", err, tc.wantErr)
			}
			if err != nil && tc.wantErrSubstring != "" && !strings.Contains(err.Error(), tc.wantErrSubstring) {
				t.Errorf("ParseNVLEStatus() error = %q, want substring %q", err.Error(), tc.wantErrSubstring)
			}
			if enabled != tc.wantEnabled || present != tc.wantPresent {
				t.Errorf("ParseNVLEStatus() = (enabled=%t, present=%t), want (enabled=%t, present=%t)", enabled, present, tc.wantEnabled, tc.wantPresent)
			}
		})
	}
}

// TestParseBoardID tests board ID extraction and formatting across valid, invalid, and absent inputs.
func TestParseBoardID(t *testing.T) {
	testcases := []struct {
		name        string
		fields      []*pb.OpaqueFieldData
		wantBoardID string
		wantPresent bool
		wantErr     bool
		wantErrSub  string
	}{
		{
			name:        "nil_fields",
			fields:      nil,
			wantBoardID: "",
			wantPresent: false,
		},
		{
			name: "absent_other_fields_only",
			fields: []*pb.OpaqueFieldData{
				{
					DataType: pb.OpaqueDataType_OPAQUE_FIELD_ID_PROJECT,
					Data:     &pb.OpaqueFieldData_Value{Value: []byte("G525")},
				},
			},
			wantBoardID: "",
			wantPresent: false,
		},
		{
			name: "empty_value_treated_as_absent",
			fields: []*pb.OpaqueFieldData{
				{
					DataType: pb.OpaqueDataType_OPAQUE_FIELD_ID_BOARD_ID,
					Data:     &pb.OpaqueFieldData_Value{Value: []byte{}},
				},
			},
			wantBoardID: "",
			wantPresent: false,
		},
		{
			name: "two_bytes_zero",
			fields: []*pb.OpaqueFieldData{
				{
					DataType: pb.OpaqueDataType_OPAQUE_FIELD_ID_BOARD_ID,
					Data:     &pb.OpaqueFieldData_Value{Value: []byte{0x00, 0x00}},
				},
			},
			wantBoardID: "0000",
			wantPresent: true,
		},
		{
			name: "two_bytes",
			fields: []*pb.OpaqueFieldData{
				{
					DataType: pb.OpaqueDataType_OPAQUE_FIELD_ID_BOARD_ID,
					Data:     &pb.OpaqueFieldData_Value{Value: []byte{0x5C, 0x06}},
				},
			},
			wantBoardID: "065C",
			wantPresent: true,
		},
		{
			name: "four_bytes",
			fields: []*pb.OpaqueFieldData{
				{
					DataType: pb.OpaqueDataType_OPAQUE_FIELD_ID_BOARD_ID,
					Data:     &pb.OpaqueFieldData_Value{Value: []byte{0x6D, 0x07, 0x00, 0x00}},
				},
			},
			wantBoardID: "076D",
			wantPresent: true,
		},
		{
			name: "four_bytes_masks_low_16_bits",
			fields: []*pb.OpaqueFieldData{
				{
					DataType: pb.OpaqueDataType_OPAQUE_FIELD_ID_BOARD_ID,
					Data:     &pb.OpaqueFieldData_Value{Value: []byte{0x6C, 0x07, 0xFF, 0xAA}},
				},
			},
			wantBoardID: "076C",
			wantPresent: true,
		},
		{
			name: "eight_bytes_zero_padded_hex",
			fields: []*pb.OpaqueFieldData{
				{
					DataType: pb.OpaqueDataType_OPAQUE_FIELD_ID_BOARD_ID,
					Data:     &pb.OpaqueFieldData_Value{Value: []byte{0x0A, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00}},
				},
			},
			wantBoardID: "000A",
			wantPresent: true,
		},
		{
			name: "one_byte_too_short_error",
			fields: []*pb.OpaqueFieldData{
				{
					DataType: pb.OpaqueDataType_OPAQUE_FIELD_ID_BOARD_ID,
					Data:     &pb.OpaqueFieldData_Value{Value: []byte{0x5C}},
				},
			},
			wantBoardID: "",
			wantPresent: true,
			wantErr:     true,
			wantErrSub:  "invalid board ID length: got 1 bytes, want 2..8",
		},
		{
			name: "nine_bytes_too_long_error",
			fields: []*pb.OpaqueFieldData{
				{
					DataType: pb.OpaqueDataType_OPAQUE_FIELD_ID_BOARD_ID,
					Data:     &pb.OpaqueFieldData_Value{Value: []byte{0x5C, 0x06, 0, 0, 0, 0, 0, 0, 0}},
				},
			},
			wantBoardID: "",
			wantPresent: true,
			wantErr:     true,
			wantErrSub:  "invalid board ID length: got 9 bytes, want 2..8",
		},
	}

	for _, tc := range testcases {
		t.Run(tc.name, func(t *testing.T) {
			boardID, present, err := ParseBoardID(tc.fields)
			if (err != nil) != tc.wantErr {
				t.Errorf("ParseBoardID() error = %v, wantErr %t", err, tc.wantErr)
			}
			if tc.wantErrSub != "" && (err == nil || !strings.Contains(err.Error(), tc.wantErrSub)) {
				t.Errorf("ParseBoardID() error = %v, want substring %q", err, tc.wantErrSub)
			}
			if boardID != tc.wantBoardID || present != tc.wantPresent {
				t.Errorf("ParseBoardID() = (boardID=%q, present=%t), want (boardID=%q, present=%t)", boardID, present, tc.wantBoardID, tc.wantPresent)
			}
		})
	}
}

// TestParseNVLEStatusAndBoardIDRealBmsaiSamples verifies NVLE status and board IDs on all five real BMSAI samples.
func TestParseNVLEStatusAndBoardIDRealBmsaiSamples(t *testing.T) {
	singleGPUs := testdata.BmsaiSingleGpuAttestationDataSet.GpuAttestationQuote.GetGpuInfos()
	multiGPUs := testdata.BmsaiMultiGpuAttestationDataSet.GpuAttestationQuote.GetGpuInfos()

	testcases := []struct {
		name        string
		rawReport   []byte
		wantBoardID string
		wantNVLE    bool
	}{
		{name: "single_gpu", rawReport: singleGPUs[0].GetAttestationReport(), wantBoardID: "065C", wantNVLE: true},
		{name: "multi_gpu_0", rawReport: multiGPUs[0].GetAttestationReport(), wantBoardID: "076D", wantNVLE: true},
		{name: "multi_gpu_1", rawReport: multiGPUs[1].GetAttestationReport(), wantBoardID: "076C", wantNVLE: true},
		{name: "multi_gpu_2", rawReport: multiGPUs[2].GetAttestationReport(), wantBoardID: "076D", wantNVLE: true},
		{name: "multi_gpu_3", rawReport: multiGPUs[3].GetAttestationReport(), wantBoardID: "076C", wantNVLE: true},
	}

	for _, tc := range testcases {
		t.Run(tc.name, func(t *testing.T) {
			report, err := RawAttestationReportToProto(tc.rawReport, GPU)
			if err != nil {
				t.Fatalf("RawAttestationReportToProto() unexpected error: %v", err)
			}
			fields := report.GetSpdmMeasurementResponse().GetOpaqueData().GetOpaqueFieldData()

			enabled, present, err := ParseNVLEStatus(fields)
			if err != nil {
				t.Fatalf("ParseNVLEStatus() unexpected error: %v", err)
			}
			if !present || enabled != tc.wantNVLE {
				t.Errorf("ParseNVLEStatus() = (enabled=%t, present=%t), want (enabled=%t, present=true)", enabled, present, tc.wantNVLE)
			}

			boardID, boardPresent, err := ParseBoardID(fields)
			if err != nil {
				t.Fatalf("ParseBoardID() unexpected error: %v", err)
			}
			if !boardPresent || boardID != tc.wantBoardID {
				t.Errorf("ParseBoardID() = (boardID=%q, present=%t), want (boardID=%q, present=true)", boardID, boardPresent, tc.wantBoardID)
			}
		})
	}
}
