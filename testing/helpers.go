package testing

import (
	"encoding/binary"
	"testing"

	"github.com/beevik/etree"
	"github.com/google/go-nvattest-tools/abi"
	testdata "github.com/google/go-nvattest-tools/testing/testdata"
)

// ParseXML is a helper function to parse an XML file for the test cases.
func ParseXML(t *testing.T, xmlFilePath string) *etree.Element {
	t.Helper()
	xmlBytes, err := testdata.ReadXMLFile(xmlFilePath)
	if err != nil {
		t.Fatalf("Failed to read XML file: %v", err)
	}
	doc := etree.NewDocument()
	if err := doc.ReadFromBytes(xmlBytes); err != nil {
		t.Fatalf("Failed to parse XML bytes: %v", err)
	}
	return doc.Root()
}

// BuildRawReportWithFeatureFlag constructs a minimal parseable SPDM GPU attestation
// report containing a single OPAQUE_FIELD_ID_FEATURE_FLAG TLV with flagValue.
func BuildRawReportWithFeatureFlag(flagValue []byte) []byte {
	var raw []byte
	raw = append(raw, make([]byte, abi.SpdmRequestSize)...)

	dmtf := make([]byte, abi.DmtfMeasurementHeaderSize+1)
	dmtf[0] = 0x01
	binary.LittleEndian.PutUint16(dmtf[1:3], 1)

	block := make([]byte, abi.MeasurementBlockHeaderSize+len(dmtf))
	block[0] = 1
	block[1] = abi.DmtfMeasurementSpecificationValue
	binary.LittleEndian.PutUint16(block[2:4], uint16(len(dmtf)))
	copy(block[4:], dmtf)

	respHeader := make([]byte, abi.SpdmMeasurementResponseHeaderSize)
	respHeader[4] = 1
	respHeader[5] = byte(len(block))
	raw = append(raw, respHeader...)
	raw = append(raw, block...)
	raw = append(raw, make([]byte, abi.NonceFieldSize)...)

	tlv := make([]byte, abi.OpaqueDataHeaderSize+len(flagValue))
	binary.LittleEndian.PutUint16(tlv[0:2], 36)
	binary.LittleEndian.PutUint16(tlv[2:4], uint16(len(flagValue)))
	copy(tlv[4:], flagValue)

	opaqueLen := make([]byte, abi.OpaqueLengthFieldSize)
	binary.LittleEndian.PutUint16(opaqueLen, uint16(len(tlv)))
	raw = append(raw, opaqueLen...)
	raw = append(raw, tlv...)
	raw = append(raw, make([]byte, abi.GpuAttestationReportSignatureFieldSize)...)
	return raw
}
