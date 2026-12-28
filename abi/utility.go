package abi

import (
	"encoding/binary"
	"fmt"
	"strconv"

	pb "github.com/google/go-nvattest-tools/proto/nvattest"
)

// ExtractOpaqueValue extracts the value from the opaque field data list for the given data type.
func ExtractOpaqueValue(opaqueFieldDataList []*pb.OpaqueFieldData, dataType pb.OpaqueDataType) []byte {
	for _, fieldData := range opaqueFieldDataList {
		if fieldData.GetDataType() == dataType {
			return fieldData.GetValue()
		}
	}
	return nil
}

// ExtractOpaqueFieldByRawType returns the first OpaqueFieldData whose RawDataType equals
// rawDataType, or nil if there is none. The attestation report parsers set RawDataType on every
// field.
func ExtractOpaqueFieldByRawType(opaqueFieldDataList []*pb.OpaqueFieldData, rawDataType uint16) *pb.OpaqueFieldData {
	for _, fieldData := range opaqueFieldDataList {
		if fieldData.GetRawDataType() == uint32(rawDataType) {
			return fieldData
		}
	}
	return nil
}

// ParseNVLEStatus extracts and parses the NVLink Encryption (NVLE) status field
// (raw opaque data type OpaqueFieldIDNVLEStatus) from opaqueFieldDataList.
//
// It inspects the first matching field (the GPU attestation report parser already
// rejects duplicate raw type IDs). It returns (false, false, nil) if the field is
// absent. When present, the value is read as a little-endian unsigned integer of
// 1 to 8 bytes: NVLEStatusEnabled (0xAA) returns (true, true, nil) and
// NVLEStatusDisabled (0x55) returns (false, true, nil). It returns
// (false, true, err) if the value is empty, longer than 8 bytes, or any other value.
func ParseNVLEStatus(opaqueFieldDataList []*pb.OpaqueFieldData) (enabled, present bool, err error) {
	field := ExtractOpaqueFieldByRawType(opaqueFieldDataList, OpaqueFieldIDNVLEStatus)
	if field == nil {
		return false, false, nil
	}
	data := field.GetValue()
	if len(data) == 0 || len(data) > 8 {
		return false, true, fmt.Errorf("invalid NVLE status length: got %d bytes, want 1..8", len(data))
	}
	var status uint64
	for i, b := range data {
		status |= uint64(b) << uint(i*8)
	}
	switch status {
	case NVLEStatusEnabled:
		return true, true, nil
	case NVLEStatusDisabled:
		return false, true, nil
	default:
		return false, true, fmt.Errorf("invalid NVLE status value: 0x%x", status)
	}
}

// ParseBoardID extracts OPAQUE_FIELD_ID_BOARD_ID from opaqueFieldDataList and
// formats its low 16 bits (read as little-endian) as a 4-character uppercase hex
// string (for example, "065C").
//
// It inspects the first matching field (the GPU attestation report parser already
// rejects duplicate raw type IDs). An absent or empty field counts as absent and
// returns ("", false, nil). When non-empty, the value must be 2 to 8 bytes;
// otherwise it returns ("", true, err).
func ParseBoardID(opaqueFieldDataList []*pb.OpaqueFieldData) (boardID string, present bool, err error) {
	rawBoardID := ExtractOpaqueValue(opaqueFieldDataList, pb.OpaqueDataType_OPAQUE_FIELD_ID_BOARD_ID)
	if len(rawBoardID) == 0 {
		return "", false, nil
	}
	if len(rawBoardID) < 2 || len(rawBoardID) > 8 {
		return "", true, fmt.Errorf("invalid board ID length: got %d bytes, want 2..8", len(rawBoardID))
	}
	low16 := binary.LittleEndian.Uint16(rawBoardID[:2])
	return fmt.Sprintf("%04X", low16), true, nil
}

// clone makes a deep copy of a byte slice.
func clone(b []byte) []byte {
	result := make([]byte, len(b))
	copy(result, b)
	return result
}

// hexToBinary converts a hexadecimal string to its binary string representation.
func hexToBinary(hexString string) (string, error) {
	decimal, err := strconv.ParseUint(hexString, 16, 64)
	if err != nil {
		return "", fmt.Errorf("failed to parse hex string: %w", err)
	}

	binaryString := strconv.FormatUint(decimal, 2)

	return binaryString, nil
}
