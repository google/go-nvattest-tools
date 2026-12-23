package abi

// Constants for the GPU and Switch attestation.
//
// The byte lengths are based on the SPDM spec:
// https://www.dmtf.org/sites/default/files/standards/documents/DSP0274_1.0.0.pdf#page=46&zoom=100,0,570
//
// Nvidia attestation specific parameters could be found here:
// https://github.com/NVIDIA/nvtrust/blob/main/guest_tools/gpu_verifiers/local_gpu_verifier/src/verifier/attestation/spdm_msrt_resp_msg.py#L416
const (
	// SpdmRequestSize is the offset (in bytes) of the SPDM response in the attestation report.
	SpdmRequestSize = 37

	// SpdmVersionFieldSize is the size (in bytes) of the SPDM version field in the attestation report.
	SpdmVersionFieldSize = 1

	// RequestResponseCodeFieldSize is the size (in bytes) of the request/response code field in the attestation report.
	RequestResponseCodeFieldSize = 1

	// Param1FieldSize is the size (in bytes) of the param1 field in the attestation report.
	Param1FieldSize = 1

	// Param2FieldSize is the size (in bytes) of the param2 field in the attestation report.
	Param2FieldSize = 1

	// NonceFieldSize is the size (in bytes) of the nonce field in the attestation report.
	NonceFieldSize = 32

	// NumberOfBlocksFieldSize is the size (in bytes) of the number of blocks in a measurement record in the attestation report.
	NumberOfBlocksFieldSize = 1

	// MeasurementRecordLengthFieldSize is the size (in bytes) of the measurement record length field in the attestation report.
	MeasurementRecordLengthFieldSize = 3

	// SpdmMeasurementResponseHeaderSize is the size (in bytes) of the invariant header prefix preceding the measurement record in the SPDM measurement response.
	SpdmMeasurementResponseHeaderSize = SpdmVersionFieldSize + RequestResponseCodeFieldSize + Param1FieldSize + Param2FieldSize + NumberOfBlocksFieldSize + MeasurementRecordLengthFieldSize

	// OpaqueLengthFieldSize is the size (in bytes) of the opaque length field in the attestation report.
	OpaqueLengthFieldSize = 2

	// MeasurementBlockIndexFieldSize is the size (in bytes) of the measurement block index field in the measurement record.
	MeasurementBlockIndexFieldSize = 1

	// MeasurementBlockSpecificationFieldSize is the size (in bytes) of the measurement block specification field in the measurement block.
	MeasurementBlockSpecificationFieldSize = 1

	// MeasurementBlockSizeFieldSize is the size (in bytes) of the measurement block size field in the measurement block.
	MeasurementBlockSizeFieldSize = 2

	// MeasurementBlockHeaderSize is the size (in bytes) of the fixed header fields in a measurement block.
	MeasurementBlockHeaderSize = MeasurementBlockIndexFieldSize + MeasurementBlockSpecificationFieldSize + MeasurementBlockSizeFieldSize

	// MeasurementBlockDmtfSpecValueFieldSize is the size (in bytes) of the measurement block dmtf spec value field in the measurement block.
	MeasurementBlockDmtfSpecValueFieldSize = 1

	// MeasurementBlockDmtfSpecValueSizeFieldSize is the size (in bytes) of the measurement block dmtf spec value size field in the measurement block.
	MeasurementBlockDmtfSpecValueSizeFieldSize = 2

	// DmtfMeasurementSpecificationValue is the value of the measurement block specification
	DmtfMeasurementSpecificationValue = 1

	// DmtfSpecMeasurementValueTypeFieldSize is the size (in bytes) of the dmtf spec measurement value type field in the dmtf measurement.
	DmtfSpecMeasurementValueTypeFieldSize = 1

	// DmtfSpecMeasurementValueSizeFieldSize is the size (in bytes) of the dmtf spec measurement value size field in the dmtf measurement.
	DmtfSpecMeasurementValueSizeFieldSize = 2

	// DmtfMeasurementHeaderSize is the size (in bytes) of the fixed header fields in a DMTF measurement.
	DmtfMeasurementHeaderSize = DmtfSpecMeasurementValueTypeFieldSize + DmtfSpecMeasurementValueSizeFieldSize

	// OpaqueDataTypeFieldSize is the size (in bytes) of the opaque data type field in the opaque data.
	OpaqueDataTypeFieldSize = 2

	// OpaqueDataValueTypeFieldSize is the size (in bytes) of the opaque data value type field in the NVDAOD opaque data.
	OpaqueDataValueTypeFieldSize = 2

	// OpaqueDataSizeFieldSize is the size (in bytes) of the opaque data size field in the opaque data.
	OpaqueDataSizeFieldSize = 2

	// OpaqueDataHeaderSize is the size (in bytes) of the header fields in a legacy opaque data field.
	OpaqueDataHeaderSize = OpaqueDataTypeFieldSize + OpaqueDataSizeFieldSize

	// TypedTLVHeaderSize is the size (in bytes) of the per-field TLV header (type, value type, size)
	// in NVDAOD opaque data. Do not confuse it with NVDAODContainerHeaderSize, which is the size of
	// the header that precedes all TLV fields.
	TypedTLVHeaderSize = OpaqueDataTypeFieldSize + OpaqueDataValueTypeFieldSize + OpaqueDataSizeFieldSize

	// NVDAODContainerMagic is the 6-byte magic prefix of the SPDM Opaque Data v2 container header.
	NVDAODContainerMagic = "NVDAOD"

	// NVDAODContainerMagicSize is the size (in bytes) of the NVDAOD magic prefix.
	NVDAODContainerMagicSize = 6

	// NVDAODContainerHeaderSize is the size (in bytes) of the NVDAOD container header that precedes
	// the typed TLV fields.
	NVDAODContainerHeaderSize = 12

	// NVDAODContainerProfileOffset is the byte offset of the uint16 profile field in the NVDAOD container header.
	NVDAODContainerProfileOffset = 6

	// NVDAODContainerProfileSize is the size (in bytes) of the profile field in the NVDAOD container header.
	NVDAODContainerProfileSize = 2

	// NVDAODContainerMajorOffset is the byte offset of the uint8 major version field in the NVDAOD container header.
	NVDAODContainerMajorOffset = 8

	// NVDAODContainerMinorOffset is the byte offset of the uint8 minor version field in the NVDAOD container header.
	NVDAODContainerMinorOffset = 9

	// NVDAODContainerRequiredProfile is the only supported profile value in the NVDAOD container header.
	NVDAODContainerRequiredProfile = 0

	// MaxOpaqueDataVersionSize is the maximum size (in bytes) of the legacy opaque data version field.
	MaxOpaqueDataVersionSize = 8

	// MaxOpaqueDataVersion is the maximum supported opaque data major version.
	MaxOpaqueDataVersion = 3

	// MinSvnOpaqueValueType is the rmDataValueType for MIN_SVN opaque fields in NVDAOD format.
	MinSvnOpaqueValueType = 0x87

	// OpaqueFieldIDNVLEStatus is the raw opaque data type ID for the NVLink Encryption (NVLE) status field.
	OpaqueFieldIDNVLEStatus = 38

	// NVLEStatusEnabled is the opaque field value indicating that NVLink Encryption is enabled.
	NVLEStatusEnabled = 0xAA

	// NVLEStatusDisabled is the opaque field value indicating that NVLink Encryption is disabled.
	NVLEStatusDisabled = 0x55

	// OpaquePdiDataSizeFieldSize is the size (in bytes) of the opaque switch pdis data size field in the opaque data.
	OpaquePdiDataSizeFieldSize = 8

	// OpaqueDataMsrCountSize is the size (in bytes) of the opaque measurement count size in the opaque data.
	OpaqueDataMsrCountSize = 4

	// OpaquePortIDSizeFieldSize is the size (in bytes) of the opaque port id size field in the opaque data.
	OpaquePortIDSizeFieldSize = 1

	// GpuAttestationReportSignatureFieldSize is the size (in bytes) of the signature field in the GPU attestation report.
	GpuAttestationReportSignatureFieldSize = 96

	// SwitchAttestationReportSignatureFieldSize is the size (in bytes) of the signature field in the switch attestation report.
	SwitchAttestationReportSignatureFieldSize = 96

	// totalNumberOfPdis is the total number of PDIs in the switch attestation report.
	TotalNumberOfPdis = 8

	// SlotIDParamFieldSize is the size (in bytes) of the slot id param field in the attestation report's SPDM measurement request.
	SlotIDParamFieldSize = 1
)
