// Package utility provides helper functions.
package utility

import (
	"bytes"
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"

	"github.com/google/go-nvattest-tools/abi"
	pb "github.com/google/go-nvattest-tools/proto/nvattest"
	"github.com/google/go-nvattest-tools/server/rim"
)

const hashFunctionNamespace = "http://www.w3.org/2001/04/xmlenc#sha384"

var parseAttestationReport = abi.RawAttestationReportToProto

// ErrBMSAIModeUnsupported is returned when a non-BMSAI verifier encounters a BMSAI-mode report.
var ErrBMSAIModeUnsupported = errors.New("BMSAI mode requires the BMSAI verifier")

// RejectBMSAIMode returns an error wrapping ErrBMSAIModeUnsupported if rawReport parses as
// a GPU attestation report whose feature flag mode is abi.BMSAIMode.
//
// If rawReport cannot be parsed, has no feature flag, has an unknown or malformed feature
// flag, or parses to any mode other than abi.BMSAIMode, RejectBMSAIMode returns nil so
// callers preserve their existing behaviour for all non-BMSAI reports.
func RejectBMSAIMode(rawReport []byte) error {
	report, err := parseAttestationReport(rawReport, abi.GPU)
	if err != nil {
		return nil
	}
	mode, err := abi.ParseFeatureFlag(report)
	if err != nil {
		return nil
	}
	if mode == abi.BMSAIMode {
		return fmt.Errorf("attestation report is in %s mode: %w", abi.BMSAIMode, ErrBMSAIModeUnsupported)
	}
	return nil
}

// ValidateReportMode validates the attestation mode of a parsed GPU attestation report
// against expectedMode.
//
// For modes other than abi.BMSAIMode, reports with opaque data version below 1 are skipped
// because older opaque data formats do not carry feature flags. For abi.BMSAIMode, the check
// is never skipped. It returns an error if report is nil, if the opaque data version or
// feature flag cannot be parsed, or if the parsed mode does not equal expectedMode.
func ValidateReportMode(report *pb.AttestationReport, gpuUUID, expectedMode string) error {
	if report == nil {
		return fmt.Errorf("attestation report for GPU %v cannot be nil", gpuUUID)
	}

	version, err := abi.OpaqueDataVersion(report.GetSpdmMeasurementResponse().GetOpaqueData())
	if err != nil {
		return fmt.Errorf("failed to get opaque data version for GPU %v: %w", gpuUUID, err)
	}
	if version < 1 && expectedMode != abi.BMSAIMode {
		return nil
	}

	currentMode, err := abi.ParseFeatureFlag(report)
	if err != nil {
		return fmt.Errorf("failed to parse mode for GPU %v: %w", gpuUUID, err)
	}
	if currentMode != expectedMode {
		return fmt.Errorf("GPU %v is not in %s mode (found %q)", gpuUUID, expectedMode, currentMode)
	}
	return nil
}

// ValidateModes validates the attestation modes of all GPUs in the quote.
func ValidateModes(quote *pb.GpuAttestationQuote, expectedMode string) error {
	// 1. Optimization: No need to loop if there is 0 or 1 GPU.
	if len(quote.GetGpuInfos()) <= 1 {
		return nil
	}

	for _, gpuInfo := range quote.GetGpuInfos() {
		report, err := parseAttestationReport(gpuInfo.GetAttestationReport(), abi.GPU)
		if err != nil {
			return fmt.Errorf("failed to parse attestation report for GPU %v: %w", gpuInfo.GetUuid(), err)
		}
		if err := ValidateReportMode(report, gpuInfo.GetUuid(), expectedMode); err != nil {
			return err
		}
	}

	return nil
}

func normalizeOpaqueString(b []byte) string {
	before, _, _ := bytes.Cut(b, []byte{0})
	return strings.ToUpper(string(before))
}

func readFieldAsLittleEndian(data []byte) string {
	var result strings.Builder
	for i := len(data) - 1; i >= 0; i-- {
		// Convert each byte to its hexadecimal representation and write it to the string builder.
		result.WriteString(hex.EncodeToString(data[i : i+1]))
	}

	return result.String()
}

// ErrInvalidVBIOSVersion is returned when a GPU VBIOS version field has an invalid length.
var ErrInvalidVBIOSVersion = errors.New("invalid GPU VBIOS version length")

// FormatVbiosVersion formats the VBIOS version field of an attestation report.
// For abi.GPU, version must have an even length of at least 2 bytes (otherwise it wraps
// ErrInvalidVBIOSVersion), and the result is dot-separated hex bytes, for example "96.00.9f.00.01".
// For abi.SWITCH, the result is version as a string.
// For other modes, it returns *abi.UnsupportedAttestationTypeError.
func FormatVbiosVersion(version []byte, mode abi.AttestationType) (string, error) {
	switch mode {
	case abi.GPU:
		return formatGpuVbiosVersion(version)
	case abi.SWITCH:
		return formatSwitchBiosVersion(version), nil
	default:
		return "", &abi.UnsupportedAttestationTypeError{AttestationType: mode}
	}
}

// Reference: https://github.com/NVIDIA/nvtrust/blob/7960697fe7a36a1085656576622e386f4d52194d/guest_tools/gpu_verifiers/local_gpu_verifier/src/verifier/utils/__init__.py#L167
func formatGpuVbiosVersion(version []byte) (string, error) {
	// The output is a version string such as 96.00.9f.00.01. The first half of the input is
	// a little-endian number that gives all parts except the last. The next byte gives the
	// last part. Example: 01 02 03 04 05 06 07 08 -> 04.03.02.01.05.
	// So the input must have an even number of bytes, at least 2.
	// NVIDIA does not check this length, but an odd length gives an odd-length version,
	// and every known RIM file ID has a 10-hex-character version.
	if len(version) < 2 || len(version)%2 != 0 {
		return "", fmt.Errorf("%w %d: want an even number of bytes, at least 2", ErrInvalidVBIOSVersion, len(version))
	}
	value := readFieldAsLittleEndian(version)

	halfLength := len(value) / 2
	temp := value[halfLength:] + value[halfLength-2:halfLength]

	// Create a slice to hold all the two-character parts.
	parts := make([]string, 0, len(temp)/2)

	// Loop over the temp string, taking two characters at a time.
	for i := 0; i < len(temp); i += 2 {
		parts = append(parts, temp[i:i+2])
	}

	// Join all the collected parts with a period.
	return strings.Join(parts, "."), nil
}

// Reference: https://github.com/NVIDIA/nvtrust/blob/5603ffe029b87ce62aeaec6abef081d9e21d1db6/guest_tools/attestation_sdk/src/nv_attestation_sdk/verifiers/nv_switch_verifier/utils/__init__.py#L121
func formatSwitchBiosVersion(version []byte) string {
	return string(version)
}

// isAlphanumericASCII reports whether data is non-empty and contains only ASCII letters and digits.
func isAlphanumericASCII(data []byte) bool {
	if len(data) == 0 {
		return false
	}
	for _, b := range data {
		isDigit := b >= '0' && b <= '9'
		isUpper := b >= 'A' && b <= 'Z'
		isLower := b >= 'a' && b <= 'z'
		if !isDigit && !isUpper && !isLower {
			return false
		}
	}
	return true
}

// driverRIMFileID returns the file ID for the driver RIM.
// reference to equivalent nvtrust library logic : https://github.com/NVIDIA/nvtrust/blob/main/guest_tools/gpu_verifiers/local_gpu_verifier/src/verifier/cc_admin_utils.py#L433
func driverRIMFileID(driverVersion string, opaqueFieldDataList []*pb.OpaqueFieldData, gpuArch pb.GpuArchitectureType) (string, error) {
	var prefix string

	switch gpuArch {
	case pb.GpuArchitectureType_GPU_ARCHITECTURE_HOPPER:
		prefix = "NV_GPU_DRIVER_GH100_"
	case pb.GpuArchitectureType_GPU_ARCHITECTURE_BLACKWELL:
		// reference to equivalent nvtrust library logic : https://github.com/NVIDIA/nvtrust/blob/main/guest_tools/gpu_verifiers/local_gpu_verifier/src/verifier/attestation/spdm_msrt_resp_msg.py#L364
		chipInfoBytes := abi.ExtractOpaqueValue(opaqueFieldDataList, pb.OpaqueDataType_OPAQUE_FIELD_ID_CHIP_INFO)
		chipInfo, _, _ := bytes.Cut(chipInfoBytes, []byte{0})
		reportMode, err := abi.ParseFeatureFlag(&pb.AttestationReport{
			SpdmMeasurementResponse: &pb.SpdmMeasurementResponse{
				OpaqueData: &pb.OpaqueData{
					OpaqueFieldData: opaqueFieldDataList,
				},
			},
		})
		if err == nil && reportMode == abi.BMSAIMode {
			if len(chipInfo) == 0 {
				return "", fmt.Errorf("GPU attestation report opaque data is missing chip info for BMSAI driver RIM")
			}
			if !isAlphanumericASCII(chipInfo) {
				return "", fmt.Errorf("GPU attestation report opaque data has invalid chip info %q for BMSAI driver RIM", string(chipInfo))
			}
			prefix = fmt.Sprintf("NV_GPU_BMSAI_DRIVER_%s_", string(chipInfo))
		} else {
			prefix = fmt.Sprintf("NV_GPU_CC_DRIVER_%s_", string(chipInfo))
		}
	default:
		return "", fmt.Errorf("unsupported GPU architecture: %s", gpuArch)
	}

	return prefix + driverVersion, nil
}

type gpuVbiosRIMParts struct {
	project        string
	projectSKU     string
	chipSKU        string
	vbiosVersionID string
}

// extractGPUVbiosRIMParts extracts and validates the required GPU VBIOS RIM identifier fields
// from opaqueFieldDataList.
func extractGPUVbiosRIMParts(opaqueFieldDataList []*pb.OpaqueFieldData) (gpuVbiosRIMParts, error) {
	vbiosVersion, err := FormatVbiosVersion(abi.ExtractOpaqueValue(opaqueFieldDataList, pb.OpaqueDataType_OPAQUE_FIELD_ID_VBIOS_VERSION), abi.GPU)
	if err != nil {
		return gpuVbiosRIMParts{}, err
	}
	vbiosVersionForID := strings.ToUpper(strings.ReplaceAll(vbiosVersion, ".", ""))

	project := normalizeOpaqueString(abi.ExtractOpaqueValue(opaqueFieldDataList, pb.OpaqueDataType_OPAQUE_FIELD_ID_PROJECT))
	if project == "" {
		return gpuVbiosRIMParts{}, fmt.Errorf("GPU attestation report opaque data is missing project")
	}
	projectSKU := normalizeOpaqueString(abi.ExtractOpaqueValue(opaqueFieldDataList, pb.OpaqueDataType_OPAQUE_FIELD_ID_PROJECT_SKU))
	if projectSKU == "" {
		return gpuVbiosRIMParts{}, fmt.Errorf("GPU attestation report opaque data is missing project SKU")
	}
	chipSKU := normalizeOpaqueString(abi.ExtractOpaqueValue(opaqueFieldDataList, pb.OpaqueDataType_OPAQUE_FIELD_ID_CHIP_SKU))
	if chipSKU == "" {
		return gpuVbiosRIMParts{}, fmt.Errorf("GPU attestation report opaque data is missing chip SKU")
	}
	return gpuVbiosRIMParts{
		project:        project,
		projectSKU:     projectSKU,
		chipSKU:        chipSKU,
		vbiosVersionID: vbiosVersionForID,
	}, nil
}

// formatGPUVbiosRIMFileID formats a GPU VBIOS RIM file ID without a board ID.
func formatGPUVbiosRIMFileID(parts gpuVbiosRIMParts) string {
	return fmt.Sprintf("NV_GPU_VBIOS_%s_%s_%s_%s", parts.project, parts.projectSKU, parts.chipSKU, parts.vbiosVersionID)
}

// formatGPUVbiosRIMFileIDWithBoardID formats a GPU VBIOS RIM file ID including boardID.
func formatGPUVbiosRIMFileIDWithBoardID(parts gpuVbiosRIMParts, boardID string) string {
	return fmt.Sprintf("NV_GPU_VBIOS_%s_%s_%s_%s_%s", parts.project, parts.projectSKU, parts.chipSKU, boardID, parts.vbiosVersionID)
}

// VbiosRIMFileID returns the file ID for the VBIOS RIM built from SPDM opaque data.
// For abi.GPU, opaqueFieldDataList must include non-empty project, project SKU, chip SKU,
// and a valid VBIOS version, and the result has the form
// "NV_GPU_VBIOS_<PROJECT>_<PROJECT_SKU>_<CHIP_SKU>_<VBIOS_VERSION>"
// (for example, "NV_GPU_VBIOS_1010_0200_882_96009F0001").
// For abi.SWITCH, the result has the form
// "NV_SWITCH_BIOS_5612_0002_890_<VBIOS_VERSION>".
// It returns an error if a required field is missing, if the VBIOS version is invalid,
// or if mode is unsupported (*abi.UnsupportedAttestationTypeError).
// Reference: https://github.com/NVIDIA/nvtrust/blob/main/guest_tools/gpu_verifiers/local_gpu_verifier/src/verifier/cc_admin_utils.py#L418
func VbiosRIMFileID(opaqueFieldDataList []*pb.OpaqueFieldData, mode abi.AttestationType) (string, error) {
	switch mode {
	case abi.GPU:
		parts, err := extractGPUVbiosRIMParts(opaqueFieldDataList)
		if err != nil {
			return "", err
		}
		return formatGPUVbiosRIMFileID(parts), nil
	case abi.SWITCH:
		vbiosVersion, err := FormatVbiosVersion(abi.ExtractOpaqueValue(opaqueFieldDataList, pb.OpaqueDataType_OPAQUE_FIELD_ID_VBIOS_VERSION), abi.SWITCH)
		if err != nil {
			return "", err
		}
		vbiosVersionForID := strings.ToUpper(strings.ReplaceAll(vbiosVersion, ".", ""))
		// NV Switch doesn't have project, projectSKU and chipSKU fields and should be hardcoded.
		// Reference: https://github.com/NVIDIA/nvtrust/blob/main/guest_tools/attestation_sdk/src/nv_attestation_sdk/verifiers/nv_switch_verifier/config.py#L42-L44
		return fmt.Sprintf("NV_SWITCH_BIOS_5612_0002_890_%s", vbiosVersionForID), nil
	default:
		return "", &abi.UnsupportedAttestationTypeError{AttestationType: mode}
	}
}

// VbiosRIMFileIDWithBoardID returns the GPU VBIOS RIM file ID including the board ID built
// from SPDM opaque data:
// "NV_GPU_VBIOS_<PROJECT>_<PROJECT_SKU>_<CHIP_SKU>_<BOARD_ID>_<VBIOS_VERSION>".
//
// It requires mode to be abi.GPU and enforces the same non-empty project, project SKU,
// chip SKU, and VBIOS version checks as VbiosRIMFileID, plus a valid board ID parsed via
// abi.ParseBoardID. It returns *abi.UnsupportedAttestationTypeError for non-GPU modes, or
// an error if any required field is missing or invalid.
func VbiosRIMFileIDWithBoardID(opaqueFieldDataList []*pb.OpaqueFieldData, mode abi.AttestationType) (string, error) {
	if mode != abi.GPU {
		return "", &abi.UnsupportedAttestationTypeError{AttestationType: mode}
	}
	parts, err := extractGPUVbiosRIMParts(opaqueFieldDataList)
	if err != nil {
		return "", err
	}
	boardID, present, err := abi.ParseBoardID(opaqueFieldDataList)
	if err != nil {
		return "", err
	}
	if !present {
		return "", fmt.Errorf("GPU attestation report opaque data is missing board ID")
	}
	return formatGPUVbiosRIMFileIDWithBoardID(parts, boardID), nil
}

var rimParse = rim.Parse

// DriverRIMData returns the RIM data for the GPU device driver.
var DriverRIMData = func(ctx context.Context, driverVersion string, reportProto *pb.AttestationReport, rimClient rim.Client, gpuArch pb.GpuArchitectureType) (*rim.Data, error) {
	opaqueFieldDataList := reportProto.SpdmMeasurementResponse.GetOpaqueData().GetOpaqueFieldData()
	fileID, err := driverRIMFileID(driverVersion, opaqueFieldDataList, gpuArch)
	if err != nil {
		return nil, fmt.Errorf("failed to get driver RIM file ID: %w", err)
	}

	driverRimContentBytes, err := rimClient.FetchRIM(ctx, fileID)
	if err != nil {
		return nil, fmt.Errorf("failed to fetch driver RIM content: %w", err)
	}
	rimData, err := rimParse(driverRimContentBytes)
	if err != nil {
		return nil, fmt.Errorf("failed to parse driver RIM content: %w", err)
	}
	return rimData, nil
}

func vbiosRIMData(ctx context.Context, reportProto *pb.AttestationReport, rimClient rim.Client, mode abi.AttestationType) (*rim.Data, error) {
	opaqueFieldDataList := reportProto.SpdmMeasurementResponse.GetOpaqueData().GetOpaqueFieldData()

	var (
		fileID   string
		gpuParts gpuVbiosRIMParts
		err      error
	)
	if mode == abi.GPU {
		gpuParts, err = extractGPUVbiosRIMParts(opaqueFieldDataList)
		if err != nil {
			return nil, fmt.Errorf("failed to get vbios RIM file ID: %w", err)
		}
		fileID = formatGPUVbiosRIMFileID(gpuParts)
	} else {
		fileID, err = VbiosRIMFileID(opaqueFieldDataList, mode)
		if err != nil {
			return nil, fmt.Errorf("failed to get vbios RIM file ID: %w", err)
		}
	}

	vbiosRimContentBytes, err := rimClient.FetchRIM(ctx, fileID)
	if errors.Is(err, rim.ErrRIMNotFound) && mode == abi.GPU {
		boardID, present, boardErr := abi.ParseBoardID(opaqueFieldDataList)
		if boardErr != nil {
			err = fmt.Errorf("plain RIM %q failed; board ID fallback failed (%v): %w", fileID, boardErr, err)
		} else if present {
			fallbackID := formatGPUVbiosRIMFileIDWithBoardID(gpuParts, boardID)
			fallbackBytes, fallbackErr := rimClient.FetchRIM(ctx, fallbackID)
			if fallbackErr == nil {
				vbiosRimContentBytes = fallbackBytes
				err = nil
			} else {
				err = fmt.Errorf("plain RIM %q failed (%v); fallback RIM %q failed: %w", fileID, err, fallbackID, fallbackErr)
			}
		}
	}
	if err != nil {
		return nil, fmt.Errorf("failed to fetch vbios RIM content: %w", err)
	}
	rimData, err := rimParse(vbiosRimContentBytes)
	if err != nil {
		return nil, fmt.Errorf("failed to parse vbios RIM content: %w", err)
	}
	return rimData, nil
}

// RIMExtractor is an interface for extracting measurements from a RIM.
type RIMExtractor interface {
	Measurements(rimName, hashFunctionNamespace string) ([]rim.GoldenMeasurement, error)
}

// GpuVbiosRIMData returns the RIM data for the GPU device VBIOS.
var GpuVbiosRIMData = func(ctx context.Context, reportProto *pb.AttestationReport, rimClient rim.Client) (*rim.Data, error) {
	return vbiosRIMData(ctx, reportProto, rimClient, abi.GPU)
}

// SwitchBiosRIMData returns the RIM data for the Switch device VBIOS.
var SwitchBiosRIMData = func(ctx context.Context, reportProto *pb.AttestationReport, rimClient rim.Client) (*rim.Data, error) {
	return vbiosRIMData(ctx, reportProto, rimClient, abi.SWITCH)
}

// DriverGoldenMeasurements returns the golden measurements for the GPU device driver.
var DriverGoldenMeasurements = func(rimData RIMExtractor) ([]rim.GoldenMeasurement, error) {
	return rimData.Measurements("driver", hashFunctionNamespace)
}

// VbiosGoldenMeasurements returns the golden measurements for the GPU/Switch device VBIOS.
var VbiosGoldenMeasurements = func(rimData RIMExtractor) ([]rim.GoldenMeasurement, error) {
	return rimData.Measurements("vbios", hashFunctionNamespace)
}

// OpaqueRecordExtractor is an interface for extracting opaque data records from a RIM.
type OpaqueRecordExtractor interface {
	OpaqueRecords() ([]rim.OpaqueRecord, error)
}

// DriverOpaqueRecords returns the opaque data records (such as MIN_SVN) for the GPU device driver.
var DriverOpaqueRecords = func(rimData OpaqueRecordExtractor) ([]rim.OpaqueRecord, error) {
	return rimData.OpaqueRecords()
}

// VbiosOpaqueRecords returns the opaque data records (such as MIN_SVN) for the GPU device VBIOS.
var VbiosOpaqueRecords = func(rimData OpaqueRecordExtractor) ([]rim.OpaqueRecord, error) {
	return rimData.OpaqueRecords()
}
