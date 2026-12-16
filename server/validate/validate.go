// Package validate provides functions to validate golden and runtime measurements.
package validate

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"net/http"
	"sort"
	"strings"

	"github.com/google/go-nvattest-tools/abi"
	"github.com/google/go-nvattest-tools/server/rim"
	"github.com/google/go-nvattest-tools/server/utility"
	"github.com/google/go-nvattest-tools/server/verify"

	pb "github.com/google/go-nvattest-tools/proto/nvattest"
)

const (
	msr35Index         = 35
	enabledMsr35Value  = "\xAA"
	disabledMsr35Value = "\x55"
)

// RimType represents a measurement type.
type RimType int

// Represents the measurement type.
const (
	// Driver is the driver measurement type.
	Driver RimType = iota
	// VBios is the vbios measurement type.
	VBios
)

// Options represents the validation options for driver and vbios measurements.
type Options struct {
	Nonce               []byte
	DriverVersion       string                              // DriverVersion is the driver version of the GPU device.
	VBiosVersion        string                              // VBiosVersion is the vbios version of the GPU device, or a bios version of the switch device.
	goldenMeasurements  map[RimType][]rim.GoldenMeasurement // GoldenMeasurements is an internal field that holds the golden measurements for GPU and switch devices.
	goldenOpaqueRecords map[RimType][]rim.OpaqueRecord      // goldenOpaqueRecords holds RIM opaque records (such as MIN_SVN) for GPU devices.
	AttestationType     abi.AttestationType                 // AttestationType is used to parse the raw attestation report for GPU or switch devices.
	// RimClient fetches RIM data when AllowUnverifiedRIM is true and verified RIMs are not provided.
	RimClient rim.Client
	// DisableRefCheck skips reference measurement checks when true.
	DisableRefCheck bool
	// GpuArch is the expected GPU architecture used to compute the driver RIM file ID.
	GpuArch pb.GpuArchitectureType
	// VerifiedDriverRIM is the pre-verified driver RIM from verify (GPU only).
	// In spt/mpt/ppcie, callers may preset this only when DisableRIMCheck is true;
	// otherwise the per-device RIM verified by verify overrides it.
	VerifiedDriverRIM *verify.VerifiedRIM
	// VerifiedVbiosRIM is the pre-verified VBIOS/BIOS RIM from verify (GPU VBIOS or Switch BIOS).
	// In spt/mpt/ppcie, callers may preset this only when DisableRIMCheck is true;
	// otherwise the per-device RIM verified by verify overrides it.
	VerifiedVbiosRIM *verify.VerifiedRIM
	// AllowUnverifiedRIM allows fetching unverified RIMs from RimClient when
	// VerifiedDriverRIM/VerifiedVbiosRIM are not provided.
	AllowUnverifiedRIM bool

	parseAttestationReport func([]byte, abi.AttestationType) (*pb.AttestationReport, error)
	NewRimClient           func(*http.Client, string) rim.Client
}

func combineActiveDriverAndVBiosGoldenMeasurements(measurements map[RimType][]rim.GoldenMeasurement) (map[int]rim.GoldenMeasurement, error) {
	measurementsMap := make(map[int]rim.GoldenMeasurement)

	if driverGoldenMeasurements, ok := measurements[Driver]; ok {
		for _, measurement := range driverGoldenMeasurements {
			if measurement.Active {
				measurementsMap[measurement.Index] = measurement
			}
		}
	}

	if vbiosGoldenMeasurements, ok := measurements[VBios]; ok {
		for _, measurement := range vbiosGoldenMeasurements {
			if measurement.Active {
				if _, exists := measurementsMap[measurement.Index]; exists {
					return nil, &MultipleMeasurementsWithSameIndexError{index: measurement.Index}
				}
				measurementsMap[measurement.Index] = measurement
			}
		}
	}

	return measurementsMap, nil
}

func combineDriverAndVBiosOpaqueRecords(records map[RimType][]rim.OpaqueRecord) ([]rim.OpaqueRecord, error) {
	byTypeID := make(map[uint16]rim.OpaqueRecord)
	byName := make(map[string]rim.OpaqueRecord)
	var combined []rim.OpaqueRecord

	for _, rimType := range []RimType{Driver, VBios} {
		for _, record := range records[rimType] {
			if _, exists := byTypeID[record.TypeID]; exists {
				return nil, &OpaqueRecordConflictError{typeID: record.TypeID, name: record.Name}
			}
			if _, exists := byName[record.Name]; exists {
				return nil, &OpaqueRecordConflictError{typeID: record.TypeID, name: record.Name}
			}
			byTypeID[record.TypeID] = record
			byName[record.Name] = record
			combined = append(combined, record)
		}
	}

	sort.Slice(combined, func(i, j int) bool {
		return combined[i].TypeID < combined[j].TypeID
	})
	return combined, nil
}

func runtimeMeasurements(measurementBlocks []*pb.MeasurementBlock) map[int]string {
	measurementsMap := make(map[int]string)
	for _, measurementBlock := range measurementBlocks {
		measurementsMap[int(measurementBlock.GetIndex())-1] = hex.EncodeToString(measurementBlock.GetDmtfMeasurement().GetValue())
	}
	return measurementsMap
}

// reportVersions returns the driver and VBIOS versions from ofds, returning an empty string for any
// missing field. It reads the first VBIOS version because VBIOS RIM lookup reads the first copy
// with abi.ExtractOpaqueValue, and both checks must inspect the same value. It reads the first
// driver version for consistency.
func reportVersions(ofds []*pb.OpaqueFieldData, attestationType abi.AttestationType) (driverVersion, vbiosVersion string, err error) {
	// If present, remove the trailing null byte from the driver version.
	driverVersion = string(bytes.TrimSuffix(abi.ExtractOpaqueValue(ofds, pb.OpaqueDataType_OPAQUE_FIELD_ID_DRIVER_VERSION), []byte{0x00}))
	if rawVBIOSVersion := abi.ExtractOpaqueValue(ofds, pb.OpaqueDataType_OPAQUE_FIELD_ID_VBIOS_VERSION); rawVBIOSVersion != nil {
		vbiosVersion, err = utility.FormatVbiosVersion(rawVBIOSVersion, attestationType)
		if err != nil {
			return "", "", err
		}
	}
	return driverVersion, vbiosVersion, nil
}

// AttestationReport validates runtime measurements in the attestation report against the golden measurements.
// When opts.DisableRefCheck is false, callers must supply verified RIMs
// (opts.VerifiedDriverRIM and opts.VerifiedVbiosRIM for GPU; opts.VerifiedVbiosRIM
// for switch) or explicitly set opts.AllowUnverifiedRIM; otherwise it fails closed
// with ErrUnverifiedRIM. If a supplied VerifiedRIM's FileID does not match the
// attestation report, it returns *RIMFileIDMismatchError.
func AttestationReport(ctx context.Context, rawAttestationReport []uint8, opts Options) error {
	if opts.parseAttestationReport == nil {
		opts.parseAttestationReport = abi.RawAttestationReportToProto
	}
	if opts.NewRimClient == nil {
		opts.NewRimClient = rim.NewDefaultNvidiaClient
	}
	attestationReport, err := opts.parseAttestationReport(rawAttestationReport, opts.AttestationType)
	if err != nil {
		return err
	}

	nonce := attestationReport.GetSpdmMeasurementRequest().GetNonce()
	if !bytes.Equal(nonce, opts.Nonce) {
		return &NonceMismatchError{actual: nonce, expected: opts.Nonce}
	}

	ofds := attestationReport.GetSpdmMeasurementResponse().GetOpaqueData().GetOpaqueFieldData()
	driverVersion, vbiosVersion, err := reportVersions(ofds, opts.AttestationType)
	if err != nil {
		return err
	}

	if opts.AttestationType == abi.GPU && driverVersion != opts.DriverVersion {
		return &DriverVersionMismatchError{actual: driverVersion, expected: opts.DriverVersion}
	}

	if !strings.EqualFold(vbiosVersion, opts.VBiosVersion) {
		return &VBiosVersionMismatchError{actual: vbiosVersion, expected: opts.VBiosVersion}
	}

	if opts.DisableRefCheck {
		return nil
	}

	if opts.AttestationType == abi.GPU {
		opts.goldenMeasurements, opts.goldenOpaqueRecords, err = gpuGoldenData(ctx, attestationReport, opts)
	} else {
		opts.goldenMeasurements, err = switchGoldenMeasurements(ctx, attestationReport, opts)
	}
	if err != nil {
		return err
	}
	if err := doMeasurementsMatch(attestationReport, opts); err != nil {
		return err
	}
	if opts.AttestationType == abi.GPU {
		if err := doOpaqueRecordsMatch(attestationReport, opts); err != nil {
			return err
		}
	}
	return nil
}

func doMeasurementsMatch(attestationReport *pb.AttestationReport, opts Options) error {
	goldenMeasurements, err := combineActiveDriverAndVBiosGoldenMeasurements(opts.goldenMeasurements)
	if err != nil {
		return err
	}

	if len(goldenMeasurements) == 0 {
		return &NoMeasurementsError{measurementType: "golden", dataSource: "RIM"}
	}

	runtimeMeasurements := runtimeMeasurements(attestationReport.GetSpdmMeasurementResponse().GetMeasurementRecord().GetMeasurementBlocks())

	if len(runtimeMeasurements) == 0 {
		return &NoMeasurementsError{measurementType: "runtime", dataSource: "attestation report"}
	}

	if len(goldenMeasurements) > len(runtimeMeasurements) {
		return &InvalidComparisonError{}
	}

	// Check if NVDEC0 status for index 35 is disabled. Only applicable for GPU attestation.
	isMsr35Valid := true
	if opts.AttestationType == abi.GPU {
		nvdec0Status := abi.ExtractOpaqueValue(attestationReport.GetSpdmMeasurementResponse().GetOpaqueData().GetOpaqueFieldData(), pb.OpaqueDataType_OPAQUE_FIELD_ID_NVDEC0_STATUS)
		isMsr35Valid = string(nvdec0Status) != disabledMsr35Value
	}

	var misMatchedIndices []int

	for index, measurement := range goldenMeasurements {
		// skip comparison if NVDEC0 status for index 35 is disabled.
		if index == msr35Index && !isMsr35Valid {
			continue
		}

		isMatch := false
		for j := 0; j < measurement.Alternatives; j++ {
			if measurement.Values[j] == runtimeMeasurements[index] && measurement.Size == len(runtimeMeasurements[index])/2 {
				isMatch = true
				break
			}
		}

		if !isMatch {
			misMatchedIndices = append(misMatchedIndices, index)
		}
	}

	if len(misMatchedIndices) > 0 {
		sort.Ints(misMatchedIndices)
		mismatchedMeasurements := make([]mismatchedMeasurement, 0, len(misMatchedIndices))
		for _, index := range misMatchedIndices {
			mismatchedMeasurements = append(mismatchedMeasurements, mismatchedMeasurement{
				index:                   index,
				goldenMeasurementValues: goldenMeasurements[index].Values,
				runtimeMeasurementValue: runtimeMeasurements[index],
			})
		}
		return &MismatchedMeasurementsError{mismatchedMeasurements: mismatchedMeasurements}
	}

	return nil
}

func doOpaqueRecordsMatch(attestationReport *pb.AttestationReport, opts Options) error {
	goldenRecords, err := combineDriverAndVBiosOpaqueRecords(opts.goldenOpaqueRecords)
	if err != nil {
		return err
	}
	if len(goldenRecords) == 0 {
		return nil
	}

	ofds := attestationReport.GetSpdmMeasurementResponse().GetOpaqueData().GetOpaqueFieldData()
	var mismatched []mismatchedOpaqueRecord

	for _, record := range goldenRecords {
		ofd := abi.ExtractOpaqueFieldByRawType(ofds, record.TypeID)
		if ofd == nil {
			mismatched = append(mismatched, mismatchedOpaqueRecord{
				typeID:      record.TypeID,
				name:        record.Name,
				expectedSvn: record.MinSVN,
				reason:      "missing in attestation report",
			})
			continue
		}
		if ofd.GetValueType() != abi.MinSvnOpaqueValueType {
			mismatched = append(mismatched, mismatchedOpaqueRecord{
				typeID:       record.TypeID,
				name:         record.Name,
				expectedSvn:  record.MinSVN,
				runtimeValue: ofd.GetValue(),
				reason:       fmt.Sprintf("unexpected value type 0x%x (want 0x%x)", ofd.GetValueType(), abi.MinSvnOpaqueValueType),
			})
			continue
		}
		if len(ofd.GetValue()) != 2 {
			mismatched = append(mismatched, mismatchedOpaqueRecord{
				typeID:       record.TypeID,
				name:         record.Name,
				expectedSvn:  record.MinSVN,
				runtimeValue: ofd.GetValue(),
				reason:       fmt.Sprintf("unexpected value length %d (want 2)", len(ofd.GetValue())),
			})
			continue
		}
		actualSvn := uint64(binary.LittleEndian.Uint16(ofd.GetValue()))
		if actualSvn < record.MinSVN {
			mismatched = append(mismatched, mismatchedOpaqueRecord{
				typeID:       record.TypeID,
				name:         record.Name,
				expectedSvn:  record.MinSVN,
				runtimeValue: ofd.GetValue(),
				reason:       fmt.Sprintf("runtime SVN %d is less than minimum SVN %d", actualSvn, record.MinSVN),
			})
		}
	}

	if len(mismatched) > 0 {
		return &MismatchedOpaqueRecordsError{mismatchedRecords: mismatched}
	}
	return nil
}

type rimSource interface {
	utility.RIMExtractor
	utility.OpaqueRecordExtractor
}

func resolveRIM(
	verified *verify.VerifiedRIM,
	rimLabel string,
	wantFileID func() (string, error),
	fetchUnverified func(rim.Client) (*rim.Data, error),
	opts *Options,
) (rimSource, error) {
	if verified != nil {
		if !verified.IsVerified() {
			return nil, fmt.Errorf("%w: %s RIM has not been verified", ErrUnverifiedRIM, rimLabel)
		}
		wantID, err := wantFileID()
		if err != nil {
			return nil, fmt.Errorf("getting %s RIM file ID: %w", rimLabel, err)
		}
		if verified.FileID() != wantID {
			return nil, &RIMFileIDMismatchError{rimType: rimLabel, actual: verified.FileID(), expected: wantID}
		}
		return verified, nil
	}
	if !opts.AllowUnverifiedRIM {
		return nil, fmt.Errorf("%w: %s validation requires a verified RIM or AllowUnverifiedRIM", ErrUnverifiedRIM, rimLabel)
	}
	if opts.RimClient == nil {
		opts.RimClient = opts.NewRimClient(nil, "")
	}
	return fetchUnverified(opts.RimClient)
}

func gpuGoldenData(ctx context.Context, attestationReport *pb.AttestationReport, opts Options) (map[RimType][]rim.GoldenMeasurement, map[RimType][]rim.OpaqueRecord, error) {
	ofds := attestationReport.GetSpdmMeasurementResponse().GetOpaqueData().GetOpaqueFieldData()

	driverSource, err := resolveRIM(
		opts.VerifiedDriverRIM,
		"driver",
		func() (string, error) { return utility.DriverRIMFileID(opts.DriverVersion, ofds, opts.GpuArch) },
		func(client rim.Client) (*rim.Data, error) {
			return utility.DriverRIMData(ctx, opts.DriverVersion, attestationReport, client, opts.GpuArch)
		},
		&opts,
	)
	if err != nil {
		return nil, nil, err
	}

	vbiosSource, err := resolveRIM(
		opts.VerifiedVbiosRIM,
		"vbios",
		func() (string, error) { return utility.VbiosRIMFileID(ofds, abi.GPU) },
		func(client rim.Client) (*rim.Data, error) {
			return utility.GpuVbiosRIMData(ctx, attestationReport, client)
		},
		&opts,
	)
	if err != nil {
		return nil, nil, err
	}

	driverGolden, err := utility.DriverGoldenMeasurements(driverSource)
	if err != nil {
		return nil, nil, err
	}
	vbiosGolden, err := utility.VbiosGoldenMeasurements(vbiosSource)
	if err != nil {
		return nil, nil, err
	}

	driverOpaqueRecords, err := utility.DriverOpaqueRecords(driverSource)
	if err != nil {
		return nil, nil, err
	}
	vbiosOpaqueRecords, err := utility.VbiosOpaqueRecords(vbiosSource)
	if err != nil {
		return nil, nil, err
	}

	return map[RimType][]rim.GoldenMeasurement{
		Driver: driverGolden,
		VBios:  vbiosGolden,
	}, map[RimType][]rim.OpaqueRecord{
		Driver: driverOpaqueRecords,
		VBios:  vbiosOpaqueRecords,
	}, nil
}

func switchGoldenMeasurements(ctx context.Context, attestationReport *pb.AttestationReport, opts Options) (map[RimType][]rim.GoldenMeasurement, error) {
	ofds := attestationReport.GetSpdmMeasurementResponse().GetOpaqueData().GetOpaqueFieldData()

	biosSource, err := resolveRIM(
		opts.VerifiedVbiosRIM,
		"switch BIOS",
		func() (string, error) { return utility.VbiosRIMFileID(ofds, abi.SWITCH) },
		func(client rim.Client) (*rim.Data, error) {
			return utility.SwitchBiosRIMData(ctx, attestationReport, client)
		},
		&opts,
	)
	if err != nil {
		return nil, err
	}

	vbiosGolden, err := utility.VbiosGoldenMeasurements(biosSource)
	if err != nil {
		return nil, err
	}
	return map[RimType][]rim.GoldenMeasurement{
		VBios: vbiosGolden,
	}, nil
}
