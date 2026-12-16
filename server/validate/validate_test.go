package validate

import (
	"bytes"
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/google/go-cmp/cmp"
	"github.com/google/go-nvattest-tools/abi"
	"github.com/google/go-nvattest-tools/server/rim"
	"github.com/google/go-nvattest-tools/server/utility"
	"github.com/google/go-nvattest-tools/server/verify"
	test "github.com/google/go-nvattest-tools/testing"
	testdata "github.com/google/go-nvattest-tools/testing/testdata"
	"github.com/stretchr/testify/require"

	pb "github.com/google/go-nvattest-tools/proto/nvattest"
)

var testGpuGoldenMeasurementsValues = map[int]rim.GoldenMeasurement{
	3: rim.GoldenMeasurement{
		Values:       []string{"73bbf35822549e28ba8fb2671fb7b58f46424a0069205b3ecf1d0fa762adef90b538cc9d692eb5c050147f2f1e8214ab"},
		Index:        3,
		Alternatives: 1,
		Size:         48,
		Active:       true,
	},
	9: rim.GoldenMeasurement{
		Values:       []string{"059b32e712a153f490dbfb7976a9e275d789e28bd4803c357def2b6123327c430526bfaecc200f496d4e149fc5eade03"},
		Index:        9,
		Alternatives: 1,
		Size:         48,
		Active:       true,
	},
	11: rim.GoldenMeasurement{
		Values:       []string{"b78e1d1ce915550eef32922eed060abfca6556aebde3d1b728b157b79c93b00620a5e14132fb3b75bb7084c0a88695c0"},
		Index:        11,
		Alternatives: 1,
		Size:         48,
		Active:       true,
	},
	12: rim.GoldenMeasurement{
		Values: []string{
			"000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000",
			"758af96044c700f98a85347be27124d51c05b8784ba216b629b9aaab6d538c759aed9922a133e4ac473564d359b271d5",
			"7df046f26d0536f3a0b06d288ce6e5c659cad7a9c45cbd3a82c5df248755e4ddeff5871045acc6366ccab178b0d6568e",
			"cb09606fa5c052f0bc4cfa86dbeb4e3e70500bfbeeb7193256ac24ed4464a607366df16a3547b7c17ebd741eb43f1adf",
		},
		Index:        12,
		Alternatives: 4,
		Size:         48,
		Active:       true,
	},
	13: rim.GoldenMeasurement{
		Values:       []string{"000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"},
		Index:        13,
		Alternatives: 1,
		Size:         48,
		Active:       false,
	},
	14: rim.GoldenMeasurement{
		Values:       []string{"000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"},
		Index:        14,
		Alternatives: 1,
		Size:         48,
		Active:       false,
	},
	21: rim.GoldenMeasurement{
		Values:       []string{"29a210939024df30808819c8022d92639497d7b689afb9228725d0d8f29347c395f34813866814180e835daf0b39db6d"},
		Index:        21,
		Alternatives: 1,
		Size:         48,
		Active:       true,
	},
	35: rim.GoldenMeasurement{
		Values:       []string{"c0962ed90316ecea959dd0b6632d0c4f4d3bfbf72c4cd9031efe48154ed9ca59b41cd20ce06a7f9ca5cd8b0687cf1258"},
		Index:        35,
		Alternatives: 1,
		Size:         48,
		Active:       true,
	},
	40: rim.GoldenMeasurement{
		Values:       []string{"0d2c6389c070dde430ffd510cad0c546fb9a73b9ee7a478fa804d2ab14c674487abdc7aa12d90215ced4f3678f2765fa"},
		Index:        40,
		Alternatives: 1,
		Size:         48,
		Active:       true,
	},
}

var testSwitchGoldenMeasurementsValues = map[int]rim.GoldenMeasurement{
	13: rim.GoldenMeasurement{
		Values:       []string{"000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"},
		Index:        13,
		Alternatives: 1,
		Size:         48,
		Active:       false,
	},
	21: rim.GoldenMeasurement{
		Values:       []string{"adbc0cdbd5c945de0e2c38c1ad4a4af0fb6bf1f3fea7a5cd9e6f3004ac91b44c239c6f7e06d8a8f50c7b4eaef3e388b5"},
		Index:        21,
		Alternatives: 1,
		Size:         48,
		Active:       true,
	},
}

func TestDoMeasurementsMatch(t *testing.T) {
	defaultGpuAttestationReportFunc := func() *pb.AttestationReport {
		report, _ := abi.RawAttestationReportToProto(testdata.RawGpuAttestationReportTestData.RawAttestationReport, abi.GPU)
		return report
	}

	defaultSwitchAttestationReportFunc := func() *pb.AttestationReport {
		report, _ := abi.RawAttestationReportToProto(testdata.RawSwitchAttestationReportTestData.RawAttestationReport, abi.SWITCH)
		return report
	}

	testcases := []struct {
		name                     string
		driverGoldenMeasurements []rim.GoldenMeasurement
		vbiosGoldenMeasurements  []rim.GoldenMeasurement
		attestationReportFunc    func() *pb.AttestationReport
		attestationType          abi.AttestationType
		wantErr                  error
	}{
		{
			name: "valid_match_gpu",
			driverGoldenMeasurements: []rim.GoldenMeasurement{
				testGpuGoldenMeasurementsValues[3],
				testGpuGoldenMeasurementsValues[9],
				testGpuGoldenMeasurementsValues[14],
			},
			vbiosGoldenMeasurements: []rim.GoldenMeasurement{
				testGpuGoldenMeasurementsValues[12],
				testGpuGoldenMeasurementsValues[13],
			},
			attestationReportFunc: defaultGpuAttestationReportFunc,
			attestationType:       abi.GPU,
			wantErr:               nil,
		},
		{
			name: "valid_match_switch",
			vbiosGoldenMeasurements: []rim.GoldenMeasurement{
				testSwitchGoldenMeasurementsValues[13],
				testSwitchGoldenMeasurementsValues[21],
			},
			attestationReportFunc: defaultSwitchAttestationReportFunc,
			attestationType:       abi.SWITCH,
			wantErr:               nil,
		},
		{
			name: "nvdec0_status_disabled_skipMSRpMttruepu",
			driverGoldenMeasurements: []rim.GoldenMeasurement{
				testGpuGoldenMeasurementsValues[msr35Index],
			},
			vbiosGoldenMeasurements: []rim.GoldenMeasurement{},
			attestationReportFunc: func() *pb.AttestationReport {
				return &pb.AttestationReport{
					SpdmMeasurementResponse: &pb.SpdmMeasurementResponse{
						MeasurementRecord: &pb.MeasurementRecord{
							MeasurementBlocks: []*pb.MeasurementBlock{
								{
									Index: msr35Index + 1,
									DmtfMeasurement: &pb.DmtfMeasurement{
										Value: []byte("000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"),
									},
								},
							},
						},
						OpaqueData: &pb.OpaqueData{
							OpaqueFieldData: []*pb.OpaqueFieldData{
								{
									DataType: pb.OpaqueDataType_OPAQUE_FIELD_ID_NVDEC0_STATUS,
									Data:     &pb.OpaqueFieldData_Value{Value: []byte(disabledMsr35Value)},
								},
							},
						},
					},
				}
			},
			attestationType: abi.GPU,
			wantErr:         nil,
		},
		{
			name: "nvdec0_status_disabled_skipMSRpMfalse_switch",
			driverGoldenMeasurements: []rim.GoldenMeasurement{
				testGpuGoldenMeasurementsValues[msr35Index],
			},
			vbiosGoldenMeasurements: []rim.GoldenMeasurement{},
			attestationReportFunc: func() *pb.AttestationReport {
				return &pb.AttestationReport{
					SpdmMeasurementResponse: &pb.SpdmMeasurementResponse{
						MeasurementRecord: &pb.MeasurementRecord{
							MeasurementBlocks: []*pb.MeasurementBlock{
								{
									Index: msr35Index + 1,
									DmtfMeasurement: &pb.DmtfMeasurement{
										Value: []byte("000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"),
									},
								},
							},
						},
						OpaqueData: &pb.OpaqueData{
							OpaqueFieldData: []*pb.OpaqueFieldData{
								{
									DataType: pb.OpaqueDataType_OPAQUE_FIELD_ID_NVDEC0_STATUS,
									Data:     &pb.OpaqueFieldData_Value{Value: []byte(disabledMsr35Value)},
								},
							},
						},
					},
				}
			},
			attestationType: abi.SWITCH,
			wantErr:         &MismatchedMeasurementsError{[]mismatchedMeasurement{{index: 35, goldenMeasurementValues: testGpuGoldenMeasurementsValues[35].Values, runtimeMeasurementValue: "303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030"}}},
		},
		{
			name: "nvdec0_status_enabled_skipMSRpMffalse_gpu",
			driverGoldenMeasurements: []rim.GoldenMeasurement{
				testGpuGoldenMeasurementsValues[msr35Index],
			},
			vbiosGoldenMeasurements: []rim.GoldenMeasurement{},
			attestationReportFunc: func() *pb.AttestationReport {
				return &pb.AttestationReport{
					SpdmMeasurementResponse: &pb.SpdmMeasurementResponse{
						MeasurementRecord: &pb.MeasurementRecord{
							MeasurementBlocks: []*pb.MeasurementBlock{
								{
									Index: msr35Index + 1,
									DmtfMeasurement: &pb.DmtfMeasurement{
										Value: []byte("000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"),
									},
								},
							},
						},
						OpaqueData: &pb.OpaqueData{
							OpaqueFieldData: []*pb.OpaqueFieldData{
								{
									DataType: pb.OpaqueDataType_OPAQUE_FIELD_ID_NVDEC0_STATUS,
									Data:     &pb.OpaqueFieldData_Value{Value: []byte("\xAA")},
								},
							},
						},
					},
				}
			},
			attestationType: abi.GPU,
			wantErr:         &MismatchedMeasurementsError{[]mismatchedMeasurement{{index: 35, goldenMeasurementValues: testGpuGoldenMeasurementsValues[35].Values, runtimeMeasurementValue: "303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030"}}},
		},
		{
			name: "vpr_disabled_skipMSRpMffalse_gpu",
			driverGoldenMeasurements: []rim.GoldenMeasurement{
				testGpuGoldenMeasurementsValues[msr35Index],
			},
			vbiosGoldenMeasurements: []rim.GoldenMeasurement{},
			attestationReportFunc: func() *pb.AttestationReport {
				return &pb.AttestationReport{
					SpdmMeasurementResponse: &pb.SpdmMeasurementResponse{
						MeasurementRecord: &pb.MeasurementRecord{
							MeasurementBlocks: []*pb.MeasurementBlock{
								{
									Index: msr35Index + 1,
									DmtfMeasurement: &pb.DmtfMeasurement{
										Value: []byte("000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"),
									},
								},
							},
						},
						OpaqueData: &pb.OpaqueData{
							OpaqueFieldData: []*pb.OpaqueFieldData{
								{
									DataType: pb.OpaqueDataType_OPAQUE_FIELD_ID_VPR,
									Data:     &pb.OpaqueFieldData_Value{Value: []byte(disabledMsr35Value)},
								},
							},
						},
					},
				}
			},
			attestationType: abi.GPU,
			wantErr:         &MismatchedMeasurementsError{[]mismatchedMeasurement{{index: 35, goldenMeasurementValues: testGpuGoldenMeasurementsValues[35].Values, runtimeMeasurementValue: "303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030"}}},
		},
		{
			name: "multiple_measurements_with_same_index_error",
			driverGoldenMeasurements: []rim.GoldenMeasurement{
				testGpuGoldenMeasurementsValues[3],
			},
			vbiosGoldenMeasurements: []rim.GoldenMeasurement{
				testGpuGoldenMeasurementsValues[3],
			},
			attestationReportFunc: func() *pb.AttestationReport {
				return &pb.AttestationReport{
					SpdmMeasurementResponse: &pb.SpdmMeasurementResponse{
						MeasurementRecord: &pb.MeasurementRecord{
							MeasurementBlocks: []*pb.MeasurementBlock{
								{
									Index: 3,
									DmtfMeasurement: &pb.DmtfMeasurement{
										Value: []byte("000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"),
									},
								},
							},
						},
					},
				}
			},
			attestationType: abi.GPU,
			wantErr:         &MultipleMeasurementsWithSameIndexError{index: 3},
		},
		{
			name:                     "no_golden_measurements_error",
			driverGoldenMeasurements: []rim.GoldenMeasurement{},
			vbiosGoldenMeasurements:  []rim.GoldenMeasurement{},
			attestationReportFunc:    defaultGpuAttestationReportFunc,
			attestationType:          abi.GPU,
			wantErr:                  &NoMeasurementsError{measurementType: "golden", dataSource: "RIM"},
		},
		{
			name: "no_runtime_measurements_error",
			driverGoldenMeasurements: []rim.GoldenMeasurement{
				testGpuGoldenMeasurementsValues[3],
			},
			vbiosGoldenMeasurements: []rim.GoldenMeasurement{
				testGpuGoldenMeasurementsValues[12],
			},
			attestationReportFunc: func() *pb.AttestationReport {
				return &pb.AttestationReport{
					SpdmMeasurementResponse: &pb.SpdmMeasurementResponse{
						MeasurementRecord: &pb.MeasurementRecord{
							MeasurementBlocks: []*pb.MeasurementBlock{},
						},
					},
				}
			},
			attestationType: abi.GPU,
			wantErr:         &NoMeasurementsError{measurementType: "runtime", dataSource: "attestation report"},
		},
		{
			name: "invalid_comparison_error",
			driverGoldenMeasurements: []rim.GoldenMeasurement{
				testGpuGoldenMeasurementsValues[3],
			},
			vbiosGoldenMeasurements: []rim.GoldenMeasurement{
				testGpuGoldenMeasurementsValues[12],
			},
			attestationReportFunc: func() *pb.AttestationReport {
				return &pb.AttestationReport{
					SpdmMeasurementResponse: &pb.SpdmMeasurementResponse{
						MeasurementRecord: &pb.MeasurementRecord{
							MeasurementBlocks: []*pb.MeasurementBlock{
								{
									Index: 3,
									DmtfMeasurement: &pb.DmtfMeasurement{
										Value: []byte("000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"),
									},
								},
							},
						},
					},
				}
			},
			attestationType: abi.GPU,
			wantErr:         &InvalidComparisonError{},
		},
		{
			name: "mismatch_error",
			driverGoldenMeasurements: []rim.GoldenMeasurement{
				testGpuGoldenMeasurementsValues[40],
			},
			vbiosGoldenMeasurements: []rim.GoldenMeasurement{
				testGpuGoldenMeasurementsValues[11],
			},
			attestationReportFunc: defaultGpuAttestationReportFunc,
			attestationType:       abi.GPU,
			wantErr:               &MismatchedMeasurementsError{[]mismatchedMeasurement{{index: 11, goldenMeasurementValues: testGpuGoldenMeasurementsValues[11].Values, runtimeMeasurementValue: "413d008cedd5526a79455a178154328ce960af252bdb06e7fe4080049add412488cac39ecf3d80efbdc6bdd363861773"}, {index: 40, goldenMeasurementValues: testGpuGoldenMeasurementsValues[40].Values, runtimeMeasurementValue: "9d2c6389c070dde430ffd510cad0c546fb9a73b9ee7a478fa804d2ab14c674487abdc7aa12d90215ced4f3678f2765fa"}}},
		},
	}

	for _, tc := range testcases {
		t.Run(tc.name, func(t *testing.T) {
			goldenMeasurements := map[RimType][]rim.GoldenMeasurement{
				Driver: tc.driverGoldenMeasurements,
				VBios:  tc.vbiosGoldenMeasurements,
			}
			got := doMeasurementsMatch(tc.attestationReportFunc(), Options{AttestationType: tc.attestationType, goldenMeasurements: goldenMeasurements})
			if diff := cmp.Diff(tc.wantErr, got, cmp.AllowUnexported(MismatchedMeasurementsError{}, mismatchedMeasurement{}, MultipleMeasurementsWithSameIndexError{}, NoMeasurementsError{})); diff != "" {
				t.Errorf("returned err: %v, wantErr %v (diff -wantErr, +got): %v", got, tc.wantErr, diff)
			}
		})
	}
}

func TestRuntimeMeasurements(t *testing.T) {
	testcases := []struct {
		name              string
		measurementBlocks []*pb.MeasurementBlock
	}{
		{
			name:              "empty_measurement_blocks",
			measurementBlocks: []*pb.MeasurementBlock{},
		},
		{
			name: "non_empty_measurement_blocks",
			measurementBlocks: []*pb.MeasurementBlock{
				{
					Index: 2,
					DmtfMeasurement: &pb.DmtfMeasurement{
						Value: []byte{0x00},
					},
				},
			},
		},
	}

	for _, tc := range testcases {
		t.Run(tc.name, func(t *testing.T) {
			got := runtimeMeasurements(tc.measurementBlocks)
			require.Equal(t, len(tc.measurementBlocks), len(got))
			if len(tc.measurementBlocks) > 0 {
				if _, exists := got[int(tc.measurementBlocks[0].GetIndex())-1]; !exists {
					t.Errorf("measurement block with index %v not found", tc.measurementBlocks[0].GetIndex())
				}
				require.Equal(t, hex.EncodeToString(tc.measurementBlocks[0].GetDmtfMeasurement().GetValue()), got[1])
			}
		})
	}
}

func TestCombineActiveDriverAndVBiosGoldenMeasurements(t *testing.T) {
	testcases := []struct {
		name                     string
		driverGoldenMeasurements []rim.GoldenMeasurement
		vbiosGoldenMeasurements  []rim.GoldenMeasurement
		count                    int
		wantErr                  error
	}{
		{
			name: "driver_and_vbios_golden_measurements",
			driverGoldenMeasurements: []rim.GoldenMeasurement{
				{
					Index:  1,
					Active: true,
				},
			},
			vbiosGoldenMeasurements: []rim.GoldenMeasurement{
				{
					Index:  2,
					Active: true,
				},
			},
			count:   2,
			wantErr: nil,
		},
		{
			name: "driver_active_golden_measurements",
			driverGoldenMeasurements: []rim.GoldenMeasurement{
				{
					Index:  1,
					Active: true,
				},
			},
			count:   1,
			wantErr: nil,
		},
		{
			name: "driver_inactive_golden_measurements",
			driverGoldenMeasurements: []rim.GoldenMeasurement{
				{
					Index:  1,
					Active: false,
				},
			},
			count:   0,
			wantErr: nil,
		},
		{
			name: "vbios_active_golden_measurements",
			vbiosGoldenMeasurements: []rim.GoldenMeasurement{
				{
					Index:  1,
					Active: true,
				},
			},
			count:   1,
			wantErr: nil,
		},
		{
			name: "vbios_inactive_golden_measurements",
			vbiosGoldenMeasurements: []rim.GoldenMeasurement{
				{
					Index:  1,
					Active: false,
				},
			},
			count:   0,
			wantErr: nil,
		},
		{
			name: "multiple_measurements_with_same_index",
			driverGoldenMeasurements: []rim.GoldenMeasurement{
				{
					Index:  1,
					Active: true,
				},
			},
			vbiosGoldenMeasurements: []rim.GoldenMeasurement{
				{
					Index:  1,
					Active: true,
				},
			},
			count:   0,
			wantErr: &MultipleMeasurementsWithSameIndexError{index: 1},
		},
	}

	for _, tc := range testcases {
		t.Run(tc.name, func(t *testing.T) {
			goldenMeasurements := map[RimType][]rim.GoldenMeasurement{Driver: tc.driverGoldenMeasurements, VBios: tc.vbiosGoldenMeasurements}
			got, err := combineActiveDriverAndVBiosGoldenMeasurements(goldenMeasurements)
			if err == nil {
				require.Equal(t, tc.count, len(got))
			}
			if diff := cmp.Diff(tc.wantErr, err, cmp.AllowUnexported(MultipleMeasurementsWithSameIndexError{})); diff != "" {
				t.Errorf("returned err: %v, wantErr %v (diff -wantErr, +got): %v", err, tc.wantErr, diff)
			}
		})
	}
}

func TestAttestationReport(t *testing.T) {
	invalidNonce, _ := hex.DecodeString("0000000000000000000000000000000000000000000000000000000000000000")
	invalidDriverVersion := "1.2.3.4"
	invalidVBiosVersion := "1.2.3f.4.01"
	rimDriverErr := fmt.Errorf("rim driver error")
	rimVbiosErr := fmt.Errorf("rim vbios error")
	measurementDriverErr := fmt.Errorf("measurement driver error")
	measurementVbiosErr := fmt.Errorf("measurement vbios error")
	opaqueDriverErr := fmt.Errorf("opaque records driver error")
	opaqueVbiosErr := fmt.Errorf("opaque records vbios error")

	defaultGpuAttestationReportFunc := func() (*pb.AttestationReport, error) {
		return abi.RawAttestationReportToProto(testdata.RawGpuAttestationReportTestData.RawAttestationReport, abi.GPU)
	}
	defaultSwitchAttestationReportFunc := func() (*pb.AttestationReport, error) {
		return abi.RawAttestationReportToProto(testdata.RawSwitchAttestationReportTestData.RawAttestationReport, abi.SWITCH)
	}
	errorAttestationReportFunc := func() (*pb.AttestationReport, error) {
		return nil, &abi.ParsingError{Context: "test", Info: "error"}
	}

	gpuDriverMeasurements := []rim.GoldenMeasurement{
		testGpuGoldenMeasurementsValues[3],
		testGpuGoldenMeasurementsValues[9],
		testGpuGoldenMeasurementsValues[14],
	}
	gpuVBiosMeasurements := []rim.GoldenMeasurement{
		testGpuGoldenMeasurementsValues[12],
		testGpuGoldenMeasurementsValues[13],
	}
	switchVBiosMeasurements := []rim.GoldenMeasurement{
		testSwitchGoldenMeasurementsValues[13],
		testSwitchGoldenMeasurementsValues[21],
	}

	testcases := []struct {
		name                  string
		nonce                 []byte
		driverVersion         string
		vbiosVersion          string
		attestationReportFunc func() (*pb.AttestationReport, error)
		attestationType       abi.AttestationType
		disableRefCheck       bool
		rimClient             rim.Client
		// Stubs for RIM path
		driverRIMDataErr      error
		vbiosRIMDataErr       error
		driverMeasurements    []rim.GoldenMeasurement
		driverMeasurementsErr error
		vbiosMeasurements     []rim.GoldenMeasurement
		vbiosMeasurementsErr  error
		driverOpaqueRecords   []rim.OpaqueRecord
		driverOpaqueErr       error
		vbiosOpaqueRecords    []rim.OpaqueRecord
		vbiosOpaqueErr        error
		// Expected results
		wantErr                   error
		wantDefaultRIMClientCalls int
	}{
		{
			name:                  "valid_match_gpu",
			nonce:                 testdata.RawGpuAttestationReportTestData.Nonce,
			driverVersion:         testdata.RawGpuAttestationReportTestData.DriverVersion,
			vbiosVersion:          testdata.RawGpuAttestationReportTestData.VBiosVersion,
			attestationReportFunc: defaultGpuAttestationReportFunc,
			attestationType:       abi.GPU,
			rimClient:             &test.MockRimClient{},
			driverMeasurements:    gpuDriverMeasurements,
			vbiosMeasurements:     gpuVBiosMeasurements,
			wantErr:               nil,
		},
		{
			name:                  "valid_match_switch",
			nonce:                 testdata.RawSwitchAttestationReportTestData.Nonce,
			vbiosVersion:          testdata.RawSwitchAttestationReportTestData.VBiosVersion,
			attestationReportFunc: defaultSwitchAttestationReportFunc,
			attestationType:       abi.SWITCH,
			rimClient:             &test.MockRimClient{},
			vbiosMeasurements:     switchVBiosMeasurements,
			wantErr:               nil,
		},
		{
			name:                      "valid_match_gpu_default_rim_client",
			nonce:                     testdata.RawGpuAttestationReportTestData.Nonce,
			driverVersion:             testdata.RawGpuAttestationReportTestData.DriverVersion,
			vbiosVersion:              testdata.RawGpuAttestationReportTestData.VBiosVersion,
			attestationReportFunc:     defaultGpuAttestationReportFunc,
			attestationType:           abi.GPU,
			driverMeasurements:        gpuDriverMeasurements,
			vbiosMeasurements:         gpuVBiosMeasurements,
			wantErr:                   nil,
			wantDefaultRIMClientCalls: 1,
		},
		{
			name:                  "disable_ref_check",
			nonce:                 testdata.RawGpuAttestationReportTestData.Nonce,
			driverVersion:         testdata.RawGpuAttestationReportTestData.DriverVersion,
			vbiosVersion:          testdata.RawGpuAttestationReportTestData.VBiosVersion,
			attestationReportFunc: defaultGpuAttestationReportFunc,
			rimClient:             &test.MockRimClient{},
			attestationType:       abi.GPU,
			disableRefCheck:       true,
			wantErr:               nil,
		},
		{
			name:                  "parse_attestation_report_error",
			attestationReportFunc: errorAttestationReportFunc,
			attestationType:       abi.GPU,
			wantErr:               &abi.ParsingError{Context: "test", Info: "error"},
		},
		{
			name:                  "nonce_mismatch_error_gpu",
			nonce:                 invalidNonce,
			driverVersion:         testdata.RawGpuAttestationReportTestData.DriverVersion,
			vbiosVersion:          testdata.RawGpuAttestationReportTestData.VBiosVersion,
			attestationReportFunc: defaultGpuAttestationReportFunc,
			attestationType:       abi.GPU,
			rimClient:             &test.MockRimClient{},
			wantErr:               &NonceMismatchError{actual: testdata.RawGpuAttestationReportTestData.Nonce, expected: invalidNonce},
		},
		{
			name:                  "driver_version_mismatch_error_gpu",
			nonce:                 testdata.RawGpuAttestationReportTestData.Nonce,
			driverVersion:         invalidDriverVersion,
			vbiosVersion:          testdata.RawGpuAttestationReportTestData.VBiosVersion,
			attestationReportFunc: defaultGpuAttestationReportFunc,
			attestationType:       abi.GPU,
			rimClient:             &test.MockRimClient{},
			wantErr:               &DriverVersionMismatchError{actual: testdata.RawGpuAttestationReportTestData.DriverVersion, expected: invalidDriverVersion},
		},
		{
			name:                  "vbios_version_mismatch_error_gpu",
			nonce:                 testdata.RawGpuAttestationReportTestData.Nonce,
			driverVersion:         testdata.RawGpuAttestationReportTestData.DriverVersion,
			vbiosVersion:          invalidVBiosVersion,
			attestationReportFunc: defaultGpuAttestationReportFunc,
			attestationType:       abi.GPU,
			rimClient:             &test.MockRimClient{},
			wantErr:               &VBiosVersionMismatchError{actual: testdata.RawGpuAttestationReportTestData.VBiosVersion, expected: invalidVBiosVersion},
		},
		{
			name:                  "nonce_mismatch_error_switch",
			nonce:                 invalidNonce,
			vbiosVersion:          testdata.RawSwitchAttestationReportTestData.VBiosVersion,
			attestationReportFunc: defaultSwitchAttestationReportFunc,
			attestationType:       abi.SWITCH,
			rimClient:             &test.MockRimClient{},
			vbiosMeasurements:     switchVBiosMeasurements,
			wantErr:               &NonceMismatchError{actual: testdata.RawSwitchAttestationReportTestData.Nonce, expected: invalidNonce},
		},
		{
			name:                  "vbios_version_mismatch_error_switch",
			nonce:                 testdata.RawSwitchAttestationReportTestData.Nonce,
			vbiosVersion:          invalidVBiosVersion,
			attestationReportFunc: defaultSwitchAttestationReportFunc,
			attestationType:       abi.SWITCH,
			rimClient:             &test.MockRimClient{},
			vbiosMeasurements:     switchVBiosMeasurements,
			wantErr:               &VBiosVersionMismatchError{actual: testdata.RawSwitchAttestationReportTestData.VBiosVersion, expected: invalidVBiosVersion},
		},
		{
			name:                  "measurement_mismatch_error_switch",
			nonce:                 testdata.RawSwitchAttestationReportTestData.Nonce,
			vbiosVersion:          testdata.RawSwitchAttestationReportTestData.VBiosVersion,
			attestationReportFunc: defaultSwitchAttestationReportFunc,
			attestationType:       abi.SWITCH,
			rimClient:             &test.MockRimClient{},
			vbiosMeasurements:     []rim.GoldenMeasurement{testGpuGoldenMeasurementsValues[11]},
			wantErr:               &MismatchedMeasurementsError{[]mismatchedMeasurement{{index: 11, goldenMeasurementValues: testGpuGoldenMeasurementsValues[11].Values, runtimeMeasurementValue: "d48958361c65b3be773140e83e8312cc860066f51524dc8d6f3cd255d2bcc30166c32e7529f4ec18ec2936ae385940e3"}}},
		},
		{
			name:                  "gpu_driver_rim_fetch_error",
			nonce:                 testdata.RawGpuAttestationReportTestData.Nonce,
			driverVersion:         testdata.RawGpuAttestationReportTestData.DriverVersion,
			vbiosVersion:          testdata.RawGpuAttestationReportTestData.VBiosVersion,
			attestationReportFunc: defaultGpuAttestationReportFunc,
			attestationType:       abi.GPU,
			rimClient:             &test.MockRimClient{},
			driverRIMDataErr:      rimDriverErr,
			wantErr:               rimDriverErr,
		},
		{
			name:                  "gpu_vbios_rim_fetch_error",
			nonce:                 testdata.RawGpuAttestationReportTestData.Nonce,
			driverVersion:         testdata.RawGpuAttestationReportTestData.DriverVersion,
			vbiosVersion:          testdata.RawGpuAttestationReportTestData.VBiosVersion,
			attestationReportFunc: defaultGpuAttestationReportFunc,
			attestationType:       abi.GPU,
			rimClient:             &test.MockRimClient{},
			vbiosRIMDataErr:       rimVbiosErr,
			wantErr:               rimVbiosErr,
		},
		{
			name:                  "switch_vbios_rim_fetch_error",
			nonce:                 testdata.RawSwitchAttestationReportTestData.Nonce,
			vbiosVersion:          testdata.RawSwitchAttestationReportTestData.VBiosVersion,
			attestationReportFunc: defaultSwitchAttestationReportFunc,
			attestationType:       abi.SWITCH,
			rimClient:             &test.MockRimClient{},
			vbiosRIMDataErr:       rimVbiosErr,
			wantErr:               rimVbiosErr,
		},
		{
			name:                  "gpu_driver_extract_measurement_error",
			nonce:                 testdata.RawGpuAttestationReportTestData.Nonce,
			driverVersion:         testdata.RawGpuAttestationReportTestData.DriverVersion,
			vbiosVersion:          testdata.RawGpuAttestationReportTestData.VBiosVersion,
			attestationReportFunc: defaultGpuAttestationReportFunc,
			attestationType:       abi.GPU,
			rimClient:             &test.MockRimClient{},
			driverMeasurementsErr: measurementDriverErr,
			wantErr:               measurementDriverErr,
		},
		{
			name:                  "gpu_vbios_extract_measurement_error",
			nonce:                 testdata.RawGpuAttestationReportTestData.Nonce,
			driverVersion:         testdata.RawGpuAttestationReportTestData.DriverVersion,
			vbiosVersion:          testdata.RawGpuAttestationReportTestData.VBiosVersion,
			attestationReportFunc: defaultGpuAttestationReportFunc,
			attestationType:       abi.GPU,
			rimClient:             &test.MockRimClient{},
			vbiosMeasurementsErr:  measurementVbiosErr,
			wantErr:               measurementVbiosErr,
		},
		{
			name:                  "switch_vbios_extract_measurement_error",
			nonce:                 testdata.RawSwitchAttestationReportTestData.Nonce,
			vbiosVersion:          testdata.RawSwitchAttestationReportTestData.VBiosVersion,
			attestationReportFunc: defaultSwitchAttestationReportFunc,
			attestationType:       abi.SWITCH,
			rimClient:             &test.MockRimClient{},
			vbiosMeasurementsErr:  measurementVbiosErr,
			wantErr:               measurementVbiosErr,
		},
		{
			name:                  "measurement_mismatch_error_gpu",
			nonce:                 testdata.RawGpuAttestationReportTestData.Nonce,
			driverVersion:         testdata.RawGpuAttestationReportTestData.DriverVersion,
			vbiosVersion:          testdata.RawGpuAttestationReportTestData.VBiosVersion,
			attestationReportFunc: defaultGpuAttestationReportFunc,
			attestationType:       abi.GPU,
			rimClient:             &test.MockRimClient{},
			driverMeasurements:    []rim.GoldenMeasurement{testGpuGoldenMeasurementsValues[40]},
			vbiosMeasurements:     []rim.GoldenMeasurement{testGpuGoldenMeasurementsValues[11]},
			wantErr:               &MismatchedMeasurementsError{[]mismatchedMeasurement{{index: 11, goldenMeasurementValues: testGpuGoldenMeasurementsValues[11].Values, runtimeMeasurementValue: "413d008cedd5526a79455a178154328ce960af252bdb06e7fe4080049add412488cac39ecf3d80efbdc6bdd363861773"}, {index: 40, goldenMeasurementValues: testGpuGoldenMeasurementsValues[40].Values, runtimeMeasurementValue: "9d2c6389c070dde430ffd510cad0c546fb9a73b9ee7a478fa804d2ab14c674487abdc7aa12d90215ced4f3678f2765fa"}}},
		},
		{
			name:                  "gpu_driver_extract_opaque_records_error",
			nonce:                 testdata.RawGpuAttestationReportTestData.Nonce,
			driverVersion:         testdata.RawGpuAttestationReportTestData.DriverVersion,
			vbiosVersion:          testdata.RawGpuAttestationReportTestData.VBiosVersion,
			attestationReportFunc: defaultGpuAttestationReportFunc,
			attestationType:       abi.GPU,
			rimClient:             &test.MockRimClient{},
			driverMeasurements:    gpuDriverMeasurements,
			vbiosMeasurements:     gpuVBiosMeasurements,
			driverOpaqueErr:       opaqueDriverErr,
			wantErr:               opaqueDriverErr,
		},
		{
			name:                  "gpu_vbios_extract_opaque_records_error",
			nonce:                 testdata.RawGpuAttestationReportTestData.Nonce,
			driverVersion:         testdata.RawGpuAttestationReportTestData.DriverVersion,
			vbiosVersion:          testdata.RawGpuAttestationReportTestData.VBiosVersion,
			attestationReportFunc: defaultGpuAttestationReportFunc,
			attestationType:       abi.GPU,
			rimClient:             &test.MockRimClient{},
			driverMeasurements:    gpuDriverMeasurements,
			vbiosMeasurements:     gpuVBiosMeasurements,
			vbiosOpaqueErr:        opaqueVbiosErr,
			wantErr:               opaqueVbiosErr,
		},
		{
			// The legacy GPU report has no field with the type ID 37, so a RIM that requires a
			// minimum SVN for it must fail the validation.
			name:                  "opaque_record_missing_in_report_error_gpu",
			nonce:                 testdata.RawGpuAttestationReportTestData.Nonce,
			driverVersion:         testdata.RawGpuAttestationReportTestData.DriverVersion,
			vbiosVersion:          testdata.RawGpuAttestationReportTestData.VBiosVersion,
			attestationReportFunc: defaultGpuAttestationReportFunc,
			attestationType:       abi.GPU,
			rimClient:             &test.MockRimClient{},
			driverMeasurements:    gpuDriverMeasurements,
			vbiosMeasurements:     gpuVBiosMeasurements,
			driverOpaqueRecords:   []rim.OpaqueRecord{{TypeID: 37, Name: "FSP_UCODE_SVN", MinSVN: 1}},
			wantErr:               &MismatchedOpaqueRecordsError{[]mismatchedOpaqueRecord{{typeID: 37, name: "FSP_UCODE_SVN", expectedSvn: 1, reason: "missing in attestation report"}}},
		},
		{
			name:                  "opaque_record_conflict_error_gpu",
			nonce:                 testdata.RawGpuAttestationReportTestData.Nonce,
			driverVersion:         testdata.RawGpuAttestationReportTestData.DriverVersion,
			vbiosVersion:          testdata.RawGpuAttestationReportTestData.VBiosVersion,
			attestationReportFunc: defaultGpuAttestationReportFunc,
			attestationType:       abi.GPU,
			rimClient:             &test.MockRimClient{},
			driverMeasurements:    gpuDriverMeasurements,
			vbiosMeasurements:     gpuVBiosMeasurements,
			driverOpaqueRecords:   []rim.OpaqueRecord{{TypeID: 37, Name: "FSP_UCODE_SVN", MinSVN: 1}},
			vbiosOpaqueRecords:    []rim.OpaqueRecord{{TypeID: 37, Name: "FSP_UCODE_SVN", MinSVN: 1}},
			wantErr:               &OpaqueRecordConflictError{typeID: 37, name: "FSP_UCODE_SVN"},
		},
		{
			// Opaque records apply only to GPU attestation.
			name:                  "opaque_records_not_read_for_switch",
			nonce:                 testdata.RawSwitchAttestationReportTestData.Nonce,
			vbiosVersion:          testdata.RawSwitchAttestationReportTestData.VBiosVersion,
			attestationReportFunc: defaultSwitchAttestationReportFunc,
			attestationType:       abi.SWITCH,
			rimClient:             &test.MockRimClient{},
			vbiosMeasurements:     switchVBiosMeasurements,
			driverOpaqueErr:       opaqueDriverErr,
			vbiosOpaqueErr:        opaqueVbiosErr,
			wantErr:               nil,
		},
	}

	for _, tc := range testcases {
		t.Run(tc.name, func(t *testing.T) {
			restoreUtilityFuncs(t)
			utility.DriverRIMData = func(_ context.Context, _ string, _ *pb.AttestationReport, client rim.Client, _ pb.GpuArchitectureType) (*rim.Data, error) {
				if client == nil {
					t.Errorf("DriverRIMData called with nil rim.Client")
				}
				return &rim.Data{}, tc.driverRIMDataErr
			}
			utility.GpuVbiosRIMData = func(_ context.Context, _ *pb.AttestationReport, client rim.Client) (*rim.Data, error) {
				if client == nil {
					t.Errorf("GpuVbiosRIMData called with nil rim.Client")
				}
				return &rim.Data{}, tc.vbiosRIMDataErr
			}
			utility.SwitchBiosRIMData = func(_ context.Context, _ *pb.AttestationReport, client rim.Client) (*rim.Data, error) {
				if client == nil {
					t.Errorf("SwitchBiosRIMData called with nil rim.Client")
				}
				return &rim.Data{}, tc.vbiosRIMDataErr
			}
			utility.DriverGoldenMeasurements = func(utility.RIMExtractor) ([]rim.GoldenMeasurement, error) {
				return tc.driverMeasurements, tc.driverMeasurementsErr
			}
			utility.VbiosGoldenMeasurements = func(utility.RIMExtractor) ([]rim.GoldenMeasurement, error) {
				return tc.vbiosMeasurements, tc.vbiosMeasurementsErr
			}
			utility.DriverOpaqueRecords = func(utility.OpaqueRecordExtractor) ([]rim.OpaqueRecord, error) {
				return tc.driverOpaqueRecords, tc.driverOpaqueErr
			}
			utility.VbiosOpaqueRecords = func(utility.OpaqueRecordExtractor) ([]rim.OpaqueRecord, error) {
				return tc.vbiosOpaqueRecords, tc.vbiosOpaqueErr
			}

			defaultRimClientCallCount := 0
			opts := Options{
				Nonce:              tc.nonce,
				DriverVersion:      tc.driverVersion,
				VBiosVersion:       tc.vbiosVersion,
				AttestationType:    tc.attestationType,
				DisableRefCheck:    tc.disableRefCheck,
				RimClient:          tc.rimClient,
				GpuArch:            pb.GpuArchitectureType_GPU_ARCHITECTURE_HOPPER,
				AllowUnverifiedRIM: true,
				parseAttestationReport: func(b []byte, at abi.AttestationType) (*pb.AttestationReport, error) {
					return tc.attestationReportFunc()
				},
				NewRimClient: func(httpClient *http.Client, serviceKey string) rim.Client {
					defaultRimClientCallCount++
					return &test.MockRimClient{ContentToReturn: []byte("<rim/>")}
				},
			}
			got := AttestationReport(context.Background(), nil, opts)
			if !cmp.Equal(tc.wantErr, got, cmp.Comparer(func(x, y error) bool {
				if x == nil || y == nil {
					return x == y
				}
				return x.Error() == y.Error()
			}), cmp.AllowUnexported(MismatchedMeasurementsError{}, mismatchedMeasurement{}, NonceMismatchError{}, DriverVersionMismatchError{}, VBiosVersionMismatchError{}, abi.ParsingError{}, MismatchedOpaqueRecordsError{}, mismatchedOpaqueRecord{}, OpaqueRecordConflictError{})) {
				t.Errorf("AttestationReport() error = %v, want %v", got, tc.wantErr)
			}
			if defaultRimClientCallCount != tc.wantDefaultRIMClientCalls {
				t.Errorf("AttestationReport() defaultRimClient call count mismatch: got %d, want %d", defaultRimClientCallCount, tc.wantDefaultRIMClientCalls)
			}
		})
	}
}

func TestDoOpaqueRecordsMatch(t *testing.T) {
	makeReportWithOpaqueFields := func(fields []*pb.OpaqueFieldData) *pb.AttestationReport {
		return &pb.AttestationReport{
			SpdmMeasurementResponse: &pb.SpdmMeasurementResponse{
				OpaqueData: &pb.OpaqueData{
					FormatVersion:   &pb.OpaqueDataFormatVersion{Major: 2, Minor: 0},
					OpaqueFieldData: fields,
				},
			},
		}
	}

	testCases := []struct {
		name         string
		driverOpaque []rim.OpaqueRecord
		vbiosOpaque  []rim.OpaqueRecord
		reportFields []*pb.OpaqueFieldData
		wantErr      error
	}{
		{
			name:    "no_golden_opaque_records",
			wantErr: nil,
		},
		{
			name: "min_svn_equal_and_greater_pass",
			driverOpaque: []rim.OpaqueRecord{
				{TypeID: 37, Name: "FSP_UCODE_SVN", MinSVN: 3, IncludeInResult: true},
			},
			vbiosOpaque: []rim.OpaqueRecord{
				{TypeID: 38, Name: "SEC2_UCODE_SVN", MinSVN: 2, IncludeInResult: false},
			},
			reportFields: []*pb.OpaqueFieldData{
				{
					RawDataType: 37,
					ValueType:   abi.MinSvnOpaqueValueType,
					Data:        &pb.OpaqueFieldData_Value{Value: []byte{0x03, 0x00}},
				},
				{
					RawDataType: 38,
					ValueType:   abi.MinSvnOpaqueValueType,
					Data:        &pb.OpaqueFieldData_Value{Value: []byte{0x05, 0x00}},
				},
			},
			wantErr: nil,
		},
		{
			name: "min_svn_below_floor_fails",
			driverOpaque: []rim.OpaqueRecord{
				{TypeID: 37, Name: "FSP_UCODE_SVN", MinSVN: 3, IncludeInResult: true},
			},
			reportFields: []*pb.OpaqueFieldData{
				{
					RawDataType: 37,
					ValueType:   abi.MinSvnOpaqueValueType,
					Data:        &pb.OpaqueFieldData_Value{Value: []byte{0x02, 0x00}},
				},
			},
			wantErr: &MismatchedOpaqueRecordsError{
				mismatchedRecords: []mismatchedOpaqueRecord{
					{
						typeID:       37,
						name:         "FSP_UCODE_SVN",
						expectedSvn:  3,
						runtimeValue: []byte{0x02, 0x00},
						reason:       "runtime SVN 2 is less than minimum SVN 3",
					},
				},
			},
		},
		{
			name: "missing_runtime_field_fails",
			driverOpaque: []rim.OpaqueRecord{
				{TypeID: 37, Name: "FSP_UCODE_SVN", MinSVN: 1, IncludeInResult: true},
			},
			reportFields: nil,
			wantErr: &MismatchedOpaqueRecordsError{
				mismatchedRecords: []mismatchedOpaqueRecord{
					{
						typeID:      37,
						name:        "FSP_UCODE_SVN",
						expectedSvn: 1,
						reason:      "missing in attestation report",
					},
				},
			},
		},
		{
			name: "wrong_value_type_fails",
			driverOpaque: []rim.OpaqueRecord{
				{TypeID: 37, Name: "FSP_UCODE_SVN", MinSVN: 1, IncludeInResult: true},
			},
			reportFields: []*pb.OpaqueFieldData{
				{
					RawDataType: 37,
					ValueType:   0x0086,
					Data:        &pb.OpaqueFieldData_Value{Value: []byte{0x05, 0x00}},
				},
			},
			wantErr: &MismatchedOpaqueRecordsError{
				mismatchedRecords: []mismatchedOpaqueRecord{
					{
						typeID:       37,
						name:         "FSP_UCODE_SVN",
						expectedSvn:  1,
						runtimeValue: []byte{0x05, 0x00},
						reason:       "unexpected value type 0x86 (want 0x87)",
					},
				},
			},
		},
		{
			name: "wrong_value_length_fails",
			driverOpaque: []rim.OpaqueRecord{
				{TypeID: 37, Name: "FSP_UCODE_SVN", MinSVN: 1, IncludeInResult: true},
			},
			reportFields: []*pb.OpaqueFieldData{
				{
					RawDataType: 37,
					ValueType:   abi.MinSvnOpaqueValueType,
					Data:        &pb.OpaqueFieldData_Value{Value: []byte{0x05}},
				},
			},
			wantErr: &MismatchedOpaqueRecordsError{
				mismatchedRecords: []mismatchedOpaqueRecord{
					{
						typeID:       37,
						name:         "FSP_UCODE_SVN",
						expectedSvn:  1,
						runtimeValue: []byte{0x05},
						reason:       "unexpected value length 1 (want 2)",
					},
				},
			},
		},
		{
			name: "value_longer_than_two_bytes_fails",
			driverOpaque: []rim.OpaqueRecord{
				{TypeID: 37, Name: "FSP_UCODE_SVN", MinSVN: 1, IncludeInResult: true},
			},
			reportFields: []*pb.OpaqueFieldData{
				{
					RawDataType: 37,
					ValueType:   abi.MinSvnOpaqueValueType,
					Data:        &pb.OpaqueFieldData_Value{Value: []byte{0x05, 0x00, 0x00}},
				},
			},
			wantErr: &MismatchedOpaqueRecordsError{
				mismatchedRecords: []mismatchedOpaqueRecord{
					{
						typeID:       37,
						name:         "FSP_UCODE_SVN",
						expectedSvn:  1,
						runtimeValue: []byte{0x05, 0x00, 0x00},
						reason:       "unexpected value length 3 (want 2)",
					},
				},
			},
		},
		{
			name: "conflicting_type_id_between_driver_and_vbios",
			driverOpaque: []rim.OpaqueRecord{
				{TypeID: 37, Name: "FSP_UCODE_SVN", MinSVN: 1},
			},
			vbiosOpaque: []rim.OpaqueRecord{
				{TypeID: 37, Name: "OTHER_SVN", MinSVN: 1},
			},
			wantErr: &OpaqueRecordConflictError{typeID: 37, name: "OTHER_SVN"},
		},
		{
			name: "conflicting_name_between_driver_and_vbios",
			driverOpaque: []rim.OpaqueRecord{
				{TypeID: 37, Name: "FSP_UCODE_SVN", MinSVN: 1},
			},
			vbiosOpaque: []rim.OpaqueRecord{
				{TypeID: 38, Name: "FSP_UCODE_SVN", MinSVN: 1},
			},
			wantErr: &OpaqueRecordConflictError{typeID: 38, name: "FSP_UCODE_SVN"},
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			opts := Options{
				AttestationType: abi.GPU,
				goldenOpaqueRecords: map[RimType][]rim.OpaqueRecord{
					Driver: tc.driverOpaque,
					VBios:  tc.vbiosOpaque,
				},
			}
			got := doOpaqueRecordsMatch(makeReportWithOpaqueFields(tc.reportFields), opts)
			if diff := cmp.Diff(tc.wantErr, got, cmp.AllowUnexported(MismatchedOpaqueRecordsError{}, mismatchedOpaqueRecord{}, OpaqueRecordConflictError{})); diff != "" {
				t.Errorf("doOpaqueRecordsMatch() diff (-want +got):\n%s", diff)
			}
		})
	}
}

// restoreUtilityFuncs restores, when the test ends, the utility functions that tests replace
// with stubs.
func restoreUtilityFuncs(t *testing.T) {
	t.Helper()
	driverRIMData, gpuVbiosRIMData, switchBiosRIMData := utility.DriverRIMData, utility.GpuVbiosRIMData, utility.SwitchBiosRIMData
	driverGoldenMeasurements, vbiosGoldenMeasurements := utility.DriverGoldenMeasurements, utility.VbiosGoldenMeasurements
	driverOpaqueRecords, vbiosOpaqueRecords := utility.DriverOpaqueRecords, utility.VbiosOpaqueRecords
	t.Cleanup(func() {
		utility.DriverRIMData, utility.GpuVbiosRIMData, utility.SwitchBiosRIMData = driverRIMData, gpuVbiosRIMData, switchBiosRIMData
		utility.DriverGoldenMeasurements, utility.VbiosGoldenMeasurements = driverGoldenMeasurements, vbiosGoldenMeasurements
		utility.DriverOpaqueRecords, utility.VbiosOpaqueRecords = driverOpaqueRecords, vbiosOpaqueRecords
	})
}

// rimWithOpaqueRecords returns the RIM file with the given name from the test data, with the
// given Resource elements appended to its Payload element.
func rimWithOpaqueRecords(t *testing.T, name string, resources ...string) []byte {
	t.Helper()
	rimBytes, err := testdata.ReadXMLFile(name)
	if err != nil {
		t.Fatalf("testdata.ReadXMLFile(%q) failed: %v", name, err)
	}
	if len(resources) == 0 {
		return rimBytes
	}
	const payloadEnd = "</ns0:Payload>"
	if bytes.Count(rimBytes, []byte(payloadEnd)) != 1 {
		t.Fatalf("RIM %q does not have exactly one %q", name, payloadEnd)
	}
	return bytes.Replace(rimBytes, []byte(payloadEnd), []byte(strings.Join(resources, "\n")+"\n"+payloadEnd), 1)
}

// opaqueRecordResource returns a RIM Resource element for an opaque data record.
func opaqueRecordResource(index int, name, minSvn string) string {
	return fmt.Sprintf(`<ns0:Resource xmlns:ns3=%q index="%d" active="True" name=%q ns3:minSvn=%q ns3:includeInResult="True"/>`, rim.OpaqueDataNamespace, index, name, minSvn)
}

// TestAttestationReportOpaqueRecordsFromRIM validates a real attestation report in the NVDAOD
// opaque data format against opaque data records that are read from real RIM files. The report
// parser, the RIM parser, and the extraction of the opaque data records are not stubbed. In the
// report, the opaque data field 37 (FSP_UCODE_SVN) is a MIN_SVN field with the value 0.
func TestAttestationReportOpaqueRecordsFromRIM(t *testing.T) {
	const (
		driverRIM = "rim/NV_GPU_DRIVER_GH100_550.90.07.xml"
		vbiosRIM  = "rim/NV_GPU_VBIOS_1010_0200_882_96009F0001.xml"
		// RIM index of the record for the opaque data field 37.
		fspUcodeSvnIndex = rim.OpaqueDataRIMIndexBase + 37
	)

	rawReport := testdata.NvdaodGpuAttestationReport
	report, err := abi.RawAttestationReportToProto(rawReport, abi.GPU)
	if err != nil {
		t.Fatalf("abi.RawAttestationReportToProto() failed: %v", err)
	}
	ofds := report.GetSpdmMeasurementResponse().GetOpaqueData().GetOpaqueFieldData()
	if svn := abi.ExtractOpaqueFieldByRawType(ofds, 37); svn == nil || !bytes.Equal(svn.GetValue(), []byte{0, 0}) {
		t.Fatalf("opaque data field 37 of the report = %v, want a field with the value [0 0]", svn)
	}
	driverVersion := string(bytes.TrimSuffix(abi.ExtractOpaqueValue(ofds, pb.OpaqueDataType_OPAQUE_FIELD_ID_DRIVER_VERSION), []byte{0}))
	vbiosVersion, err := utility.FormatVbiosVersion(abi.ExtractOpaqueValue(ofds, pb.OpaqueDataType_OPAQUE_FIELD_ID_VBIOS_VERSION), abi.GPU)
	if err != nil {
		t.Fatalf("utility.FormatVbiosVersion() failed: %v", err)
	}

	// The measurements of the test RIM files are for another driver and VBIOS, so the golden
	// measurements are taken from the report. This test is about the opaque data records.
	blocks := report.GetSpdmMeasurementResponse().GetMeasurementRecord().GetMeasurementBlocks()
	if len(blocks) < 2 {
		t.Fatalf("report has %d measurement blocks, want at least 2", len(blocks))
	}
	goldenMeasurement := func(block *pb.MeasurementBlock) []rim.GoldenMeasurement {
		value := block.GetDmtfMeasurement().GetValue()
		return []rim.GoldenMeasurement{{
			Values:       []string{hex.EncodeToString(value)},
			Index:        int(block.GetIndex()) - 1,
			Size:         len(value),
			Alternatives: 1,
			Active:       true,
		}}
	}

	testcases := []struct {
		name           string
		driverRecords  []string
		vbiosRecords   []string
		wantErrIs      error
		wantErrAs      any
		wantErrMessage string
	}{
		{
			name: "no_opaque_records_in_rims",
		},
		{
			name:          "min_svn_equal_to_runtime_svn",
			driverRecords: []string{opaqueRecordResource(fspUcodeSvnIndex, "FSP_UCODE_SVN", "0")},
		},
		{
			name:         "min_svn_equal_to_runtime_svn_in_vbios_rim",
			vbiosRecords: []string{opaqueRecordResource(fspUcodeSvnIndex, "FSP_UCODE_SVN", "0")},
		},
		{
			name:           "min_svn_greater_than_runtime_svn",
			driverRecords:  []string{opaqueRecordResource(fspUcodeSvnIndex, "FSP_UCODE_SVN", "1")},
			wantErrAs:      new(*MismatchedOpaqueRecordsError),
			wantErrMessage: "runtime SVN 0 is less than minimum SVN 1",
		},
		{
			name:           "min_svn_greater_than_runtime_svn_in_vbios_rim",
			vbiosRecords:   []string{opaqueRecordResource(fspUcodeSvnIndex, "FSP_UCODE_SVN", "1")},
			wantErrAs:      new(*MismatchedOpaqueRecordsError),
			wantErrMessage: "runtime SVN 0 is less than minimum SVN 1",
		},
		{
			name:           "malformed_min_svn",
			driverRecords:  []string{opaqueRecordResource(fspUcodeSvnIndex, "FSP_UCODE_SVN", "not_an_int")},
			wantErrIs:      rim.ErrRimSchemaValidationFailed,
			wantErrMessage: "invalid ns3:minSvn",
		},
		{
			name:           "malformed_min_svn_in_vbios_rim",
			vbiosRecords:   []string{opaqueRecordResource(fspUcodeSvnIndex, "FSP_UCODE_SVN", "not_an_int")},
			wantErrIs:      rim.ErrRimSchemaValidationFailed,
			wantErrMessage: "invalid ns3:minSvn",
		},
		{
			// The report has no opaque data field with the type ID 1000.
			name:           "record_for_field_missing_in_report",
			driverRecords:  []string{opaqueRecordResource(rim.OpaqueDataRIMIndexBase+1000, "UNKNOWN_SVN", "0")},
			wantErrAs:      new(*MismatchedOpaqueRecordsError),
			wantErrMessage: "missing in attestation report",
		},
		{
			// The opaque data field 3 (driver version) is not a MIN_SVN field.
			name:           "record_for_field_that_is_not_min_svn",
			driverRecords:  []string{opaqueRecordResource(rim.OpaqueDataRIMIndexBase+3, "DRIVER_VERSION", "0")},
			wantErrAs:      new(*MismatchedOpaqueRecordsError),
			wantErrMessage: "unexpected value type",
		},
		{
			name:           "same_record_in_driver_and_vbios_rims",
			driverRecords:  []string{opaqueRecordResource(fspUcodeSvnIndex, "FSP_UCODE_SVN", "0")},
			vbiosRecords:   []string{opaqueRecordResource(fspUcodeSvnIndex, "FSP_UCODE_SVN", "0")},
			wantErrAs:      new(*OpaqueRecordConflictError),
			wantErrMessage: "conflicting opaque record",
		},
	}

	for _, tc := range testcases {
		t.Run(tc.name, func(t *testing.T) {
			driverRIMData, err := rim.Parse(rimWithOpaqueRecords(t, driverRIM, tc.driverRecords...))
			if err != nil {
				t.Fatalf("rim.Parse(driver RIM) failed: %v", err)
			}
			vbiosRIMData, err := rim.Parse(rimWithOpaqueRecords(t, vbiosRIM, tc.vbiosRecords...))
			if err != nil {
				t.Fatalf("rim.Parse(VBIOS RIM) failed: %v", err)
			}

			restoreUtilityFuncs(t)
			utility.DriverRIMData = func(context.Context, string, *pb.AttestationReport, rim.Client, pb.GpuArchitectureType) (*rim.Data, error) {
				return driverRIMData, nil
			}
			utility.GpuVbiosRIMData = func(context.Context, *pb.AttestationReport, rim.Client) (*rim.Data, error) {
				return vbiosRIMData, nil
			}
			utility.DriverGoldenMeasurements = func(utility.RIMExtractor) ([]rim.GoldenMeasurement, error) {
				return goldenMeasurement(blocks[0]), nil
			}
			utility.VbiosGoldenMeasurements = func(utility.RIMExtractor) ([]rim.GoldenMeasurement, error) {
				return goldenMeasurement(blocks[1]), nil
			}

			got := AttestationReport(context.Background(), rawReport, Options{
				Nonce:              report.GetSpdmMeasurementRequest().GetNonce(),
				DriverVersion:      driverVersion,
				VBiosVersion:       vbiosVersion,
				AttestationType:    abi.GPU,
				RimClient:          &test.MockRimClient{},
				GpuArch:            pb.GpuArchitectureType_GPU_ARCHITECTURE_HOPPER,
				AllowUnverifiedRIM: true,
			})

			if tc.wantErrIs == nil && tc.wantErrAs == nil {
				if got != nil {
					t.Errorf("AttestationReport() error = %v, want nil", got)
				}
				return
			}
			if got == nil {
				t.Fatalf("AttestationReport() error = nil, want error containing %q", tc.wantErrMessage)
			}
			if tc.wantErrIs != nil && !errors.Is(got, tc.wantErrIs) {
				t.Errorf("AttestationReport() error = %v, want error that wraps %v", got, tc.wantErrIs)
			}
			if tc.wantErrAs != nil && !errors.As(got, tc.wantErrAs) {
				t.Errorf("AttestationReport() error = %v (%T), want error of type %T", got, got, tc.wantErrAs)
			}
			if !strings.Contains(got.Error(), tc.wantErrMessage) {
				t.Errorf("AttestationReport() error = %q, want substring %q", got.Error(), tc.wantErrMessage)
			}
		})
	}
}

func TestAttestationReportReadsFirstOpaqueField(t *testing.T) {
	nonce := []byte("test-nonce")
	testcases := []struct {
		name            string
		attestationType abi.AttestationType
		driverVersion   string
		vbiosVersion    string
		ofds            []*pb.OpaqueFieldData
		wantErr         error
	}{
		{
			name:            "driver_version_mismatch_first_copy_gpu",
			attestationType: abi.GPU,
			driverVersion:   "535.104.05",
			ofds: []*pb.OpaqueFieldData{
				{DataType: pb.OpaqueDataType_OPAQUE_FIELD_ID_DRIVER_VERSION, Data: &pb.OpaqueFieldData_Value{Value: []byte("999.99.99")}},
				{DataType: pb.OpaqueDataType_OPAQUE_FIELD_ID_DRIVER_VERSION, Data: &pb.OpaqueFieldData_Value{Value: []byte("535.104.05")}},
			},
			wantErr: &DriverVersionMismatchError{actual: "999.99.99", expected: "535.104.05"},
		},
		{
			name:            "driver_version_ignores_second_copy_gpu",
			attestationType: abi.GPU,
			driverVersion:   "535.104.05",
			vbiosVersion:    "04.03.02.01.05",
			ofds: []*pb.OpaqueFieldData{
				{DataType: pb.OpaqueDataType_OPAQUE_FIELD_ID_DRIVER_VERSION, Data: &pb.OpaqueFieldData_Value{Value: []byte("535.104.05")}},
				{DataType: pb.OpaqueDataType_OPAQUE_FIELD_ID_DRIVER_VERSION, Data: &pb.OpaqueFieldData_Value{Value: []byte("999.99.99")}},
				{DataType: pb.OpaqueDataType_OPAQUE_FIELD_ID_VBIOS_VERSION, Data: &pb.OpaqueFieldData_Value{Value: []byte{0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08}}},
			},
			wantErr: nil,
		},
		{
			name:            "vbios_version_mismatch_first_copy_gpu",
			attestationType: abi.GPU,
			driverVersion:   "535.104.05",
			vbiosVersion:    "04.03.02.01.05",
			ofds: []*pb.OpaqueFieldData{
				{DataType: pb.OpaqueDataType_OPAQUE_FIELD_ID_DRIVER_VERSION, Data: &pb.OpaqueFieldData_Value{Value: []byte("535.104.05")}},
				{DataType: pb.OpaqueDataType_OPAQUE_FIELD_ID_VBIOS_VERSION, Data: &pb.OpaqueFieldData_Value{Value: []byte{0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18}}},
				{DataType: pb.OpaqueDataType_OPAQUE_FIELD_ID_VBIOS_VERSION, Data: &pb.OpaqueFieldData_Value{Value: []byte{0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08}}},
			},
			wantErr: &VBiosVersionMismatchError{actual: "14.13.12.11.15", expected: "04.03.02.01.05"},
		},
		{
			name:            "vbios_version_ignores_malformed_second_copy_gpu",
			attestationType: abi.GPU,
			driverVersion:   "535.104.05",
			vbiosVersion:    "04.03.02.01.05",
			ofds: []*pb.OpaqueFieldData{
				{DataType: pb.OpaqueDataType_OPAQUE_FIELD_ID_DRIVER_VERSION, Data: &pb.OpaqueFieldData_Value{Value: []byte("535.104.05")}},
				{DataType: pb.OpaqueDataType_OPAQUE_FIELD_ID_VBIOS_VERSION, Data: &pb.OpaqueFieldData_Value{Value: []byte{0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08}}},
				{DataType: pb.OpaqueDataType_OPAQUE_FIELD_ID_VBIOS_VERSION, Data: &pb.OpaqueFieldData_Value{Value: []byte{0x01}}},
			},
			wantErr: nil,
		},
		{
			name:            "vbios_version_mismatch_first_copy_switch",
			attestationType: abi.SWITCH,
			vbiosVersion:    "96.10.6D.00.01",
			ofds: []*pb.OpaqueFieldData{
				{DataType: pb.OpaqueDataType_OPAQUE_FIELD_ID_VBIOS_VERSION, Data: &pb.OpaqueFieldData_Value{Value: []byte("99.99.99.99.99")}},
				{DataType: pb.OpaqueDataType_OPAQUE_FIELD_ID_VBIOS_VERSION, Data: &pb.OpaqueFieldData_Value{Value: []byte("96.10.6D.00.01")}},
			},
			wantErr: &VBiosVersionMismatchError{actual: "99.99.99.99.99", expected: "96.10.6D.00.01"},
		},
		{
			name:            "vbios_version_ignores_second_copy_switch",
			attestationType: abi.SWITCH,
			vbiosVersion:    "96.10.6D.00.01",
			ofds: []*pb.OpaqueFieldData{
				{DataType: pb.OpaqueDataType_OPAQUE_FIELD_ID_VBIOS_VERSION, Data: &pb.OpaqueFieldData_Value{Value: []byte("96.10.6D.00.01")}},
				{DataType: pb.OpaqueDataType_OPAQUE_FIELD_ID_VBIOS_VERSION, Data: &pb.OpaqueFieldData_Value{Value: []byte("99.99.99.99.99")}},
			},
			wantErr: nil,
		},
	}

	for _, tc := range testcases {
		t.Run(tc.name, func(t *testing.T) {
			report := &pb.AttestationReport{
				SpdmMeasurementRequest:  &pb.SpdmMeasurementRequest{Nonce: nonce},
				SpdmMeasurementResponse: &pb.SpdmMeasurementResponse{OpaqueData: &pb.OpaqueData{OpaqueFieldData: tc.ofds}},
			}
			got := AttestationReport(t.Context(), nil, Options{
				Nonce:           nonce,
				DriverVersion:   tc.driverVersion,
				VBiosVersion:    tc.vbiosVersion,
				AttestationType: tc.attestationType,
				DisableRefCheck: true,
				parseAttestationReport: func([]byte, abi.AttestationType) (*pb.AttestationReport, error) {
					return report, nil
				},
			})
			if diff := cmp.Diff(tc.wantErr, got, cmp.AllowUnexported(DriverVersionMismatchError{}, VBiosVersionMismatchError{})); diff != "" {
				t.Errorf("AttestationReport() with opaque fields %v error mismatch (-want +got):\n%s", tc.ofds, diff)
			}
		})
	}
}

func TestAttestationReportMalformedVBIOSVersion(t *testing.T) {
	nonce := []byte("test-nonce")
	const driverVersion = "535.104.05"
	testcases := []struct {
		name     string
		rawVBIOS []byte
	}{
		{
			name:     "one_byte",
			rawVBIOS: []byte{0x01},
		},
		{
			name:     "zero_bytes",
			rawVBIOS: []byte{},
		},
	}

	for _, tc := range testcases {
		t.Run(tc.name, func(t *testing.T) {
			report := &pb.AttestationReport{
				SpdmMeasurementRequest: &pb.SpdmMeasurementRequest{Nonce: nonce},
				SpdmMeasurementResponse: &pb.SpdmMeasurementResponse{OpaqueData: &pb.OpaqueData{OpaqueFieldData: []*pb.OpaqueFieldData{
					{DataType: pb.OpaqueDataType_OPAQUE_FIELD_ID_DRIVER_VERSION, Data: &pb.OpaqueFieldData_Value{Value: []byte(driverVersion)}},
					{DataType: pb.OpaqueDataType_OPAQUE_FIELD_ID_VBIOS_VERSION, Data: &pb.OpaqueFieldData_Value{Value: tc.rawVBIOS}},
				}}},
			}

			err := AttestationReport(t.Context(), nil, Options{
				Nonce:           nonce,
				DriverVersion:   driverVersion,
				VBiosVersion:    "96.00.9F.00.01",
				AttestationType: abi.GPU,
				DisableRefCheck: true,
				parseAttestationReport: func([]byte, abi.AttestationType) (*pb.AttestationReport, error) {
					return report, nil
				},
			})
			if !errors.Is(err, utility.ErrInvalidVBIOSVersion) {
				t.Errorf("AttestationReport() with GPU VBIOS bytes %x error = %v, want %v", tc.rawVBIOS, err, utility.ErrInvalidVBIOSVersion)
			}
		})
	}
}

func TestAttestationReportVerifiedRIMs(t *testing.T) {
	validTime, err := time.Parse(time.RFC3339, "2025-09-21T00:00:00Z")
	require.NoError(t, err)

	verifyOpts := verify.Options{
		DisableOCSPCheck: true,
		Now: &verify.TimeSet{
			RIMCertChain:     validTime,
			RIMOCSPCertChain: validTime,
		},
	}

	driverRimXML, err := testdata.ReadXMLFile("rim/NV_GPU_DRIVER_GH100_550.90.07.xml")
	require.NoError(t, err)
	vbiosRimXML, err := testdata.ReadXMLFile("rim/NV_GPU_VBIOS_1010_0200_882_96009F0001.xml")
	require.NoError(t, err)

	_, verifiedDriverRIM, err := verify.RIM(t.Context(), testdata.ExpectedGpuDriverRimFileID, []byte(driverRimXML), testdata.RawGpuAttestationReportTestData.DriverVersion, verifyOpts)
	require.NoError(t, err)
	_, verifiedVbiosRIM, err := verify.RIM(t.Context(), testdata.ExpectedGpuVbiosRimFileID, []byte(vbiosRimXML), testdata.RawGpuAttestationReportTestData.VBiosVersion, verifyOpts)
	require.NoError(t, err)
	_, wrongIDDriverRIM, err := verify.RIM(t.Context(), "NV_GPU_DRIVER_GH100_999.99.99", []byte(driverRimXML), testdata.RawGpuAttestationReportTestData.DriverVersion, verifyOpts)
	require.NoError(t, err)
	_, wrongIDVbiosRIM, err := verify.RIM(t.Context(), "NV_GPU_VBIOS_1010_0200_882_0000000000", []byte(vbiosRimXML), testdata.RawGpuAttestationReportTestData.VBiosVersion, verifyOpts)
	require.NoError(t, err)

	newFailingClient := func(t *testing.T) rim.Client {
		t.Helper()
		return &test.MockRimClient{
			FetchRIMFunc: func(ctx context.Context, rimID string) ([]byte, error) {
				t.Errorf("unexpected FetchRIM(%q) call when verified RIMs should be reused or fail closed", rimID)
				return nil, fmt.Errorf("unexpected fetch %q", rimID)
			},
		}
	}

	baseGPUOpts := func(t *testing.T) Options {
		t.Helper()
		return Options{
			Nonce:           testdata.RawGpuAttestationReportTestData.Nonce,
			DriverVersion:   testdata.RawGpuAttestationReportTestData.DriverVersion,
			VBiosVersion:    testdata.RawGpuAttestationReportTestData.VBiosVersion,
			AttestationType: abi.GPU,
			GpuArch:         pb.GpuArchitectureType_GPU_ARCHITECTURE_HOPPER,
			RimClient:       newFailingClient(t),
		}
	}

	t.Run("gpu_succeeds_with_verified_rims_and_zero_fetches", func(t *testing.T) {
		opts := baseGPUOpts(t)
		opts.VerifiedDriverRIM = verifiedDriverRIM
		opts.VerifiedVbiosRIM = verifiedVbiosRIM
		err := AttestationReport(t.Context(), testdata.RawGpuAttestationReportTestData.RawAttestationReport, opts)
		require.NoError(t, err)
	})

	t.Run("gpu_fails_closed_without_verified_rims", func(t *testing.T) {
		err := AttestationReport(t.Context(), testdata.RawGpuAttestationReportTestData.RawAttestationReport, baseGPUOpts(t))
		require.ErrorIs(t, err, ErrUnverifiedRIM)
	})

	t.Run("gpu_fails_closed_when_vbios_rim_missing", func(t *testing.T) {
		opts := baseGPUOpts(t)
		opts.VerifiedDriverRIM = verifiedDriverRIM
		err := AttestationReport(t.Context(), testdata.RawGpuAttestationReportTestData.RawAttestationReport, opts)
		require.ErrorIs(t, err, ErrUnverifiedRIM)
	})

	t.Run("gpu_fails_closed_on_zero_value_verified_driver_rim", func(t *testing.T) {
		opts := baseGPUOpts(t)
		opts.VerifiedDriverRIM = &verify.VerifiedRIM{}
		opts.VerifiedVbiosRIM = verifiedVbiosRIM
		err := AttestationReport(t.Context(), testdata.RawGpuAttestationReportTestData.RawAttestationReport, opts)
		require.ErrorIs(t, err, ErrUnverifiedRIM)
	})

	t.Run("gpu_fails_closed_on_zero_value_verified_vbios_rim", func(t *testing.T) {
		opts := baseGPUOpts(t)
		opts.VerifiedDriverRIM = verifiedDriverRIM
		opts.VerifiedVbiosRIM = &verify.VerifiedRIM{}
		err := AttestationReport(t.Context(), testdata.RawGpuAttestationReportTestData.RawAttestationReport, opts)
		require.ErrorIs(t, err, ErrUnverifiedRIM)
	})

	t.Run("gpu_rejects_mismatched_driver_rim_file_id", func(t *testing.T) {
		opts := baseGPUOpts(t)
		opts.VerifiedDriverRIM = wrongIDDriverRIM
		opts.VerifiedVbiosRIM = verifiedVbiosRIM
		err := AttestationReport(t.Context(), testdata.RawGpuAttestationReportTestData.RawAttestationReport, opts)
		var mismatchErr *RIMFileIDMismatchError
		require.ErrorAs(t, err, &mismatchErr)
		require.Contains(t, mismatchErr.Error(), "NV_GPU_DRIVER_GH100_999.99.99")
		require.Contains(t, mismatchErr.Error(), testdata.ExpectedGpuDriverRimFileID)
	})

	t.Run("gpu_rejects_mismatched_vbios_rim_file_id", func(t *testing.T) {
		opts := baseGPUOpts(t)
		opts.VerifiedDriverRIM = verifiedDriverRIM
		opts.VerifiedVbiosRIM = wrongIDVbiosRIM
		err := AttestationReport(t.Context(), testdata.RawGpuAttestationReportTestData.RawAttestationReport, opts)
		var mismatchErr *RIMFileIDMismatchError
		require.ErrorAs(t, err, &mismatchErr)
		require.Contains(t, mismatchErr.Error(), "NV_GPU_VBIOS_1010_0200_882_0000000000")
		require.Contains(t, mismatchErr.Error(), testdata.ExpectedGpuVbiosRimFileID)
	})

	t.Run("switch_succeeds_with_verified_rim_and_zero_fetches", func(t *testing.T) {
		restoreUtilityFuncs(t)
		const switchFileID = "NV_SWITCH_BIOS_5612_0002_890_96106D0001"
		_, verifiedSwitchRIM, err := verify.RIM(t.Context(), switchFileID, []byte(vbiosRimXML), testdata.RawGpuAttestationReportTestData.VBiosVersion, verifyOpts)
		require.NoError(t, err)

		reportProto, err := abi.RawAttestationReportToProto(testdata.RawSwitchAttestationReportTestData.RawAttestationReport, abi.SWITCH)
		require.NoError(t, err)
		var wantMeasurements []rim.GoldenMeasurement
		for _, block := range reportProto.GetSpdmMeasurementResponse().GetMeasurementRecord().GetMeasurementBlocks() {
			wantMeasurements = append(wantMeasurements, rim.GoldenMeasurement{
				Component:    "switch",
				Values:       []string{hex.EncodeToString(block.GetDmtfMeasurement().GetValue())},
				Index:        int(block.GetIndex()) - 1,
				Size:         len(block.GetDmtfMeasurement().GetValue()),
				Alternatives: 1,
				Active:       true,
			})
		}

		var gotExtractor utility.RIMExtractor
		utility.VbiosGoldenMeasurements = func(ext utility.RIMExtractor) ([]rim.GoldenMeasurement, error) {
			gotExtractor = ext
			return wantMeasurements, nil
		}

		err = AttestationReport(t.Context(), testdata.RawSwitchAttestationReportTestData.RawAttestationReport, Options{
			Nonce:            testdata.RawSwitchAttestationReportTestData.Nonce,
			VBiosVersion:     testdata.RawSwitchAttestationReportTestData.VBiosVersion,
			AttestationType:  abi.SWITCH,
			VerifiedVbiosRIM: verifiedSwitchRIM,
			RimClient:        newFailingClient(t),
		})
		require.NoError(t, err)
		require.Equal(t, verifiedSwitchRIM, gotExtractor)
	})

	t.Run("switch_fails_closed_without_verified_rim", func(t *testing.T) {
		err := AttestationReport(t.Context(), testdata.RawSwitchAttestationReportTestData.RawAttestationReport, Options{
			Nonce:           testdata.RawSwitchAttestationReportTestData.Nonce,
			VBiosVersion:    testdata.RawSwitchAttestationReportTestData.VBiosVersion,
			AttestationType: abi.SWITCH,
			RimClient:       newFailingClient(t),
		})
		require.ErrorIs(t, err, ErrUnverifiedRIM)
	})

	t.Run("switch_fails_closed_on_zero_value_verified_rim", func(t *testing.T) {
		err := AttestationReport(t.Context(), testdata.RawSwitchAttestationReportTestData.RawAttestationReport, Options{
			Nonce:            testdata.RawSwitchAttestationReportTestData.Nonce,
			VBiosVersion:     testdata.RawSwitchAttestationReportTestData.VBiosVersion,
			AttestationType:  abi.SWITCH,
			VerifiedVbiosRIM: &verify.VerifiedRIM{},
			RimClient:        newFailingClient(t),
		})
		require.ErrorIs(t, err, ErrUnverifiedRIM)
	})

	t.Run("switch_rejects_mismatched_bios_rim_file_id", func(t *testing.T) {
		err := AttestationReport(t.Context(), testdata.RawSwitchAttestationReportTestData.RawAttestationReport, Options{
			Nonce:            testdata.RawSwitchAttestationReportTestData.Nonce,
			VBiosVersion:     testdata.RawSwitchAttestationReportTestData.VBiosVersion,
			AttestationType:  abi.SWITCH,
			VerifiedVbiosRIM: wrongIDVbiosRIM,
			RimClient:        newFailingClient(t),
		})
		var mismatchErr *RIMFileIDMismatchError
		require.ErrorAs(t, err, &mismatchErr)
		require.Contains(t, mismatchErr.Error(), "switch BIOS")
		require.Contains(t, mismatchErr.Error(), "NV_SWITCH_BIOS_5612_0002_890_96106D0001")
	})
}

func TestDoMeasurementsMatchReadsFirstNVDEC0Status(t *testing.T) {
	measurementValue := make([]byte, 48)
	testcases := []struct {
		name     string
		statuses []string
		wantErr  error
	}{
		{
			name:     "enabled_then_disabled_checks_msr35",
			statuses: []string{enabledMsr35Value, disabledMsr35Value},
			wantErr: &MismatchedMeasurementsError{[]mismatchedMeasurement{{
				index:                   msr35Index,
				goldenMeasurementValues: testGpuGoldenMeasurementsValues[msr35Index].Values,
				runtimeMeasurementValue: "000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000",
			}}},
		},
		{
			name:     "disabled_then_enabled_skips_msr35",
			statuses: []string{disabledMsr35Value, enabledMsr35Value},
			wantErr:  nil,
		},
	}

	for _, tc := range testcases {
		t.Run(tc.name, func(t *testing.T) {
			var ofds []*pb.OpaqueFieldData
			for _, status := range tc.statuses {
				ofds = append(ofds, &pb.OpaqueFieldData{
					DataType: pb.OpaqueDataType_OPAQUE_FIELD_ID_NVDEC0_STATUS,
					Data:     &pb.OpaqueFieldData_Value{Value: []byte(status)},
				})
			}
			report := &pb.AttestationReport{
				SpdmMeasurementResponse: &pb.SpdmMeasurementResponse{
					MeasurementRecord: &pb.MeasurementRecord{
						MeasurementBlocks: []*pb.MeasurementBlock{{
							Index:           msr35Index + 1,
							DmtfMeasurement: &pb.DmtfMeasurement{Value: measurementValue},
						}},
					},
					OpaqueData: &pb.OpaqueData{OpaqueFieldData: ofds},
				},
			}
			got := doMeasurementsMatch(report, Options{
				AttestationType: abi.GPU,
				goldenMeasurements: map[RimType][]rim.GoldenMeasurement{
					Driver: {testGpuGoldenMeasurementsValues[msr35Index]},
					VBios:  {},
				},
			})
			if diff := cmp.Diff(tc.wantErr, got, cmp.AllowUnexported(MismatchedMeasurementsError{}, mismatchedMeasurement{})); diff != "" {
				t.Errorf("doMeasurementsMatch() with NVDEC0 statuses %x error mismatch (-want +got):\n%s", tc.statuses, diff)
			}
		})
	}
}
