package utility

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/google/go-cmp/cmp"
	"github.com/google/go-nvattest-tools/abi"
	pb "github.com/google/go-nvattest-tools/proto/nvattest"
	"github.com/google/go-nvattest-tools/server/rim"
	"github.com/google/go-nvattest-tools/testing/testdata"
	mock "github.com/google/go-nvattest-tools/testing"
)

func TestReadFieldAsLittleEndian(t *testing.T) {
	data := []byte{0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08}
	got := readFieldAsLittleEndian(data)
	want := "0807060504030201"
	if got != want {
		t.Errorf("readFieldAsLittleEndian(%v) = %v, want %v", data, got, want)
	}
}

func TestFormatVbiosVersion(t *testing.T) {
	tests := []struct {
		name    string
		version []byte
		mode    abi.AttestationType
		want    string
	}{
		{name: "gpu_two_bytes", version: []byte{0xaa, 0xbb}, mode: abi.GPU, want: "aa.bb"},
		{name: "gpu_four_bytes", version: []byte{0x01, 0x02, 0x03, 0x04}, mode: abi.GPU, want: "02.01.03"},
		{name: "gpu_six_bytes", version: []byte{0x01, 0x02, 0x03, 0x04, 0x05, 0x06}, mode: abi.GPU, want: "03.02.01.04"},
		{name: "gpu_eight_bytes", version: []byte{0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08}, mode: abi.GPU, want: "04.03.02.01.05"},
		{name: "switch", version: []byte("96.10.6D.00.01"), mode: abi.SWITCH, want: "96.10.6D.00.01"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got, err := FormatVbiosVersion(tc.version, tc.mode)
			if err != nil {
				t.Fatalf("FormatVbiosVersion(%v, %v) failed: %v", tc.version, tc.mode, err)
			}
			if got != tc.want {
				t.Errorf("FormatVbiosVersion(%v, %v) = %q, want %q", tc.version, tc.mode, got, tc.want)
			}
		})
	}
}

func TestFormatVbiosVersionError(t *testing.T) {
	tests := []struct {
		name    string
		version []byte
		mode    abi.AttestationType
	}{
		{name: "gpu_empty", version: nil, mode: abi.GPU},
		{name: "gpu_one_byte", version: []byte{0x01}, mode: abi.GPU},
		{name: "gpu_three_bytes", version: []byte{0x01, 0x02, 0x03}, mode: abi.GPU},
		// Field from a fuzzer crash input.
		{name: "gpu_five_bytes", version: []byte{0x30, 0x00, 0x00, 0x00, 0x00}, mode: abi.GPU},
		{name: "unsupported_mode", version: []byte{0x01, 0x02}, mode: abi.AttestationType(99)},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got, err := FormatVbiosVersion(tc.version, tc.mode); err == nil {
				t.Errorf("FormatVbiosVersion(%v, %v) = %q, want error", tc.version, tc.mode, got)
			}
		})
	}
}

func TestFormatVbiosVersionInvalidLengthError(t *testing.T) {
	_, err := FormatVbiosVersion([]byte{0x01}, abi.GPU)
	if !errors.Is(err, ErrInvalidVBIOSVersion) {
		t.Errorf("FormatVbiosVersion([]byte{0x01}, abi.GPU) error = %v, want %v", err, ErrInvalidVBIOSVersion)
	}
}

func TestFormatVbiosVersionUnsupportedModeErrorType(t *testing.T) {
	mode := abi.AttestationType(99)
	_, err := FormatVbiosVersion([]byte{0x01, 0x02}, mode)
	var typeErr *abi.UnsupportedAttestationTypeError
	if !errors.As(err, &typeErr) {
		t.Errorf("FormatVbiosVersion(_, %v) error = %v, want *abi.UnsupportedAttestationTypeError", mode, err)
	}
}

// FuzzFormatVbiosVersion is a property test for the GPU VBIOS version formatter.
func FuzzFormatVbiosVersion(f *testing.F) {
	report, err := abi.RawAttestationReportToProto(testdata.RawGpuAttestationReportTestData.RawAttestationReport, abi.GPU)
	if err != nil {
		f.Fatalf("RawAttestationReportToProto() failed: %v", err)
	}
	f.Add(abi.ExtractOpaqueValue(report.GetSpdmMeasurementResponse().GetOpaqueData().GetOpaqueFieldData(), pb.OpaqueDataType_OPAQUE_FIELD_ID_VBIOS_VERSION))
	f.Add([]byte{})

	// The switch path converts the bytes to a string and has no branches to fuzz.
	f.Fuzz(func(t *testing.T, version []byte) {
		got, err := FormatVbiosVersion(version, abi.GPU)
		valid := len(version) >= 2 && len(version)%2 == 0
		if (err == nil) != valid {
			t.Fatalf("FormatVbiosVersion(%x, GPU) error = %v, want error only for odd or short input", version, err)
		}
		if err == nil && len(got) != 3*len(version)/2+2 {
			t.Errorf("FormatVbiosVersion(%x, GPU) = %q, want length %d", version, got, 3*len(version)/2+2)
		}
	})
}

func TestDriverRIMFileID(t *testing.T) {
	tests := []struct {
		name                string
		driverVersion       string
		opaqueFieldDataList []*pb.OpaqueFieldData
		gpuArch             pb.GpuArchitectureType
		want                string
		wantErr             bool
		wantErrSubstring    string
	}{
		{
			name:          "HopperArch",
			driverVersion: "535.104.05",
			gpuArch:       pb.GpuArchitectureType_GPU_ARCHITECTURE_HOPPER,
			want:          "NV_GPU_DRIVER_GH100_535.104.05",
			wantErr:       false,
		},
		{
			name:          "BlackwellArchWithChipInfo",
			driverVersion: "550.0.0",
			opaqueFieldDataList: []*pb.OpaqueFieldData{
				{
					DataType: pb.OpaqueDataType_OPAQUE_FIELD_ID_CHIP_INFO,
					Data:     &pb.OpaqueFieldData_Value{Value: []byte("GB200")},
				},
			},
			gpuArch: pb.GpuArchitectureType_GPU_ARCHITECTURE_BLACKWELL,
			want:    "NV_GPU_CC_DRIVER_GB200_550.0.0",
			wantErr: false,
		},
		{
			name:                "BlackwellArchNoChipInfo",
			driverVersion:       "550.0.2",
			opaqueFieldDataList: []*pb.OpaqueFieldData{},
			gpuArch:             pb.GpuArchitectureType_GPU_ARCHITECTURE_BLACKWELL,
			want:                "NV_GPU_CC_DRIVER__550.0.2",
			wantErr:             false,
		},
		{
			name:             "UnsupportedArch",
			driverVersion:    "123.45",
			gpuArch:          pb.GpuArchitectureType_GPU_ARCHITECTURE_PASCAL,
			want:             "",
			wantErr:          true,
			wantErrSubstring: "unsupported GPU architecture: GPU_ARCHITECTURE_PASCAL",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got, err := driverRIMFileID(tc.driverVersion, tc.opaqueFieldDataList, tc.gpuArch)

			if tc.wantErr {
				if err == nil {
					t.Errorf("driverRIMFileID(%q, %v, %q) succeeded, want error", tc.driverVersion, tc.opaqueFieldDataList, tc.gpuArch)
				} else if tc.wantErrSubstring != "" && !strings.Contains(err.Error(), tc.wantErrSubstring) {
					t.Errorf("driverRIMFileID(%q, %v, %q) error = %q, want error containing %q", tc.driverVersion, tc.opaqueFieldDataList, tc.gpuArch, err, tc.wantErrSubstring)
				}
			} else {
				if err != nil {
					t.Fatalf("driverRIMFileID(%q, %v, %q) failed unexpectedly; err = %s", tc.driverVersion, tc.opaqueFieldDataList, tc.gpuArch, err)
				}
				if got != tc.want {
					t.Errorf("driverRIMFileID(%q, %v, %q) = %q, want %q", tc.driverVersion, tc.opaqueFieldDataList, tc.gpuArch, got, tc.want)
				}
			}
		})
	}
}

// testGPUVbiosVersion formats as "04.03.02.01.05" ("0403020105" in a RIM file ID).
var testGPUVbiosVersion = []byte{0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08}

func vbiosRIMOpaqueData(project, projectSKU, chipSKU string, vbiosVersion []byte) []*pb.OpaqueFieldData {
	return []*pb.OpaqueFieldData{
		{
			DataType: pb.OpaqueDataType_OPAQUE_FIELD_ID_PROJECT,
			Data:     &pb.OpaqueFieldData_Value{Value: []byte(project)},
		},
		{
			DataType: pb.OpaqueDataType_OPAQUE_FIELD_ID_PROJECT_SKU,
			Data:     &pb.OpaqueFieldData_Value{Value: []byte(projectSKU)},
		},
		{
			DataType: pb.OpaqueDataType_OPAQUE_FIELD_ID_CHIP_SKU,
			Data:     &pb.OpaqueFieldData_Value{Value: []byte(chipSKU)},
		},
		{
			DataType: pb.OpaqueDataType_OPAQUE_FIELD_ID_VBIOS_VERSION,
			Data:     &pb.OpaqueFieldData_Value{Value: vbiosVersion},
		},
	}
}

func TestVbiosRIMFileID(t *testing.T) {
	gpuReportProto, err := abi.RawAttestationReportToProto(testdata.RawGpuAttestationReportTestData.RawAttestationReport, abi.GPU)
	if err != nil {
		t.Fatalf("Failed to parse attestation report: %v", err)
	}
	switchReportProto, err := abi.RawAttestationReportToProto(testdata.RawSwitchAttestationReportTestData.RawAttestationReport, abi.SWITCH)
	if err != nil {
		t.Fatalf("Failed to parse switch attestation report: %v", err)
	}
	const wantCustomGPURIMID = "NV_GPU_VBIOS_G525_0220_886_0403020105"

	tests := []struct {
		name                string
		opaqueFieldDataList []*pb.OpaqueFieldData
		mode                abi.AttestationType
		want                string
	}{
		{
			name:                "gpu_mode",
			opaqueFieldDataList: gpuReportProto.SpdmMeasurementResponse.GetOpaqueData().GetOpaqueFieldData(),
			mode:                abi.GPU,
			want:                "NV_GPU_VBIOS_1010_0200_882_96009F0001",
		},
		{
			name:                "gpu_null_padded_fields",
			opaqueFieldDataList: vbiosRIMOpaqueData("G525\x00\x00\x00", "0220\x00", "886\x00\x00", testGPUVbiosVersion),
			mode:                abi.GPU,
			want:                wantCustomGPURIMID,
		},
		{
			name:                "gpu_cuts_at_first_null",
			opaqueFieldDataList: vbiosRIMOpaqueData("G525\x00trailing", "0220\x00extra", "886\x00ignored", testGPUVbiosVersion),
			mode:                abi.GPU,
			want:                wantCustomGPURIMID,
		},
		{
			name:                "gpu_lowercase_fields_uppercased",
			opaqueFieldDataList: vbiosRIMOpaqueData("g525", "0220", "886", testGPUVbiosVersion),
			mode:                abi.GPU,
			want:                wantCustomGPURIMID,
		},
		{
			name:                "switch_mode",
			opaqueFieldDataList: switchReportProto.SpdmMeasurementResponse.GetOpaqueData().GetOpaqueFieldData(),
			mode:                abi.SWITCH,
			want:                "NV_SWITCH_BIOS_5612_0002_890_96106D0001",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got, err := VbiosRIMFileID(tc.opaqueFieldDataList, tc.mode)
			if err != nil {
				t.Fatalf("VbiosRIMFileID(%v, %v) failed: %v", tc.opaqueFieldDataList, tc.mode, err)
			}
			if got != tc.want {
				t.Errorf("VbiosRIMFileID(%v, %v) = %q, want %q", tc.opaqueFieldDataList, tc.mode, got, tc.want)
			}
		})
	}
}

func TestVbiosRIMFileIDError(t *testing.T) {
	tests := []struct {
		name                string
		opaqueFieldDataList []*pb.OpaqueFieldData
		mode                abi.AttestationType
	}{
		{name: "gpu_invalid_vbios_version_length", opaqueFieldDataList: vbiosRIMOpaqueData("G525", "0220", "886", []byte{0x01, 0x02, 0x03}), mode: abi.GPU},
		{name: "gpu_missing_vbios_version", opaqueFieldDataList: nil, mode: abi.GPU},
		{name: "gpu_empty_project", opaqueFieldDataList: vbiosRIMOpaqueData("", "0220", "886", testGPUVbiosVersion), mode: abi.GPU},
		{
			name: "gpu_omitted_project",
			opaqueFieldDataList: []*pb.OpaqueFieldData{
				{DataType: pb.OpaqueDataType_OPAQUE_FIELD_ID_PROJECT_SKU, Data: &pb.OpaqueFieldData_Value{Value: []byte("0220")}},
				{DataType: pb.OpaqueDataType_OPAQUE_FIELD_ID_CHIP_SKU, Data: &pb.OpaqueFieldData_Value{Value: []byte("886")}},
				{DataType: pb.OpaqueDataType_OPAQUE_FIELD_ID_VBIOS_VERSION, Data: &pb.OpaqueFieldData_Value{Value: testGPUVbiosVersion}},
			},
			mode: abi.GPU,
		},
		{name: "gpu_leading_null_project", opaqueFieldDataList: vbiosRIMOpaqueData("\x00G525", "0220", "886", testGPUVbiosVersion), mode: abi.GPU},
		{name: "gpu_empty_project_sku", opaqueFieldDataList: vbiosRIMOpaqueData("G525", "", "886", testGPUVbiosVersion), mode: abi.GPU},
		{
			name: "gpu_omitted_project_sku",
			opaqueFieldDataList: []*pb.OpaqueFieldData{
				{DataType: pb.OpaqueDataType_OPAQUE_FIELD_ID_PROJECT, Data: &pb.OpaqueFieldData_Value{Value: []byte("G525")}},
				{DataType: pb.OpaqueDataType_OPAQUE_FIELD_ID_CHIP_SKU, Data: &pb.OpaqueFieldData_Value{Value: []byte("886")}},
				{DataType: pb.OpaqueDataType_OPAQUE_FIELD_ID_VBIOS_VERSION, Data: &pb.OpaqueFieldData_Value{Value: testGPUVbiosVersion}},
			},
			mode: abi.GPU,
		},
		{name: "gpu_empty_chip_sku", opaqueFieldDataList: vbiosRIMOpaqueData("G525", "0220", "", testGPUVbiosVersion), mode: abi.GPU},
		{
			name: "gpu_omitted_chip_sku",
			opaqueFieldDataList: []*pb.OpaqueFieldData{
				{DataType: pb.OpaqueDataType_OPAQUE_FIELD_ID_PROJECT, Data: &pb.OpaqueFieldData_Value{Value: []byte("G525")}},
				{DataType: pb.OpaqueDataType_OPAQUE_FIELD_ID_PROJECT_SKU, Data: &pb.OpaqueFieldData_Value{Value: []byte("0220")}},
				{DataType: pb.OpaqueDataType_OPAQUE_FIELD_ID_VBIOS_VERSION, Data: &pb.OpaqueFieldData_Value{Value: testGPUVbiosVersion}},
			},
			mode: abi.GPU,
		},
		{name: "unsupported_mode", opaqueFieldDataList: vbiosRIMOpaqueData("G525", "0220", "886", []byte{0x01, 0x02}), mode: abi.AttestationType(99)},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got, err := VbiosRIMFileID(tc.opaqueFieldDataList, tc.mode); err == nil {
				t.Errorf("VbiosRIMFileID(%v, %v) = %q, want error", tc.opaqueFieldDataList, tc.mode, got)
			}
		})
	}
}

func TestVbiosRIMFileIDUnsupportedModeErrorType(t *testing.T) {
	mode := abi.AttestationType(99)
	_, err := VbiosRIMFileID([]*pb.OpaqueFieldData{{
		DataType: pb.OpaqueDataType_OPAQUE_FIELD_ID_VBIOS_VERSION,
		Data:     &pb.OpaqueFieldData_Value{Value: []byte{0x01, 0x02}},
	}}, mode)
	var typeErr *abi.UnsupportedAttestationTypeError
	if !errors.As(err, &typeErr) {
		t.Errorf("VbiosRIMFileID(_, %v) error = %v, want *abi.UnsupportedAttestationTypeError", mode, err)
	}
}

func TestDriverRIMData(t *testing.T) {
	errDummy := errors.New("dummy error")
	testCases := []struct {
		name          string
		driverVersion string
		reportProto   *pb.AttestationReport
		rimClient     rim.Client
		gpuArch       pb.GpuArchitectureType
		rimParse      func([]byte) (*rim.Data, error)
		wantErr       error
	}{
		{
			name:          "success",
			driverVersion: "535.104.05",
			reportProto:   &pb.AttestationReport{},
			rimClient:     &mock.MockRimClient{ContentToReturn: []byte("rim content")},
			gpuArch:       pb.GpuArchitectureType_GPU_ARCHITECTURE_HOPPER,
			rimParse: func([]byte) (*rim.Data, error) {
				return &rim.Data{}, nil
			},
		},
		{
			name:          "failure_getting_driver_rim_file_ID",
			driverVersion: "535.104.05",
			reportProto:   &pb.AttestationReport{},
			rimClient:     &mock.MockRimClient{},
			gpuArch:       pb.GpuArchitectureType_GPU_ARCHITECTURE_PASCAL,
			wantErr:       errDummy,
		},
		{
			name:          "failure_fetching_rim",
			driverVersion: "535.104.05",
			reportProto:   &pb.AttestationReport{},
			rimClient:     &mock.MockRimClient{ErrToReturn: errDummy},
			gpuArch:       pb.GpuArchitectureType_GPU_ARCHITECTURE_HOPPER,
			wantErr:       errDummy,
		},
		{
			name:          "failure_parsing_rim",
			driverVersion: "535.104.05",
			reportProto:   &pb.AttestationReport{},
			rimClient:     &mock.MockRimClient{ContentToReturn: []byte("rim content")},
			gpuArch:       pb.GpuArchitectureType_GPU_ARCHITECTURE_HOPPER,
			rimParse: func([]byte) (*rim.Data, error) {
				return nil, errDummy
			},
			wantErr: errDummy,
		},
	}
	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			rimParse = rim.Parse
			if tc.rimParse != nil {
				rimParse = tc.rimParse
			}
			_, err := DriverRIMData(context.Background(), tc.driverVersion, tc.reportProto, tc.rimClient, tc.gpuArch)
			if (err != nil) != (tc.wantErr != nil) {
				t.Errorf("DriverRIMData() got err %v, want err %v", err, tc.wantErr)
			}
		})
	}
}

func TestVbiosRIMData(t *testing.T) {
	errDummy := errors.New("dummy error")
	gpuReportProto, err := abi.RawAttestationReportToProto(testdata.RawGpuAttestationReportTestData.RawAttestationReport, abi.GPU)
	if err != nil {
		t.Fatalf("Failed to parse attestation report: %v", err)
	}
	switchReportProto, err := abi.RawAttestationReportToProto(testdata.RawSwitchAttestationReportTestData.RawAttestationReport, abi.SWITCH)
	if err != nil {
		t.Fatalf("Failed to parse switch attestation report: %v", err)
	}
	testCases := []struct {
		name        string
		reportProto *pb.AttestationReport
		rimClient   rim.Client
		mode        abi.AttestationType
		rimParse    func([]byte) (*rim.Data, error)
		wantErr     error
	}{
		{
			name:        "success GPU",
			reportProto: gpuReportProto,
			rimClient:   &mock.MockRimClient{ContentToReturn: []byte("rim content")},
			mode:        abi.GPU,
			rimParse: func([]byte) (*rim.Data, error) {
				return &rim.Data{}, nil
			},
		},
		{
			name:        "success switch",
			reportProto: switchReportProto,
			rimClient:   &mock.MockRimClient{ContentToReturn: []byte("rim content")},
			mode:        abi.SWITCH,
			rimParse: func([]byte) (*rim.Data, error) {
				return &rim.Data{}, nil
			},
		},
		{
			name:        "failure fetching RIM",
			reportProto: gpuReportProto,
			rimClient:   &mock.MockRimClient{ErrToReturn: errDummy},
			mode:        abi.GPU,
			wantErr:     errDummy,
		},
		{
			name:        "failure parsing RIM",
			reportProto: gpuReportProto,
			rimClient:   &mock.MockRimClient{ContentToReturn: []byte("rim content")},
			mode:        abi.GPU,
			rimParse: func([]byte) (*rim.Data, error) {
				return nil, errDummy
			},
			wantErr: errDummy,
		},
	}
	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			rimParse = rim.Parse
			if tc.rimParse != nil {
				rimParse = tc.rimParse
			}
			_, err := vbiosRIMData(context.Background(), tc.reportProto, tc.rimClient, tc.mode)
			if (err != nil) != (tc.wantErr != nil) {
				t.Errorf("vbiosRIMData() got err %v, want err %v", err, tc.wantErr)
			}
		})
	}
}

func TestGpuVbiosRIMData(t *testing.T) {
	errDummy := errors.New("dummy error")
	gpuReportProto, err := abi.RawAttestationReportToProto(testdata.RawGpuAttestationReportTestData.RawAttestationReport, abi.GPU)
	if err != nil {
		t.Fatalf("Failed to parse attestation report: %v", err)
	}
	testCases := []struct {
		name        string
		reportProto *pb.AttestationReport
		rimClient   rim.Client
		rimParse    func([]byte) (*rim.Data, error)
		wantErr     error
	}{
		{
			name:        "success",
			reportProto: gpuReportProto,
			rimClient:   &mock.MockRimClient{ContentToReturn: []byte("rim content")},
			rimParse: func([]byte) (*rim.Data, error) {
				return &rim.Data{}, nil
			},
		},
		{
			name:        "failure",
			reportProto: gpuReportProto,
			rimClient:   &mock.MockRimClient{ErrToReturn: errDummy},
			wantErr:     errDummy,
		},
	}
	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			rimParse = rim.Parse
			if tc.rimParse != nil {
				rimParse = tc.rimParse
			}
			_, err := GpuVbiosRIMData(context.Background(), tc.reportProto, tc.rimClient)
			if (err != nil) != (tc.wantErr != nil) {
				t.Errorf("GpuVbiosRIMData() got err %v, want err %v", err, tc.wantErr)
			}
		})
	}
}

func TestSwitchBiosRIMData(t *testing.T) {
	errDummy := errors.New("dummy error")
	switchReportProto, err := abi.RawAttestationReportToProto(testdata.RawSwitchAttestationReportTestData.RawAttestationReport, abi.SWITCH)
	if err != nil {
		t.Fatalf("Failed to parse switch attestation report: %v", err)
	}
	testCases := []struct {
		name        string
		reportProto *pb.AttestationReport
		rimClient   rim.Client
		rimParse    func([]byte) (*rim.Data, error)
		wantErr     error
	}{
		{
			name:        "success",
			reportProto: switchReportProto,
			rimClient:   &mock.MockRimClient{ContentToReturn: []byte("rim content")},
			rimParse: func([]byte) (*rim.Data, error) {
				return &rim.Data{}, nil
			},
		},
		{
			name:        "failure",
			reportProto: switchReportProto,
			rimClient:   &mock.MockRimClient{ErrToReturn: errDummy},
			wantErr:     errDummy,
		},
	}
	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			rimParse = rim.Parse
			if tc.rimParse != nil {
				rimParse = tc.rimParse
			}
			_, err := SwitchBiosRIMData(context.Background(), tc.reportProto, tc.rimClient)
			if (err != nil) != (tc.wantErr != nil) {
				t.Errorf("SwitchBiosRIMData() got err %v, want err %v", err, tc.wantErr)
			}
		})
	}
}

type mockRimDataForMeasurements struct {
	measurements []rim.GoldenMeasurement
	err          error
}

func (m *mockRimDataForMeasurements) Measurements(string, string) ([]rim.GoldenMeasurement, error) {
	return m.measurements, m.err
}

func TestDriverGoldenMeasurements(t *testing.T) {
	testCases := []struct {
		name    string
		rimData RIMExtractor
		wantErr bool
	}{
		{
			name:    "success",
			rimData: &mockRimDataForMeasurements{measurements: []rim.GoldenMeasurement{}},
			wantErr: false,
		},
		{
			name:    "failure",
			rimData: &mockRimDataForMeasurements{err: errors.New("measurements error")},
			wantErr: true,
		},
	}
	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := DriverGoldenMeasurements(tc.rimData)
			if (err != nil) != tc.wantErr {
				t.Errorf("DriverGoldenMeasurements() got err %v, wantErr %v", err, tc.wantErr)
			}
		})
	}
}

func TestVbiosGoldenMeasurements(t *testing.T) {
	testCases := []struct {
		name    string
		rimData RIMExtractor
		wantErr bool
	}{
		{
			name:    "success",
			rimData: &mockRimDataForMeasurements{measurements: []rim.GoldenMeasurement{}},
			wantErr: false,
		},
		{
			name:    "failure",
			rimData: &mockRimDataForMeasurements{err: errors.New("measurements error")},
			wantErr: true,
		},
	}
	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := VbiosGoldenMeasurements(tc.rimData)
			if (err != nil) != tc.wantErr {
				t.Errorf("VbiosGoldenMeasurements() got err %v, wantErr %v", err, tc.wantErr)
			}
		})
	}
}

func createAttestationReport(version string, featureFlagByte byte) *pb.AttestationReport {
	var fields []*pb.OpaqueFieldData
	if version != "" {
		fields = append(fields, &pb.OpaqueFieldData{
			DataType: pb.OpaqueDataType_OPAQUE_FIELD_ID_OPAQUE_DATA_VERSION,
			Data:     &pb.OpaqueFieldData_Value{Value: []byte(version)},
		})
	}
	if featureFlagByte != 255 {
		fields = append(fields, &pb.OpaqueFieldData{
			DataType: pb.OpaqueDataType_OPAQUE_FIELD_ID_FEATURE_FLAG,
			Data:     &pb.OpaqueFieldData_Value{Value: []byte{featureFlagByte}},
		})
	}
	return &pb.AttestationReport{
		SpdmMeasurementResponse: &pb.SpdmMeasurementResponse{
			OpaqueData: &pb.OpaqueData{
				OpaqueFieldData: fields,
			},
		},
	}
}

func createNvdaodAttestationReport(major uint32, featureFlagByte byte) *pb.AttestationReport {
	var fields []*pb.OpaqueFieldData
	if featureFlagByte != 255 {
		fields = append(fields, &pb.OpaqueFieldData{
			DataType: pb.OpaqueDataType_OPAQUE_FIELD_ID_FEATURE_FLAG,
			Data:     &pb.OpaqueFieldData_Value{Value: []byte{featureFlagByte, 0}},
		})
	}
	return &pb.AttestationReport{
		SpdmMeasurementResponse: &pb.SpdmMeasurementResponse{
			OpaqueData: &pb.OpaqueData{
				FormatVersion: &pb.OpaqueDataFormatVersion{
					Major: major,
					Minor: 0,
				},
				OpaqueFieldData: fields,
			},
		},
	}
}

// makeQuote is a test helper to create a GpuAttestationQuote with n GPUs.
func makeQuote(reports []*pb.AttestationReport) *pb.GpuAttestationQuote {
	infos := make([]*pb.GpuInfo, len(reports))
	for i := range infos {
		infos[i] = &pb.GpuInfo{
			AttestationReport: []byte{byte(i)},
			Uuid:              fmt.Sprintf("gpu-%d", i),
		}
	}
	return &pb.GpuAttestationQuote{GpuInfos: infos}
}

func TestValidateModes(t *testing.T) {
	const noFeatureFlag = 255
	// The OPAQUE_DATA_VERSION field of a legacy report is a little-endian integer.
	const (
		version0 = "\x00\x00"
		version1 = "\x01\x00"
		version2 = "\x02\x00"
	)

	tests := []struct {
		name         string
		reports      []*pb.AttestationReport
		parseErr     error
		expectedMode string
		wantErr      bool
	}{
		{
			name:         "no_gpus",
			reports:      []*pb.AttestationReport{},
			expectedMode: abi.MPTMode,
		},
		{
			name:         "one_gpu_mpt",
			reports:      []*pb.AttestationReport{createAttestationReport(version1, 1)}, // MPT
			expectedMode: abi.MPTMode,
		},
		{
			name: "multiple_gpus_all_mpt",
			reports: []*pb.AttestationReport{
				createAttestationReport(version1, 1), // MPT
				createAttestationReport(version1, 1), // MPT
			},
			expectedMode: abi.MPTMode,
		},
		{
			name: "multiple_gpus_all_legacy",
			reports: []*pb.AttestationReport{
				createAttestationReport("", noFeatureFlag),
				createAttestationReport("", noFeatureFlag),
			},
			expectedMode: abi.LegacyMode,
		},
		{
			name: "multiple_gpus_all_ppcie",
			reports: []*pb.AttestationReport{
				createAttestationReport(version1, 2), // PPCIE
				createAttestationReport(version1, 2), // PPCIE
			},
			expectedMode: abi.PPCIEMode,
		},
		{
			name: "mismatch_gpu_mode",
			reports: []*pb.AttestationReport{
				createAttestationReport(version1, 1), // MPT
				createAttestationReport(version1, 0), // SPT
			},
			expectedMode: abi.MPTMode,
			wantErr:      true,
		},
		{
			name: "mismatch_gpu_mode_no_version_skipped",
			reports: []*pb.AttestationReport{
				createAttestationReport("", 1), // MPT
				createAttestationReport("", 0), // SPT
			},
			expectedMode: abi.MPTMode,
		},
		{
			name: "mismatch_gpu_mode_version_0_skipped",
			reports: []*pb.AttestationReport{
				createAttestationReport(version0, 1), // MPT
				createAttestationReport(version0, 0), // SPT
			},
			expectedMode: abi.MPTMode,
		},
		{
			name: "mismatch_gpu_mode_version_1_not_skipped",
			reports: []*pb.AttestationReport{
				createAttestationReport(version1, 1), // MPT
				createAttestationReport(version1, 0), // SPT
			},
			expectedMode: abi.MPTMode,
			wantErr:      true, // error is not skipped
		},
		{
			name: "mismatch_gpu_mode_version_2_not_skipped",
			reports: []*pb.AttestationReport{
				createAttestationReport(version2, 1), // MPT
				createAttestationReport(version2, 0), // SPT
			},
			expectedMode: abi.MPTMode,
			wantErr:      true, // error is not skipped
		},
		{
			name: "version_too_long",
			reports: []*pb.AttestationReport{
				createAttestationReport("\x01\x00\x00\x00\x00\x00\x00\x00\x00", 1), // MPT
				createAttestationReport("\x01\x00\x00\x00\x00\x00\x00\x00\x00", 1), // MPT
			},
			expectedMode: abi.MPTMode,
			wantErr:      true,
		},
		{
			name: "parsing_error",
			reports: []*pb.AttestationReport{
				createAttestationReport(version1, 1),
				createAttestationReport(version1, 1),
			},
			parseErr:     errors.New("parsing failed"),
			expectedMode: abi.MPTMode,
			wantErr:      true,
		},
		{
			name: "nvdaod_header_v2_all_mpt",
			reports: []*pb.AttestationReport{
				createNvdaodAttestationReport(2, 1), // MPT
				createNvdaodAttestationReport(2, 1), // MPT
			},
			expectedMode: abi.MPTMode,
		},
		{
			name: "nvdaod_header_v2_mismatch_mode",
			reports: []*pb.AttestationReport{
				createNvdaodAttestationReport(2, 1), // MPT
				createNvdaodAttestationReport(2, 0), // SPT
			},
			expectedMode: abi.MPTMode,
			wantErr:      true,
		},
		{
			name: "nvdaod_header_v0_mismatch_mode_skipped",
			reports: []*pb.AttestationReport{
				createNvdaodAttestationReport(0, 1), // MPT
				createNvdaodAttestationReport(0, 0), // SPT
			},
			expectedMode: abi.MPTMode,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			// 1. Setup Data
			quote := makeQuote(tc.reports)

			// 2. Override parseAttestationReport function
			origParseAttestationReport := parseAttestationReport
			t.Cleanup(func() { parseAttestationReport = origParseAttestationReport })
			parseAttestationReport = func(reportBytes []byte, _ abi.AttestationType) (*pb.AttestationReport, error) {
				if tc.parseErr != nil {
					return nil, tc.parseErr
				}
				if len(reportBytes) == 0 {
					t.Fatalf("parseAttestationReport called with empty reportBytes")
				}
				reportIdx := int(reportBytes[0])
				if reportIdx >= len(tc.reports) {
					t.Fatalf("unexpected report index %d, have %d reports", reportIdx, len(tc.reports))
				}
				report := tc.reports[reportIdx]
				return report, nil
			}

			// 3. Action
			err := ValidateModes(quote, tc.expectedMode)

			// 4. Assertion
			if tc.wantErr {
				if err == nil {
					t.Errorf("ValidateModes() got nil error, want non-nil")
				}
			} else if err != nil {
				t.Errorf("ValidateModes() got error = %v, want nil", err)
			}
		})
	}
}

// TestValidateModesRealReports calls ValidateModes with real attestation reports and the real
// report parser, so that the opaque data version comes from real opaque data.
func TestValidateModesRealReports(t *testing.T) {
	origParseAttestationReport := parseAttestationReport
	t.Cleanup(func() { parseAttestationReport = origParseAttestationReport })
	parseAttestationReport = abi.RawAttestationReportToProto

	mptQuote := testdata.MptAttestationDataSet.GpuAttestationQuote
	if len(mptQuote.GetGpuInfos()) < 2 {
		t.Fatalf("MptAttestationDataSet has %d GPUs, want at least 2 (ValidateModes skips smaller quotes)", len(mptQuote.GetGpuInfos()))
	}
	// A quote of two GPUs that send the NVDAOD opaque data format. Both are in SPT mode.
	nvdaodQuote := &pb.GpuAttestationQuote{GpuInfos: []*pb.GpuInfo{
		{Uuid: "gpu-0", AttestationReport: testdata.NvdaodGpuAttestationReport},
		{Uuid: "gpu-1", AttestationReport: testdata.NvdaodGpuAttestationReport},
	}}

	tests := []struct {
		name         string
		quote        *pb.GpuAttestationQuote
		expectedMode string
		wantErr      string
	}{
		{
			// The MPT reports use the legacy opaque data format, with the binary
			// OPAQUE_DATA_VERSION value 1.
			name:         "legacy_mpt_reports_expect_mpt",
			quote:        mptQuote,
			expectedMode: abi.MPTMode,
		},
		{
			name:         "legacy_mpt_reports_expect_spt",
			quote:        mptQuote,
			expectedMode: abi.SPTMode,
			wantErr:      `is not in SPT mode (found "MPT")`,
		},
		{
			name:         "nvdaod_spt_reports_expect_spt",
			quote:        nvdaodQuote,
			expectedMode: abi.SPTMode,
		},
		{
			name:         "nvdaod_spt_reports_expect_mpt",
			quote:        nvdaodQuote,
			expectedMode: abi.MPTMode,
			wantErr:      `is not in MPT mode (found "SPT")`,
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			err := ValidateModes(tc.quote, tc.expectedMode)
			if tc.wantErr == "" {
				if err != nil {
					t.Errorf("ValidateModes() got error = %v, want nil", err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
				t.Errorf("ValidateModes() got error = %v, want error containing %q", err, tc.wantErr)
			}
		})
	}
}

type mockRimDataForOpaqueRecords struct {
	records []rim.OpaqueRecord
	err     error
}

func (m *mockRimDataForOpaqueRecords) OpaqueRecords() ([]rim.OpaqueRecord, error) {
	return m.records, m.err
}

func TestOpaqueRecords(t *testing.T) {
	records := []rim.OpaqueRecord{{TypeID: 37, Name: "FSP_UCODE_SVN", MinSVN: 3, IncludeInResult: true}}
	extractErr := errors.New("opaque records error")

	funcs := []struct {
		name string
		fn   func(OpaqueRecordExtractor) ([]rim.OpaqueRecord, error)
	}{
		{name: "DriverOpaqueRecords", fn: DriverOpaqueRecords},
		{name: "VbiosOpaqueRecords", fn: VbiosOpaqueRecords},
	}
	for _, f := range funcs {
		t.Run(f.name+"/success", func(t *testing.T) {
			got, err := f.fn(&mockRimDataForOpaqueRecords{records: records})
			if err != nil {
				t.Fatalf("%s() unexpected error: %v", f.name, err)
			}
			if len(got) != 1 || got[0] != records[0] {
				t.Errorf("%s() = %+v, want %+v", f.name, got, records)
			}
		})
		t.Run(f.name+"/failure", func(t *testing.T) {
			if _, err := f.fn(&mockRimDataForOpaqueRecords{err: extractErr}); !errors.Is(err, extractErr) {
				t.Errorf("%s() error = %v, want %v", f.name, err, extractErr)
			}
		})
		t.Run(f.name+"/rim_without_root", func(t *testing.T) {
			if _, err := f.fn(&rim.Data{}); !errors.Is(err, rim.ErrRootElementNil) {
				t.Errorf("%s() error = %v, want %v", f.name, err, rim.ErrRootElementNil)
			}
		})
	}
}

// TestRejectBMSAIMode verifies that RejectBMSAIMode rejects only reports whose feature flag
// parses to BMSAI and returns nil for all other real, unparseable, unknown-flag, or malformed-flag inputs.
func TestRejectBMSAIMode(t *testing.T) {
	realCases := []struct {
		name      string
		rawReport []byte
		wantErr   bool
	}{
		{
			name:      "real_bmsai_single_gpu",
			rawReport: testdata.BmsaiSingleGpuAttestationDataSet.GpuAttestationQuote.GetGpuInfos()[0].GetAttestationReport(),
			wantErr:   true,
		},
		{
			name:      "real_bmsai_multi_gpu_0",
			rawReport: testdata.BmsaiMultiGpuAttestationDataSet.GpuAttestationQuote.GetGpuInfos()[0].GetAttestationReport(),
			wantErr:   true,
		},
		{
			name:      "real_spt_report",
			rawReport: testdata.RawGpuAttestationReportTestData.RawAttestationReport,
		},
		{
			name:      "real_mpt_report",
			rawReport: testdata.MptAttestationDataSet.GpuAttestationQuote.GetGpuInfos()[0].GetAttestationReport(),
		},
		{
			name:      "real_ppcie_report",
			rawReport: testdata.PpcieAttestationDataSet.GpuAttestationQuote.GetGpuInfos()[0].GetAttestationReport(),
		},
		{
			name:      "real_nvdaod_spt_report",
			rawReport: testdata.NvdaodGpuAttestationReport,
		},
		{
			name:      "empty_report_bytes",
			rawReport: nil,
		},
		{
			name:      "unparseable_report_bytes",
			rawReport: []byte("not-a-valid-spdm-report"),
		},
	}

	for _, tc := range realCases {
		t.Run(tc.name, func(t *testing.T) {
			err := RejectBMSAIMode(tc.rawReport)
			if (err != nil) != tc.wantErr {
				t.Fatalf("RejectBMSAIMode() error = %v, wantErr %t", err, tc.wantErr)
			}
			if tc.wantErr && !errors.Is(err, ErrBMSAIModeUnsupported) {
				t.Errorf("RejectBMSAIMode() error = %v, want errors.Is(_, ErrBMSAIModeUnsupported)", err)
			}
		})
	}

	syntheticCases := []struct {
		name    string
		report  *pb.AttestationReport
		wantErr bool
	}{
		{
			name:   "absent_feature_flag",
			report: createAttestationReport("\x01\x00", 255),
		},
		{
			name:   "unknown_feature_flag",
			report: createAttestationReport("\x01\x00", 99),
		},
		{
			name: "malformed_feature_flag_too_long",
			report: &pb.AttestationReport{
				SpdmMeasurementResponse: &pb.SpdmMeasurementResponse{
					OpaqueData: &pb.OpaqueData{
						OpaqueFieldData: []*pb.OpaqueFieldData{{
							DataType: pb.OpaqueDataType_OPAQUE_FIELD_ID_FEATURE_FLAG,
							Data:     &pb.OpaqueFieldData_Value{Value: []byte{1, 2, 3, 4, 5, 6, 7, 8, 9}},
						}},
					},
				},
			},
		},
		{
			name:   "ppcie_feature_flag",
			report: createAttestationReport("\x01\x00", 2),
		},
		{
			name:   "thv_feature_flag",
			report: createAttestationReport("\x03\x00", 3),
		},
		{
			name:   "tdisp_spt_feature_flag",
			report: createAttestationReport("\x03\x00", 4),
		},
		{
			name:    "bmsai_feature_flag",
			report:  createAttestationReport("\x03\x00", 5),
			wantErr: true,
		},
	}

	for _, tc := range syntheticCases {
		t.Run(tc.name, func(t *testing.T) {
			origParse := parseAttestationReport
			t.Cleanup(func() { parseAttestationReport = origParse })
			parseAttestationReport = func([]byte, abi.AttestationType) (*pb.AttestationReport, error) {
				return tc.report, nil
			}
			err := RejectBMSAIMode([]byte("synthetic"))
			if (err != nil) != tc.wantErr {
				t.Fatalf("RejectBMSAIMode() error = %v, wantErr %t", err, tc.wantErr)
			}
			if tc.wantErr && !errors.Is(err, ErrBMSAIModeUnsupported) {
				t.Errorf("RejectBMSAIMode() error = %v, want errors.Is(_, ErrBMSAIModeUnsupported)", err)
			}
		})
	}
}

// TestDriverRIMFileIDBmsai tests driver RIM file ID formatting for BMSAI and non-BMSAI Blackwell reports.
func TestDriverRIMFileIDBmsai(t *testing.T) {
	singleReport, err := abi.RawAttestationReportToProto(testdata.BmsaiSingleGpuAttestationDataSet.GpuAttestationQuote.GetGpuInfos()[0].GetAttestationReport(), abi.GPU)
	if err != nil {
		t.Fatalf("RawAttestationReportToProto(single BMSAI) failed: %v", err)
	}
	multiReport, err := abi.RawAttestationReportToProto(testdata.BmsaiMultiGpuAttestationDataSet.GpuAttestationQuote.GetGpuInfos()[0].GetAttestationReport(), abi.GPU)
	if err != nil {
		t.Fatalf("RawAttestationReportToProto(multi BMSAI) failed: %v", err)
	}

	sptFlag := &pb.OpaqueFieldData{
		DataType: pb.OpaqueDataType_OPAQUE_FIELD_ID_FEATURE_FLAG,
		Data:     &pb.OpaqueFieldData_Value{Value: []byte{0}},
	}
	mptFlag := &pb.OpaqueFieldData{
		DataType: pb.OpaqueDataType_OPAQUE_FIELD_ID_FEATURE_FLAG,
		Data:     &pb.OpaqueFieldData_Value{Value: []byte{1}},
	}
	thvFlag := &pb.OpaqueFieldData{
		DataType: pb.OpaqueDataType_OPAQUE_FIELD_ID_FEATURE_FLAG,
		Data:     &pb.OpaqueFieldData_Value{Value: []byte{3}},
	}
	bmsaiFlag := &pb.OpaqueFieldData{
		DataType: pb.OpaqueDataType_OPAQUE_FIELD_ID_FEATURE_FLAG,
		Data:     &pb.OpaqueFieldData_Value{Value: []byte{5}},
	}
	unknownFlag := &pb.OpaqueFieldData{
		DataType: pb.OpaqueDataType_OPAQUE_FIELD_ID_FEATURE_FLAG,
		Data:     &pb.OpaqueFieldData_Value{Value: []byte{99}},
	}
	malformedFlag := &pb.OpaqueFieldData{
		DataType: pb.OpaqueDataType_OPAQUE_FIELD_ID_FEATURE_FLAG,
		Data:     &pb.OpaqueFieldData_Value{Value: []byte{1, 2, 3, 4, 5, 6, 7, 8, 9}},
	}
	chipGB110 := &pb.OpaqueFieldData{
		DataType: pb.OpaqueDataType_OPAQUE_FIELD_ID_CHIP_INFO,
		Data:     &pb.OpaqueFieldData_Value{Value: []byte("GB110\x00")},
	}
	lowercaseChip := &pb.OpaqueFieldData{
		DataType: pb.OpaqueDataType_OPAQUE_FIELD_ID_CHIP_INFO,
		Data:     &pb.OpaqueFieldData_Value{Value: []byte("gb110\x00")},
	}
	boundaryAlnumChip := &pb.OpaqueFieldData{
		DataType: pb.OpaqueDataType_OPAQUE_FIELD_ID_CHIP_INFO,
		Data:     &pb.OpaqueFieldData_Value{Value: []byte("09AZaz\x00")},
	}
	emptyChipNulls := &pb.OpaqueFieldData{
		DataType: pb.OpaqueDataType_OPAQUE_FIELD_ID_CHIP_INFO,
		Data:     &pb.OpaqueFieldData_Value{Value: []byte{0, 0}},
	}
	whitespaceChip := &pb.OpaqueFieldData{
		DataType: pb.OpaqueDataType_OPAQUE_FIELD_ID_CHIP_INFO,
		Data:     &pb.OpaqueFieldData_Value{Value: []byte("   ")},
	}
	slashChip := &pb.OpaqueFieldData{
		DataType: pb.OpaqueDataType_OPAQUE_FIELD_ID_CHIP_INFO,
		Data:     &pb.OpaqueFieldData_Value{Value: []byte("GB100/../../evil")},
	}
	dotdotChip := &pb.OpaqueFieldData{
		DataType: pb.OpaqueDataType_OPAQUE_FIELD_ID_CHIP_INFO,
		Data:     &pb.OpaqueFieldData_Value{Value: []byte("GB100..")},
	}
	hyphenChip := &pb.OpaqueFieldData{
		DataType: pb.OpaqueDataType_OPAQUE_FIELD_ID_CHIP_INFO,
		Data:     &pb.OpaqueFieldData_Value{Value: []byte("GB-100")},
	}
	belowDigitChip := &pb.OpaqueFieldData{
		DataType: pb.OpaqueDataType_OPAQUE_FIELD_ID_CHIP_INFO,
		Data:     &pb.OpaqueFieldData_Value{Value: []byte("GB/")},
	}
	aboveDigitChip := &pb.OpaqueFieldData{
		DataType: pb.OpaqueDataType_OPAQUE_FIELD_ID_CHIP_INFO,
		Data:     &pb.OpaqueFieldData_Value{Value: []byte("GB:")},
	}
	belowUpperChip := &pb.OpaqueFieldData{
		DataType: pb.OpaqueDataType_OPAQUE_FIELD_ID_CHIP_INFO,
		Data:     &pb.OpaqueFieldData_Value{Value: []byte("GB@")},
	}
	aboveUpperChip := &pb.OpaqueFieldData{
		DataType: pb.OpaqueDataType_OPAQUE_FIELD_ID_CHIP_INFO,
		Data:     &pb.OpaqueFieldData_Value{Value: []byte("GB[")},
	}
	belowLowerChip := &pb.OpaqueFieldData{
		DataType: pb.OpaqueDataType_OPAQUE_FIELD_ID_CHIP_INFO,
		Data:     &pb.OpaqueFieldData_Value{Value: []byte("GB`")},
	}
	aboveLowerChip := &pb.OpaqueFieldData{
		DataType: pb.OpaqueDataType_OPAQUE_FIELD_ID_CHIP_INFO,
		Data:     &pb.OpaqueFieldData_Value{Value: []byte("GB{")},
	}

	tests := []struct {
		name             string
		driverVersion    string
		fields           []*pb.OpaqueFieldData
		gpuArch          pb.GpuArchitectureType
		want             string
		wantErr          bool
		wantErrSubstring string
	}{
		{
			name:          "real_bmsai_single_gpu_gb100",
			driverVersion: testdata.BmsaiSingleGpuDriverVersion,
			fields:        singleReport.GetSpdmMeasurementResponse().GetOpaqueData().GetOpaqueFieldData(),
			gpuArch:       pb.GpuArchitectureType_GPU_ARCHITECTURE_BLACKWELL,
			want:          "NV_GPU_BMSAI_DRIVER_GB100_620.06",
		},
		{
			name:          "real_bmsai_multi_gpu_gb110",
			driverVersion: testdata.BmsaiMultiGpuDriverVersion,
			fields:        multiReport.GetSpdmMeasurementResponse().GetOpaqueData().GetOpaqueFieldData(),
			gpuArch:       pb.GpuArchitectureType_GPU_ARCHITECTURE_BLACKWELL,
			want:          "NV_GPU_BMSAI_DRIVER_GB110_620.51",
		},
		{
			name:          "bmsai_lowercase_chip_info_accepted",
			driverVersion: "620.51",
			fields:        []*pb.OpaqueFieldData{bmsaiFlag, lowercaseChip},
			gpuArch:       pb.GpuArchitectureType_GPU_ARCHITECTURE_BLACKWELL,
			want:          "NV_GPU_BMSAI_DRIVER_gb110_620.51",
		},
		{
			name:          "bmsai_boundary_alnum_chip_info_accepted",
			driverVersion: "620.51",
			fields:        []*pb.OpaqueFieldData{bmsaiFlag, boundaryAlnumChip},
			gpuArch:       pb.GpuArchitectureType_GPU_ARCHITECTURE_BLACKWELL,
			want:          "NV_GPU_BMSAI_DRIVER_09AZaz_620.51",
		},
		{
			name:          "blackwell_spt_uses_cc_driver_prefix",
			driverVersion: "620.51",
			fields:        []*pb.OpaqueFieldData{sptFlag, chipGB110},
			gpuArch:       pb.GpuArchitectureType_GPU_ARCHITECTURE_BLACKWELL,
			want:          "NV_GPU_CC_DRIVER_GB110_620.51",
		},
		{
			name:          "blackwell_mpt_uses_cc_driver_prefix",
			driverVersion: "620.51",
			fields:        []*pb.OpaqueFieldData{mptFlag, chipGB110},
			gpuArch:       pb.GpuArchitectureType_GPU_ARCHITECTURE_BLACKWELL,
			want:          "NV_GPU_CC_DRIVER_GB110_620.51",
		},
		{
			name:          "blackwell_thv_uses_cc_driver_prefix",
			driverVersion: "620.51",
			fields:        []*pb.OpaqueFieldData{thvFlag, chipGB110},
			gpuArch:       pb.GpuArchitectureType_GPU_ARCHITECTURE_BLACKWELL,
			want:          "NV_GPU_CC_DRIVER_GB110_620.51",
		},
		{
			name:          "blackwell_unknown_feature_flag_uses_cc_driver_prefix",
			driverVersion: "620.51",
			fields:        []*pb.OpaqueFieldData{unknownFlag, chipGB110},
			gpuArch:       pb.GpuArchitectureType_GPU_ARCHITECTURE_BLACKWELL,
			want:          "NV_GPU_CC_DRIVER_GB110_620.51",
		},
		{
			name:          "blackwell_malformed_feature_flag_uses_cc_driver_prefix",
			driverVersion: "620.51",
			fields:        []*pb.OpaqueFieldData{malformedFlag, chipGB110},
			gpuArch:       pb.GpuArchitectureType_GPU_ARCHITECTURE_BLACKWELL,
			want:          "NV_GPU_CC_DRIVER_GB110_620.51",
		},
		{
			name:          "hopper_ignores_bmsai_flag",
			driverVersion: "550.90.07",
			fields:        []*pb.OpaqueFieldData{bmsaiFlag},
			gpuArch:       pb.GpuArchitectureType_GPU_ARCHITECTURE_HOPPER,
			want:          "NV_GPU_DRIVER_GH100_550.90.07",
		},
		{
			name:             "bmsai_missing_chip_info_errors",
			driverVersion:    "620.51",
			fields:           []*pb.OpaqueFieldData{bmsaiFlag},
			gpuArch:          pb.GpuArchitectureType_GPU_ARCHITECTURE_BLACKWELL,
			wantErr:          true,
			wantErrSubstring: "missing chip info",
		},
		{
			name:             "bmsai_null_only_chip_info_errors",
			driverVersion:    "620.51",
			fields:           []*pb.OpaqueFieldData{bmsaiFlag, emptyChipNulls},
			gpuArch:          pb.GpuArchitectureType_GPU_ARCHITECTURE_BLACKWELL,
			wantErr:          true,
			wantErrSubstring: "missing chip info",
		},
		{
			name:             "bmsai_whitespace_chip_info_errors",
			driverVersion:    "620.51",
			fields:           []*pb.OpaqueFieldData{bmsaiFlag, whitespaceChip},
			gpuArch:          pb.GpuArchitectureType_GPU_ARCHITECTURE_BLACKWELL,
			wantErr:          true,
			wantErrSubstring: "invalid chip info",
		},
		{
			name:             "bmsai_slash_chip_info_errors",
			driverVersion:    "620.51",
			fields:           []*pb.OpaqueFieldData{bmsaiFlag, slashChip},
			gpuArch:          pb.GpuArchitectureType_GPU_ARCHITECTURE_BLACKWELL,
			wantErr:          true,
			wantErrSubstring: "invalid chip info",
		},
		{
			name:             "bmsai_dotdot_chip_info_errors",
			driverVersion:    "620.51",
			fields:           []*pb.OpaqueFieldData{bmsaiFlag, dotdotChip},
			gpuArch:          pb.GpuArchitectureType_GPU_ARCHITECTURE_BLACKWELL,
			wantErr:          true,
			wantErrSubstring: "invalid chip info",
		},
		{
			name:             "bmsai_hyphen_chip_info_errors",
			driverVersion:    "620.51",
			fields:           []*pb.OpaqueFieldData{bmsaiFlag, hyphenChip},
			gpuArch:          pb.GpuArchitectureType_GPU_ARCHITECTURE_BLACKWELL,
			wantErr:          true,
			wantErrSubstring: "invalid chip info",
		},
		{
			name:             "bmsai_char_below_digit_0_errors",
			driverVersion:    "620.51",
			fields:           []*pb.OpaqueFieldData{bmsaiFlag, belowDigitChip},
			gpuArch:          pb.GpuArchitectureType_GPU_ARCHITECTURE_BLACKWELL,
			wantErr:          true,
			wantErrSubstring: "invalid chip info",
		},
		{
			name:             "bmsai_char_above_digit_9_errors",
			driverVersion:    "620.51",
			fields:           []*pb.OpaqueFieldData{bmsaiFlag, aboveDigitChip},
			gpuArch:          pb.GpuArchitectureType_GPU_ARCHITECTURE_BLACKWELL,
			wantErr:          true,
			wantErrSubstring: "invalid chip info",
		},
		{
			name:             "bmsai_char_below_upper_A_errors",
			driverVersion:    "620.51",
			fields:           []*pb.OpaqueFieldData{bmsaiFlag, belowUpperChip},
			gpuArch:          pb.GpuArchitectureType_GPU_ARCHITECTURE_BLACKWELL,
			wantErr:          true,
			wantErrSubstring: "invalid chip info",
		},
		{
			name:             "bmsai_char_above_upper_Z_errors",
			driverVersion:    "620.51",
			fields:           []*pb.OpaqueFieldData{bmsaiFlag, aboveUpperChip},
			gpuArch:          pb.GpuArchitectureType_GPU_ARCHITECTURE_BLACKWELL,
			wantErr:          true,
			wantErrSubstring: "invalid chip info",
		},
		{
			name:             "bmsai_char_below_lower_a_errors",
			driverVersion:    "620.51",
			fields:           []*pb.OpaqueFieldData{bmsaiFlag, belowLowerChip},
			gpuArch:          pb.GpuArchitectureType_GPU_ARCHITECTURE_BLACKWELL,
			wantErr:          true,
			wantErrSubstring: "invalid chip info",
		},
		{
			name:             "bmsai_char_above_lower_z_errors",
			driverVersion:    "620.51",
			fields:           []*pb.OpaqueFieldData{bmsaiFlag, aboveLowerChip},
			gpuArch:          pb.GpuArchitectureType_GPU_ARCHITECTURE_BLACKWELL,
			wantErr:          true,
			wantErrSubstring: "invalid chip info",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got, err := driverRIMFileID(tc.driverVersion, tc.fields, tc.gpuArch)
			if (err != nil) != tc.wantErr {
				t.Fatalf("driverRIMFileID() error = %v, wantErr %t", err, tc.wantErr)
			}
			if tc.wantErr {
				if tc.wantErrSubstring != "" && !strings.Contains(err.Error(), tc.wantErrSubstring) {
					t.Errorf("driverRIMFileID() error = %q, want substring %q", err.Error(), tc.wantErrSubstring)
				}
				return
			}
			if got != tc.want {
				t.Errorf("driverRIMFileID() = %q, want %q", got, tc.want)
			}
		})
	}
}

// TestVbiosRIMFileIDWithBoardID tests VBIOS RIM file ID generation with board ID for real samples and error cases.
func TestVbiosRIMFileIDWithBoardID(t *testing.T) {
	singleReport, err := abi.RawAttestationReportToProto(testdata.BmsaiSingleGpuAttestationDataSet.GpuAttestationQuote.GetGpuInfos()[0].GetAttestationReport(), abi.GPU)
	if err != nil {
		t.Fatalf("RawAttestationReportToProto(single BMSAI) failed: %v", err)
	}
	multiGPUs := testdata.BmsaiMultiGpuAttestationDataSet.GpuAttestationQuote.GetGpuInfos()
	multiReport0, err := abi.RawAttestationReportToProto(multiGPUs[0].GetAttestationReport(), abi.GPU)
	if err != nil {
		t.Fatalf("RawAttestationReportToProto(multi BMSAI GPU 0) failed: %v", err)
	}
	multiReport1, err := abi.RawAttestationReportToProto(multiGPUs[1].GetAttestationReport(), abi.GPU)
	if err != nil {
		t.Fatalf("RawAttestationReportToProto(multi BMSAI GPU 1) failed: %v", err)
	}

	validBoardID := &pb.OpaqueFieldData{
		DataType: pb.OpaqueDataType_OPAQUE_FIELD_ID_BOARD_ID,
		Data:     &pb.OpaqueFieldData_Value{Value: []byte{0x5C, 0x06, 0x00, 0x00}},
	}
	shortBoardID := &pb.OpaqueFieldData{
		DataType: pb.OpaqueDataType_OPAQUE_FIELD_ID_BOARD_ID,
		Data:     &pb.OpaqueFieldData_Value{Value: []byte{0x5C}},
	}

	tests := []struct {
		name                string
		fields              []*pb.OpaqueFieldData
		mode                abi.AttestationType
		want                string
		wantErr             bool
		wantIsErr           error
		wantUnsupportedType bool
	}{
		{
			name:   "real_bmsai_single_gpu",
			fields: singleReport.GetSpdmMeasurementResponse().GetOpaqueData().GetOpaqueFieldData(),
			mode:   abi.GPU,
			want:   "NV_GPU_VBIOS_G548_0201_892_065C_9700FC0008",
		},
		{
			name:   "real_bmsai_multi_gpu_0",
			fields: multiReport0.GetSpdmMeasurementResponse().GetOpaqueData().GetOpaqueFieldData(),
			mode:   abi.GPU,
			want:   "NV_GPU_VBIOS_G548_0301_893_076D_97108B0009",
		},
		{
			name:   "real_bmsai_multi_gpu_1",
			fields: multiReport1.GetSpdmMeasurementResponse().GetOpaqueData().GetOpaqueFieldData(),
			mode:   abi.GPU,
			want:   "NV_GPU_VBIOS_G548_0301_893_076C_97108B0009",
		},
		{
			name:                "switch_mode_unsupported",
			fields:              append(vbiosRIMOpaqueData("G548", "0201", "892", testGPUVbiosVersion), validBoardID),
			mode:                abi.SWITCH,
			wantErr:             true,
			wantUnsupportedType: true,
		},
		{
			name:                "unknown_mode_unsupported",
			fields:              append(vbiosRIMOpaqueData("G548", "0201", "892", testGPUVbiosVersion), validBoardID),
			mode:                abi.AttestationType(99),
			wantErr:             true,
			wantUnsupportedType: true,
		},
		{
			name:    "missing_board_id",
			fields:  vbiosRIMOpaqueData("G548", "0201", "892", testGPUVbiosVersion),
			mode:    abi.GPU,
			wantErr: true,
		},
		{
			name:    "invalid_board_id_length",
			fields:  append(vbiosRIMOpaqueData("G548", "0201", "892", testGPUVbiosVersion), shortBoardID),
			mode:    abi.GPU,
			wantErr: true,
		},
		{
			name:    "empty_project",
			fields:  append(vbiosRIMOpaqueData("", "0201", "892", testGPUVbiosVersion), validBoardID),
			mode:    abi.GPU,
			wantErr: true,
		},
		{
			name:    "empty_project_sku",
			fields:  append(vbiosRIMOpaqueData("G548", "", "892", testGPUVbiosVersion), validBoardID),
			mode:    abi.GPU,
			wantErr: true,
		},
		{
			name:    "empty_chip_sku",
			fields:  append(vbiosRIMOpaqueData("G548", "0201", "", testGPUVbiosVersion), validBoardID),
			mode:    abi.GPU,
			wantErr: true,
		},
		{
			name:      "invalid_vbios_version",
			fields:    append(vbiosRIMOpaqueData("G548", "0201", "892", []byte{0x01}), validBoardID),
			mode:      abi.GPU,
			wantErr:   true,
			wantIsErr: ErrInvalidVBIOSVersion,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got, err := VbiosRIMFileIDWithBoardID(tc.fields, tc.mode)
			if (err != nil) != tc.wantErr {
				t.Fatalf("VbiosRIMFileIDWithBoardID() error = %v, wantErr %t", err, tc.wantErr)
			}
			if tc.wantIsErr != nil && !errors.Is(err, tc.wantIsErr) {
				t.Errorf("VbiosRIMFileIDWithBoardID() error = %v, want errors.Is(_, %v) = true", err, tc.wantIsErr)
			}
			if tc.wantUnsupportedType {
				var typeErr *abi.UnsupportedAttestationTypeError
				if !errors.As(err, &typeErr) {
					t.Errorf("VbiosRIMFileIDWithBoardID() error = %v, want *abi.UnsupportedAttestationTypeError", err)
				}
			}
			if !tc.wantErr && got != tc.want {
				t.Errorf("VbiosRIMFileIDWithBoardID() = %q, want %q", got, tc.want)
			}
		})
	}
}

// TestVbiosRIMDataBoardIDFallback verifies that vbiosRIMData falls back to the board-ID RIM ID
// only when the plain GPU VBIOS RIM lookup fails with rim.ErrRIMNotFound.
func TestVbiosRIMDataBoardIDFallback(t *testing.T) {
	bmsaiReport, err := abi.RawAttestationReportToProto(testdata.BmsaiSingleGpuAttestationDataSet.GpuAttestationQuote.GetGpuInfos()[0].GetAttestationReport(), abi.GPU)
	if err != nil {
		t.Fatalf("RawAttestationReportToProto(single BMSAI) failed: %v", err)
	}
	switchReport, err := abi.RawAttestationReportToProto(testdata.RawSwitchAttestationReportTestData.RawAttestationReport, abi.SWITCH)
	if err != nil {
		t.Fatalf("RawAttestationReportToProto(switch) failed: %v", err)
	}
	switchWithBoardIDReport := &pb.AttestationReport{
		SpdmMeasurementResponse: &pb.SpdmMeasurementResponse{
			OpaqueData: &pb.OpaqueData{
				OpaqueFieldData: []*pb.OpaqueFieldData{
					{
						DataType: pb.OpaqueDataType_OPAQUE_FIELD_ID_VBIOS_VERSION,
						Data:     &pb.OpaqueFieldData_Value{Value: []byte("96.10.6D.00.01")},
					},
					{
						DataType: pb.OpaqueDataType_OPAQUE_FIELD_ID_BOARD_ID,
						Data:     &pb.OpaqueFieldData_Value{Value: []byte{0x5C, 0x06}},
					},
				},
			},
		},
	}
	noBoardIDReport := &pb.AttestationReport{
		SpdmMeasurementResponse: &pb.SpdmMeasurementResponse{
			OpaqueData: &pb.OpaqueData{
				OpaqueFieldData: vbiosRIMOpaqueData("G548", "0201", "892", testGPUVbiosVersion),
			},
		},
	}
	invalidBoardIDReport := &pb.AttestationReport{
		SpdmMeasurementResponse: &pb.SpdmMeasurementResponse{
			OpaqueData: &pb.OpaqueData{
				OpaqueFieldData: append(vbiosRIMOpaqueData("G548", "0201", "892", testGPUVbiosVersion), &pb.OpaqueFieldData{
					DataType: pb.OpaqueDataType_OPAQUE_FIELD_ID_BOARD_ID,
					Data:     &pb.OpaqueFieldData_Value{Value: []byte{0x5C}},
				}),
			},
		},
	}

	const (
		plainID       = "NV_GPU_VBIOS_G548_0201_892_9700FC0008"
		boardIDForm   = "NV_GPU_VBIOS_G548_0201_892_065C_9700FC0008"
		customPlainID = "NV_GPU_VBIOS_G548_0201_892_0403020105"
		switchPlainID = "NV_SWITCH_BIOS_5612_0002_890_96106D0001"
	)
	serverErr := errors.New("HTTP 500 internal error")
	fallbackServerErr := errors.New("fallback HTTP 500 error")

	tests := []struct {
		name              string
		report            *pb.AttestationReport
		mode              abi.AttestationType
		contentByID       map[string][]byte
		errByID           map[string]error
		wantRequestedIDs  []string
		wantParsedBytes   []byte
		wantErr           bool
		wantIsErr         error
		wantNotIsErr      error
		wantErrSubstrings []string
	}{
		{
			name:             "plain_hit_does_not_try_fallback",
			report:           bmsaiReport,
			mode:             abi.GPU,
			contentByID:      map[string][]byte{plainID: []byte("plain-rim")},
			wantRequestedIDs: []string{plainID},
			wantParsedBytes:  []byte("plain-rim"),
		},
		{
			name:             "plain_not_found_falls_back_to_board_id",
			report:           bmsaiReport,
			mode:             abi.GPU,
			errByID:          map[string]error{plainID: fmt.Errorf("missing: %w", rim.ErrRIMNotFound)},
			contentByID:      map[string][]byte{boardIDForm: []byte("board-id-rim")},
			wantRequestedIDs: []string{plainID, boardIDForm},
			wantParsedBytes:  []byte("board-id-rim"),
		},
		{
			name:             "plain_other_error_never_tries_fallback",
			report:           bmsaiReport,
			mode:             abi.GPU,
			errByID:          map[string]error{plainID: serverErr},
			contentByID:      map[string][]byte{boardIDForm: []byte("board-id-rim")},
			wantRequestedIDs: []string{plainID},
			wantErr:          true,
			wantIsErr:        serverErr,
		},
		{
			name:             "switch_not_found_never_tries_fallback",
			report:           switchReport,
			mode:             abi.SWITCH,
			errByID:          map[string]error{switchPlainID: fmt.Errorf("missing: %w", rim.ErrRIMNotFound)},
			wantRequestedIDs: []string{switchPlainID},
			wantErr:          true,
			wantIsErr:        rim.ErrRIMNotFound,
		},
		{
			name:             "switch_with_board_id_not_found_preserves_not_found",
			report:           switchWithBoardIDReport,
			mode:             abi.SWITCH,
			errByID:          map[string]error{switchPlainID: fmt.Errorf("missing: %w", rim.ErrRIMNotFound)},
			wantRequestedIDs: []string{switchPlainID},
			wantErr:          true,
			wantIsErr:        rim.ErrRIMNotFound,
		},
		{
			name:   "plain_and_fallback_both_not_found",
			report: bmsaiReport,
			mode:   abi.GPU,
			errByID: map[string]error{
				plainID:     fmt.Errorf("missing plain: %w", rim.ErrRIMNotFound),
				boardIDForm: fmt.Errorf("missing fallback: %w", rim.ErrRIMNotFound),
			},
			wantRequestedIDs:  []string{plainID, boardIDForm},
			wantErr:           true,
			wantIsErr:         rim.ErrRIMNotFound,
			wantErrSubstrings: []string{plainID, "missing plain", boardIDForm},
		},
		{
			name:   "plain_not_found_fallback_server_error",
			report: bmsaiReport,
			mode:   abi.GPU,
			errByID: map[string]error{
				plainID:     fmt.Errorf("missing plain: %w", rim.ErrRIMNotFound),
				boardIDForm: fallbackServerErr,
			},
			wantRequestedIDs:  []string{plainID, boardIDForm},
			wantErr:           true,
			wantIsErr:         fallbackServerErr,
			wantNotIsErr:      rim.ErrRIMNotFound,
			wantErrSubstrings: []string{plainID, "missing plain", boardIDForm},
		},
		{
			name:             "plain_not_found_missing_board_id",
			report:           noBoardIDReport,
			mode:             abi.GPU,
			errByID:          map[string]error{customPlainID: fmt.Errorf("missing plain: %w", rim.ErrRIMNotFound)},
			wantRequestedIDs: []string{customPlainID},
			wantErr:          true,
			wantIsErr:        rim.ErrRIMNotFound,
		},
		{
			name:              "plain_not_found_invalid_board_id",
			report:            invalidBoardIDReport,
			mode:              abi.GPU,
			errByID:           map[string]error{customPlainID: fmt.Errorf("missing plain: %w", rim.ErrRIMNotFound)},
			wantRequestedIDs:  []string{customPlainID},
			wantErr:           true,
			wantIsErr:         rim.ErrRIMNotFound,
			wantErrSubstrings: []string{customPlainID, "board ID fallback failed", "invalid board ID length"},
		},
	}

	origRimParse := rimParse
	t.Cleanup(func() { rimParse = origRimParse })

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			var gotParsedBytes []byte
			rimParse = func(content []byte) (*rim.Data, error) {
				gotParsedBytes = content
				return &rim.Data{}, nil
			}
			var requestedIDs []string
			client := &mock.MockRimClient{
				FetchRIMFunc: func(_ context.Context, rimID string) ([]byte, error) {
					requestedIDs = append(requestedIDs, rimID)
					if err, ok := tc.errByID[rimID]; ok {
						return nil, err
					}
					if content, ok := tc.contentByID[rimID]; ok {
						return content, nil
					}
					return nil, fmt.Errorf("unexpected RIM ID %q: %w", rimID, rim.ErrRIMNotFound)
				},
			}
			_, err := vbiosRIMData(t.Context(), tc.report, client, tc.mode)
			if diff := cmp.Diff(tc.wantRequestedIDs, requestedIDs); diff != "" {
				t.Errorf("FetchRIM requested IDs diff (-want +got):\n%s", diff)
			}
			if (err != nil) != tc.wantErr {
				t.Fatalf("vbiosRIMData() error = %v, wantErr %t", err, tc.wantErr)
			}
			if tc.wantIsErr != nil && !errors.Is(err, tc.wantIsErr) {
				t.Errorf("vbiosRIMData() error = %v, want errors.Is(_, %v) = true", err, tc.wantIsErr)
			}
			if tc.wantNotIsErr != nil && errors.Is(err, tc.wantNotIsErr) {
				t.Errorf("vbiosRIMData() error = %v, want errors.Is(_, %v) = false", err, tc.wantNotIsErr)
			}
			for _, sub := range tc.wantErrSubstrings {
				if err == nil || !strings.Contains(err.Error(), sub) {
					t.Errorf("vbiosRIMData() error = %v, want substring %q", err, sub)
				}
			}
			if !tc.wantErr {
				if diff := cmp.Diff(tc.wantParsedBytes, gotParsedBytes); diff != "" {
					t.Errorf("rimParse input bytes diff (-want +got):\n%s", diff)
				}
			}
		})
	}
}

// TestValidateReportMode tests per-report mode validation including BMSAI strictness on low opaque versions.
func TestValidateReportMode(t *testing.T) {
	singleBmsaiReport, err := abi.RawAttestationReportToProto(testdata.BmsaiSingleGpuAttestationDataSet.GpuAttestationQuote.GetGpuInfos()[0].GetAttestationReport(), abi.GPU)
	if err != nil {
		t.Fatalf("RawAttestationReportToProto(single BMSAI) failed: %v", err)
	}
	multiBmsaiReport, err := abi.RawAttestationReportToProto(testdata.BmsaiMultiGpuAttestationDataSet.GpuAttestationQuote.GetGpuInfos()[0].GetAttestationReport(), abi.GPU)
	if err != nil {
		t.Fatalf("RawAttestationReportToProto(multi BMSAI) failed: %v", err)
	}

	const (
		noFeatureFlag = 255
		version0      = "\x00\x00"
		version1      = "\x01\x00"
	)

	tests := []struct {
		name             string
		report           *pb.AttestationReport
		expectedMode     string
		wantErr          bool
		wantErrSubstring string
		wantLengthErr    bool
	}{
		{
			name:             "nil_report_bmsai",
			report:           nil,
			expectedMode:     abi.BMSAIMode,
			wantErr:          true,
			wantErrSubstring: "cannot be nil",
		},
		{
			name:             "nil_report_mpt",
			report:           nil,
			expectedMode:     abi.MPTMode,
			wantErr:          true,
			wantErrSubstring: "cannot be nil",
		},
		{
			name:         "real_bmsai_single_gpu_matches",
			report:       singleBmsaiReport,
			expectedMode: abi.BMSAIMode,
		},
		{
			name:         "real_bmsai_multi_gpu_matches",
			report:       multiBmsaiReport,
			expectedMode: abi.BMSAIMode,
		},
		{
			name:             "bmsai_rejects_mpt_report",
			report:           createAttestationReport(version1, 1),
			expectedMode:     abi.BMSAIMode,
			wantErr:          true,
			wantErrSubstring: `is not in BMSAI mode (found "MPT")`,
		},
		{
			name:             "bmsai_does_not_skip_version_0_legacy",
			report:           createAttestationReport(version0, 0),
			expectedMode:     abi.BMSAIMode,
			wantErr:          true,
			wantErrSubstring: `is not in BMSAI mode (found "SPT")`,
		},
		{
			name:             "bmsai_does_not_skip_missing_version_legacy",
			report:           createAttestationReport("", noFeatureFlag),
			expectedMode:     abi.BMSAIMode,
			wantErr:          true,
			wantErrSubstring: `is not in BMSAI mode (found "Legacy")`,
		},
		{
			name:             "bmsai_does_not_skip_nvdaod_version_0",
			report:           createNvdaodAttestationReport(0, 0),
			expectedMode:     abi.BMSAIMode,
			wantErr:          true,
			wantErrSubstring: `is not in BMSAI mode (found "SPT")`,
		},
		{
			name:         "mpt_skips_version_0",
			report:       createAttestationReport(version0, 0),
			expectedMode: abi.MPTMode,
		},
		{
			name:         "mpt_skips_missing_version",
			report:       createAttestationReport("", 0),
			expectedMode: abi.MPTMode,
		},
		{
			name:         "mpt_version_1_matches",
			report:       createAttestationReport(version1, 1),
			expectedMode: abi.MPTMode,
		},
		{
			name:             "mpt_version_1_mismatch",
			report:           createAttestationReport(version1, 0),
			expectedMode:     abi.MPTMode,
			wantErr:          true,
			wantErrSubstring: `is not in MPT mode (found "SPT")`,
		},
		{
			name:          "version_too_long_errors",
			report:        createAttestationReport("\x01\x00\x00\x00\x00\x00\x00\x00\x00", 5),
			expectedMode:  abi.BMSAIMode,
			wantErr:       true,
			wantLengthErr: true,
		},
		{
			name:         "unknown_feature_flag_errors",
			report:       createAttestationReport(version1, 99),
			expectedMode: abi.BMSAIMode,
			wantErr:      true,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			err := ValidateReportMode(tc.report, "gpu-0", tc.expectedMode)
			if (err != nil) != tc.wantErr {
				t.Fatalf("ValidateReportMode() error = %v, wantErr %t", err, tc.wantErr)
			}
			if tc.wantLengthErr {
				var lenErr *abi.IncorrectLengthError
				if !errors.As(err, &lenErr) {
					t.Errorf("ValidateReportMode() error = %v, want *abi.IncorrectLengthError", err)
				}
			}
			if tc.wantErrSubstring != "" && !strings.Contains(err.Error(), tc.wantErrSubstring) {
				t.Errorf("ValidateReportMode() error = %q, want substring %q", err.Error(), tc.wantErrSubstring)
			}
		})
	}
}
