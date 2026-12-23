package main

import (
	"bytes"
	"context"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"testing"
	"time"

	"flag"
	"github.com/google/go-cmp/cmp"
	"github.com/google/go-nvattest-tools/bmsai"
	"github.com/google/go-nvattest-tools/mpt"
	pb "github.com/google/go-nvattest-tools/proto/nvattest"
	ocsppb "github.com/google/go-nvattest-tools/proto/nvocsp"
	nvrimpb "github.com/google/go-nvattest-tools/proto/nvrim"
	nvattestocsp "github.com/google/go-nvattest-tools/server/ocsp"
	"github.com/google/go-nvattest-tools/server/ocsp/nvidiaocsp"
	"github.com/google/go-nvattest-tools/server/rim"
	"github.com/google/go-nvattest-tools/server/verify"
	"github.com/google/go-nvattest-tools/spt"
	td "github.com/google/go-nvattest-tools/testing/testdata"
	nvtest "github.com/google/go-nvattest-tools/testing"
	"golang.org/x/crypto/ocsp"
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/encoding/prototext"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/testing/protocmp"
	"google.golang.org/protobuf/types/known/timestamppb"
	"github.com/google/subcommands"
)

func TestParseNonce(t *testing.T) {
	tests := []struct {
		name    string
		nonce   string
		wantErr bool
	}{
		{
			name:    "empty",
			nonce:   "",
			wantErr: false,
		},
		{
			name:    "valid 32-byte hex",
			nonce:   "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
			wantErr: false,
		},
		{
			name:    "invalid hex",
			nonce:   "not hex string",
			wantErr: true,
		},
		{
			name:    "bad length (too short)",
			nonce:   "0123456789",
			wantErr: true,
		},
		{
			name:    "bad length (too long)",
			nonce:   "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef00",
			wantErr: true,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			_, err := parseNonce(tc.nonce)
			if (err != nil) != tc.wantErr {
				t.Errorf("parseNonce(%q) error = %v, wantErr %v", tc.nonce, err, tc.wantErr)
			}
		})
	}
}

func TestCommandsInterface(t *testing.T) {
	cmds := []subcommands.Command{
		&collectCmd{},
		&attestCmd{},
	}

	for _, cmd := range cmds {
		name := cmd.Name()
		t.Run(name, func(t *testing.T) {
			if name == "" {
				t.Errorf("expected command to return a non-empty Name()")
			}
			if synopsis := cmd.Synopsis(); synopsis == "" {
				t.Errorf("expected command %s to return a non-empty Synopsis()", name)
			}
			if usage := cmd.Usage(); usage == "" {
				t.Errorf("expected command %s to return a non-empty Usage()", name)
			}
		})
	}
}

func TestCommandsFlags(t *testing.T) {
	t.Run("collectCmd", func(t *testing.T) {
		cmd := &collectCmd{}
		fs := flag.NewFlagSet("test", flag.ContinueOnError)
		cmd.SetFlags(fs)

		err := fs.Parse([]string{"--device=nvswitch", "--nonce=deadbeef", "--evidence_file=evidence.json"})
		if err != nil {
			t.Fatalf("Parse() failed: %v", err)
		}

		if got, want := cmd.device, "nvswitch"; got != want {
			t.Errorf("cmd.device = %q, want %q", got, want)
		}
		if got, want := cmd.nonce, "deadbeef"; got != want {
			t.Errorf("cmd.nonce = %q, want %q", got, want)
		}
		if got, want := cmd.evidenceFile, "evidence.json"; got != want {
			t.Errorf("cmd.evidenceFile = %q, want %q", got, want)
		}
	})

	t.Run("attestCmd", func(t *testing.T) {
		cmd := &attestCmd{}
		fs := flag.NewFlagSet("test", flag.ContinueOnError)
		cmd.SetFlags(fs)

		err := fs.Parse([]string{
			"--device=nvswitch",
			"--nonce=deadbeef",
			"--evidence_file=evidence.json",
			"--rims_file=rims.pb",
			"--rims_ocsp_file=rims_ocsp.pb",
			"--device_ocsp_file=device_ocsp.pb",
			"--device_l4_crl_file=crl.pb",
		})
		if err != nil {
			t.Fatalf("Parse() failed: %v", err)
		}

		if got, want := cmd.device, "nvswitch"; got != want {
			t.Errorf("cmd.device = %q, want %q", got, want)
		}
		if got, want := cmd.nonce, "deadbeef"; got != want {
			t.Errorf("cmd.nonce = %q, want %q", got, want)
		}
		if got, want := cmd.evidenceFile, "evidence.json"; got != want {
			t.Errorf("cmd.evidenceFile = %q, want %q", got, want)
		}
		if got, want := cmd.rimsFile, "rims.pb"; got != want {
			t.Errorf("cmd.rimsFile = %q, want %q", got, want)
		}
		if got, want := cmd.rimsOCSPFile, "rims_ocsp.pb"; got != want {
			t.Errorf("cmd.rimsOCSPFile = %q, want %q", got, want)
		}
		if got, want := cmd.deviceOCSPFile, "device_ocsp.pb"; got != want {
			t.Errorf("cmd.deviceOCSPFile = %q, want %q", got, want)
		}
		if got, want := cmd.deviceL4CRLFile, "crl.pb"; got != want {
			t.Errorf("cmd.deviceL4CRLFile = %q, want %q", got, want)
		}
		if cmd.requireNVLE {
			t.Errorf("cmd.requireNVLE default = true, want false")
		}
	})

	t.Run("attestCmd_require_nvle_true", func(t *testing.T) {
		cmd := &attestCmd{}
		fs := flag.NewFlagSet("test", flag.ContinueOnError)
		cmd.SetFlags(fs)

		if err := fs.Parse([]string{"--require_nvle=true"}); err != nil {
			t.Fatalf("Parse() failed: %v", err)
		}
		if !cmd.requireNVLE {
			t.Errorf("cmd.requireNVLE = false, want true")
		}
	})
}

func TestAttestCmdExecute(t *testing.T) {
	fs := flag.NewFlagSet("test", flag.ContinueOnError)

	t.Run("invalid nonce", func(t *testing.T) {
		c := &attestCmd{nonce: "invalid"}
		if got := c.Execute(context.Background(), fs); got != subcommands.ExitUsageError {
			t.Errorf("Execute() = %v, want %v", got, subcommands.ExitUsageError)
		}
	})
	t.Run("live attestation fails without gpu", func(t *testing.T) {
		c := &attestCmd{
			device: "gpu",
			nonce:  "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
		}
		oldStderr := os.Stderr
		r, w, err := os.Pipe()
		if err != nil {
			t.Fatalf("os.Pipe() failed: %v", err)
		}
		os.Stderr = w

		got := c.Execute(context.Background(), fs)

		w.Close()
		os.Stderr = oldStderr
		var buf bytes.Buffer
		if _, err := io.Copy(&buf, r); err != nil {
			t.Fatalf("io.Copy() failed: %v", err)
		}

		if got != subcommands.ExitFailure {
			t.Errorf("Execute() = %v, want %v\nStderr: %s", got, subcommands.ExitFailure, buf.String())
		}
		if !bytes.Contains(buf.Bytes(), []byte("Failed to collect GPU evidence")) {
			t.Errorf("Execute() stderr = %q, want substring %q", buf.String(), "Failed to collect GPU evidence")
		}
	})

	t.Run("attest nvswitch not implemented", func(t *testing.T) {
		c := &attestCmd{
			device: "nvswitch",
			nonce:  "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
		}
		oldStderr := os.Stderr
		r, w, err := os.Pipe()
		if err != nil {
			t.Fatalf("os.Pipe() failed: %v", err)
		}
		os.Stderr = w

		got := c.Execute(context.Background(), fs)

		w.Close()
		os.Stderr = oldStderr
		var buf bytes.Buffer
		if _, err := io.Copy(&buf, r); err != nil {
			t.Fatalf("io.Copy() failed: %v", err)
		}

		if got != subcommands.ExitFailure {
			t.Errorf("Execute() = %v, want %v\nStderr: %s", got, subcommands.ExitFailure, buf.String())
		}
		if !bytes.Contains(buf.Bytes(), []byte("attest for nvswitch not implemented yet")) {
			t.Errorf("Execute() stderr = %q, want substring %q", buf.String(), "attest for nvswitch not implemented yet")
		}
	})

	t.Run("failed mode detection", func(t *testing.T) {
		tempDir := t.TempDir()
		gpuInfo := &pb.GpuInfo{
			Uuid:              "gpu-uuid-1",
			AttestationReport: []byte("invalid report"),
		}
		gpuQuote := &pb.GpuAttestationQuote{
			GpuInfos: []*pb.GpuInfo{gpuInfo},
		}
		evidenceBytes, err := protojson.Marshal(gpuQuote)
		if err != nil {
			t.Fatalf("protojson.Marshal failed: %v", err)
		}
		evidenceFile := filepath.Join(tempDir, "evidence.json")
		if err := os.WriteFile(evidenceFile, evidenceBytes, 0644); err != nil {
			t.Fatalf("os.WriteFile failed: %v", err)
		}

		c := &attestCmd{
			device:       "gpu",
			nonce:        "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
			evidenceFile: evidenceFile,
		}

		oldStderr := os.Stderr
		r, w, err := os.Pipe()
		if err != nil {
			t.Fatalf("os.Pipe() failed: %v", err)
		}
		os.Stderr = w

		got := c.Execute(context.Background(), fs)

		w.Close()
		os.Stderr = oldStderr
		var buf bytes.Buffer
		if _, err := io.Copy(&buf, r); err != nil {
			t.Fatalf("io.Copy() failed: %v", err)
		}

		if got != subcommands.ExitFailure {
			t.Errorf("Execute() = %v, want %v\nStderr: %s", got, subcommands.ExitFailure, buf.String())
		}
		if !bytes.Contains(buf.Bytes(), []byte("Failed to detect operating mode")) {
			t.Errorf("Execute() stderr = %q, want substring %q", buf.String(), "Failed to detect operating mode")
		}
	})

	t.Run("mpt verification attempted", func(t *testing.T) {
		tempDir := t.TempDir()
		evidenceBytes, err := protojson.Marshal(td.MptAttestationDataSet.GpuAttestationQuote)
		if err != nil {
			t.Fatalf("protojson.Marshal failed: %v", err)
		}
		evidenceFile := filepath.Join(tempDir, "evidence.json")
		if err := os.WriteFile(evidenceFile, evidenceBytes, 0644); err != nil {
			t.Fatalf("os.WriteFile failed: %v", err)
		}

		c := &attestCmd{
			device:       "gpu",
			nonce:        hex.EncodeToString(td.MptAttestationDataSet.Nonce),
			evidenceFile: evidenceFile,
			newRimClient: func(httpClient *http.Client, serviceKey string) rim.Client {
				return &nvtest.MockRimClient{ErrToReturn: fmt.Errorf("mock error")}
			},
		}

		oldStderr := os.Stderr
		r, w, err := os.Pipe()
		if err != nil {
			t.Fatalf("os.Pipe() failed: %v", err)
		}
		os.Stderr = w

		got := c.Execute(context.Background(), fs)

		w.Close()
		os.Stderr = oldStderr
		var buf bytes.Buffer
		if _, err := io.Copy(&buf, r); err != nil {
			t.Fatalf("io.Copy() failed: %v", err)
		}

		if got != subcommands.ExitFailure {
			t.Errorf("Execute() = %v, want %v\nStderr: %s", got, subcommands.ExitFailure, buf.String())
		}
		if !bytes.Contains(buf.Bytes(), []byte("MPT Verification failed")) {
			t.Errorf("Execute() stderr = %q, want substring %q", buf.String(), "MPT Verification failed")
		}
	})
}

func TestCollectCmdExecute(t *testing.T) {
	fs := flag.NewFlagSet("test", flag.ContinueOnError)

	t.Run("invalid nonce", func(t *testing.T) {
		c := &collectCmd{nonce: "invalid"}
		if got := c.Execute(context.Background(), fs); got != subcommands.ExitUsageError {
			t.Errorf("Execute() = %v, want %v", got, subcommands.ExitUsageError)
		}
	})

	t.Run("unknown device", func(t *testing.T) {
		c := &collectCmd{
			device: "unknown",
			nonce:  "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
		}
		oldStderr := os.Stderr
		_, w, err := os.Pipe()
		if err != nil {
			t.Fatalf("os.Pipe() failed: %v", err)
		}
		os.Stderr = w

		got := c.Execute(context.Background(), fs)

		w.Close()
		os.Stderr = oldStderr

		if got != subcommands.ExitUsageError {
			t.Errorf("Execute() = %v, want %v", got, subcommands.ExitUsageError)
		}
	})

	t.Run("live collect gpu fails without gpu", func(t *testing.T) {
		c := &collectCmd{
			device: "gpu",
			nonce:  "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
		}
		oldStderr := os.Stderr
		r, w, err := os.Pipe()
		if err != nil {
			t.Fatalf("os.Pipe() failed: %v", err)
		}
		os.Stderr = w

		got := c.Execute(context.Background(), fs)

		w.Close()
		os.Stderr = oldStderr
		var buf bytes.Buffer
		if _, err := io.Copy(&buf, r); err != nil {
			t.Fatalf("io.Copy() failed: %v", err)
		}

		if got != subcommands.ExitFailure {
			t.Errorf("Execute() = %v, want %v\nStderr: %s", got, subcommands.ExitFailure, buf.String())
		}
		if !bytes.Contains(buf.Bytes(), []byte("Failed to collect GPU evidence")) {
			t.Errorf("Execute() stderr = %q, want substring %q", buf.String(), "Failed to collect GPU evidence")
		}
	})

	t.Run("live collect nvswitch fails without switch", func(t *testing.T) {
		c := &collectCmd{
			device: "nvswitch",
			nonce:  "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
		}
		oldStderr := os.Stderr
		r, w, err := os.Pipe()
		if err != nil {
			t.Fatalf("os.Pipe() failed: %v", err)
		}
		os.Stderr = w

		got := c.Execute(context.Background(), fs)

		w.Close()
		os.Stderr = oldStderr
		var buf bytes.Buffer
		if _, err := io.Copy(&buf, r); err != nil {
			t.Fatalf("io.Copy() failed: %v", err)
		}

		if got != subcommands.ExitFailure {
			t.Errorf("Execute() = %v, want %v\nStderr: %s", got, subcommands.ExitFailure, buf.String())
		}
		if !bytes.Contains(buf.Bytes(), []byte("Failed to collect Switch evidence")) {
			t.Errorf("Execute() stderr = %q, want substring %q", buf.String(), "Failed to collect Switch evidence")
		}
	})
}

// TestAttestCmdExecuteOffline verifies evidence against cache files built from
// OCSP responses whose responder certificates have since expired. Offline
// attestation must check each cache file as of its last_updated time, not as of
// now, or every cache eventually stops verifying.
func TestAttestCmdExecuteOffline(t *testing.T) {
	dir := t.TempDir()
	writeFile := func(name string, data []byte) string {
		t.Helper()
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, data, 0644); err != nil {
			t.Fatalf("os.WriteFile(%q) failed: %v", path, err)
		}
		return path
	}
	writeTextproto := func(name string, m proto.Message) string {
		t.Helper()
		data, err := prototext.Marshal(m)
		if err != nil {
			t.Fatalf("prototext.Marshal(%q) failed: %v", name, err)
		}
		return writeFile(name, data)
	}
	// Cache keys match nvidiaocsp's lookup: "{serial_number}:{issuer_dn}".
	key := func(c *x509.Certificate) string { return c.SerialNumber.String() + ":" + c.Issuer.String() }
	status := func(level ocsppb.CertificateLevel, resp *ocsp.Response) *ocsppb.OCSPResponses_CertStatusInfo {
		s := &ocsppb.OCSPResponses_CertStatusInfo{}
		s.SetCertIndex(level)
		if resp != nil {
			s.SetRawOcspResponseBytes(resp.Raw)
		}
		return s
	}

	// RIMs and their OCSP responses, cached when those responses were issued.
	rimTime := td.ParsedRimOcspResponseCertL2.ThisUpdate
	rimsData := map[string]string{}
	rimsStatus := map[string]*ocsppb.OCSPResponses_CertStatusInfo{}
	for _, r := range []struct {
		id   string
		file string
		l4   *ocsp.Response
	}{
		{id: td.ExpectedGpuDriverRimFileID, file: "rim/NV_GPU_DRIVER_GH100_550.90.07.xml", l4: td.ParsedDriverRimOcspResponseCertL4},
		{id: td.ExpectedGpuVbiosRimFileID, file: "rim/NV_GPU_VBIOS_1010_0200_882_96009F0001.xml", l4: td.ParsedVbiosRimOcspResponseCertL4},
	} {
		xml, err := td.ReadXMLFile(r.file)
		if err != nil {
			t.Fatalf("td.ReadXMLFile(%q) failed: %v", r.file, err)
		}
		parsed, err := rim.Parse(xml)
		if err != nil {
			t.Fatalf("rim.Parse(%q) failed: %v", r.file, err)
		}
		rimsData[r.id] = base64.StdEncoding.EncodeToString(xml)
		// L4 (leaf), L3, L2, L1 (root). L3 and L2 are shared across RIMs.
		chain := parsed.CertificateChain()
		rimsStatus[key(chain[0])] = status(ocsppb.CertificateLevel_CERTIFICATE_LEVEL_L4, r.l4)
		rimsStatus[key(chain[1])] = status(ocsppb.CertificateLevel_CERTIFICATE_LEVEL_L3, td.ParsedRimOcspResponseCertL3)
		rimsStatus[key(chain[2])] = status(ocsppb.CertificateLevel_CERTIFICATE_LEVEL_L2, td.ParsedRimOcspResponseCertL2)
	}
	rims := &nvrimpb.NvidiaRims{}
	rims.SetRimsData(rimsData)
	rims.SetLastUpdated(timestamppb.New(rimTime))
	rimsOCSP := &ocsppb.OCSPResponses{}
	rimsOCSP.SetCertStatusInfo(rimsStatus)
	rimsOCSP.SetLastUpdated(timestamppb.New(rimTime))

	// Device OCSP responses for L1-L3, cached when they were issued.
	// L5 (leaf), L4, L3, L2, L1 (root).
	gpuChain, err := verify.ParsePEMCertificateChain(td.GpuAttestationCertificateChain)
	if err != nil {
		t.Fatalf("verify.ParsePEMCertificateChain() failed: %v", err)
	}
	deviceOCSP := &ocsppb.OCSPResponses{}
	deviceOCSP.SetCertStatusInfo(map[string]*ocsppb.OCSPResponses_CertStatusInfo{
		key(gpuChain[2]): status(ocsppb.CertificateLevel_CERTIFICATE_LEVEL_L3, td.ParsedGpuOcspResponseCertL3),
		key(gpuChain[3]): status(ocsppb.CertificateLevel_CERTIFICATE_LEVEL_L2, td.ParsedGpuOcspResponseCertL2),
		key(gpuChain[4]): status(ocsppb.CertificateLevel_CERTIFICATE_LEVEL_L1, nil),
	})
	deviceOCSP.SetLastUpdated(timestamppb.New(td.ParsedGpuOcspResponseCertL2.ThisUpdate))

	evidence, err := protojson.Marshal(&pb.GpuAttestationQuote{
		GpuInfos: []*pb.GpuInfo{{
			Uuid:                        "gpu-uuid-1",
			DriverVersion:               td.RawGpuAttestationReportTestData.DriverVersion,
			VbiosVersion:                td.RawGpuAttestationReportTestData.VBiosVersion,
			GpuArchitecture:             pb.GpuArchitectureType_GPU_ARCHITECTURE_HOPPER,
			AttestationCertificateChain: td.GpuAttestationCertificateChain,
			AttestationReport:           td.RawGpuAttestationReportTestData.RawAttestationReport,
		}},
	})
	if err != nil {
		t.Fatalf("protojson.Marshal() failed: %v", err)
	}

	c := &attestCmd{
		device:          deviceGPU,
		nonce:           hex.EncodeToString(td.RawGpuAttestationReportTestData.Nonce),
		evidenceFile:    writeFile("evidence.json", evidence),
		rimsFile:        writeTextproto("rims.textproto", rims),
		rimsOCSPFile:    writeTextproto("rims_ocsp.textproto", rimsOCSP),
		deviceOCSPFile:  writeTextproto("device_ocsp.textproto", deviceOCSP),
		deviceL4CRLFile: writeTextproto("device_l4_crl.textproto", &ocsppb.DeviceL4RevokedCerts{}),
	}

	oldStderr := os.Stderr
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatalf("os.Pipe() failed: %v", err)
	}
	os.Stderr = w

	got := c.Execute(context.Background(), flag.NewFlagSet("test", flag.ContinueOnError))

	w.Close()
	os.Stderr = oldStderr
	var buf bytes.Buffer
	if _, err := io.Copy(&buf, r); err != nil {
		t.Fatalf("io.Copy() failed: %v", err)
	}

	if got != subcommands.ExitSuccess {
		t.Errorf("Execute() = %v, want %v\nStderr: %s", got, subcommands.ExitSuccess, buf.String())
	}
}

// TestAttestCmdBmsaiRouting verifies that BMSAI quotes route to bmsai.VerifySystemQuotes,
// enable AllowOCSPCertHold on the BMSAI path, and wire --require_nvle to RequireNVLE.
func TestAttestCmdBmsaiRouting(t *testing.T) {
	dataset := td.BmsaiSingleGpuAttestationDataSet
	tempDir := t.TempDir()
	evidenceBytes, err := protojson.Marshal(dataset.GpuAttestationQuote)
	if err != nil {
		t.Fatalf("protojson.Marshal() failed: %v", err)
	}
	evidenceFile := filepath.Join(tempDir, "bmsai_evidence.json")
	if err := os.WriteFile(evidenceFile, evidenceBytes, 0644); err != nil {
		t.Fatalf("os.WriteFile() failed: %v", err)
	}

	t.Run("bmsai_real_verifier_attempted", func(t *testing.T) {
		fixedTime := time.Date(2025, 6, 1, 0, 0, 0, 0, time.UTC)
		cmd := &attestCmd{
			device:       deviceGPU,
			nonce:        hex.EncodeToString(dataset.Nonce),
			evidenceFile: evidenceFile,
			now:          &verify.TimeSet{GPUCertChain: fixedTime},
			newOcspClient: func(*http.Client, string) nvattestocsp.Client {
				return nvidiaocsp.NewClient(&ocsppb.OCSPResponses{}, &ocsppb.OCSPResponses{}, &ocsppb.DeviceL4RevokedCerts{})
			},
		}

		oldStderr := os.Stderr
		reader, writer, err := os.Pipe()
		if err != nil {
			t.Fatalf("os.Pipe() failed: %v", err)
		}
		os.Stderr = writer

		got := cmd.Execute(t.Context(), flag.NewFlagSet("test", flag.ContinueOnError))

		writer.Close()
		os.Stderr = oldStderr
		var stderrBuf bytes.Buffer
		if _, err := io.Copy(&stderrBuf, reader); err != nil {
			t.Fatalf("io.Copy() failed: %v", err)
		}

		if got != subcommands.ExitFailure {
			t.Errorf("Execute() = %v, want %v\nStderr: %s", got, subcommands.ExitFailure, stderrBuf.String())
		}
		for _, wantSub := range []string{"BMSAI Verification failed", "GPU-bmsai-single-0", "OCSP status is UNKNOWN"} {
			if !bytes.Contains(stderrBuf.Bytes(), []byte(wantSub)) {
				t.Errorf("Execute() stderr = %q, want substring %q", stderrBuf.String(), wantSub)
			}
		}
	})

	wireTests := []struct {
		name        string
		requireNVLE bool
	}{
		{name: "require_nvle_false", requireNVLE: false},
		{name: "require_nvle_true", requireNVLE: true},
	}

	for _, tc := range wireTests {
		t.Run(tc.name, func(t *testing.T) {
			var called bool
			var gotQuote *pb.GpuAttestationQuote
			var gotOpts bmsai.Options
			fixedTimeSet := &verify.TimeSet{GPUCertChain: time.Date(2025, 6, 1, 0, 0, 0, 0, time.UTC)}
			sentinelRimClient := &nvtest.MockRimClient{}
			sentinelOcspClient := nvidiaocsp.NewClient(&ocsppb.OCSPResponses{}, &ocsppb.OCSPResponses{}, &ocsppb.DeviceL4RevokedCerts{})

			cmd := &attestCmd{
				device:        deviceGPU,
				nonce:         hex.EncodeToString(dataset.Nonce),
				evidenceFile:  evidenceFile,
				requireNVLE:   tc.requireNVLE,
				now:           fixedTimeSet,
				newRimClient:  func(*http.Client, string) rim.Client { return sentinelRimClient },
				newOcspClient: func(*http.Client, string) nvattestocsp.Client { return sentinelOcspClient },
				verifyBmsaiQuotes: func(_ context.Context, quote *pb.GpuAttestationQuote, opts bmsai.Options) (*pb.GpuQuoteState, error) {
					called = true
					gotQuote = quote
					gotOpts = opts
					return &pb.GpuQuoteState{
						GpuInfoStates: []*pb.GpuInfoState{{SignatureVerified: true}},
					}, nil
				},
			}

			got := cmd.Execute(t.Context(), flag.NewFlagSet("test", flag.ContinueOnError))
			if got != subcommands.ExitSuccess {
				t.Fatalf("Execute() = %v, want %v", got, subcommands.ExitSuccess)
			}
			if !called {
				t.Fatalf("verifyBmsaiQuotes was not called")
			}
			if diff := cmp.Diff(dataset.GpuAttestationQuote, gotQuote, protocmp.Transform()); diff != "" {
				t.Errorf("forwarded GpuAttestationQuote diff (-want +got):\n%s", diff)
			}
			if diff := cmp.Diff(dataset.Nonce, gotOpts.Validation.Nonce); diff != "" {
				t.Errorf("Validation.Nonce diff (-want +got):\n%s", diff)
			}
			if !gotOpts.Verification.AllowOCSPCertHold {
				t.Errorf("Verification.AllowOCSPCertHold = false, want true")
			}
			if gotOpts.RequireNVLE != tc.requireNVLE {
				t.Errorf("RequireNVLE = %t, want %t", gotOpts.RequireNVLE, tc.requireNVLE)
			}
			if gotOpts.Validation.GpuArch != pb.GpuArchitectureType_GPU_ARCHITECTURE_BLACKWELL {
				t.Errorf("Validation.GpuArch = %v, want GPU_ARCHITECTURE_BLACKWELL", gotOpts.Validation.GpuArch)
			}
			if gotOpts.Verification.GpuOpts.GPUArch != pb.GpuArchitectureType_GPU_ARCHITECTURE_BLACKWELL {
				t.Errorf("Verification.GpuOpts.GPUArch = %v, want GPU_ARCHITECTURE_BLACKWELL", gotOpts.Verification.GpuOpts.GPUArch)
			}
			if gotOpts.Verification.GpuOpts.MaxCertChainLength != 5 {
				t.Errorf("Verification.GpuOpts.MaxCertChainLength = %d, want 5", gotOpts.Verification.GpuOpts.MaxCertChainLength)
			}
			if gotOpts.Verification.Now != fixedTimeSet {
				t.Errorf("Verification.Now = %p, want %p", gotOpts.Verification.Now, fixedTimeSet)
			}
			if gotOpts.Validation.NewRimClient == nil || gotOpts.Validation.NewRimClient(nil, "") != sentinelRimClient {
				t.Errorf("Validation.NewRimClient not wired to attestCmd.newRimClient")
			}
			if gotOpts.Verification.NewRimClient == nil || gotOpts.Verification.NewRimClient(nil, "") != sentinelRimClient {
				t.Errorf("Verification.NewRimClient not wired to attestCmd.newRimClient")
			}
			if gotOpts.Verification.NewOcspClient == nil || gotOpts.Verification.NewOcspClient(nil, "") != sentinelOcspClient {
				t.Errorf("Verification.NewOcspClient not wired to attestCmd.newOcspClient")
			}
		})
	}

	t.Run("bmsai_unverified_signature_state_fails", func(t *testing.T) {
		cmd := &attestCmd{
			device:       deviceGPU,
			nonce:        hex.EncodeToString(dataset.Nonce),
			evidenceFile: evidenceFile,
			verifyBmsaiQuotes: func(context.Context, *pb.GpuAttestationQuote, bmsai.Options) (*pb.GpuQuoteState, error) {
				return &pb.GpuQuoteState{
					GpuInfoStates: []*pb.GpuInfoState{{SignatureVerified: false}},
				}, nil
			},
		}

		oldStderr := os.Stderr
		reader, writer, err := os.Pipe()
		if err != nil {
			t.Fatalf("os.Pipe() failed: %v", err)
		}
		os.Stderr = writer

		got := cmd.Execute(t.Context(), flag.NewFlagSet("test", flag.ContinueOnError))

		writer.Close()
		os.Stderr = oldStderr
		var stderrBuf bytes.Buffer
		if _, err := io.Copy(&stderrBuf, reader); err != nil {
			t.Fatalf("io.Copy() failed: %v", err)
		}

		if got != subcommands.ExitFailure {
			t.Errorf("Execute() = %v, want %v\nStderr: %s", got, subcommands.ExitFailure, stderrBuf.String())
		}
		if !bytes.Contains(stderrBuf.Bytes(), []byte("Report signature invalid")) {
			t.Errorf("Execute() stderr = %q, want substring %q", stderrBuf.String(), "Report signature invalid")
		}
	})
}

// TestAttestCmdRequireNVLERejectedOnNonBmsaiAndEmptyQuotes verifies that --require_nvle
// fails closed before verification when the quote is empty or not in BMSAI mode.
func TestAttestCmdRequireNVLERejectedOnNonBmsaiAndEmptyQuotes(t *testing.T) {
	sptQuote := &pb.GpuAttestationQuote{
		GpuInfos: []*pb.GpuInfo{{
			Uuid:                        "gpu-spt-0",
			DriverVersion:               td.RawGpuAttestationReportTestData.DriverVersion,
			VbiosVersion:                td.RawGpuAttestationReportTestData.VBiosVersion,
			GpuArchitecture:             pb.GpuArchitectureType_GPU_ARCHITECTURE_HOPPER,
			AttestationCertificateChain: td.GpuAttestationCertificateChain,
			AttestationReport:           td.RawGpuAttestationReportTestData.RawAttestationReport,
		}},
	}

	tests := []struct {
		name  string
		quote *pb.GpuAttestationQuote
		nonce []byte
	}{
		{
			name:  "spt_quote",
			quote: sptQuote,
			nonce: td.RawGpuAttestationReportTestData.Nonce,
		},
		{
			name:  "mpt_quote",
			quote: td.MptAttestationDataSet.GpuAttestationQuote,
			nonce: td.MptAttestationDataSet.Nonce,
		},
		{
			name:  "empty_quote",
			quote: &pb.GpuAttestationQuote{},
			nonce: td.BmsaiSingleGpuAttestationDataSet.Nonce,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			tempDir := t.TempDir()
			evidenceBytes, err := protojson.Marshal(tc.quote)
			if err != nil {
				t.Fatalf("protojson.Marshal() failed: %v", err)
			}
			evidenceFile := filepath.Join(tempDir, "evidence.json")
			if err := os.WriteFile(evidenceFile, evidenceBytes, 0644); err != nil {
				t.Fatalf("os.WriteFile() failed: %v", err)
			}

			var verifierCalled bool
			cmd := &attestCmd{
				device:       deviceGPU,
				nonce:        hex.EncodeToString(tc.nonce),
				evidenceFile: evidenceFile,
				requireNVLE:  true,
				verifySptGpuQuote: func(context.Context, *pb.GpuInfo, spt.Options) (*pb.GpuInfoState, error) {
					verifierCalled = true
					return &pb.GpuInfoState{SignatureVerified: true}, nil
				},
				verifyMptQuotes: func(context.Context, *pb.GpuAttestationQuote, mpt.Options) (*pb.GpuQuoteState, error) {
					verifierCalled = true
					return &pb.GpuQuoteState{GpuInfoStates: []*pb.GpuInfoState{{SignatureVerified: true}}}, nil
				},
				verifyBmsaiQuotes: func(context.Context, *pb.GpuAttestationQuote, bmsai.Options) (*pb.GpuQuoteState, error) {
					verifierCalled = true
					return &pb.GpuQuoteState{GpuInfoStates: []*pb.GpuInfoState{{SignatureVerified: true}}}, nil
				},
			}

			oldStderr := os.Stderr
			reader, writer, err := os.Pipe()
			if err != nil {
				t.Fatalf("os.Pipe() failed: %v", err)
			}
			os.Stderr = writer

			got := cmd.Execute(t.Context(), flag.NewFlagSet("test", flag.ContinueOnError))

			writer.Close()
			os.Stderr = oldStderr
			var stderrBuf bytes.Buffer
			if _, err := io.Copy(&stderrBuf, reader); err != nil {
				t.Fatalf("io.Copy() failed: %v", err)
			}

			if got != subcommands.ExitFailure {
				t.Errorf("Execute() = %v, want %v\nStderr: %s", got, subcommands.ExitFailure, stderrBuf.String())
			}
			if verifierCalled {
				t.Errorf("verifier was called despite --require_nvle rejection")
			}
			if !bytes.Contains(stderrBuf.Bytes(), []byte("--require_nvle is only supported")) {
				t.Errorf("Execute() stderr = %q, want substring %q", stderrBuf.String(), "--require_nvle is only supported")
			}
		})
	}
}

// TestAttestCmdNonBmsaiAllowOCSPCertHoldFalse verifies that AllowOCSPCertHold remains false
// on non-BMSAI verification paths (SPT and MPT).
func TestAttestCmdNonBmsaiAllowOCSPCertHoldFalse(t *testing.T) {
	t.Run("spt_allow_ocsp_cert_hold_false", func(t *testing.T) {
		tempDir := t.TempDir()
		sptQuote := &pb.GpuAttestationQuote{
			GpuInfos: []*pb.GpuInfo{{
				Uuid:                        "gpu-spt-0",
				DriverVersion:               td.RawGpuAttestationReportTestData.DriverVersion,
				VbiosVersion:                td.RawGpuAttestationReportTestData.VBiosVersion,
				GpuArchitecture:             pb.GpuArchitectureType_GPU_ARCHITECTURE_HOPPER,
				AttestationCertificateChain: td.GpuAttestationCertificateChain,
				AttestationReport:           td.RawGpuAttestationReportTestData.RawAttestationReport,
			}},
		}
		evidenceBytes, err := protojson.Marshal(sptQuote)
		if err != nil {
			t.Fatalf("protojson.Marshal() failed: %v", err)
		}
		evidenceFile := filepath.Join(tempDir, "spt_evidence.json")
		if err := os.WriteFile(evidenceFile, evidenceBytes, 0644); err != nil {
			t.Fatalf("os.WriteFile() failed: %v", err)
		}

		var called bool
		var gotAllowOCSPCertHold bool
		cmd := &attestCmd{
			device:       deviceGPU,
			nonce:        hex.EncodeToString(td.RawGpuAttestationReportTestData.Nonce),
			evidenceFile: evidenceFile,
			verifySptGpuQuote: func(_ context.Context, _ *pb.GpuInfo, opts spt.Options) (*pb.GpuInfoState, error) {
				called = true
				gotAllowOCSPCertHold = opts.Verification.AllowOCSPCertHold
				return &pb.GpuInfoState{SignatureVerified: true}, nil
			},
		}

		if got := cmd.Execute(t.Context(), flag.NewFlagSet("test", flag.ContinueOnError)); got != subcommands.ExitSuccess {
			t.Fatalf("Execute() = %v, want %v", got, subcommands.ExitSuccess)
		}
		if !called {
			t.Fatalf("verifySptGpuQuote was not called")
		}
		if gotAllowOCSPCertHold {
			t.Errorf("SPT opts.Verification.AllowOCSPCertHold = true, want false")
		}
	})

	t.Run("mpt_allow_ocsp_cert_hold_false", func(t *testing.T) {
		tempDir := t.TempDir()
		evidenceBytes, err := protojson.Marshal(td.MptAttestationDataSet.GpuAttestationQuote)
		if err != nil {
			t.Fatalf("protojson.Marshal() failed: %v", err)
		}
		evidenceFile := filepath.Join(tempDir, "mpt_evidence.json")
		if err := os.WriteFile(evidenceFile, evidenceBytes, 0644); err != nil {
			t.Fatalf("os.WriteFile() failed: %v", err)
		}

		var called bool
		var gotAllowOCSPCertHold bool
		cmd := &attestCmd{
			device:       deviceGPU,
			nonce:        hex.EncodeToString(td.MptAttestationDataSet.Nonce),
			evidenceFile: evidenceFile,
			verifyMptQuotes: func(_ context.Context, _ *pb.GpuAttestationQuote, opts mpt.Options) (*pb.GpuQuoteState, error) {
				called = true
				gotAllowOCSPCertHold = opts.Verification.AllowOCSPCertHold
				return &pb.GpuQuoteState{GpuInfoStates: []*pb.GpuInfoState{{SignatureVerified: true}}}, nil
			},
		}

		if got := cmd.Execute(t.Context(), flag.NewFlagSet("test", flag.ContinueOnError)); got != subcommands.ExitSuccess {
			t.Fatalf("Execute() = %v, want %v", got, subcommands.ExitSuccess)
		}
		if !called {
			t.Fatalf("verifyMptQuotes was not called")
		}
		if gotAllowOCSPCertHold {
			t.Errorf("MPT opts.Verification.AllowOCSPCertHold = true, want false")
		}
	})
}

// TestAttestCmdMixedNonBmsaiThenBmsaiFails verifies that a mixed quote with a non-BMSAI GPU
// first and a BMSAI GPU second fails closed in the CLI (both MPT-first and SPT-first paths).
func TestAttestCmdMixedNonBmsaiThenBmsaiFails(t *testing.T) {
	bmsaiDataset := td.BmsaiSingleGpuAttestationDataSet
	bmsaiGPU := bmsaiDataset.GpuAttestationQuote.GetGpuInfos()[0]

	t.Run("mpt_first_then_bmsai_fails", func(t *testing.T) {
		tempDir := t.TempDir()
		mptGPU := td.MptAttestationDataSet.GpuAttestationQuote.GetGpuInfos()[0]
		mixedQuote := &pb.GpuAttestationQuote{
			GpuInfos: []*pb.GpuInfo{mptGPU, bmsaiGPU},
		}
		evidenceBytes, err := protojson.Marshal(mixedQuote)
		if err != nil {
			t.Fatalf("protojson.Marshal() failed: %v", err)
		}
		evidenceFile := filepath.Join(tempDir, "mixed_mpt_bmsai.json")
		if err := os.WriteFile(evidenceFile, evidenceBytes, 0644); err != nil {
			t.Fatalf("os.WriteFile() failed: %v", err)
		}

		cmd := &attestCmd{
			device:       deviceGPU,
			nonce:        hex.EncodeToString(td.MptAttestationDataSet.Nonce),
			evidenceFile: evidenceFile,
			newRimClient: func(*http.Client, string) rim.Client {
				return &nvtest.MockRimClient{ErrToReturn: fmt.Errorf("mock rim error")}
			},
			newOcspClient: func(*http.Client, string) nvattestocsp.Client {
				return nvidiaocsp.NewClient(&ocsppb.OCSPResponses{}, &ocsppb.OCSPResponses{}, &ocsppb.DeviceL4RevokedCerts{})
			},
		}

		oldStderr := os.Stderr
		reader, writer, err := os.Pipe()
		if err != nil {
			t.Fatalf("os.Pipe() failed: %v", err)
		}
		os.Stderr = writer

		got := cmd.Execute(t.Context(), flag.NewFlagSet("test", flag.ContinueOnError))

		writer.Close()
		os.Stderr = oldStderr
		var stderrBuf bytes.Buffer
		if _, err := io.Copy(&stderrBuf, reader); err != nil {
			t.Fatalf("io.Copy() failed: %v", err)
		}

		if got != subcommands.ExitFailure {
			t.Errorf("Execute() = %v, want %v\nStderr: %s", got, subcommands.ExitFailure, stderrBuf.String())
		}
		for _, wantSub := range []string{"MPT Verification failed", `is not in MPT mode (found "BMSAI")`} {
			if !bytes.Contains(stderrBuf.Bytes(), []byte(wantSub)) {
				t.Errorf("Execute() stderr = %q, want substring %q", stderrBuf.String(), wantSub)
			}
		}
	})

	t.Run("spt_first_then_bmsai_fails", func(t *testing.T) {
		tempDir := t.TempDir()
		sptGPU := &pb.GpuInfo{
			Uuid:              "gpu-nvdaod-spt-0",
			GpuArchitecture:   pb.GpuArchitectureType_GPU_ARCHITECTURE_BLACKWELL,
			AttestationReport: td.NvdaodGpuAttestationReport,
		}
		mixedQuote := &pb.GpuAttestationQuote{
			GpuInfos: []*pb.GpuInfo{sptGPU, bmsaiGPU},
		}
		evidenceBytes, err := protojson.Marshal(mixedQuote)
		if err != nil {
			t.Fatalf("protojson.Marshal() failed: %v", err)
		}
		evidenceFile := filepath.Join(tempDir, "mixed_spt_bmsai.json")
		if err := os.WriteFile(evidenceFile, evidenceBytes, 0644); err != nil {
			t.Fatalf("os.WriteFile() failed: %v", err)
		}

		fixedTime := time.Date(2025, 6, 1, 0, 0, 0, 0, time.UTC)
		cmd := &attestCmd{
			device:       deviceGPU,
			nonce:        hex.EncodeToString(bmsaiDataset.Nonce),
			evidenceFile: evidenceFile,
			now:          &verify.TimeSet{GPUCertChain: fixedTime},
			verifySptGpuQuote: func(ctx context.Context, gpuInfo *pb.GpuInfo, opts spt.Options) (*pb.GpuInfoState, error) {
				if gpuInfo.GetUuid() == sptGPU.GetUuid() {
					return &pb.GpuInfoState{GpuUuid: gpuInfo.GetUuid(), SignatureVerified: true}, nil
				}
				opts.Verification.DisableOCSPCheck = true
				opts.Verification.DisableRIMCheck = true
				opts.Validation.DisableRefCheck = true
				return spt.VerifyGpuQuote(ctx, gpuInfo, opts)
			},
		}

		oldStderr := os.Stderr
		reader, writer, err := os.Pipe()
		if err != nil {
			t.Fatalf("os.Pipe() failed: %v", err)
		}
		os.Stderr = writer

		got := cmd.Execute(t.Context(), flag.NewFlagSet("test", flag.ContinueOnError))

		writer.Close()
		os.Stderr = oldStderr
		var stderrBuf bytes.Buffer
		if _, err := io.Copy(&stderrBuf, reader); err != nil {
			t.Fatalf("io.Copy() failed: %v", err)
		}

		if got != subcommands.ExitFailure {
			t.Errorf("Execute() = %v, want %v\nStderr: %s", got, subcommands.ExitFailure, stderrBuf.String())
		}
		for _, wantSub := range []string{"GPU 1 SPT Verification failed", "BMSAI verifier"} {
			if !bytes.Contains(stderrBuf.Bytes(), []byte(wantSub)) {
				t.Errorf("Execute() stderr = %q, want substring %q", stderrBuf.String(), wantSub)
			}
		}
	})
}
