// Package rim provides a client for fetching RIMs (Reference Integrity Manifests) from Nvidia's RIM service.
package rim

import (
	"context"
	"crypto/x509"
	_ "embed"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/beevik/etree"
	"github.com/google/go-nvattest-tools/server/cert"
	"github.com/google/go-nvattest-tools/server/rim/internal/libxml2xsd"
)

var (
	// DefaultSchema is the default XSD schema for RIM Verification.
	//
	//go:embed valid_schema.xsd
	DefaultSchema []byte
	// ErrRootElementNil is returned when the root element of the XML is nil.
	ErrRootElementNil = errors.New("xml root element is nil")
	// ErrElementNotFound is returned when an element is not found in the XML.
	ErrElementNotFound = errors.New("element not found")
	// ErrNoGoldenMeasurements is returned when no golden measurements are found in the RIM.
	ErrNoGoldenMeasurements = errors.New("no golden measurements found in RIM")
	// ErrRimSchemaValidationFailed is returned when the RIM Schema validation fails.
	ErrRimSchemaValidationFailed = errors.New("RIM Schema validation failed")
	// ErrRimSignatureVerificationFailed is returned when the signature verification fails.
	ErrRimSignatureVerificationFailed = errors.New("RIM signature verification failed")
	// ErrRIMNotFound is returned when a requested RIM ID is not found.
	ErrRIMNotFound = errors.New("RIM not found")
)

const (
	// nvidiaRIMServiceURL is the default URL for Nvidia's RIM service.
	nvidiaRIMServiceURL = "https://rim.attestation.nvidia.com/v1/rim/"
	// serviceKeyHeader is the header name for authorization with a service key.
	serviceKeyHeader = "Authorization"
	// serviceKeyValueFormat is the format string for the service key value in the Authorization header.
	serviceKeyValueFormat = "Bearer %s" // Assuming "Bearer" token type
	// maxErrorResponseDrainBytes is the maximum number of bytes drained from a non-200 HTTP response body
	// so the underlying TCP connection can be reused.
	maxErrorResponseDrainBytes = 4096

	// OpaqueDataRIMIndexBase is the minimum measurement index in a RIM that represents an opaque data record.
	OpaqueDataRIMIndexBase = 0x1000
	// OpaqueDataRIMIndexMax is the maximum measurement index in a RIM that maps to a uint16 opaque field type ID.
	OpaqueDataRIMIndexMax = OpaqueDataRIMIndexBase + 0xFFFF
	// OpaqueDataNamespace is the XML namespace URI for RIM opaque data attributes (e.g., minSvn).
	OpaqueDataNamespace = "https://docs.nvidia.com/attestation/specs/latest/opaque-data.html"
)

// Client is the interface for a client that fetches RIMs (Reference Integrity Manifests).
type Client interface {
	// ListRIMs lists the available RIMs (Reference Integrity Manifests).
	ListRIMs(ctx context.Context) ([]string, error)
	// FetchRIM fetches the RIM (Reference Integrity Manifest) with the given ID.
	// Implementations must return an error wrapping ErrRIMNotFound when rimID does not exist.
	FetchRIM(ctx context.Context, rimID string) (rimContent []byte, err error)
}

// DefaultNvidiaClient implements Client by calling Nvidia's public RIM service via HTTP.
type DefaultNvidiaClient struct {
	httpClient *http.Client
	serviceKey string
}

// NewDefaultNvidiaClient creates a new client for Nvidia's RIM service.
func NewDefaultNvidiaClient(httpClient *http.Client, serviceKey string) Client {
	if httpClient != nil {
		// Use the provided http client. This is mainly for mock testing purposes.
		return &DefaultNvidiaClient{httpClient: httpClient, serviceKey: serviceKey}
	}
	// Provide a default http client if none is provided.
	return &DefaultNvidiaClient{httpClient: http.DefaultClient, serviceKey: serviceKey}
}

// rimIDsResponse is the response from the Nvidia RIM server for listing RIMs.
type rimIDsResponse struct {
	RequestID   string   `json:"request_id"`
	LastUpdated string   `json:"last_updated"`
	IDs         []string `json:"ids"`
}

type rimResponse struct {
	// rimResponse definition as per Nvidia's RIM service API: https://docs.api.nvidia.com/attestation/reference/get_rim_v1_rim___id__get
	RequestID   string `json:"request_id"`
	LastUpdated string `json:"last_updated"`
	RIM         string `json:"rim"`
	ID          string `json:"id"`
	RimFormat   string `json:"rim_format"`
}

// ListRIMs lists all the Nvidia RIM (Reference Integrity Manifests) IDs.
// It returns an error on any non-200 HTTP response status code.
func (c *DefaultNvidiaClient) ListRIMs(ctx context.Context) ([]string, error) {
	rimIDsURL, err := url.JoinPath(nvidiaRIMServiceURL, "ids")
	if err != nil {
		return nil, fmt.Errorf("constructing RIM URL: %w", err)
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rimIDsURL, nil)
	if err != nil {
		return nil, fmt.Errorf("creating %s request for URL %s: %w", http.MethodGet, rimIDsURL, err)
	}

	req.Header.Set("Accept", "application/json")

	if c.serviceKey != "" {
		req.Header.Set(serviceKeyHeader, fmt.Sprintf(serviceKeyValueFormat, c.serviceKey))
	}

	resp, err := c.httpClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("sending GET request to %s: %w", rimIDsURL, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, maxErrorResponseDrainBytes))
		return nil, fmt.Errorf("listing RIMs: unexpected HTTP status %d", resp.StatusCode)
	}
	bodyBytes, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, fmt.Errorf("reading response body: %w", err)
	}

	var rimIDsResp rimIDsResponse
	if err := json.Unmarshal(bodyBytes, &rimIDsResp); err != nil {
		return nil, fmt.Errorf("unmarshalling JSON response: %w", err)
	}
	return rimIDsResp.IDs, nil
}

// FetchRIM is the default implementation for the FetchRIM function of Client Interface.
// It returns an error wrapping ErrRIMNotFound on HTTP 404, and an error on any other non-200 HTTP
// response status code.
// Reference to equivalent nvtrust library logic : https://github.com/NVIDIA/nvtrust/blob/main/guest_tools/gpu_verifiers/local_gpu_verifier/src/verifier/cc_admin_utils.py#L392
func (c *DefaultNvidiaClient) FetchRIM(ctx context.Context, rimID string) (rimContent []byte, err error) {
	rimURL, err := url.JoinPath(nvidiaRIMServiceURL, rimID)
	if err != nil {
		return nil, fmt.Errorf("constructing RIM URL: %w", err)
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rimURL, nil)
	if err != nil {
		return nil, fmt.Errorf("creating %s request for URL %s: %w", http.MethodGet, rimURL, err)
	}

	req.Header.Set("Content-Type", "application/json")

	if c.serviceKey != "" {
		req.Header.Set(serviceKeyHeader, fmt.Sprintf(serviceKeyValueFormat, c.serviceKey))
	}

	resp, err := c.httpClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("sending GET request to %s: %w", rimURL, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusNotFound {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, maxErrorResponseDrainBytes))
		return nil, fmt.Errorf("fetching RIM %q: %w", rimID, ErrRIMNotFound)
	}
	if resp.StatusCode != http.StatusOK {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, maxErrorResponseDrainBytes))
		return nil, fmt.Errorf("fetching RIM %q: unexpected HTTP status %d", rimID, resp.StatusCode)
	}
	bodyBytes, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, fmt.Errorf("reading response body: %w", err)
	}

	// Unmarshal the JSON response into the struct that holds the "rim" key
	var rimResp rimResponse
	if err := json.Unmarshal(bodyBytes, &rimResp); err != nil {
		return nil, fmt.Errorf("unmarshalling JSON response: %w", err)
	}

	// Check if the "rim" field is present and non-empty
	if rimResp.RIM == "" {
		return nil, fmt.Errorf("response body is empty")
	}

	// Decode the base64 string from the 'RIM' field
	decodedBytes, err := base64.StdEncoding.DecodeString(rimResp.RIM)
	if err != nil {
		return nil, fmt.Errorf("decoding base64 string: %w", err)
	}
	return decodedBytes, nil
}

// Data represents a parsed RIM from Nvidia's RIM service response which is in bytes.
type Data struct {
	root              *etree.Element
	colloquialVersion string
	certificateChain  []*x509.Certificate
}

// GoldenMeasurement is a struct to hold the golden measurement data extracted from RIM.
// reference to equivalent nvtrust library logic : https://github.com/NVIDIA/nvtrust/blob/8c40874adb53b01608a0e73b153a67c8fbcc1a9f/guest_tools/attestation_sdk/src/nv_attestation_sdk/verifiers/nv_switch_verifier/rim/golden_measurement.py#L31.
type GoldenMeasurement struct {
	Component    string
	Values       []string
	Name         string
	Index        int
	Size         int
	Alternatives int
	Active       bool
}

// OpaqueRecord represents an opaque data golden record extracted from the RIM. See
// (*Data).OpaqueRecords for the RIM format.
type OpaqueRecord struct {
	// TypeID is the type ID of the opaque data field that the record applies to.
	TypeID uint16
	// Name is the name attribute of the record.
	Name string
	// MinSVN is the minimum security version number that the opaque data field must report.
	MinSVN uint64
	// IncludeInResult is true if the ns3:includeInResult attribute of the record is "True".
	IncludeInResult bool
}

// Parse parses the RIM raw bytes into a Data struct.
// reference to equivalent nvtrust library logic : https://github.com/NVIDIA/nvtrust/blob/main/guest_tools/gpu_verifiers/local_gpu_verifier/src/verifier/rim/__init__.py#L105
func Parse(rimBytes []byte) (*Data, error) {

	// parse the raw bytes into an etree.Tree
	doc := etree.NewDocument()

	if err := doc.ReadFromBytes(rimBytes); err != nil {
		return nil, fmt.Errorf("parsing RIM bytes: %w", err)
	}

	root := doc.Root()

	if root == nil {
		return nil, fmt.Errorf("%w", ErrRootElementNil)
	}

	colloquialVersion, err := extractColloquialVersion(root)
	if err != nil {
		return nil, err
	}

	certificateChain, err := extractCertificateChain(root)
	if err != nil {
		return nil, err
	}

	return &Data{
		root:              root,
		colloquialVersion: colloquialVersion,
		certificateChain:  certificateChain,
	}, nil
}

// ValidateSchema validates the RIM against the schema.
// reference to equivalent nvtrust library logic : https://github.com/NVIDIA/nvtrust/blob/main/guest_tools/attestation_sdk/src/nv_attestation_sdk/verifiers/nv_switch_verifier/rim/__init__.py#L150
func (d *Data) ValidateSchema(schemaPath string) error {
	var schemaBytes []byte
	var err error

	if schemaPath != "" {
		schemaBytes, err = os.ReadFile(schemaPath)
		if err != nil {
			return fmt.Errorf("%w: could not read schema file: %v", ErrRimSchemaValidationFailed, err)
		}
	} else {
		schemaBytes = DefaultSchema
	}
	schema, err := libxml2xsd.ParseSchema(schemaBytes)
	if err != nil {
		return fmt.Errorf("%w: could not parse schema file: %v", ErrRimSchemaValidationFailed, err)
	}
	defer schema.Free()

	docForWrite := etree.NewDocument()
	docForWrite.SetRoot(d.root)
	xmlString, err := docForWrite.WriteToString()
	if err != nil {
		return fmt.Errorf("%w: could not write document to string: %v", ErrRimSchemaValidationFailed, err)
	}

	docToValidate, err := libxml2xsd.ParseString(xmlString)
	if err != nil {
		return fmt.Errorf("%w: could not parse document: %v", ErrRimSchemaValidationFailed, err)
	}
	defer docToValidate.Free()

	if err := schema.Validate(docToValidate); err != nil {
		return fmt.Errorf("%w: %v", ErrRimSchemaValidationFailed, err.Error())
	}
	return nil

}

// VerifyXMLSignature verifies the signature of the XML.
func (d *Data) VerifyXMLSignature(now time.Time) error {
	return d.verifyXMLSignatureWithRootCert(cert.RimRootCertPEM, now)
}

// VerifyXMLSignatureWithRootCert verifies the signature of the XML using the root certificate.
// After successful validation, it replaces the document's root element with the validated element.
// reference to equivalent nvtrust library logic : https://github.com/NVIDIA/nvtrust/blob/main/guest_tools/attestation_sdk/src/nv_attestation_sdk/verifiers/nv_switch_verifier/rim/__init__.py#L262
func (d *Data) verifyXMLSignatureWithRootCert(rootCertPEM []byte, now time.Time) error {
	pemBlock, _ := pem.Decode(rootCertPEM)
	if pemBlock == nil {
		return fmt.Errorf("%w: could not decode root certificate", ErrRimSignatureVerificationFailed)
	}
	parsedRootCert, err := x509.ParseCertificate(pemBlock.Bytes)
	if err != nil {
		return fmt.Errorf("%w: could not parse root certificate %v", ErrRimSignatureVerificationFailed, err)
	}

	doc := etree.NewDocument()
	doc.SetRoot(d.root)
	validatedElement, err := validateXMLSignature(d.root, parsedRootCert, now)
	if err != nil {
		return fmt.Errorf("%w: %w", ErrRimSignatureVerificationFailed, err)
	}
	doc.SetRoot(validatedElement)
	d.root = doc.Root()
	return nil
}

// Measurements returns the golden measurements from the RIM.
// reference to equivalent nvtrust library logic : https://github.com/NVIDIA/nvtrust/blob/main/guest_tools/gpu_verifiers/local_gpu_verifier/src/verifier/rim/__init__.py#L345
func (d *Data) Measurements(rimName, hashFunctionNamespace string) ([]GoldenMeasurement, error) {
	payload := d.root.FindElement("Payload")
	if payload == nil {
		return nil, fmt.Errorf("%w", ErrElementNotFound)
	}

	measurementsMap := make(map[int]GoldenMeasurement)

	for _, child := range payload.ChildElements() {
		activeStr := child.SelectAttrValue("active", "false")
		active, _ := strconv.ParseBool(activeStr)

		indexStr := child.SelectAttrValue("index", "")
		if indexStr == "" {
			return nil, fmt.Errorf("%w - index attribute in Payload tag", ErrElementNotFound)
		}

		index, err := strconv.Atoi(indexStr)
		if err != nil {
			return nil, fmt.Errorf("parsing index attribute in Payload tag: %w", err)
		}

		if index >= OpaqueDataRIMIndexBase {
			continue
		}

		if _, exists := measurementsMap[index]; exists {
			return nil, fmt.Errorf("invalid measurement index: multiple measurements have the same index %d", index)
		}

		alternativesStr := child.SelectAttrValue("alternatives", "")
		if alternativesStr == "" {
			return nil, fmt.Errorf("%w - alternatives attribute in Payload tag", ErrElementNotFound)
		}

		alternatives, err := strconv.Atoi(alternativesStr)
		if err != nil {
			return nil, fmt.Errorf("attribute 'alternatives' has invalid integer value '%s' for index %d", alternativesStr, index)
		}

		sizeStr := child.SelectAttrValue("size", "")
		if sizeStr == "" {
			return nil, fmt.Errorf("%w - size attribute in Payload tag", ErrElementNotFound)
		}

		size, err := strconv.Atoi(sizeStr)
		if err != nil {
			return nil, fmt.Errorf("attribute 'size' has invalid integer value '%s' for index %d", sizeStr, index)
		}
		attrValues := make(map[string]string)
		for _, attr := range child.Attr {
			if attr.NamespaceURI() == hashFunctionNamespace && strings.HasPrefix(attr.Key, "Hash") {
				attrValues[attr.Key] = attr.Value
			}
		}

		measurementValues := make([]string, 0, alternatives)

		for i := 0; i < alternatives; i++ {
			key := "Hash" + strconv.Itoa(i)
			value, found := attrValues[key]

			if !found {
				return nil, fmt.Errorf("attribute %q with namespace %q not found for index %d", key, hashFunctionNamespace, index)
			}
			measurementValues = append(measurementValues, value)

		}

		measurementsMap[index] = GoldenMeasurement{
			Component:    rimName,
			Values:       measurementValues,
			Name:         child.SelectAttrValue("name", ""),
			Index:        index,
			Size:         size,
			Alternatives: alternatives,
			Active:       active,
		}
	}
	if len(measurementsMap) == 0 {
		return nil, fmt.Errorf("%w", ErrNoGoldenMeasurements)
	}

	finalMeasurements := make([]GoldenMeasurement, 0, len(measurementsMap))

	for _, measurement := range measurementsMap {
		finalMeasurements = append(finalMeasurements, measurement)
	}
	return finalMeasurements, nil
}

// OpaqueRecords returns the active opaque data records from the RIM.
//
// An opaque data record is a child element of the Payload element whose index attribute is in
// the range [OpaqueDataRIMIndexBase, OpaqueDataRIMIndexMax], that is [0x1000, 0x10FFF]. The record
// applies to the opaque data field of the attestation report with type ID
// index - OpaqueDataRIMIndexBase, which is the TypeID of the returned record. Elements with a
// smaller index are measurements (see Measurements), and elements without an index are skipped.
// Records whose active attribute is not "true" or "True" are skipped.
//
// Each active record must have a non-empty name attribute and an ns3:minSvn attribute (in the
// OpaqueDataNamespace namespace) that holds an unsigned decimal integer. The ns3:includeInResult
// attribute is optional.
//
// OpaqueRecords returns an error that wraps:
//   - ErrRootElementNil if the RIM has no root element.
//   - ErrElementNotFound if the RIM has no Payload element.
//   - ErrRimSchemaValidationFailed if an index is not an integer or is greater than
//     OpaqueDataRIMIndexMax, or if an active record has no name, or has a missing or invalid
//     ns3:minSvn.
func (d *Data) OpaqueRecords() ([]OpaqueRecord, error) {
	if d == nil || d.root == nil {
		return nil, fmt.Errorf("%w", ErrRootElementNil)
	}
	payload := d.root.FindElement("Payload")
	if payload == nil {
		return nil, fmt.Errorf("%w - Payload tag", ErrElementNotFound)
	}

	var records []OpaqueRecord
	for _, child := range payload.ChildElements() {
		indexStr := child.SelectAttrValue("index", "")
		if indexStr == "" {
			continue
		}
		index, err := strconv.Atoi(indexStr)
		if err != nil {
			return nil, fmt.Errorf("%w: parsing index attribute in Payload tag: %v", ErrRimSchemaValidationFailed, err)
		}
		if index < OpaqueDataRIMIndexBase {
			continue
		}
		if index > OpaqueDataRIMIndexMax {
			return nil, fmt.Errorf("%w: opaque data RIM record index %d exceeds max supported %d", ErrRimSchemaValidationFailed, index, OpaqueDataRIMIndexMax)
		}

		activeStr := child.SelectAttrValue("active", "false")
		if activeStr != "True" && activeStr != "true" {
			continue
		}

		var minSvnStr string
		var hasMinSvn bool
		var includeStr string
		for _, attr := range child.Attr {
			if attr.NamespaceURI() == OpaqueDataNamespace {
				switch attr.Key {
				case "minSvn":
					minSvnStr = attr.Value
					hasMinSvn = true
				case "includeInResult":
					includeStr = attr.Value
				}
			}
		}
		if !hasMinSvn {
			return nil, fmt.Errorf("%w: opaque data RIM record at index %d lacks ns3:minSvn attribute", ErrRimSchemaValidationFailed, index)
		}
		minSvn, err := strconv.ParseUint(minSvnStr, 10, 64)
		if err != nil {
			return nil, fmt.Errorf("%w: opaque data RIM record at index %d has invalid ns3:minSvn %q: %v", ErrRimSchemaValidationFailed, index, minSvnStr, err)
		}

		name := child.SelectAttrValue("name", "")
		if name == "" {
			return nil, fmt.Errorf("%w: opaque data RIM record at index %d lacks a name attribute", ErrRimSchemaValidationFailed, index)
		}

		records = append(records, OpaqueRecord{
			TypeID:          uint16(index - OpaqueDataRIMIndexBase),
			Name:            name,
			MinSVN:          minSvn,
			IncludeInResult: includeStr == "True",
		})
	}
	return records, nil
}

// extractColloquialVersion extracts the colloquialVersion attribute from the Meta tag.
// reference to equivalent nvtrust library logic : https://github.com/NVIDIA/nvtrust/blob/main/guest_tools/gpu_verifiers/local_gpu_verifier/src/verifier/rim/__init__.py#L202
func extractColloquialVersion(root *etree.Element) (string, error) {
	meta := root.FindElement("Meta")
	if meta == nil {
		return "", fmt.Errorf("%w - Meta tag", ErrElementNotFound)
	}

	colloquialVersion := meta.SelectAttrValue("colloquialVersion", "")
	if colloquialVersion == "" {
		return "", fmt.Errorf("%w - colloquialVersion attribute in Meta tag", ErrElementNotFound)
	}
	return colloquialVersion, nil
}

// extractCertificateChain extracts the certificate chain from the X509Data tag.
// reference to equivalent nvtrust library logic : https://github.com/NVIDIA/nvtrust/blob/main/guest_tools/gpu_verifiers/local_gpu_verifier/src/verifier/rim/__init__.py#L230
func extractCertificateChain(root *etree.Element) ([]*x509.Certificate, error) {
	// Navigate: Signature ->Keyinfo -> X509Data
	x509Data := root.FindElement("Signature/KeyInfo/X509Data")
	if x509Data == nil {
		return nil, fmt.Errorf("%w - Signature/KeyInfo/X509Data", ErrElementNotFound)
	}

	// Find all X509Certificate elements within X509Data
	x509Certificates := x509Data.FindElements("X509Certificate")
	if len(x509Certificates) == 0 {
		return nil, fmt.Errorf("%w - X509Certificate", ErrElementNotFound)
	}

	var certChain []*x509.Certificate
	for _, x509Certificate := range x509Certificates {
		base64Cert := x509Certificate.Text()
		pemData := []byte("-----BEGIN CERTIFICATE-----\n" + base64Cert + "\n-----END CERTIFICATE-----")
		certDer, _ := pem.Decode(pemData)
		if certDer == nil {
			return nil, fmt.Errorf("Failed to decode PEM data")
		}
		cert, err := x509.ParseCertificate(certDer.Bytes)
		if err != nil {
			return nil, fmt.Errorf("parsing X509Certificate: %w", err)
		}
		certChain = append(certChain, cert)
	}
	return certChain, nil
}

// ColloquialVersion returns the colloquialVersion attribute from the Meta tag.
func (d *Data) ColloquialVersion() string {
	return d.colloquialVersion
}

// CertificateChain returns the certificate chain from the X509Data tag.
func (d *Data) CertificateChain() []*x509.Certificate {
	return d.certificateChain
}
