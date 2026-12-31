// Copyright 2026 Google LLC
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package rim

import (
	"errors"
	"testing"

	"github.com/beevik/etree"
	testHelper "github.com/google/go-nvattest-tools/testing"
)

func TestValidateSchemaFixtures(t *testing.T) {
	files := []string{
		"rim/success_valid_rim.xml",
		"rim/NV_GPU_DRIVER_GH100_550.90.07.xml",
		"rim/NV_GPU_VBIOS_1010_0200_882_96009F0001.xml",
	}
	for _, file := range files {
		t.Run(file, func(t *testing.T) {
			d := &Data{root: testHelper.ParseXML(t, file)}
			if err := d.ValidateSchema(); err != nil {
				t.Errorf("ValidateSchema() = %v, want nil", err)
			}
		})
	}
}

func TestValidateSchemaAfterSignatureStrippedAndCopied(t *testing.T) {
	root := testHelper.ParseXML(t, "rim/success_valid_rim.xml")
	if sig := root.FindElement("Signature"); sig != nil {
		root.RemoveChild(sig)
	}
	// Copy exercises namespace resolution when etree.Attr.element points at
	// the pre-copy tree.
	d := &Data{root: root.Copy()}
	if err := d.ValidateSchema(); err != nil {
		t.Errorf("ValidateSchema() = %v, want nil", err)
	}
}

func TestValidateSchemaValid(t *testing.T) {
	testCases := []struct {
		name string
		xml  string
	}{
		{
			name: "minimal_swid",
			xml:  `<SoftwareIdentity xmlns="http://standards.iso.org/iso/19770/-2/2015/schema.xsd" name="GPU" tagId="tag-1"><Entity name="NVIDIA" role="tagCreator"/></SoftwareIdentity>`,
		},
		{
			name: "software_identity_attributes",
			xml:  `<SoftwareIdentity xmlns="http://standards.iso.org/iso/19770/-2/2015/schema.xsd" xmlns:ext="https://example.com/ext" xml:lang="en" ext:custom="ok" corpus="0" patch="1" supplemental="false" media="(linux)" name="GPU" tagId="tag-1" tagVersion="+2" version="1.0" versionScheme="multipartnumeric"><Entity name="NVIDIA" role="tagCreator"/></SoftwareIdentity>`,
		},
		{
			name: "signed_integer_with_xml_whitespace",
			xml:  `<SoftwareIdentity xmlns="http://standards.iso.org/iso/19770/-2/2015/schema.xsd" name="GPU" tagId="tag-1" tagVersion=" -0 "><Entity name="NVIDIA" role="tagCreator"/></SoftwareIdentity>`,
		},
		{
			name: "entity_with_optional_attributes_and_meta",
			xml:  `<SoftwareIdentity xmlns="http://standards.iso.org/iso/19770/-2/2015/schema.xsd" xmlns:ext="https://example.com/ext" name="GPU" tagId="tag-1"><Entity name="NVIDIA" regid="https://nvidia.com" role="tagCreator softwareCreator" thumbprint="abcd"><Meta customAttr="v" ext:extra="1"/></Entity></SoftwareIdentity>`,
		},
		{
			name: "link_element",
			xml:  `<SoftwareIdentity xmlns="http://standards.iso.org/iso/19770/-2/2015/schema.xsd" name="GPU" tagId="tag-1"><Entity name="NVIDIA" role="tagCreator"/><Link artifact="pkg" href="swid:other" media="(linux)" ownership="shared" rel="supplemental" type="application/swid+xml" use="optional"/></SoftwareIdentity>`,
		},
		{
			name: "software_meta_element",
			xml:  `<SoftwareIdentity xmlns="http://standards.iso.org/iso/19770/-2/2015/schema.xsd" name="GPU" tagId="tag-1"><Entity name="NVIDIA" role="tagCreator"/><Meta colloquialVersion="1.0" entitlementDataRequired="true" custom="x"/></SoftwareIdentity>`,
		},
		{
			name: "payload_directory_file_process_and_resource",
			xml:  `<SoftwareIdentity xmlns="http://standards.iso.org/iso/19770/-2/2015/schema.xsd" xmlns:ext="https://example.com/ext" name="GPU" tagId="tag-1"><Entity name="NVIDIA" role="tagCreator"/><Payload><Directory name="dir" key="true" location="/opt" root="/"><Directory name="sub"><File name="bin" size="123" version="1" ext:hash="abc"/></Directory><File name="f" size="0"/></Directory><Process name="daemon" pid="42"/><Resource type="Measurement" index="0" active="True" ext:Hash0="00"/></Payload></SoftwareIdentity>`,
		},
		{
			name: "evidence_datetime_utc_with_long_fraction",
			xml:  `<SoftwareIdentity xmlns="http://standards.iso.org/iso/19770/-2/2015/schema.xsd" name="GPU" tagId="tag-1"><Entity name="NVIDIA" role="tagCreator"/><Evidence date="2026-01-02T03:04:05.1234567890Z" deviceId="dev-1"><File name="found.bin"/></Evidence></SoftwareIdentity>`,
		},
		{
			name: "evidence_datetime_without_timezone",
			xml:  `<SoftwareIdentity xmlns="http://standards.iso.org/iso/19770/-2/2015/schema.xsd" name="GPU" tagId="tag-1"><Entity name="NVIDIA" role="tagCreator"/><Evidence date="2026-01-02T03:04:05.5"/></SoftwareIdentity>`,
		},
		{
			name: "evidence_datetime_max_timezone_offset",
			xml:  `<SoftwareIdentity xmlns="http://standards.iso.org/iso/19770/-2/2015/schema.xsd" name="GPU" tagId="tag-1"><Entity name="NVIDIA" role="tagCreator"/><Evidence date="2026-01-02T03:04:05-14:00"/></SoftwareIdentity>`,
		},
		{
			name: "evidence_datetime_end_of_day",
			xml:  `<SoftwareIdentity xmlns="http://standards.iso.org/iso/19770/-2/2015/schema.xsd" name="GPU" tagId="tag-1"><Entity name="NVIDIA" role="tagCreator"/><Evidence date="2026-01-02T24:00:00.000Z"/></SoftwareIdentity>`,
		},
		{
			name: "foreign_extension_element",
			xml:  `<SoftwareIdentity xmlns="http://standards.iso.org/iso/19770/-2/2015/schema.xsd" xmlns:ext="https://example.com/ext" name="GPU" tagId="tag-1"><Entity name="NVIDIA" role="tagCreator"/><ext:Signature><ext:Nested>text</ext:Nested></ext:Signature></SoftwareIdentity>`,
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			if err := parseTestRIMXML(t, tc.xml).ValidateSchema(); err != nil {
				t.Errorf("ValidateSchema() = %v, want nil", err)
			}
		})
	}
}

func TestValidateSchemaInvalidRoots(t *testing.T) {
	missingTagID := testHelper.ParseXML(t, "rim/success_valid_rim.xml")
	missingTagID.RemoveAttr("tagId")

	dupAttr := parseTestRIMXML(t, `<SoftwareIdentity xmlns="http://standards.iso.org/iso/19770/-2/2015/schema.xsd" xmlns:ext="https://example.com/ext" name="x" tagId="t"><Entity name="e" role="tagCreator"/><Payload><Resource type="Measurement" ext:Hash0="00"/></Payload></SoftwareIdentity>`)
	res := dupAttr.root.FindElement("Payload/Resource")
	res.Attr = append(res.Attr, etree.Attr{Space: "ext", Key: "Hash0", Value: "11"})

	dupXMLNS := parseTestRIMXML(t, `<SoftwareIdentity xmlns="http://standards.iso.org/iso/19770/-2/2015/schema.xsd" xmlns:ext="https://example.com/ext" name="x" tagId="t"><Entity name="e" role="tagCreator"/></SoftwareIdentity>`)
	dupXMLNS.root.Attr = append(dupXMLNS.root.Attr, etree.Attr{Space: "xmlns", Key: "ext", Value: "https://example.com/ext2"})

	emptyAttrKey := parseTestRIMXML(t, `<SoftwareIdentity xmlns="http://standards.iso.org/iso/19770/-2/2015/schema.xsd" name="x" tagId="t"><Entity name="e" role="tagCreator"/></SoftwareIdentity>`)
	emptyAttrKey.root.Attr = append(emptyAttrKey.root.Attr, etree.Attr{Key: "", Value: "1"})

	testCases := []struct {
		name string
		data *Data
	}{
		{name: "nil_data", data: nil},
		{name: "nil_root", data: &Data{}},
		{name: "empty_root_tag", data: &Data{root: etree.NewElement("")}},
		{name: "missing_tag_id", data: &Data{root: missingTagID}},
		{name: "duplicate_prefixed_attribute", data: dupAttr},
		{name: "duplicate_xmlns_declaration", data: dupXMLNS},
		{name: "empty_attribute_name", data: emptyAttrKey},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			if err := tc.data.ValidateSchema(); !errors.Is(err, ErrRimSchemaValidationFailed) {
				t.Errorf("ValidateSchema() = %v, want error wrapping %v", err, ErrRimSchemaValidationFailed)
			}
		})
	}
}

func TestValidateSchemaInvalid(t *testing.T) {
	testCases := []struct {
		name string
		xml  string
	}{
		{
			name: "wrong_root_tag",
			xml:  `<Other xmlns="http://standards.iso.org/iso/19770/-2/2015/schema.xsd" name="x" tagId="t"><Entity name="e" role="tagCreator"/></Other>`,
		},
		{
			name: "wrong_root_namespace",
			xml:  `<SoftwareIdentity xmlns="https://example.com/wrong" name="x" tagId="t"><Entity name="e" role="tagCreator"/></SoftwareIdentity>`,
		},
		{
			name: "missing_name",
			xml:  `<SoftwareIdentity xmlns="http://standards.iso.org/iso/19770/-2/2015/schema.xsd" tagId="t"><Entity name="e" role="tagCreator"/></SoftwareIdentity>`,
		},
		{
			name: "missing_entity",
			xml:  `<SoftwareIdentity xmlns="http://standards.iso.org/iso/19770/-2/2015/schema.xsd" name="x" tagId="t"/>`,
		},
		{
			name: "duplicate_payload",
			xml:  `<SoftwareIdentity xmlns="http://standards.iso.org/iso/19770/-2/2015/schema.xsd" name="x" tagId="t"><Entity name="e" role="tagCreator"/><Payload/><Payload/></SoftwareIdentity>`,
		},
		{
			name: "duplicate_evidence",
			xml:  `<SoftwareIdentity xmlns="http://standards.iso.org/iso/19770/-2/2015/schema.xsd" name="x" tagId="t"><Entity name="e" role="tagCreator"/><Evidence/><Evidence/></SoftwareIdentity>`,
		},
		{
			name: "unexpected_swid_child",
			xml:  `<SoftwareIdentity xmlns="http://standards.iso.org/iso/19770/-2/2015/schema.xsd" name="x" tagId="t"><Entity name="e" role="tagCreator"/><Bogus/></SoftwareIdentity>`,
		},
		{
			name: "unqualified_child_element",
			xml:  `<swid:SoftwareIdentity xmlns:swid="http://standards.iso.org/iso/19770/-2/2015/schema.xsd" name="x" tagId="t"><swid:Entity name="e" role="tagCreator"/><Unqualified/></swid:SoftwareIdentity>`,
		},
		{
			name: "unbound_prefix_inside_foreign_element",
			xml:  `<SoftwareIdentity xmlns="http://standards.iso.org/iso/19770/-2/2015/schema.xsd" xmlns:ext="https://example.com/ext" name="x" tagId="t"><Entity name="e" role="tagCreator"/><ext:Signature><missing:Nested/></ext:Signature></SoftwareIdentity>`,
		},
		{
			name: "empty_xmlns_prefix_binding",
			xml:  `<SoftwareIdentity xmlns="http://standards.iso.org/iso/19770/-2/2015/schema.xsd" xmlns:ext="" name="x" tagId="t"><Entity name="e" role="tagCreator"/></SoftwareIdentity>`,
		},
		{
			name: "unexpected_attribute_on_software_identity",
			xml:  `<SoftwareIdentity xmlns="http://standards.iso.org/iso/19770/-2/2015/schema.xsd" name="x" tagId="t" unknown="1"><Entity name="e" role="tagCreator"/></SoftwareIdentity>`,
		},
		{
			name: "unexpected_swid_prefixed_attribute_on_software_identity",
			xml:  `<SoftwareIdentity xmlns="http://standards.iso.org/iso/19770/-2/2015/schema.xsd" xmlns:s="http://standards.iso.org/iso/19770/-2/2015/schema.xsd" name="x" tagId="t" s:extra="1"><Entity name="e" role="tagCreator"/></SoftwareIdentity>`,
		},
		{
			name: "invalid_boolean_corpus",
			xml:  `<SoftwareIdentity xmlns="http://standards.iso.org/iso/19770/-2/2015/schema.xsd" name="x" tagId="t" corpus="True"><Entity name="e" role="tagCreator"/></SoftwareIdentity>`,
		},
		{
			name: "invalid_integer_tag_version",
			xml:  `<SoftwareIdentity xmlns="http://standards.iso.org/iso/19770/-2/2015/schema.xsd" name="x" tagId="t" tagVersion="1.5"><Entity name="e" role="tagCreator"/></SoftwareIdentity>`,
		},
		{
			name: "invalid_integer_sign_only",
			xml:  `<SoftwareIdentity xmlns="http://standards.iso.org/iso/19770/-2/2015/schema.xsd" name="x" tagId="t" tagVersion="+"><Entity name="e" role="tagCreator"/></SoftwareIdentity>`,
		},
		{
			name: "invalid_integer_empty",
			xml:  `<SoftwareIdentity xmlns="http://standards.iso.org/iso/19770/-2/2015/schema.xsd" name="x" tagId="t" tagVersion=""><Entity name="e" role="tagCreator"/></SoftwareIdentity>`,
		},
		{
			name: "invalid_entity_empty_role",
			xml:  `<SoftwareIdentity xmlns="http://standards.iso.org/iso/19770/-2/2015/schema.xsd" name="x" tagId="t"><Entity name="e" role="   "/></SoftwareIdentity>`,
		},
		{
			name: "invalid_entity_role_nmtoken",
			xml:  `<SoftwareIdentity xmlns="http://standards.iso.org/iso/19770/-2/2015/schema.xsd" name="x" tagId="t"><Entity name="e" role="bad/role"/></SoftwareIdentity>`,
		},
		{
			name: "invalid_entity_child",
			xml:  `<SoftwareIdentity xmlns="http://standards.iso.org/iso/19770/-2/2015/schema.xsd" name="x" tagId="t"><Entity name="e" role="tagCreator"><Payload/></Entity></SoftwareIdentity>`,
		},
		{
			name: "invalid_link_ownership",
			xml:  `<SoftwareIdentity xmlns="http://standards.iso.org/iso/19770/-2/2015/schema.xsd" name="x" tagId="t"><Entity name="e" role="tagCreator"/><Link href="a" rel="b" ownership="other"/></SoftwareIdentity>`,
		},
		{
			name: "invalid_link_use",
			xml:  `<SoftwareIdentity xmlns="http://standards.iso.org/iso/19770/-2/2015/schema.xsd" name="x" tagId="t"><Entity name="e" role="tagCreator"/><Link href="a" rel="b" use="must"/></SoftwareIdentity>`,
		},
		{
			name: "invalid_evidence_date",
			xml:  `<SoftwareIdentity xmlns="http://standards.iso.org/iso/19770/-2/2015/schema.xsd" name="x" tagId="t"><Entity name="e" role="tagCreator"/><Evidence date="not-a-date"/></SoftwareIdentity>`,
		},
		{
			name: "invalid_evidence_date_year_zero",
			xml:  `<SoftwareIdentity xmlns="http://standards.iso.org/iso/19770/-2/2015/schema.xsd" name="x" tagId="t"><Entity name="e" role="tagCreator"/><Evidence date="0000-01-01T00:00:00Z"/></SoftwareIdentity>`,
		},
		{
			name: "invalid_evidence_date_end_of_day_nonzero_fraction",
			xml:  `<SoftwareIdentity xmlns="http://standards.iso.org/iso/19770/-2/2015/schema.xsd" name="x" tagId="t"><Entity name="e" role="tagCreator"/><Evidence date="2026-01-02T24:00:00.1Z"/></SoftwareIdentity>`,
		},
		{
			name: "invalid_evidence_date_comma_fraction",
			xml:  `<SoftwareIdentity xmlns="http://standards.iso.org/iso/19770/-2/2015/schema.xsd" name="x" tagId="t"><Entity name="e" role="tagCreator"/><Evidence date="2026-01-02T03:04:05,123Z"/></SoftwareIdentity>`,
		},
		{
			name: "invalid_evidence_date_trailing_dot",
			xml:  `<SoftwareIdentity xmlns="http://standards.iso.org/iso/19770/-2/2015/schema.xsd" name="x" tagId="t"><Entity name="e" role="tagCreator"/><Evidence date="2026-01-02T03:04:05.Z"/></SoftwareIdentity>`,
		},
		{
			name: "invalid_evidence_date_timezone_out_of_range",
			xml:  `<SoftwareIdentity xmlns="http://standards.iso.org/iso/19770/-2/2015/schema.xsd" name="x" tagId="t"><Entity name="e" role="tagCreator"/><Evidence date="2026-01-02T03:04:05+14:01"/></SoftwareIdentity>`,
		},
		{
			name: "invalid_link_uri",
			xml:  `<SoftwareIdentity xmlns="http://standards.iso.org/iso/19770/-2/2015/schema.xsd" name="x" tagId="t"><Entity name="e" role="tagCreator"/><Link href="://bad" rel="supplemental"/></SoftwareIdentity>`,
		},
		{
			name: "invalid_link_missing_rel",
			xml:  `<SoftwareIdentity xmlns="http://standards.iso.org/iso/19770/-2/2015/schema.xsd" name="x" tagId="t"><Entity name="e" role="tagCreator"/><Link href="swid:other"/></SoftwareIdentity>`,
		},
		{
			name: "invalid_software_meta_boolean",
			xml:  `<SoftwareIdentity xmlns="http://standards.iso.org/iso/19770/-2/2015/schema.xsd" name="x" tagId="t"><Entity name="e" role="tagCreator"/><Meta entitlementDataRequired="yes"/></SoftwareIdentity>`,
		},
		{
			name: "invalid_process_pid",
			xml:  `<SoftwareIdentity xmlns="http://standards.iso.org/iso/19770/-2/2015/schema.xsd" name="x" tagId="t"><Entity name="e" role="tagCreator"/><Payload><Process name="p" pid="abc"/></Payload></SoftwareIdentity>`,
		},
		{
			name: "unbound_attribute_prefix",
			xml:  `<SoftwareIdentity xmlns="http://standards.iso.org/iso/19770/-2/2015/schema.xsd" name="x" tagId="t" missing:a="1"><Entity name="e" role="tagCreator"/></SoftwareIdentity>`,
		},
		{
			name: "resource_missing_type",
			xml:  `<SoftwareIdentity xmlns="http://standards.iso.org/iso/19770/-2/2015/schema.xsd" name="x" tagId="t"><Entity name="e" role="tagCreator"/><Payload><Resource index="0"/></Payload></SoftwareIdentity>`,
		},
		{
			name: "resource_with_child_element",
			xml:  `<SoftwareIdentity xmlns="http://standards.iso.org/iso/19770/-2/2015/schema.xsd" name="x" tagId="t"><Entity name="e" role="tagCreator"/><Payload><Resource type="Measurement"><File name="f"/></Resource></Payload></SoftwareIdentity>`,
		},
		{
			name: "payload_with_unexpected_child",
			xml:  `<SoftwareIdentity xmlns="http://standards.iso.org/iso/19770/-2/2015/schema.xsd" name="x" tagId="t"><Entity name="e" role="tagCreator"/><Payload><Meta/></Payload></SoftwareIdentity>`,
		},
		{
			name: "directory_with_resource_child",
			xml:  `<SoftwareIdentity xmlns="http://standards.iso.org/iso/19770/-2/2015/schema.xsd" name="x" tagId="t"><Entity name="e" role="tagCreator"/><Payload><Directory name="d"><Resource type="t"/></Directory></Payload></SoftwareIdentity>`,
		},
		{
			name: "file_invalid_size",
			xml:  `<SoftwareIdentity xmlns="http://standards.iso.org/iso/19770/-2/2015/schema.xsd" name="x" tagId="t"><Entity name="e" role="tagCreator"/><Payload><File name="f" size="abc"/></Payload></SoftwareIdentity>`,
		},
		{
			name: "unexpected_text_content",
			xml:  `<SoftwareIdentity xmlns="http://standards.iso.org/iso/19770/-2/2015/schema.xsd" name="x" tagId="t"><Entity name="e" role="tagCreator"/><Meta>text</Meta></SoftwareIdentity>`,
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			if err := parseTestRIMXML(t, tc.xml).ValidateSchema(); !errors.Is(err, ErrRimSchemaValidationFailed) {
				t.Errorf("ValidateSchema() = %v, want error wrapping %v", err, ErrRimSchemaValidationFailed)
			}
		})
	}
}
