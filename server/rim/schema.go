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
	"fmt"
	"maps"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/beevik/etree"
)

const (
	// swidNamespace is the ISO/IEC 19770-2:2015 SWID tag target namespace.
	swidNamespace = "http://standards.iso.org/iso/19770/-2/2015/schema.xsd"
	// xmlNamespace is the reserved XML namespace for the "xml" prefix.
	xmlNamespace = "http://www.w3.org/XML/1998/namespace"
)

type attrRule struct {
	required bool
	check    func(string) error
}

// validateSWIDSchema validates root against the ISO/IEC 19770-2:2015 SWID tag
// schema without external C libraries.
func validateSWIDSchema(root *etree.Element) error {
	if root == nil {
		return ErrRootElementNil
	}
	if root.Tag != "SoftwareIdentity" {
		return fmt.Errorf("root element is %q, want %q", root.Tag, "SoftwareIdentity")
	}
	if ns := elementNamespaceURI(root); ns != swidNamespace {
		return fmt.Errorf("root element namespace is %q, want %q", ns, swidNamespace)
	}
	return validateSoftwareIdentity(root)
}

func validateSoftwareIdentity(el *etree.Element) error {
	if err := validateAttrs(el, softwareIdentityAttrs, false); err != nil {
		return err
	}
	if err := rejectNonWhitespaceText(el); err != nil {
		return err
	}

	counts := make(map[string]int, 5)
	for _, child := range el.ChildElements() {
		if child.Tag == "" {
			return fmt.Errorf("SoftwareIdentity has child with empty tag")
		}
		ns := elementNamespaceURI(child)
		if ns != swidNamespace {
			if ns == "" {
				return fmt.Errorf("SoftwareIdentity child <%s> has empty namespace", child.FullTag())
			}
			// SoftwareIdentity permits xs:any namespace="##other" processContents="lax"
			// (for example, ds:Signature). Still check XML namespace well-formedness.
			if err := validateForeignSubtree(child); err != nil {
				return err
			}
			continue
		}

		validator, ok := softwareIdentityChildValidators[child.Tag]
		if !ok {
			return fmt.Errorf("unexpected SWID element <%s> inside SoftwareIdentity", child.Tag)
		}
		counts[child.Tag]++
		if (child.Tag == "Evidence" || child.Tag == "Payload") && counts[child.Tag] > 1 {
			return fmt.Errorf("SoftwareIdentity has more than one %s element", child.Tag)
		}
		if err := validator(child); err != nil {
			return err
		}
	}

	if counts["Entity"] < 1 {
		return fmt.Errorf("SoftwareIdentity requires at least one Entity element")
	}
	return nil
}

var softwareIdentityChildValidators = map[string]func(*etree.Element) error{
	"Entity":   validateEntity,
	"Evidence": validateEvidence,
	"Link":     validateLink,
	"Meta":     validateSoftwareMeta,
	"Payload":  validatePayload,
}

// validateForeignSubtree checks XML namespace well-formedness iteratively on
// lax-validated extension subtrees (such as ds:Signature).
func validateForeignSubtree(root *etree.Element) error {
	stack := []*etree.Element{root}
	for len(stack) > 0 {
		el := stack[len(stack)-1]
		stack = stack[:len(stack)-1]

		if el.Tag == "" {
			return fmt.Errorf("foreign subtree has element with empty tag")
		}
		if el.Space != "" && elementNamespaceURI(el) == "" {
			return fmt.Errorf("element <%s> has unbound prefix %q", el.FullTag(), el.Space)
		}
		if err := validateAttrs(el, nil, true); err != nil {
			return err
		}
		stack = append(stack, el.ChildElements()...)
	}
	return nil
}

func validateEntity(el *etree.Element) error {
	if err := validateAttrs(el, entityAttrs, false); err != nil {
		return err
	}
	if err := rejectNonWhitespaceText(el); err != nil {
		return err
	}
	for _, child := range el.ChildElements() {
		if elementNamespaceURI(child) != swidNamespace || child.Tag != "Meta" {
			return fmt.Errorf("unexpected element <%s> (namespace %q) inside Entity", child.Tag, elementNamespaceURI(child))
		}
		if err := validateMeta(child); err != nil {
			return err
		}
	}
	return nil
}

func validateEvidence(el *etree.Element) error {
	if err := validateAttrs(el, evidenceAttrs, false); err != nil {
		return err
	}
	return validateResourceCollectionChildren(el, "Evidence")
}

func validatePayload(el *etree.Element) error {
	if err := validateAttrs(el, nil, false); err != nil {
		return err
	}
	return validateResourceCollectionChildren(el, "Payload")
}

func validateLink(el *etree.Element) error {
	if err := validateAttrs(el, linkAttrs, false); err != nil {
		return err
	}
	return rejectChildrenAndText(el)
}

func validateMeta(el *etree.Element) error {
	if err := validateAttrs(el, nil, true); err != nil {
		return err
	}
	return rejectChildrenAndText(el)
}

func validateSoftwareMeta(el *etree.Element) error {
	if err := validateAttrs(el, softwareMetaAttrs, true); err != nil {
		return err
	}
	return rejectChildrenAndText(el)
}

func validateResourceCollectionChildren(el *etree.Element, parent string) error {
	if err := rejectNonWhitespaceText(el); err != nil {
		return err
	}
	for _, child := range el.ChildElements() {
		if elementNamespaceURI(child) != swidNamespace {
			return fmt.Errorf("unexpected element <%s> (namespace %q) inside %s", child.Tag, elementNamespaceURI(child), parent)
		}
		if err := validateResourceCollectionChild(child, parent); err != nil {
			return err
		}
	}
	return nil
}

func validateResourceCollectionChild(child *etree.Element, parent string) error {
	switch child.Tag {
	case "Directory":
		return validateDirectory(child)
	case "File":
		return validateFile(child)
	case "Process":
		return validateProcess(child)
	case "Resource":
		return validateResource(child)
	}
	return fmt.Errorf("unexpected SWID element <%s> inside %s", child.Tag, parent)
}

func validateDirectory(rootDir *etree.Element) error {
	stack := []*etree.Element{rootDir}
	for len(stack) > 0 {
		el := stack[len(stack)-1]
		stack = stack[:len(stack)-1]

		if err := validateAttrs(el, filesystemItemAttrs, true); err != nil {
			return err
		}
		if err := rejectNonWhitespaceText(el); err != nil {
			return err
		}
		for _, child := range el.ChildElements() {
			if elementNamespaceURI(child) != swidNamespace {
				return fmt.Errorf("unexpected element <%s> (namespace %q) inside Directory", child.Tag, elementNamespaceURI(child))
			}
			if child.Tag == "Directory" {
				stack = append(stack, child)
			} else if child.Tag == "File" {
				if err := validateFile(child); err != nil {
					return err
				}
			} else {
				return fmt.Errorf("unexpected SWID element <%s> inside Directory", child.Tag)
			}
		}
	}
	return nil
}

func validateFile(el *etree.Element) error {
	if err := validateAttrs(el, fileAttrs, true); err != nil {
		return err
	}
	return rejectChildrenAndText(el)
}

func validateProcess(el *etree.Element) error {
	if err := validateAttrs(el, processAttrs, true); err != nil {
		return err
	}
	return rejectChildrenAndText(el)
}

func validateResource(el *etree.Element) error {
	if err := validateAttrs(el, resourceAttrs, true); err != nil {
		return err
	}
	return rejectChildrenAndText(el)
}

// validateAttrs checks el's attributes against rules.
// Per BaseElement, attributes in a foreign namespace (other than swidNamespace
// and the empty namespace) are always permitted. When allowAnyAttr is true (Meta
// and its subtypes), undeclared unprefixed and SWID-namespace attributes are
// also permitted.
func validateAttrs(el *etree.Element, rules map[string]attrRule, allowAnyAttr bool) error {
	type attrKey struct {
		ns  string
		key string
	}
	seenXMLNS := make(map[string]bool)
	seen := make(map[attrKey]bool, len(el.Attr))
	seenDeclared := make(map[string]bool, len(rules))
	for _, attr := range el.Attr {
		if attr.Key == "" {
			return fmt.Errorf("element <%s> has attribute with empty name", el.Tag)
		}
		// Validate namespace declarations (xmlns and xmlns:*).
		if attr.Space == "xmlns" {
			if attr.Value == "" {
				return fmt.Errorf("element <%s> has empty namespace declaration %q", el.Tag, attr.FullKey())
			}
			if seenXMLNS[attr.Key] {
				return fmt.Errorf("element <%s> has duplicate namespace declaration %q", el.Tag, attr.FullKey())
			}
			seenXMLNS[attr.Key] = true
			continue
		}
		if attr.Space == "" && attr.Key == "xmlns" {
			if seenXMLNS[""] {
				return fmt.Errorf("element <%s> has duplicate default namespace declaration", el.Tag)
			}
			seenXMLNS[""] = true
			continue
		}

		ns := attrNamespaceURI(el, attr)
		if attr.Space != "" && ns == "" {
			return fmt.Errorf("element <%s> has attribute %q with unbound prefix %q", el.Tag, attr.FullKey(), attr.Space)
		}
		ak := attrKey{ns: ns, key: attr.Key}
		if seen[ak] {
			return fmt.Errorf("element <%s> has duplicate attribute %q", el.Tag, attr.FullKey())
		}
		seen[ak] = true

		if ns != "" && ns != swidNamespace {
			continue
		}
		if attr.Space != "" {
			// The ISO/IEC 19770-2:2015 SWID schema declares no global attributes,
			// so SWID-namespace prefixed attributes are only allowed when
			// anyAttribute without namespace restriction is present.
			if !allowAnyAttr {
				return fmt.Errorf("element <%s> has unexpected SWID-namespace attribute %q", el.Tag, attr.FullKey())
			}
			continue
		}

		rule, declared := rules[attr.Key]
		if !declared {
			if !allowAnyAttr {
				return fmt.Errorf("element <%s> has unexpected attribute %q", el.Tag, attr.Key)
			}
			continue
		}
		seenDeclared[attr.Key] = true
		if rule.check != nil {
			if err := rule.check(attr.Value); err != nil {
				return fmt.Errorf("element <%s> attribute %q=%q: %w", el.Tag, attr.Key, attr.Value, err)
			}
		}
	}

	for name, rule := range rules {
		if rule.required && !seenDeclared[name] {
			return fmt.Errorf("element <%s> is missing required attribute %q", el.Tag, name)
		}
	}
	return nil
}

// elementNamespaceURI resolves el's namespace URI by walking el and its
// ancestors, handling the reserved "xml" prefix consistently with
// attrNamespaceURI.
func elementNamespaceURI(el *etree.Element) string {
	if el.Space == "xml" {
		return xmlNamespace
	}
	if el.Space != "" {
		return findNamespaceURI(el, el.Space)
	}
	for cur := el; cur != nil; cur = cur.Parent() {
		for _, a := range cur.Attr {
			if a.Space == "" && a.Key == "xmlns" {
				return a.Value
			}
		}
	}
	return ""
}

// attrNamespaceURI resolves attr's namespace prefix against el and its ancestor
// chain rather than calling attr.NamespaceURI(), which relies on etree's
// internal attr.element pointer (nil on manually constructed Attrs and stale
// after Element.Copy()).
func attrNamespaceURI(el *etree.Element, attr etree.Attr) string {
	if attr.Space == "" {
		return ""
	}
	if attr.Space == "xml" {
		return xmlNamespace
	}
	return findNamespaceURI(el, attr.Space)
}

func findNamespaceURI(el *etree.Element, prefix string) string {
	for cur := el; cur != nil; cur = cur.Parent() {
		for _, a := range cur.Attr {
			if a.Space == "xmlns" && a.Key == prefix {
				return a.Value
			}
		}
	}
	return ""
}

func rejectChildrenAndText(el *etree.Element) error {
	if children := el.ChildElements(); len(children) > 0 {
		return fmt.Errorf("element <%s> must not have child elements, found <%s>", el.Tag, children[0].Tag)
	}
	return rejectNonWhitespaceText(el)
}

func rejectNonWhitespaceText(el *etree.Element) error {
	for _, tok := range el.Child {
		cd, ok := tok.(*etree.CharData)
		if !ok {
			continue
		}
		if trimXMLSpace(cd.Data) != "" {
			return fmt.Errorf("element <%s> must not contain character data", el.Tag)
		}
	}
	return nil
}

func extendAttrRules(base, extra map[string]attrRule) map[string]attrRule {
	out := maps.Clone(base)
	maps.Copy(out, extra)
	return out
}

var (
	softwareIdentityAttrs = map[string]attrRule{
		"corpus":        {check: checkXSBoolean},
		"patch":         {check: checkXSBoolean},
		"media":         {},
		"name":          {required: true},
		"supplemental":  {check: checkXSBoolean},
		"tagId":         {required: true},
		"tagVersion":    {check: checkXSInteger},
		"version":       {},
		"versionScheme": {check: checkXSNMToken},
	}
	entityAttrs = map[string]attrRule{
		"name":       {required: true},
		"regid":      {check: checkXSAnyURI},
		"role":       {required: true, check: checkXSNMTokens},
		"thumbprint": {},
	}
	evidenceAttrs = map[string]attrRule{
		"date":     {check: checkXSDateTime},
		"deviceId": {},
	}
	linkAttrs = map[string]attrRule{
		"artifact":  {},
		"href":      {required: true, check: checkXSAnyURI},
		"media":     {},
		"ownership": {check: checkOwnership},
		"rel":       {required: true, check: checkXSNMToken},
		"type":      {},
		"use":       {check: checkUse},
	}
	softwareMetaAttrs = map[string]attrRule{
		"activationStatus":        {},
		"channelType":             {},
		"colloquialVersion":       {},
		"description":             {},
		"edition":                 {},
		"entitlementDataRequired": {check: checkXSBoolean},
		"entitlementKey":          {},
		"generator":               {},
		"persistentId":            {},
		"product":                 {},
		"productFamily":           {},
		"revision":                {},
		"summary":                 {},
		"unspscCode":              {},
		"unspscVersion":           {},
	}
	filesystemItemAttrs = map[string]attrRule{
		"key":      {check: checkXSBoolean},
		"location": {},
		"name":     {required: true},
		"root":     {},
	}
	fileAttrs = extendAttrRules(filesystemItemAttrs, map[string]attrRule{
		"size":    {check: checkXSInteger},
		"version": {},
	})
	processAttrs = map[string]attrRule{
		"name": {required: true},
		"pid":  {check: checkXSInteger},
	}
	resourceAttrs = map[string]attrRule{
		"type": {required: true},
	}
)

// checkXSBoolean checks XSD xs:boolean lexical space ("true", "false", "1", "0")
// after whitespace collapse.
func checkXSBoolean(v string) error {
	switch trimXMLSpace(v) {
	case "true", "false", "1", "0":
		return nil
	}
	return fmt.Errorf("invalid xs:boolean")
}

// checkXSInteger checks XSD xs:integer lexical space ([+-]?[0-9]+) after
// whitespace collapse.
func checkXSInteger(v string) error {
	s := trimXMLSpace(v)
	if s == "" {
		return fmt.Errorf("invalid xs:integer")
	}
	if s[0] == '+' || s[0] == '-' {
		s = s[1:]
		if s == "" {
			return fmt.Errorf("invalid xs:integer")
		}
	}
	for i := 0; i < len(s); i++ {
		if !isASCIIDigit(s[i]) {
			return fmt.Errorf("invalid xs:integer")
		}
	}
	return nil
}

// checkXSNMToken checks XSD xs:NMTOKEN (non-empty NameChar sequence after
// whitespace collapse).
func checkXSNMToken(v string) error {
	s := trimXMLSpace(v)
	if s == "" {
		return fmt.Errorf("invalid xs:NMTOKEN")
	}
	for _, r := range s {
		if !isXMLNameChar(r) {
			return fmt.Errorf("invalid xs:NMTOKEN character %q", r)
		}
	}
	return nil
}

// checkXSNMTokens checks XSD xs:NMTOKENS (one or more XML-whitespace-separated
// xs:NMTOKEN values).
func checkXSNMTokens(v string) error {
	fields := strings.FieldsFunc(v, isXMLSpace)
	if len(fields) == 0 {
		return fmt.Errorf("invalid xs:NMTOKENS")
	}
	for _, f := range fields {
		if err := checkXSNMToken(f); err != nil {
			return err
		}
	}
	return nil
}

func isXMLSpace(r rune) bool {
	return r == ' ' || r == '\t' || r == '\n' || r == '\r'
}

func trimXMLSpace(s string) string {
	return strings.TrimFunc(s, isXMLSpace)
}

// checkXSAnyURI checks XSD xs:anyURI via url.Parse after XML whitespace
// collapse.
func checkXSAnyURI(v string) error {
	s := trimXMLSpace(v)
	if _, err := url.Parse(s); err != nil {
		return fmt.Errorf("invalid xs:anyURI: %w", err)
	}
	return nil
}

// checkXSDateTime checks XSD 1.0 xs:dateTime (W3C XML Schema Part 2 §3.2.7):
// non-zero 4-digit year (0001..9999), valid calendar date, time (including
// 24:00:00 with optional all-zero fractional seconds), optional fractional
// seconds with '.', and optional timezone ('Z' or ±hh:mm within [-14:00, +14:00]).
func checkXSDateTime(v string) error {
	s := trimXMLSpace(v)
	// Minimum lexical form: YYYY-MM-DDThh:mm:ss (19 bytes).
	if len(s) < 19 || s[4] != '-' || s[7] != '-' || s[10] != 'T' || s[13] != ':' || s[16] != ':' {
		return fmt.Errorf("invalid xs:dateTime")
	}
	year, err := strconv.Atoi(s[:4])
	if err != nil || year == 0 {
		return fmt.Errorf("invalid xs:dateTime")
	}
	if _, err := time.Parse("2006-01-02", s[:10]); err != nil {
		return fmt.Errorf("invalid xs:dateTime")
	}
	timePart := s[11:19]
	isEndOfDay := timePart == "24:00:00"
	if !isEndOfDay {
		if _, err := time.Parse("15:04:05", timePart); err != nil {
			return fmt.Errorf("invalid xs:dateTime")
		}
	}
	rest := s[19:]
	if len(rest) > 0 && rest[0] == '.' {
		rest = rest[1:]
		digits := 0
		for digits < len(rest) && isASCIIDigit(rest[digits]) {
			if isEndOfDay && rest[digits] != '0' {
				return fmt.Errorf("invalid xs:dateTime")
			}
			digits++
		}
		if digits == 0 {
			return fmt.Errorf("invalid xs:dateTime")
		}
		rest = rest[digits:]
	}
	if rest == "" || rest == "Z" {
		return nil
	}
	if len(rest) != 6 || (rest[0] != '+' && rest[0] != '-') || rest[3] != ':' {
		return fmt.Errorf("invalid xs:dateTime")
	}
	if !isASCIIDigit(rest[1]) || !isASCIIDigit(rest[2]) || !isASCIIDigit(rest[4]) || !isASCIIDigit(rest[5]) {
		return fmt.Errorf("invalid xs:dateTime")
	}
	hh := int(rest[1]-'0')*10 + int(rest[2]-'0')
	mm := int(rest[4]-'0')*10 + int(rest[5]-'0')
	if hh > 14 || mm > 59 || (hh == 14 && mm != 0) {
		return fmt.Errorf("invalid xs:dateTime")
	}
	return nil
}

func isASCIIDigit(b byte) bool {
	return b >= '0' && b <= '9'
}

func checkOwnership(v string) error {
	switch trimXMLSpace(v) {
	case "abandon", "private", "shared":
		return nil
	}
	return fmt.Errorf("invalid Ownership")
}

func checkUse(v string) error {
	switch trimXMLSpace(v) {
	case "required", "recommended", "optional":
		return nil
	}
	return fmt.Errorf("invalid Use")
}

// isXMLNameChar reports whether r is a NameChar per XML 1.0 Fifth Edition.
func isXMLNameChar(r rune) bool {
	if r == ':' || r == '_' || r == '-' || r == '.' || r == 0xB7 {
		return true
	}
	if (r >= 'A' && r <= 'Z') || (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') {
		return true
	}
	if (r >= 0xC0 && r <= 0xD6) || (r >= 0xD8 && r <= 0xF6) || (r >= 0xF8 && r <= 0x2FF) ||
		(r >= 0x370 && r <= 0x37D) || (r >= 0x37F && r <= 0x1FFF) ||
		(r >= 0x200C && r <= 0x200D) || (r >= 0x2070 && r <= 0x218F) ||
		(r >= 0x2C00 && r <= 0x2FEF) || (r >= 0x3001 && r <= 0xD7FF) ||
		(r >= 0xF900 && r <= 0xFDCF) || (r >= 0xFDF0 && r <= 0xFFFD) ||
		(r >= 0x10000 && r <= 0xEFFFF) {
		return true
	}
	return (r >= 0x0300 && r <= 0x036F) || (r >= 0x203F && r <= 0x2040)
}
