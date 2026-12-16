package xcep

import (
	"bytes"
	"encoding/xml"
	"fmt"
	"net/http"
	"strconv"
	"strings"
)

const (
	nsSOAP12     = "http://www.w3.org/2003/05/soap-envelope"
	nsAddressing = "http://www.w3.org/2005/08/addressing"
	actionFault  = "http://www.w3.org/2005/08/addressing/soap/fault"

	contentTypeSOAP = "application/soap+xml; charset=utf-8"
)

// soapRequest is an incoming SOAP 1.2 message with WS-Addressing.
type soapRequest struct {
	Action    string
	MessageID string
	Body      []byte // content of <s:Body>
}

type rawEnvelope struct {
	XMLName xml.Name `xml:"http://www.w3.org/2003/05/soap-envelope Envelope"`
	Header  struct {
		Action    string `xml:"http://www.w3.org/2005/08/addressing Action"`
		MessageID string `xml:"http://www.w3.org/2005/08/addressing MessageID"`
	} `xml:"http://www.w3.org/2003/05/soap-envelope Header"`
	Body struct {
		Inner []byte `xml:",innerxml"`
	} `xml:"http://www.w3.org/2003/05/soap-envelope Body"`
}

func parseSOAP(data []byte) (*soapRequest, error) {
	var env rawEnvelope
	dec := xml.NewDecoder(bytes.NewReader(data))
	// encoding/xml never resolves DTDs or external entities; Strict stays
	// on so that broken XML is rejected.
	if err := dec.Decode(&env); err != nil {
		return nil, fmt.Errorf("malformed SOAP message: %w", err)
	}
	return &soapRequest{
		Action:    strings.TrimSpace(env.Header.Action),
		MessageID: strings.TrimSpace(env.Header.MessageID),
		Body:      env.Body.Inner,
	}, nil
}

// writeSOAP writes a SOAP 1.2 response. body is ready-made XML.
func writeSOAP(w http.ResponseWriter, status int, action, relatesTo, body string) {
	var sb strings.Builder
	sb.WriteString(`<?xml version="1.0" encoding="utf-8"?>`)
	sb.WriteString(`<s:Envelope xmlns:s="` + nsSOAP12 + `" xmlns:a="` + nsAddressing + `">`)
	sb.WriteString(`<s:Header>`)
	sb.WriteString(`<a:Action s:mustUnderstand="1">` + esc(action) + `</a:Action>`)
	if relatesTo != "" {
		sb.WriteString(`<a:RelatesTo>` + esc(relatesTo) + `</a:RelatesTo>`)
	}
	sb.WriteString(`</s:Header>`)
	sb.WriteString(`<s:Body>` + body + `</s:Body>`)
	sb.WriteString(`</s:Envelope>`)

	w.Header().Set("Content-Type", contentTypeSOAP)
	w.WriteHeader(status)
	_, _ = w.Write([]byte(sb.String()))
}

// HRESULT values that Windows shows with a text in its event log.
var (
	hrTemplateDenied = hresult(0x80094012) // CERTSRV_E_TEMPLATE_DENIED
	hrBadData        = hresult(0x80090005) // NTE_BAD_DATA
	hrInternal       = hresult(0x80004005) // E_FAIL
)

// hresult turns the usual hex notation into the signed value that MS-WSTEP
// transmits as ErrorCode.
func hresult(v uint32) int32 { return int32(v) }

// writeFault writes a SOAP fault with the MS-WSTEP detail
// (CertificateEnrollmentWSDetail). Windows shows ErrorCode and the text in
// the CAPI2 and CertificateServicesClient event logs.
func writeFault(w http.ResponseWriter, relatesTo string, sender bool, errorCode int32, text string) {
	code := "s:Receiver"
	if sender {
		code = "s:Sender"
	}
	body := `<s:Fault>` +
		`<s:Code><s:Value>` + code + `</s:Value></s:Code>` +
		`<s:Reason><s:Text xml:lang="en-US">` + esc(text) + `</s:Text></s:Reason>` +
		`<s:Detail>` +
		`<CertificateEnrollmentWSDetail xmlns="` + nsEnrollment + `" xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance">` +
		`<BinaryResponse xsi:nil="true"/>` +
		`<ErrorCode>` + strconv.FormatInt(int64(errorCode), 10) + `</ErrorCode>` +
		`<InvalidRequest>` + strconv.FormatBool(sender) + `</InvalidRequest>` +
		`<RequestID xsi:nil="true"/>` +
		`</CertificateEnrollmentWSDetail>` +
		`</s:Detail>` +
		`</s:Fault>`
	writeSOAP(w, http.StatusInternalServerError, actionFault, relatesTo, body)
}

func esc(s string) string {
	var b bytes.Buffer
	_ = xml.EscapeText(&b, []byte(s))
	return b.String()
}
