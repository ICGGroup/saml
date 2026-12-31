package saml

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"fmt"
	"math/big"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/beevik/etree"
	"github.com/icggroup/saml/xmlenc"
	dsig "github.com/russellhaering/goxmldsig"
)

// The user must come from the part of a response that is signed, whatever else the
// response holds.
func TestOnlyASignedAssertionIsRead(t *testing.T) {
	oldNow, oldClock, oldRand := TimeNow, Clock, xmlenc.RandReader
	defer func() { TimeNow, Clock, xmlenc.RandReader = oldNow, oldClock, oldRand }()
	TimeNow, Clock, xmlenc.RandReader = func() time.Time { return time.Now().UTC() }, nil, rand.Reader

	idp, idpCert := newKey(t)
	other, _ := newKey(t)
	spKey, spCert := newKey(t)
	sp := ServiceProvider{
		Key: spKey.PrivateKey.(*rsa.PrivateKey), Certificate: spCert,
		MetadataURL: mustURL("https://portal.example.com/saml/metadata"), AcsURL: mustURL("https://portal.example.com/saml/acs"),
		IDPMetadata: &EntityDescriptor{EntityID: "https://idp.example.com", IDPSSODescriptors: []IDPSSODescriptor{{SSODescriptor: SSODescriptor{RoleDescriptor: RoleDescriptor{
			KeyDescriptors: []KeyDescriptor{{Use: "signing", KeyInfo: KeyInfo{Certificate: base64.StdEncoding.EncodeToString(idpCert.Raw)}}}}}}}},
	}

	employee := func() *etree.Element { return assertionFor("employee", "a1") }
	someone := func() *etree.Element { return assertionFor("someone", "a2") }
	encrypted := func(el *etree.Element) *etree.Element {
		doc := etree.NewDocument()
		doc.SetRoot(el)
		b, err := doc.WriteToBytes()
		if err != nil {
			t.Fatal(err)
		}
		e := xmlenc.OAEP()
		e.BlockCipher = xmlenc.AES128CBC
		e.DigestMethod = &xmlenc.SHA1
		data, err := e.Encrypt(spCert, b)
		if err != nil {
			t.Fatal(err)
		}
		wrapped := etree.NewElement("saml:EncryptedAssertion")
		wrapped.CreateAttr("xmlns:saml", assertionNamespace)
		wrapped.AddChild(data)
		return wrapped
	}
	inside := func(parent, child *etree.Element) *etree.Element {
		parent.AddChild(child)
		return parent
	}
	extension := func(child *etree.Element) *etree.Element {
		return inside(etree.NewElement("samlp:Extensions"), child)
	}

	for _, c := range []struct {
		name    string
		message string
		allowed bool
	}{
		{"assertion signed", text(response(sign(t, idp, employee()))), true},
		{"response signed", text(sign(t, idp, response(employee()))), true},
		{"both signed", text(sign(t, idp, response(sign(t, idp, employee())))), true},
		{"encrypted and signed", text(response(encrypted(sign(t, idp, employee())))), true},
		{"a comment in the name", strings.Replace(text(response(sign(t, idp, employee()))), ">employee<", ">emp<!-- x -->loyee<", 1), true},

		{"nothing signed", text(response(employee())), false},
		{"signed by another key", text(response(sign(t, other, employee()))), false},
		{"response signed by another key", text(sign(t, other, response(employee()))), false},
		{"changed after signing", strings.Replace(text(response(sign(t, idp, employee()))), ">employee<", ">someone<", 1), false},
		{"response changed after signing", strings.Replace(text(sign(t, idp, response(employee()))), ">employee<", ">someone<", 1), false},
		{"no assertion", text(sign(t, idp, response())), false},
		{"a second assertion after", text(response(sign(t, idp, employee()), someone())), false},
		{"a second assertion before", text(response(someone(), sign(t, idp, employee()))), false},
		{"the signed one elsewhere", text(response(extension(sign(t, idp, employee())), someone())), false},
		{"the signed one inside another", text(response(inside(someone(), sign(t, idp, employee())))), false},
		{"encrypted without a signature", text(response(encrypted(employee()))), false},
		{"encrypted, the signed one inside another", text(response(encrypted(inside(someone(), sign(t, idp, employee()))))), false},
		{"encrypted beside a signed one", text(response(sign(t, idp, employee()), encrypted(someone()))), false},
	} {
		req := http.Request{PostForm: url.Values{"SAMLResponse": {base64.StdEncoding.EncodeToString([]byte(c.message))}}}
		assertion, err := sp.ParseResponse(&req, []string{"request-1"})
		if c.allowed {
			if err != nil {
				t.Errorf("%s: refused: %v", c.name, err.(*InvalidResponseError).PrivateErr)
				continue
			}
			if name := assertion.Subject.NameID.Value; name != "employee" {
				t.Errorf("%s: got %q", c.name, name)
			}
			if a := assertion.AttributeStatements; len(a) != 1 || len(a[0].Attributes) != 1 || a[0].Attributes[0].Values[0].Value != "employee" {
				t.Errorf("%s: attributes %+v", c.name, a)
			}
		} else if err == nil {
			t.Errorf("%s: accepted as %q", c.name, assertion.Subject.NameID.Value)
		}
	}
}

const assertionNamespace = "urn:oasis:names:tc:SAML:2.0:assertion"

func mustURL(s string) url.URL {
	u, err := url.Parse(s)
	if err != nil {
		panic(err)
	}
	return *u
}

func newKey(t *testing.T) (tls.Certificate, *x509.Certificate) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "test"}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}, cert
}

func sign(t *testing.T, key tls.Certificate, el *etree.Element) *etree.Element {
	ctx := dsig.NewDefaultSigningContext(dsig.TLSCertKeyStore(key))
	ctx.Canonicalizer = dsig.MakeC14N10ExclusiveCanonicalizerWithPrefixList("")
	signed, err := ctx.SignEnveloped(el)
	if err != nil {
		t.Fatal(err)
	}
	return signed
}

func element(xml string) *etree.Element {
	doc := etree.NewDocument()
	if err := doc.ReadFromString(xml); err != nil {
		panic(err)
	}
	return doc.Root()
}

func text(el *etree.Element) string {
	doc := etree.NewDocument()
	doc.SetRoot(el)
	s, err := doc.WriteToString()
	if err != nil {
		panic(err)
	}
	return s
}

func response(children ...*etree.Element) *etree.Element {
	el := element(fmt.Sprintf(`<samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:saml="%s" ID="r1" Version="2.0" InResponseTo="request-1" IssueInstant="%s" Destination="https://portal.example.com/saml/acs"><saml:Issuer>https://idp.example.com</saml:Issuer><samlp:Status><samlp:StatusCode Value="%s"/></samlp:Status></samlp:Response>`,
		assertionNamespace, time.Now().UTC().Format(time.RFC3339), StatusSuccess))
	for _, child := range children {
		el.AddChild(child)
	}
	return el
}

func assertionFor(user, id string) *etree.Element {
	now := time.Now().UTC()
	return element(fmt.Sprintf(`<saml:Assertion xmlns:saml="%s" ID="%s" Version="2.0" IssueInstant="%s"><saml:Issuer>https://idp.example.com</saml:Issuer><saml:Subject><saml:NameID>%s</saml:NameID><saml:SubjectConfirmation Method="urn:oasis:names:tc:SAML:2.0:cm:bearer"><saml:SubjectConfirmationData InResponseTo="request-1" NotOnOrAfter="%s" Recipient="https://portal.example.com/saml/acs"/></saml:SubjectConfirmation></saml:Subject><saml:Conditions NotBefore="%s" NotOnOrAfter="%s"><saml:AudienceRestriction><saml:Audience>https://portal.example.com/saml/metadata</saml:Audience></saml:AudienceRestriction></saml:Conditions><saml:AttributeStatement><saml:Attribute Name="uid"><saml:AttributeValue>%s</saml:AttributeValue></saml:Attribute></saml:AttributeStatement></saml:Assertion>`,
		assertionNamespace, id, now.Format(time.RFC3339), user, now.Add(time.Hour).Format(time.RFC3339), now.Add(-time.Hour).Format(time.RFC3339), now.Add(time.Hour).Format(time.RFC3339), user))
}
