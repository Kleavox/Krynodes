package gate

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/hmac"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"
)

const (
	testTeam = "example"
	testAud  = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
	testKid  = "key-1"
)

var (
	testNow   = time.Unix(1_900_000_000, 0)
	testList  = []string{"person@example.test", "other@example.test"}
	keyOnce   sync.Once
	firstKey  *rsa.PrivateKey
	secondKey *rsa.PrivateKey
)

func testKeys(t *testing.T) (*rsa.PrivateKey, *rsa.PrivateKey) {
	t.Helper()
	keyOnce.Do(func() {
		var err error
		if firstKey, err = rsa.GenerateKey(rand.Reader, 2048); err != nil {
			panic(err)
		}
		if secondKey, err = rsa.GenerateKey(rand.Reader, 2048); err != nil {
			panic(err)
		}
	})
	return firstKey, secondKey
}

func part(t *testing.T, value any) string {
	t.Helper()
	raw, err := json.Marshal(value)
	if err != nil {
		t.Fatal(err)
	}
	return base64.RawURLEncoding.EncodeToString(raw)
}

func claimsFor(email string) map[string]any {
	return map[string]any{
		"iss":   "https://example.cloudflareaccess.com",
		"aud":   []string{testAud},
		"exp":   testNow.Add(5 * time.Minute).Unix(),
		"iat":   testNow.Add(-time.Minute).Unix(),
		"nbf":   testNow.Add(-time.Minute).Unix(),
		"email": email,
		"type":  "app",
	}
}

func signRS256(t *testing.T, key *rsa.PrivateKey, header, claims map[string]any) string {
	t.Helper()
	input := part(t, header) + "." + part(t, claims)
	digest := sha256.Sum256([]byte(input))
	signature, err := rsa.SignPKCS1v15(rand.Reader, key, crypto.SHA256, digest[:])
	if err != nil {
		t.Fatal(err)
	}
	return input + "." + base64.RawURLEncoding.EncodeToString(signature)
}

func token(t *testing.T, key *rsa.PrivateKey, kid string, claims map[string]any) string {
	return signRS256(t, key, map[string]any{"alg": "RS256", "kid": kid, "typ": "JWT"}, claims)
}

func keysOf(t *testing.T) Keys {
	first, _ := testKeys(t)
	return Keys{testKid: &first.PublicKey}
}

func TestVerifyAdmitsAListedEmail(t *testing.T) {
	first, _ := testKeys(t)
	email, err := verify(token(t, first, testKid, claimsFor("person@example.test")), keysOf(t), testTeam, testAud, testList, testNow)
	if err != nil || email != "person@example.test" {
		t.Fatalf("got %q, %v", email, err)
	}
}

func TestVerifyComparesEmailsIgnoringASCIICase(t *testing.T) {
	first, _ := testKeys(t)
	email, err := verify(token(t, first, testKid, claimsFor("Person@Example.TEST")), keysOf(t), testTeam, testAud, testList, testNow)
	if err != nil || email != "person@example.test" {
		t.Fatalf("got %q, %v", email, err)
	}
}

func TestVerifyAcceptsAStringAudAndTheLeeway(t *testing.T) {
	first, _ := testKeys(t)
	claims := claimsFor("person@example.test")
	claims["aud"] = testAud
	claims["exp"] = testNow.Add(-30 * time.Second).Unix()
	claims["nbf"] = testNow.Add(30 * time.Second).Unix()
	claims["iat"] = testNow.Add(30 * time.Second).Unix()
	if _, err := verify(token(t, first, testKid, claims), keysOf(t), testTeam, testAud, testList, testNow); err != nil {
		t.Fatal(err)
	}
}

func TestVerifyRefusesBadClaims(t *testing.T) {
	first, _ := testKeys(t)
	cases := map[string]func(map[string]any){
		"wrong aud":          func(c map[string]any) { c["aud"] = []string{strings.Repeat("f", 64)} },
		"empty aud":          func(c map[string]any) { delete(c, "aud") },
		"aud as number":      func(c map[string]any) { c["aud"] = 7 },
		"wrong iss":          func(c map[string]any) { c["iss"] = "https://other.cloudflareaccess.com" },
		"iss with slash":     func(c map[string]any) { c["iss"] = "https://example.cloudflareaccess.com/" },
		"no iss":             func(c map[string]any) { delete(c, "iss") },
		"expired":            func(c map[string]any) { c["exp"] = testNow.Add(-61 * time.Second).Unix() },
		"no exp":             func(c map[string]any) { delete(c, "exp") },
		"exp as string":      func(c map[string]any) { c["exp"] = "4000000000" },
		"nbf in the future":  func(c map[string]any) { c["nbf"] = testNow.Add(2 * time.Minute).Unix() },
		"iat in the future":  func(c map[string]any) { c["iat"] = testNow.Add(2 * time.Minute).Unix() },
		"unlisted email":     func(c map[string]any) { c["email"] = "stranger@example.test" },
		"no email":           func(c map[string]any) { delete(c, "email") },
		"kelvin sign email":  func(c map[string]any) { c["email"] = "person@example.tesK" },
		"listed email plus":  func(c map[string]any) { c["email"] = "person@example.test " },
		"email as an array":  func(c map[string]any) { c["email"] = []string{"person@example.test"} },
		"email of a service": func(c map[string]any) { delete(c, "email"); c["common_name"] = "person@example.test" },
	}
	for name, change := range cases {
		claims := claimsFor("person@example.test")
		change(claims)
		if _, err := verify(token(t, first, testKid, claims), keysOf(t), testTeam, testAud, testList, testNow); err == nil {
			t.Errorf("%s was admitted", name)
		}
	}
}

func TestVerifyRefusesAnythingButRS256(t *testing.T) {
	first, _ := testKeys(t)
	claims := claimsFor("person@example.test")
	body := part(t, map[string]any{"alg": "none", "kid": testKid}) + "." + part(t, claims)
	der, err := x509.MarshalPKIXPublicKey(&first.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	secret := pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der})
	hsInput := part(t, map[string]any{"alg": "HS256", "kid": testKid}) + "." + part(t, claims)
	mac := hmac.New(sha256.New, secret)
	mac.Write([]byte(hsInput))
	hs := hsInput + "." + base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
	ec, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	esInput := part(t, map[string]any{"alg": "ES256", "kid": testKid}) + "." + part(t, claims)
	esDigest := sha256.Sum256([]byte(esInput))
	esSig, err := ecdsa.SignASN1(rand.Reader, ec, esDigest[:])
	if err != nil {
		t.Fatal(err)
	}
	cases := map[string]string{
		"alg none":            body + ".",
		"alg none signed":     body + "." + base64.RawURLEncoding.EncodeToString([]byte("x")),
		"HS256 public secret": hs,
		"ES256":               esInput + "." + base64.RawURLEncoding.EncodeToString(esSig),
		"RS256 lowercase":     signRS256(t, first, map[string]any{"alg": "rs256", "kid": testKid}, claims),
		"RS512":               signRS256(t, first, map[string]any{"alg": "RS512", "kid": testKid}, claims),
		"no kid":              signRS256(t, first, map[string]any{"alg": "RS256"}, claims),
		"crit":                signRS256(t, first, map[string]any{"alg": "RS256", "kid": testKid, "crit": []string{"exp"}}, claims),
	}
	for name, value := range cases {
		if _, err := verify(value, keysOf(t), testTeam, testAud, testList, testNow); err == nil {
			t.Errorf("%s was admitted", name)
		}
	}
}

func TestVerifyRefusesBrokenTokens(t *testing.T) {
	first, second := testKeys(t)
	good := token(t, first, testKid, claimsFor("person@example.test"))
	pieces := strings.Split(good, ".")
	cases := map[string]string{
		"another key":       token(t, second, testKid, claimsFor("person@example.test")),
		"swapped claims":    pieces[0] + "." + part(t, claimsFor("other@example.test")) + "." + pieces[2],
		"bad base64":        pieces[0] + "." + pieces[1] + "!." + pieces[2],
		"padded base64":     pieces[0] + "=." + pieces[1] + "." + pieces[2],
		"two segments":      pieces[0] + "." + pieces[1],
		"four segments":     good + ".x",
		"empty":             "",
		"empty signature":   pieces[0] + "." + pieces[1] + ".",
		"header not json":   base64.RawURLEncoding.EncodeToString([]byte("{")) + "." + pieces[1] + "." + pieces[2],
		"claims not object": pieces[0] + "." + base64.RawURLEncoding.EncodeToString([]byte("[]")) + "." + pieces[2],
	}
	for name, value := range cases {
		if _, err := verify(value, keysOf(t), testTeam, testAud, testList, testNow); err == nil {
			t.Errorf("%s was admitted", name)
		}
	}
}

func TestVerifyNamesAnUnknownKey(t *testing.T) {
	first, _ := testKeys(t)
	_, err := verify(token(t, first, "key-2", claimsFor("person@example.test")), keysOf(t), testTeam, testAud, testList, testNow)
	if !errors.Is(err, errUnknownKey) {
		t.Fatalf("got %v", err)
	}
	if _, err := verify(token(t, first, testKid, claimsFor("person@example.test")), Keys{}, testTeam, testAud, testList, testNow); !errors.Is(err, errUnknownKey) {
		t.Fatalf("no keys gave %v", err)
	}
}
