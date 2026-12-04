package gate

import (
	"context"
	"crypto"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"slices"
	"strings"
	"sync"
	"time"
)

const (
	leeway     = 60 * time.Second
	refetch    = time.Minute
	refresh    = time.Hour
	fetchLimit = 10 * time.Second
	maxCerts   = 1 << 20
	minBits    = 2048
)

var (
	errUnknownKey = errors.New("unknown key")
	errNotListed  = errors.New("email not listed")
	text          = base64.RawURLEncoding.Strict()
)

type Keys map[string]*rsa.PublicKey

type header struct {
	Alg  string          `json:"alg"`
	Kid  string          `json:"kid"`
	Crit json.RawMessage `json:"crit"`
}

type claims struct {
	Iss   string          `json:"iss"`
	Aud   json.RawMessage `json:"aud"`
	Exp   *float64        `json:"exp"`
	Nbf   *float64        `json:"nbf"`
	Iat   *float64        `json:"iat"`
	Email string          `json:"email"`
}

func Client() *http.Client {
	return &http.Client{
		Timeout: fetchLimit,
		Transport: &http.Transport{
			Proxy:                 nil,
			DialContext:           (&net.Dialer{Timeout: dialLimit}).DialContext,
			TLSHandshakeTimeout:   fetchLimit,
			ResponseHeaderTimeout: fetchLimit,
			IdleConnTimeout:       90 * time.Second,
			MaxIdleConnsPerHost:   2,
			ForceAttemptHTTP2:     true,
		},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
}

func certsURL(team string) string {
	return "https://" + team + ".cloudflareaccess.com/cdn-cgi/access/certs"
}

func issuer(team string) string { return "https://" + team + ".cloudflareaccess.com" }

func segment(part string, into any) error {
	raw, err := text.DecodeString(part)
	if err != nil {
		return errors.New("bad base64")
	}
	if err := json.Unmarshal(raw, into); err != nil {
		return errors.New("bad json")
	}
	return nil
}

func lowerASCII(value string) (string, bool) {
	for i := 0; i < len(value); i++ {
		if value[i] >= 0x80 {
			return "", false
		}
	}
	return strings.ToLower(value), true
}

func audiences(raw json.RawMessage) []string {
	var one string
	if json.Unmarshal(raw, &one) == nil {
		return []string{one}
	}
	var many []string
	if json.Unmarshal(raw, &many) == nil {
		return many
	}
	return nil
}

func verify(token string, keys Keys, team, aud string, emails []string, now time.Time) (string, error) {
	parts := strings.SplitN(token, ".", 4)
	if len(parts) != 3 || parts[0] == "" || parts[1] == "" || parts[2] == "" {
		return "", errors.New("not a signed token")
	}
	var head header
	if err := segment(parts[0], &head); err != nil {
		return "", err
	}
	if head.Alg != "RS256" || head.Kid == "" || head.Crit != nil {
		return "", errors.New("not RS256")
	}
	key, ok := keys[head.Kid]
	if !ok {
		return "", errUnknownKey
	}
	signature, err := text.DecodeString(parts[2])
	if err != nil {
		return "", errors.New("bad base64")
	}
	digest := sha256.Sum256([]byte(parts[0] + "." + parts[1]))
	if rsa.VerifyPKCS1v15(key, crypto.SHA256, digest[:], signature) != nil {
		return "", errors.New("bad signature")
	}
	var body claims
	if err := segment(parts[1], &body); err != nil {
		return "", err
	}
	if body.Iss != issuer(team) {
		return "", errors.New("wrong issuer")
	}
	if !slices.Contains(audiences(body.Aud), aud) {
		return "", errors.New("wrong aud")
	}
	seconds := float64(now.Unix())
	limit := leeway.Seconds()
	if body.Exp == nil || *body.Exp <= seconds-limit {
		return "", errors.New("expired")
	}
	for _, at := range []*float64{body.Nbf, body.Iat} {
		if at != nil && *at > seconds+limit {
			return "", errors.New("not yet valid")
		}
	}
	email, ok := lowerASCII(body.Email)
	if !ok || email == "" {
		return "", errNotListed
	}
	if !slices.Contains(emails, email) {
		return email, errNotListed
	}
	return email, nil
}

type jwk struct {
	Kty string `json:"kty"`
	Kid string `json:"kid"`
	Alg string `json:"alg"`
	Use string `json:"use"`
	N   string `json:"n"`
	E   string `json:"e"`
}

func publicKey(entry jwk) (*rsa.PublicKey, bool) {
	if entry.Kty != "RSA" || entry.Kid == "" || entry.Alg != "" && entry.Alg != "RS256" || entry.Use != "" && entry.Use != "sig" {
		return nil, false
	}
	n, errN := text.DecodeString(entry.N)
	e, errE := text.DecodeString(entry.E)
	if errN != nil || errE != nil || len(e) == 0 || len(e) > 3 {
		return nil, false
	}
	modulus := new(big.Int).SetBytes(n)
	exponent := int(new(big.Int).SetBytes(e).Int64())
	if modulus.BitLen() < minBits || exponent < 3 || exponent%2 == 0 {
		return nil, false
	}
	return &rsa.PublicKey{N: modulus, E: exponent}, true
}

func fetch(client *http.Client, url string) (Keys, error) {
	ctx, cancel := context.WithTimeout(context.Background(), fetchLimit)
	defer cancel()
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, err
	}
	response, err := client.Do(request)
	if err != nil {
		return nil, err
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("the team keys answered %d", response.StatusCode)
	}
	var set struct {
		Keys []jwk `json:"keys"`
	}
	if err := json.NewDecoder(io.LimitReader(response.Body, maxCerts)).Decode(&set); err != nil {
		return nil, fmt.Errorf("the team keys are not readable: %w", err)
	}
	keys := Keys{}
	for _, entry := range set.Keys {
		if key, ok := publicKey(entry); ok {
			keys[entry.Kid] = key
		}
	}
	if len(keys) == 0 {
		return nil, errors.New("the team keys hold no RSA key")
	}
	return keys, nil
}

type keyring struct {
	mu      sync.Mutex
	url     string
	client  *http.Client
	now     func() time.Time
	logf    func(string, ...any)
	keys    Keys
	fetched time.Time
	tried   time.Time
	forced  time.Time
}

func (k *keyring) get(unknown bool) Keys {
	k.mu.Lock()
	defer k.mu.Unlock()
	now := k.now()
	if unknown && (k.forced.IsZero() || now.Sub(k.forced) >= refetch) {
		k.forced = now
		k.load(now)
	} else if !unknown && (len(k.keys) == 0 || now.Sub(k.fetched) >= refresh) && (k.tried.IsZero() || now.Sub(k.tried) >= refetch) {
		k.load(now)
	}
	return k.keys
}

func (k *keyring) load(now time.Time) {
	k.tried = now
	keys, err := fetch(k.client, k.url)
	if err != nil {
		k.logf("gate could not fetch the team keys from %s: %v", k.url, err)
		return
	}
	k.keys, k.fetched = keys, now
}
