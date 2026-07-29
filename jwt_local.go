package jwtx

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"math/big"
	"strings"
	"time"
)

type NumericDate struct {
	time.Time
}

func NewNumericDate(t time.Time) *NumericDate {
	return &NumericDate{t.Truncate(time.Second)}
}

func newNumericDateFromSeconds(f float64) *NumericDate {
	round, frac := math.Modf(f)
	return NewNumericDate(time.Unix(int64(round), int64(frac*1e9)))
}

func (n NumericDate) MarshalJSON() ([]byte, error) {
	return json.Marshal(n.Unix())
}

func (n *NumericDate) UnmarshalJSON(b []byte) error {
	var v json.Number
	if err := json.Unmarshal(b, &v); err != nil {
		return err
	}
	f, err := v.Float64()
	if err != nil {
		return fmt.Errorf("failed to parse numeric date: %w", err)
	}
	*n = *newNumericDateFromSeconds(f)
	return nil
}

type Claims interface {
	GetExpirationTime() (*NumericDate, error)
	GetIssuedAt() (*NumericDate, error)
	GetNotBefore() (*NumericDate, error)
	GetIssuer() (string, error)
	GetSubject() (string, error)
	GetAudience() (ClaimStrings, error)
}

type ClaimStrings []string

type RegisteredClaims struct {
	Issuer    string       `json:"iss,omitempty"`
	Subject   string       `json:"sub,omitempty"`
	Audience  ClaimStrings `json:"aud,omitempty"`
	ExpiresAt *NumericDate `json:"exp,omitempty"`
	NotBefore *NumericDate `json:"nbf,omitempty"`
	IssuedAt  *NumericDate `json:"iat,omitempty"`
	ID        string       `json:"jti,omitempty"`
}

func (c RegisteredClaims) GetExpirationTime() (*NumericDate, error) { return c.ExpiresAt, nil }
func (c RegisteredClaims) GetIssuedAt() (*NumericDate, error)      { return c.IssuedAt, nil }
func (c RegisteredClaims) GetNotBefore() (*NumericDate, error)     { return c.NotBefore, nil }
func (c RegisteredClaims) GetIssuer() (string, error)               { return c.Issuer, nil }
func (c RegisteredClaims) GetSubject() (string, error)              { return c.Subject, nil }
func (c RegisteredClaims) GetAudience() (ClaimStrings, error)      { return c.Audience, nil }

type SigningMethod interface {
	Verify(signingString string, sig []byte, key any) error
	Sign(signingString string, key any) ([]byte, error)
	Alg() string
}

type Keyfunc func(*Token) (any, error)

type Token struct {
	Raw       string
	Method    SigningMethod
	Header    map[string]any
	Claims    Claims
	Signature []byte
	Valid     bool
}

func NewWithClaims(method SigningMethod, claims Claims) *Token {
	return &Token{
		Header: map[string]any{
			"typ": "JWT",
			"alg": method.Alg(),
		},
		Claims: claims,
		Method: method,
	}
}

func encodeSegment(seg []byte) string {
	return base64.RawURLEncoding.EncodeToString(seg)
}

func decodeSegment(seg string) ([]byte, error) {
	return base64.RawURLEncoding.DecodeString(seg)
}

func (t *Token) SigningString() (string, error) {
	h, err := json.Marshal(t.Header)
	if err != nil {
		return "", err
	}
	c, err := json.Marshal(t.Claims)
	if err != nil {
		return "", err
	}
	return encodeSegment(h) + "." + encodeSegment(c), nil
}

func (t *Token) SignedString(key any) (string, error) {
	sstr, err := t.SigningString()
	if err != nil {
		return "", err
	}
	sig, err := t.Method.Sign(sstr, key)
	if err != nil {
		return "", err
	}
	t.Signature = sig
	return sstr + "." + encodeSegment(sig), nil
}

type SigningMethodEd25519 struct{}

var signingMethodEdDSA = &SigningMethodEd25519{}

func (m *SigningMethodEd25519) Alg() string { return "EdDSA" }

func (m *SigningMethodEd25519) Verify(signingString string, sig []byte, key any) error {
	pubKey, ok := key.(ed25519.PublicKey)
	if !ok {
		return errors.New("Ed25519 verify expects ed25519.PublicKey")
	}
	if !ed25519.Verify(pubKey, []byte(signingString), sig) {
		return errors.New("ed25519: verification error")
	}
	return nil
}

func (m *SigningMethodEd25519) Sign(signingString string, key any) ([]byte, error) {
	signer, ok := key.(crypto.Signer)
	if !ok {
		return nil, errors.New("Ed25519 sign expects crypto.Signer")
	}
	if _, ok := signer.Public().(ed25519.PublicKey); !ok {
		return nil, errors.New("key is not a valid Ed25519 key")
	}
	return signer.Sign(rand.Reader, []byte(signingString), crypto.Hash(0))
}

type SigningMethodECDSA struct {
	Name      string
	KeySize   int
	CurveBits int
}

var signingMethodES256 = &SigningMethodECDSA{"ES256", 32, 256}

func (m *SigningMethodECDSA) Alg() string { return m.Name }

func (m *SigningMethodECDSA) Verify(signingString string, sig []byte, key any) error {
	ecdsaKey, ok := key.(*ecdsa.PublicKey)
	if !ok {
		return errors.New("ECDSA verify expects *ecdsa.PublicKey")
	}
	if len(sig) != 2*m.KeySize {
		return errors.New("crypto/ecdsa: verification error")
	}
	r := big.NewInt(0).SetBytes(sig[:m.KeySize])
	s := big.NewInt(0).SetBytes(sig[m.KeySize:])

	hash := sha256.Sum256([]byte(signingString))
	if ecdsa.Verify(ecdsaKey, hash[:], r, s) {
		return nil
	}
	return errors.New("crypto/ecdsa: verification error")
}

func (m *SigningMethodECDSA) Sign(signingString string, key any) ([]byte, error) {
	ecdsaKey, ok := key.(*ecdsa.PrivateKey)
	if !ok {
		return nil, errors.New("ECDSA sign expects *ecdsa.PrivateKey")
	}

	hash := sha256.Sum256([]byte(signingString))
	r, s, err := ecdsa.Sign(rand.Reader, ecdsaKey, hash[:])
	if err != nil {
		return nil, err
	}

	keyBytes := m.CurveBits / 8
	out := make([]byte, 2*keyBytes)
	r.FillBytes(out[0:keyBytes])
	s.FillBytes(out[keyBytes:])
	return out, nil
}

func splitToken(token string) ([]string, bool) {
	parts := make([]string, 3)
	header, remain, ok := strings.Cut(token, ".")
	if !ok {
		return nil, false
	}
	parts[0] = header
	claims, remain, ok := strings.Cut(remain, ".")
	if !ok {
		return nil, false
	}
	parts[1] = claims
	signature, _, unexpected := strings.Cut(remain, ".")
	if unexpected {
		return nil, false
	}
	parts[2] = signature
	return parts, true
}

func ParseWithClaims(tokenString string, claims Claims, keyFunc Keyfunc) (*Token, error) {
	parts, ok := splitToken(tokenString)
	if !ok {
		return nil, errors.New("token contains an invalid number of segments")
	}

	token := &Token{Raw: tokenString}

	headerBytes, err := decodeSegment(parts[0])
	if err != nil {
		return token, fmt.Errorf("could not base64 decode header: %w", err)
	}
	if err := json.Unmarshal(headerBytes, &token.Header); err != nil {
		return token, fmt.Errorf("could not JSON decode header: %w", err)
	}

	token.Claims = claims

	claimBytes, err := decodeSegment(parts[1])
	if err != nil {
		return token, fmt.Errorf("could not base64 decode claim: %w", err)
	}
	if err := json.Unmarshal(claimBytes, &claims); err != nil {
		return token, fmt.Errorf("could not JSON decode claim: %w", err)
	}

	algStr, ok := token.Header["alg"].(string)
	if !ok {
		return token, errors.New("signing method (alg) is unspecified")
	}
	switch algStr {
	case "EdDSA":
		token.Method = signingMethodEdDSA
	case "ES256":
		token.Method = signingMethodES256
	default:
		return token, fmt.Errorf("signing method (alg) %s is unavailable", algStr)
	}

	token.Signature, err = decodeSegment(parts[2])
	if err != nil {
		return token, fmt.Errorf("could not base64 decode signature: %w", err)
	}

	if keyFunc == nil {
		return token, errors.New("no keyfunc was provided")
	}
	key, err := keyFunc(token)
	if err != nil {
		return token, fmt.Errorf("error while executing keyfunc: %w", err)
	}

	text := parts[0] + "." + parts[1]
	if err := token.Method.Verify(text, token.Signature, key); err != nil {
		return token, fmt.Errorf("token signature is invalid: %w", err)
	}

	token.Valid = true
	return token, nil
}
