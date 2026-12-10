package jwtx

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"strconv"
	"strings"
	"time"
)

const (
	// minJWTLength is the opinionated minimum accepted by ParseJwt/CheckJwtStr.
	// maxJWTLength bounds the complete token before any segment is decoded.
	// maxHeaderLength and maxSignatureLength bound the encoded header and
	// signature segments before Base64/JSON decoding; all values are in bytes.
	minJWTLength       = 100
	maxJWTLength       = 1000
	maxHeaderLength    = 256
	maxSignatureLength = 160
)

type JwtX struct {
	Kid int16
	Id  int64
	Exp time.Time
	Iat time.Time
	Nob time.Time
	Sub SubConfig
	// Audience is the expected audience when parsing, and the aud claim when
	// signing. When empty, audience validation is skipped.
	Audience ClaimStrings
	PriKey   interface{} `json:"-"`
	PubKey   interface{} `json:"-"`
	TTL      int
	Issuer   int64
}
type SubConfig struct {
	AttendeeId int64  `json:"attendeeId,string"`
	CanRefresh bool   `json:"canRefresh"`
	OpenId     string `json:"openId"`
}
type JwtHeader struct {
	Alg  string   `json:"alg"`
	Kid  int16    `json:"kid"`
	Typ  string   `json:"typ"`
	Crit []string `json:"crit,omitempty"`
}

var (
	ErrPriKeyInavailable   = errors.New("private key inavailable")
	ErrPubKeyInavailable   = errors.New("public key inavailable")
	ErrExpLost             = errors.New("expiry date lost")
	ErrIatLost             = errors.New("date of issue lost")
	ErrKidIllegal          = errors.New("Kid should between 1100 to 3999")
	ErrJwtInavailable      = errors.New("JWT inavailable")
	ErrJwtIllegal          = errors.New("JWT illegal")
	ErrJwtChangeIssuer     = errors.New("JWT is not allow to change issuer")
	ErrJwtExpired          = errors.New("JWT expired")
	ErrJwtNotYetValid      = errors.New("JWT is not valid yet")
	ErrKidMismatch         = errors.New("JWT kid does not match the expected Kid")
	ErrJwtAlgMismatch      = errors.New("JWT alg does not match the Kid")
	ErrJwtTypMismatch      = errors.New("JWT typ must be JWT")
	ErrJwtCritUnsupported  = errors.New("JWT crit header is not supported")
	ErrJwtAudienceMismatch = errors.New("JWT audience does not match")
)

type EcdsaKey struct {
	PubKey *ecdsa.PublicKey  `json:"-"`
	PriKey *ecdsa.PrivateKey `json:"-"`
}

func GetEcdsaKey(priStr string, pubStr string) (key *EcdsaKey, err error) {
	key = &EcdsaKey{}
	block, _ := pem.Decode([]byte(priStr))
	if block == nil {
		return nil, errors.New("key must be PEM encoded")
	}
	parsedKey, err := x509.ParseECPrivateKey(block.Bytes)
	if err != nil {
		parsedKey2, err2 := x509.ParsePKCS8PrivateKey(block.Bytes)
		if err2 != nil {
			return nil, err
		}
		var ok bool
		key.PriKey, ok = parsedKey2.(*ecdsa.PrivateKey)
		if !ok {
			return nil, errors.New("key is not a valid ECDSA private key")
		}
	} else {
		key.PriKey = parsedKey
	}
	block, _ = pem.Decode([]byte(pubStr))
	if block == nil {
		return nil, errors.New("key must be PEM encoded")
	}
	parsedPub, err := x509.ParsePKIXPublicKey(block.Bytes)
	if err != nil {
		return nil, err
	}
	var ok bool
	key.PubKey, ok = parsedPub.(*ecdsa.PublicKey)
	if !ok {
		return nil, errors.New("key is not a valid ECDSA public key")
	}
	return
}

type Ed25519Key struct {
	PubKey ed25519.PublicKey  `json:"-"`
	PriKey ed25519.PrivateKey `json:"-"`
}

func GetEd25519Key(priStr string, pubStr string) (key *Ed25519Key, err error) {
	key = &Ed25519Key{}
	key.PriKey, err = parseEdPrivateKeyFromPEM([]byte(priStr))
	if err != nil {
		return nil, err
	}
	key.PubKey, err = parseEdPublicKeyFromPEM([]byte(pubStr))
	if err != nil {
		return nil, err
	}
	return
}

func signingMethodForKid(kid int16) (SigningMethod, bool) {
	switch kid / 1000 {
	case 1:
		return signingMethodEdDSA, true
	case 2:
		return signingMethodES256, true
	case 3:
		return signingMethodSM2, true
	default:
		return nil, false
	}
}

func kidExpectedAlg(kid int16) (string, bool) {
	method, ok := signingMethodForKid(kid)
	if !ok {
		return "", false
	}
	return method.Alg(), true
}

func audienceContains(got, want ClaimStrings) bool {
	for _, w := range want {
		for _, g := range got {
			if g == w {
				return true
			}
		}
	}
	return false
}

func (m *JwtX) newToken() (*Token, error) {
	if m.PriKey == nil {
		return nil, ErrPriKeyInavailable
	}
	ttl := m.TTL
	if ttl < 3 {
		ttl = 3
	} else {
		ttl = ttl - 1
	}
	exp := m.Exp
	if exp.IsZero() {
		exp = time.Now().Add(time.Duration(ttl) * time.Second)
	}
	if m.Kid < 1100 || m.Kid > 3999 {
		return nil, ErrKidIllegal
	}
	subConfig := m.Sub
	// The last Kid digit is authoritative: only %10 == 1 may be used to
	// obtain a new JWT. All other digits, including 0, force CanRefresh off.
	subConfig.CanRefresh = m.Kid%10 == 1
	jti := strconv.FormatInt(m.Id, 10)
	sub, err := marshalToString(subConfig)
	if err != nil {
		return nil, err
	}
	iat := m.Iat
	if iat.IsZero() {
		iat = time.Now()
	}
	claims := RegisteredClaims{
		ExpiresAt: NewNumericDate(exp),
		IssuedAt:  NewNumericDate(iat),
		Issuer:    strconv.FormatInt(m.Issuer, 10),
		Subject:   sub,
		ID:        jti,
		Audience:  m.Audience,
	}
	if !m.Nob.IsZero() {
		claims.NotBefore = NewNumericDate(m.Nob)
	}
	signAlg, ok := signingMethodForKid(m.Kid)
	if !ok {
		return nil, errors.New("signAlg only support EdDsa, ES256 or SM2")
	}
	token := NewWithClaims(signAlg, claims)
	token.Header["kid"] = m.Kid
	return token, nil
}

func (m *JwtX) GenJwt() (jwtStr string, err error) {
	t, err := m.newToken()
	if err != nil {
		return
	}
	jwtStr, err = t.SignedString(m.PriKey)
	return
}

func CheckJwtStr(jwtStr string) (header JwtHeader, err error) {
	length := len(jwtStr)
	header = JwtHeader{}
	if length < minJWTLength || length > maxJWTLength {
		return header, ErrJwtInavailable
	}
	parts, ok := splitToken(jwtStr)
	if !ok {
		return header, ErrJwtIllegal
	}
	if len(parts[0]) > maxHeaderLength || len(parts[2]) > maxSignatureLength {
		return header, ErrJwtInavailable
	}
	headerBytes, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		return
	}
	err = json.Unmarshal(headerBytes, &header)
	if err != nil {
		return
	}
	if header.Kid < 1100 || header.Kid > 3999 {
		return header, ErrKidIllegal
	}
	expectedAlg, ok := kidExpectedAlg(header.Kid)
	if !ok || header.Alg != expectedAlg {
		return header, ErrJwtAlgMismatch
	}
	if !strings.EqualFold(header.Typ, "JWT") {
		return header, ErrJwtTypMismatch
	}
	if len(header.Crit) > 0 {
		return header, ErrJwtCritUnsupported
	}
	return
}

func (m *JwtX) checkPara() error {
	if m.PubKey == nil {
		return ErrPubKeyInavailable
	}
	if m.Kid < 1100 || m.Kid > 3999 {
		return ErrKidIllegal
	}
	return nil
}

func (m *JwtX) getKeyFunc() Keyfunc {
	pub := m.PubKey
	return func(t *Token) (any, error) { return pub, nil }
}

// ParseJwt parses and verifies a token, then applies the library's strict
// checks: expected Kid/alg binding, required exp/iat, exp/nbf time window, and
// the expected audience when JwtX.Audience is set. The returned JwtX does not
// carry the verifier's private key; set PriKey explicitly if the result must
// be re-signed.
func (m *JwtX) ParseJwt(jwtStr string) (result *JwtX, err error) {
	if err = m.checkPara(); err != nil {
		return
	}
	h := JwtHeader{}
	if h, err = CheckJwtStr(jwtStr); err != nil {
		return
	}
	if h.Kid != m.Kid {
		return nil, ErrKidMismatch
	}

	var claims RegisteredClaims
	token, err := ParseWithClaims(jwtStr, &claims, m.getKeyFunc())
	if err != nil {
		return nil, err
	}
	if claims, ok := token.Claims.(*RegisteredClaims); ok && token.Valid {
		if claims.ExpiresAt == nil {
			return nil, ErrExpLost
		}
		if claims.IssuedAt == nil {
			return nil, ErrIatLost
		}
		if len(m.Audience) > 0 && !audienceContains(claims.Audience, m.Audience) {
			return nil, ErrJwtAudienceMismatch
		}
		id, err := strconv.ParseInt(claims.ID, 10, 64)
		if err != nil {
			return nil, err
		}
		result = &JwtX{}
		result.Id = id
		result.Kid = h.Kid
		result.Exp = claims.ExpiresAt.Time
		sub := SubConfig{}
		err = json.Unmarshal([]byte(claims.Subject), &sub)
		if err != nil {
			return nil, err
		}
		// Only Kid%10 == 1 is allowed to obtain a new JWT. Normalize
		// external tokens that set canRefresh for a non-1 Kid.
		if h.Kid%10 != 1 {
			sub.CanRefresh = false
		}
		result.Sub = sub
		result.Audience = append(ClaimStrings(nil), claims.Audience...)
		result.PubKey = m.PubKey
		i, err := strconv.ParseInt(claims.Issuer, 10, 64)
		if err != nil {
			return nil, err
		}
		result.Issuer = i
		result.Iat = claims.IssuedAt.Time
		if claims.NotBefore != nil {
			result.Nob = claims.NotBefore.Time
		}
	}
	if result == nil {
		return nil, ErrJwtInavailable
	}
	return result, err
}

// ChangeIssuer re-signs m with a different issuer. m.PriKey must be set;
// ParseJwt deliberately does not copy the verifier's private key into its
// result.
func (m *JwtX) ChangeIssuer(issuer int64) (rs string, err error) {
	if m.Kid%10 != 1 {
		return rs, ErrJwtChangeIssuer
	}
	tmp := *m
	tmp.Issuer = issuer
	return tmp.GenJwt()
}

func parseEdPrivateKeyFromPEM(key []byte) (ed25519.PrivateKey, error) {
	block, _ := pem.Decode(key)
	if block == nil {
		return nil, errors.New("key is not a valid Ed25519 private key")
	}
	parsedKey, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		return nil, err
	}
	pkey, ok := parsedKey.(ed25519.PrivateKey)
	if !ok {
		return nil, errors.New("key is not a valid Ed25519 private key")
	}
	return pkey, nil
}

func parseEdPublicKeyFromPEM(key []byte) (ed25519.PublicKey, error) {
	block, _ := pem.Decode(key)
	if block == nil {
		return nil, errors.New("key is not a valid Ed25519 public key")
	}
	parsedKey, err := x509.ParsePKIXPublicKey(block.Bytes)
	if err != nil {
		return nil, err
	}
	pkey, ok := parsedKey.(ed25519.PublicKey)
	if !ok {
		return nil, errors.New("key is not a valid Ed25519 public key")
	}
	return pkey, nil
}

func marshalToString(v any) (string, error) {
	data, err := json.Marshal(v)
	if err != nil {
		return "", err
	}
	return string(data), nil
}
