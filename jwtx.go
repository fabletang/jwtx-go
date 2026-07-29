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

type JwtX struct {
	Kid    int16
	Id     int64
	Exp    time.Time
	Iat    time.Time
	Nob    time.Time
	Sub    SubConfig
	PriKey interface{} `json:"-"`
	PubKey interface{} `json:"-"`
	TTL    int
	Issuer int64

	keyFunc Keyfunc
}
type SubConfig struct {
	AttendeeId int64 `json:"attendeeId,string"`
	CanRefresh bool   `json:"canRefresh"`
	OpenId     string `json:"openId"`
}
type JwtHeader struct {
	Alg string `json:"alg"`
	Kid int16  `json:"kid"`
	Typ string `json:"typ"`
}

var (
	ErrPriKeyInavailable = errors.New("private key inavailable")
	ErrPubKeyInavailable = errors.New("public key inavailable")
	ErrExpLost           = errors.New("expiry date lost")
	ErrIatLost           = errors.New("date of issue lost")
	ErrKidIllegal        = errors.New("Kid should between 1100 to 2999")
	ErrJwtInavailable    = errors.New("JWT inavailable")
	ErrJwtIllegal        = errors.New("JWT illegal")
	ErrJwtChangeIssuer   = errors.New("JWT is not allow to change issuer")
)

type EcdsaKey struct {
	PubKey *ecdsa.PublicKey
	PriKey *ecdsa.PrivateKey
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
	PubKey ed25519.PublicKey
	PriKey ed25519.PrivateKey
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
	if m.Kid < 1100 || m.Kid > 2999 {
		return nil, ErrKidIllegal
	}
	if m.Kid%10 == 1 {
		m.Sub.CanRefresh = true
	}
	jti := strconv.FormatInt(m.Id, 10)
	sub, err := marshalToString(m.Sub)
	if err != nil {
		return nil, err
	}
	claims := RegisteredClaims{
		ExpiresAt: NewNumericDate(exp),
		IssuedAt:  NewNumericDate(time.Now()),
		Issuer:    strconv.FormatInt(m.Issuer, 10),
		Subject:   sub,
		ID:        jti,
	}
	var signAlg SigningMethod
	switch m.Kid / 1000 {
	case 1:
		signAlg = signingMethodEdDSA
	case 2:
		signAlg = signingMethodES256
	default:
		return nil, errors.New("signAlg only support EdDsa or ES256")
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
	if length < 100 || length > 1000 {
		return header, ErrJwtInavailable
	}
	strs := strings.Split(jwtStr, ".")
	if len(strs) != 3 {
		return header, ErrJwtIllegal
	}
	headerBytes, err := base64.RawURLEncoding.DecodeString(strs[0])
	if err != nil {
		return
	}
	err = json.Unmarshal(headerBytes, &header)
	if err != nil {
		return
	}
	if header.Kid < 1100 || header.Kid > 2999 {
		return
	}
	return
}

func (m *JwtX) checkPara() error {
	if m.PubKey == nil {
		return ErrPubKeyInavailable
	}
	if m.Kid < 1100 || m.Kid > 2999 {
		return ErrKidIllegal
	}
	if m.Kid%10 == 0 {
		return ErrJwtInavailable
	}
	return nil
}

func (m *JwtX) getKeyFunc() Keyfunc {
	if m.keyFunc == nil {
		pub := m.PubKey
		m.keyFunc = func(t *Token) (any, error) { return pub, nil }
	}
	return m.keyFunc
}

func (m *JwtX) ParseJwt(jwtStr string) (result *JwtX, err error) {
	if err = m.checkPara(); err != nil {
		return
	}
	h := JwtHeader{}
	if h, err = CheckJwtStr(jwtStr); err != nil {
		return
	}

	var claims RegisteredClaims
	token, err := ParseWithClaims(jwtStr, &claims, m.getKeyFunc())
	if err != nil {
		return nil, err
	}
	if claims, ok := token.Claims.(*RegisteredClaims); ok && token.Valid {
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
		result.Sub = sub
		result.PriKey = m.PriKey
		result.PubKey = m.PubKey
		i, err := strconv.ParseInt(claims.Issuer, 10, 64)
		if err != nil {
			return nil, err
		}
		result.Issuer = i
		result.Iat = claims.IssuedAt.Time
	}
	return result, err
}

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
