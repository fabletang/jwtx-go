package jwtx

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type badClaims struct {
	Ch chan int `json:"ch"`
}

func (b badClaims) GetExpirationTime() (*NumericDate, error) { return nil, nil }
func (b badClaims) GetIssuedAt() (*NumericDate, error)      { return nil, nil }
func (b badClaims) GetNotBefore() (*NumericDate, error)     { return nil, nil }
func (b badClaims) GetIssuer() (string, error)               { return "", nil }
func (b badClaims) GetSubject() (string, error)              { return "", nil }
func (b badClaims) GetAudience() (ClaimStrings, error)      { return nil, nil }

func newBadClaims() badClaims {
	return badClaims{Ch: make(chan int)}
}

func tokenForTesting(t *testing.T, k testKey) (string, error) {
	t.Helper()
	j := JwtX{Kid: k.Kid, Id: 1, PriKey: k.PriKey}
	return j.GenJwt()
}

func TestSigningMethodEd25519_Errors(t *testing.T) {
	t.Run("Verify wrong key type", func(t *testing.T) {
		err := signingMethodEdDSA.Verify("msg", []byte("sig"), "not-a-key")
		assert.Error(t, err)
	})

	t.Run("Verify wrong signature", func(t *testing.T) {
		pub, _, err := ed25519.GenerateKey(nil)
		require.NoError(t, err)
		err = signingMethodEdDSA.Verify("msg", []byte("short"), pub)
		assert.Error(t, err)
	})

	t.Run("Sign wrong key type", func(t *testing.T) {
		_, err := signingMethodEdDSA.Sign("msg", "not-a-key")
		assert.Error(t, err)
	})

	t.Run("Sign non-ed25519 signer", func(t *testing.T) {
		ecKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		require.NoError(t, err)
		_, err = signingMethodEdDSA.Sign("msg", ecKey)
		assert.Error(t, err)
	})
}

func TestSigningMethodECDSA_Errors(t *testing.T) {
	t.Run("Verify wrong key type", func(t *testing.T) {
		err := signingMethodES256.Verify("msg", []byte("sig"), "not-a-key")
		assert.Error(t, err)
	})

	t.Run("Verify wrong sig length", func(t *testing.T) {
		pri, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		require.NoError(t, err)
		err = signingMethodES256.Verify("msg", []byte("short"), &pri.PublicKey)
		assert.Error(t, err)
	})

	t.Run("Verify verification failure", func(t *testing.T) {
		pri, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		require.NoError(t, err)
		sig := make([]byte, 64)
		err = signingMethodES256.Verify("msg", sig, &pri.PublicKey)
		assert.Error(t, err)
	})

	t.Run("Sign wrong key type", func(t *testing.T) {
		_, err := signingMethodES256.Sign("msg", "not-a-key")
		assert.Error(t, err)
	})
}

func TestSplitToken(t *testing.T) {
	t.Run("empty", func(t *testing.T) {
		_, ok := splitToken("")
		assert.False(t, ok)
	})

	t.Run("no dots", func(t *testing.T) {
		_, ok := splitToken("abc")
		assert.False(t, ok)
	})

	t.Run("one dot", func(t *testing.T) {
		_, ok := splitToken("abc.def")
		assert.False(t, ok)
	})

	t.Run("three dots", func(t *testing.T) {
		_, ok := splitToken("a.b.c.d")
		assert.False(t, ok)
	})

	t.Run("valid", func(t *testing.T) {
		parts, ok := splitToken("a.b.c")
		assert.True(t, ok)
		assert.Equal(t, []string{"a", "b", "c"}, parts)
	})
}

func TestParseWithClaims_Errors(t *testing.T) {
	keyEd := generateEd25519Key(t)
	claims := &RegisteredClaims{}

	t.Run("split failure", func(t *testing.T) {
		_, err := ParseWithClaims("no-dots", claims, nil)
		assert.Error(t, err)
	})

	t.Run("bad base64 header", func(t *testing.T) {
		_, err := ParseWithClaims("!!!.payload.signature2_filler_more_chars_to_make_it_longer_abcdefghijklmnopqrstuvwxyz_abcdefghijklmnopqrstuvwxyz", claims, nil)
		assert.Error(t, err)
	})

	t.Run("bad JSON header", func(t *testing.T) {
		b64 := base64.RawURLEncoding.EncodeToString([]byte("not-json"))
		_, err := ParseWithClaims(b64+".payload.signature2_filler_more_chars_to_make_it_longer_abcdefghijklmnopqrstuvwxyz_abcdefghijklmnopqrstuvwxyz", claims, nil)
		assert.Error(t, err)
	})

	t.Run("bad base64 claim", func(t *testing.T) {
		h := JwtHeader{Alg: "EdDSA", Kid: 1101, Typ: "JWT"}
		hData, _ := json.Marshal(h)
		hB64 := base64.RawURLEncoding.EncodeToString(hData)
		_, err := ParseWithClaims(hB64+".!!!.sig_filler_abc", claims, nil)
		assert.Error(t, err)
	})

	t.Run("bad JSON claim", func(t *testing.T) {
		h := JwtHeader{Alg: "EdDSA", Kid: 1101, Typ: "JWT"}
		hData, _ := json.Marshal(h)
		hB64 := base64.RawURLEncoding.EncodeToString(hData)
		cB64 := base64.RawURLEncoding.EncodeToString([]byte("not-json"))
		_, err := ParseWithClaims(hB64+"."+cB64+".sig_filler_abc_additional_chars_for_length", claims, nil)
		assert.Error(t, err)
	})

	t.Run("no alg in header", func(t *testing.T) {
		hData, _ := json.Marshal(map[string]any{"typ": "JWT"})
		hB64 := base64.RawURLEncoding.EncodeToString(hData)
		pB64 := base64.RawURLEncoding.EncodeToString([]byte("{}"))
		_, err := ParseWithClaims(hB64+"."+pB64+".sig", claims, nil)
		assert.Error(t, err)
	})

	t.Run("unknown alg", func(t *testing.T) {
		h := JwtHeader{Alg: "HS256", Kid: 1101, Typ: "JWT"}
		hData, _ := json.Marshal(h)
		hB64 := base64.RawURLEncoding.EncodeToString(hData)
		pB64 := base64.RawURLEncoding.EncodeToString([]byte("{}"))
		_, err := ParseWithClaims(hB64+"."+pB64+".sig", claims, nil)
		assert.Error(t, err)
	})

	t.Run("bad base64 signature", func(t *testing.T) {
		h := JwtHeader{Alg: "EdDSA", Kid: 1101, Typ: "JWT"}
		hData, _ := json.Marshal(h)
		hB64 := base64.RawURLEncoding.EncodeToString(hData)
		pB64 := base64.RawURLEncoding.EncodeToString([]byte("{}"))
		_, err := ParseWithClaims(hB64+"."+pB64+".!!!", claims, nil)
		assert.Error(t, err)
	})

	t.Run("nil keyfunc", func(t *testing.T) {
		token, err := tokenForTesting(t, keyEd)
		require.NoError(t, err)
		_, err = ParseWithClaims(token, claims, nil)
		assert.Error(t, err)
	})

	t.Run("keyfunc returns error", func(t *testing.T) {
		token, err := tokenForTesting(t, keyEd)
		require.NoError(t, err)
		errKeyFunc := func(t *Token) (any, error) { return nil, assert.AnError }
		_, err = ParseWithClaims(token, claims, errKeyFunc)
		assert.Error(t, err)
	})

	t.Run("signature verification error", func(t *testing.T) {
		token, err := tokenForTesting(t, keyEd)
		require.NoError(t, err)
		otherPub, _, err := ed25519.GenerateKey(nil)
		require.NoError(t, err)
		wrongKeyFunc := func(t *Token) (any, error) { return otherPub, nil }
		_, err = ParseWithClaims(token, claims, wrongKeyFunc)
		assert.Error(t, err)
	})
}

func TestRegisteredClaimsGetters(t *testing.T) {
	now := NewNumericDate(time.Now())
	c := RegisteredClaims{
		Issuer: "test-iss", Subject: "test-sub", Audience: ClaimStrings{"aud1"},
		ExpiresAt: now, NotBefore: now, IssuedAt: now, ID: "test-jti",
	}
	exp, _ := c.GetExpirationTime()
	assert.Equal(t, now, exp)
	iat, _ := c.GetIssuedAt()
	assert.Equal(t, now, iat)
	nbf, _ := c.GetNotBefore()
	assert.Equal(t, now, nbf)
	iss, _ := c.GetIssuer()
	assert.Equal(t, "test-iss", iss)
	sub, _ := c.GetSubject()
	assert.Equal(t, "test-sub", sub)
	aud, _ := c.GetAudience()
	assert.Equal(t, ClaimStrings{"aud1"}, aud)
}

func TestNumericDateUnmarshalError(t *testing.T) {
	t.Run("invalid json", func(t *testing.T) {
		n := &NumericDate{}
		err := n.UnmarshalJSON([]byte("not-json"))
		assert.Error(t, err)
	})

	t.Run("invalid number", func(t *testing.T) {
		n := &NumericDate{}
		err := n.UnmarshalJSON([]byte(`"not-a-number"`))
		assert.Error(t, err)
	})

	t.Run("huge number overflow", func(t *testing.T) {
		n := &NumericDate{}
		err := n.UnmarshalJSON([]byte("1e+100000"))
		assert.Error(t, err)
	})
}

func TestSigningStringErrors(t *testing.T) {
	t.Run("header marshal error", func(t *testing.T) {
		tok := &Token{Header: map[string]any{"bad": make(chan int)}}
		_, err := tok.SigningString()
		assert.Error(t, err)
	})

	t.Run("claims marshal error", func(t *testing.T) {
		tok := &Token{
			Header: map[string]any{"alg": "EdDSA"},
			Claims: newBadClaims(),
		}
		_, err := tok.SigningString()
		assert.Error(t, err)
	})
}

func TestSignedStringErrors(t *testing.T) {
	tok := NewWithClaims(signingMethodEdDSA, &RegisteredClaims{ID: "1"})
	tok.Header["kid"] = int16(1101)

	t.Run("sign error with wrong key type", func(t *testing.T) {
		_, err := tok.SignedString("not-a-key")
		assert.Error(t, err)
	})

	t.Run("sign error with ECDSA key passed to EdDSA", func(t *testing.T) {
		ecKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		require.NoError(t, err)
		_, err = tok.SignedString(ecKey)
		assert.Error(t, err)
	})

	t.Run("SigningString errors propagate through SignedString", func(t *testing.T) {
		tok2 := &Token{Header: map[string]any{"bad": make(chan int)}}
		_, err := tok2.SignedString("any-key")
		assert.Error(t, err)
	})
}
