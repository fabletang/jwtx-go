package jwtx

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"io"
	"math/big"
	"testing"
	"time"

	"github.com/emmansun/gmsm/sm2"
	"github.com/emmansun/gmsm/smx509"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type sm2TestSigner struct {
	pri *sm2.PrivateKey
}

func (s sm2TestSigner) Public() crypto.PublicKey { return &s.pri.PublicKey }

func (s sm2TestSigner) Sign(r io.Reader, digest []byte, opts crypto.SignerOpts) ([]byte, error) {
	return sm2.SignASN1(r, s.pri, digest, opts)
}

func generateSM2KeyPair(t *testing.T) *SM2Key {
	t.Helper()
	key, err := GenSM2Key()
	require.NoError(t, err)
	return key
}

func TestGenSM2Key(t *testing.T) {
	t.Parallel()

	key, err := GenSM2Key()
	require.NoError(t, err)
	require.NotNil(t, key)
	require.NotNil(t, key.PriKey)
	require.NotNil(t, key.PubKey)

	assert.True(t, sm2.IsSM2PublicKey(key.PubKey))
	assert.True(t, key.PubKey.Curve.IsOnCurve(key.PubKey.X, key.PubKey.Y))
	assert.Positive(t, key.PriKey.D.Sign())
	assert.Negative(t, key.PriKey.D.Cmp(sm2.P256().Params().N))
}

func TestSM2KeyPEMRoundTrip(t *testing.T) {
	t.Parallel()

	key := generateSM2KeyPair(t)
	priPEM, pubPEM, err := key.MarshalPEM()
	require.NoError(t, err)

	priBlock, _ := pem.Decode([]byte(priPEM))
	require.NotNil(t, priBlock)
	assert.Equal(t, "PRIVATE KEY", priBlock.Type)

	pubBlock, _ := pem.Decode([]byte(pubPEM))
	require.NotNil(t, pubBlock)
	assert.Equal(t, "PUBLIC KEY", pubBlock.Type)

	parsed, err := GetSM2Key(priPEM, pubPEM)
	require.NoError(t, err)
	require.NotNil(t, parsed)
	assert.True(t, key.PriKey.Equal(parsed.PriKey))
	assert.True(t, key.PubKey.Equal(parsed.PubKey))
	assert.True(t, sm2.IsSM2PublicKey(parsed.PubKey))
}

func TestSM2KeyJSONRedacted(t *testing.T) {
	t.Parallel()

	key := generateSM2KeyPair(t)
	data, err := json.Marshal(key)
	require.NoError(t, err)
	assert.Equal(t, "{}", string(data))
}

func TestGenSM2KeyPEM(t *testing.T) {
	t.Parallel()

	priPEM, pubPEM, err := GenSM2KeyPEM()
	require.NoError(t, err)
	assert.NotEmpty(t, priPEM)
	assert.NotEmpty(t, pubPEM)

	parsed, err := GetSM2Key(priPEM, pubPEM)
	require.NoError(t, err)
	assert.NotNil(t, parsed.PriKey)
	assert.NotNil(t, parsed.PubKey)
}

func TestGetSM2Key_SEC1(t *testing.T) {
	t.Parallel()

	key := generateSM2KeyPair(t)
	priDER, err := smx509.MarshalSM2PrivateKey(key.PriKey)
	require.NoError(t, err)
	priPEM := string(pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: priDER}))

	_, pubPEM, err := key.MarshalPEM()
	require.NoError(t, err)

	parsed, err := GetSM2Key(priPEM, pubPEM)
	require.NoError(t, err)
	assert.True(t, key.PriKey.Equal(parsed.PriKey))
}

func TestSM2KeyMarshalPEMIncomplete(t *testing.T) {
	t.Parallel()

	t.Run("nil key", func(t *testing.T) {
		var key *SM2Key
		_, _, err := key.MarshalPEM()
		assert.Error(t, err)
	})

	t.Run("missing public key", func(t *testing.T) {
		key := generateSM2KeyPair(t)
		key.PubKey = nil
		_, _, err := key.MarshalPEM()
		assert.Error(t, err)
	})

	t.Run("missing private key", func(t *testing.T) {
		key := generateSM2KeyPair(t)
		key.PriKey = nil
		_, _, err := key.MarshalPEM()
		assert.Error(t, err)
	})

	t.Run("unsupported private key curve", func(t *testing.T) {
		key := generateSM2KeyPair(t)
		key.PriKey.Curve = nil
		_, _, err := key.MarshalPEM()
		assert.Error(t, err)
	})

	t.Run("invalid public key point", func(t *testing.T) {
		key := generateSM2KeyPair(t)
		key.PubKey.X = big.NewInt(1)
		key.PubKey.Y = big.NewInt(1)
		_, _, err := key.MarshalPEM()
		assert.Error(t, err)
	})
}

func TestGetSM2Key_Errors(t *testing.T) {
	t.Parallel()

	key := generateSM2KeyPair(t)
	_, pubPEM, err := key.MarshalPEM()
	require.NoError(t, err)

	generateP256PEM := func(t *testing.T) (priPEM, pubPEM string) {
		t.Helper()
		pri, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		require.NoError(t, err)
		priDER, err := x509.MarshalPKCS8PrivateKey(pri)
		require.NoError(t, err)
		pubDER, err := x509.MarshalPKIXPublicKey(&pri.PublicKey)
		require.NoError(t, err)
		priPEM = string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: priDER}))
		pubPEM = string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: pubDER}))
		return
	}

	t.Run("invalid private PEM", func(t *testing.T) {
		_, err := GetSM2Key("invalid", pubPEM)
		assert.ErrorContains(t, err, "PEM encoded")
	})

	t.Run("invalid private DER", func(t *testing.T) {
		priPEM := string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: []byte("invalid DER")}))
		_, err := GetSM2Key(priPEM, pubPEM)
		assert.Error(t, err)
	})

	t.Run("non-SM2 private key", func(t *testing.T) {
		priPEM, _ := generateP256PEM(t)
		_, err := GetSM2Key(priPEM, pubPEM)
		assert.ErrorContains(t, err, "not a valid SM2 private key")
	})

	t.Run("invalid public PEM", func(t *testing.T) {
		priPEM, _, err := key.MarshalPEM()
		require.NoError(t, err)
		_, err = GetSM2Key(priPEM, "invalid")
		assert.ErrorContains(t, err, "PEM encoded")
	})

	t.Run("invalid public DER", func(t *testing.T) {
		priPEM, _, err := key.MarshalPEM()
		require.NoError(t, err)
		pubPEM := string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: []byte("invalid DER")}))
		_, err = GetSM2Key(priPEM, pubPEM)
		assert.Error(t, err)
	})

	t.Run("non-SM2 public key", func(t *testing.T) {
		priPEM, _, err := key.MarshalPEM()
		require.NoError(t, err)
		_, p256PubPEM := generateP256PEM(t)
		_, err = GetSM2Key(priPEM, p256PubPEM)
		assert.ErrorContains(t, err, "not a valid SM2 public key")
	})

	t.Run("non-ECDSA public key", func(t *testing.T) {
		priPEM, _, err := key.MarshalPEM()
		require.NoError(t, err)
		edPub, _, err := ed25519.GenerateKey(nil)
		require.NoError(t, err)
		edPubDER, err := x509.MarshalPKIXPublicKey(edPub)
		require.NoError(t, err)
		edPubPEM := string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: edPubDER}))
		_, err = GetSM2Key(priPEM, edPubPEM)
		assert.ErrorContains(t, err, "not a valid SM2 public key")
	})
}

func TestJwtSM2RoundTrip(t *testing.T) {
	t.Parallel()

	key := generateSM2KeyPair(t)
	j := JwtX{
		Kid: 3101, Id: 123456789, PriKey: key.PriKey, PubKey: key.PubKey,
		Sub: SubConfig{AttendeeId: 42, CanRefresh: true, OpenId: "sm2_user"},
		Exp: time.Now().Add(5 * time.Minute), Issuer: 999,
	}

	token, err := j.GenJwt()
	require.NoError(t, err)

	header, err := CheckJwtStr(token)
	require.NoError(t, err)
	assert.Equal(t, int16(3101), header.Kid)
	assert.Equal(t, "SM2", header.Alg)

	result, err := j.ParseJwt(token)
	require.NoError(t, err)
	assert.Equal(t, j.Kid, result.Kid)
	assert.Equal(t, j.Id, result.Id)
	assert.Equal(t, j.Sub, result.Sub)
	assert.Equal(t, j.Issuer, result.Issuer)

	// The signature must be standard SM2 (DER) over the JWT signing string, so
	// it verifies with gmsm directly.
	parts, ok := splitToken(token)
	require.True(t, ok)
	sig, err := base64.RawURLEncoding.DecodeString(parts[2])
	require.NoError(t, err)
	assert.Equal(t, byte(0x30), sig[0], "signature should be ASN.1 DER encoded")
	assert.True(t, sm2.VerifyASN1WithSM2(key.PubKey, nil, []byte(parts[0]+"."+parts[1]), sig))
}

func TestJwtSM2WrongPublicKey(t *testing.T) {
	t.Parallel()

	key := generateSM2KeyPair(t)
	j := JwtX{Kid: 3101, Id: 1, PriKey: key.PriKey, PubKey: key.PubKey}
	token, err := j.GenJwt()
	require.NoError(t, err)

	other := generateSM2KeyPair(t)
	j.PubKey = other.PubKey
	_, err = j.ParseJwt(token)
	assert.ErrorContains(t, err, "token signature is invalid")
}

func TestJwtSM2TamperedToken(t *testing.T) {
	t.Parallel()

	key := generateSM2KeyPair(t)
	j := JwtX{Kid: 3101, Id: 1, PriKey: key.PriKey, PubKey: key.PubKey}
	token, err := j.GenJwt()
	require.NoError(t, err)

	parts, ok := splitToken(token)
	require.True(t, ok)
	sig, err := base64.RawURLEncoding.DecodeString(parts[2])
	require.NoError(t, err)
	sig[len(sig)-1] ^= 0xff
	tampered := parts[0] + "." + parts[1] + "." + base64.RawURLEncoding.EncodeToString(sig)

	_, err = j.ParseJwt(tampered)
	assert.ErrorContains(t, err, "token signature is invalid")
}

func TestJwtSM2ExpiredTokenRejected(t *testing.T) {
	t.Parallel()

	key := generateSM2KeyPair(t)
	j := JwtX{
		Kid: 3101, Id: 1, PriKey: key.PriKey, PubKey: key.PubKey,
		Exp: time.Now().Add(-time.Minute),
	}
	token, err := j.GenJwt()
	require.NoError(t, err)

	_, err = j.ParseJwt(token)
	assert.ErrorIs(t, err, ErrJwtExpired)
}

func TestJwtSM2MissingExpRejected(t *testing.T) {
	t.Parallel()

	key := generateSM2KeyPair(t)
	claims := &RegisteredClaims{
		ID:       "1",
		Issuer:   "1",
		Subject:  "{}",
		IssuedAt: NewNumericDate(time.Now()),
	}
	tok := NewWithClaims(signingMethodSM2, claims)
	tok.Header["kid"] = int16(3101)
	token, err := tok.SignedString(key.PriKey)
	require.NoError(t, err)

	m := JwtX{Kid: 3101, PubKey: key.PubKey}
	_, err = m.ParseJwt(token)
	assert.ErrorIs(t, err, ErrExpLost)
}

func TestJwtSM2ChangeIssuer(t *testing.T) {
	t.Parallel()

	key := generateSM2KeyPair(t)
	j := JwtX{
		Kid: 3101, Id: 42, Issuer: 1000,
		PriKey: key.PriKey, PubKey: key.PubKey,
	}
	token, err := j.ChangeIssuer(2000)
	require.NoError(t, err)
	assert.Equal(t, int64(1000), j.Issuer)

	result, err := j.ParseJwt(token)
	require.NoError(t, err)
	assert.Equal(t, int64(2000), result.Issuer)
}

func TestSigningMethodSM2_Errors(t *testing.T) {
	t.Parallel()

	key := generateSM2KeyPair(t)

	t.Run("Verify wrong key type", func(t *testing.T) {
		err := signingMethodSM2.Verify("msg", []byte("sig"), "not-a-key")
		assert.ErrorContains(t, err, "*ecdsa.PublicKey")
	})

	t.Run("Verify non-SM2 key", func(t *testing.T) {
		pri, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		require.NoError(t, err)
		err = signingMethodSM2.Verify("msg", []byte("sig"), &pri.PublicKey)
		assert.ErrorContains(t, err, "SM2 public key")
	})

	t.Run("Verify nil key", func(t *testing.T) {
		var pub *ecdsa.PublicKey
		err := signingMethodSM2.Verify("msg", []byte("sig"), pub)
		assert.Error(t, err)
	})

	t.Run("Verify invalid SM2 point", func(t *testing.T) {
		pub := &ecdsa.PublicKey{Curve: sm2.P256()}
		err := signingMethodSM2.Verify("msg", []byte("sig"), pub)
		assert.Error(t, err)
	})

	t.Run("Verify invalid signature", func(t *testing.T) {
		err := signingMethodSM2.Verify("msg", []byte("not-a-der-signature"), key.PubKey)
		assert.ErrorContains(t, err, "verification error")
	})

	t.Run("Sign wrong key type", func(t *testing.T) {
		_, err := signingMethodSM2.Sign("msg", "not-a-key")
		assert.Error(t, err)
	})

	t.Run("Sign non-SM2 signer", func(t *testing.T) {
		pri, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		require.NoError(t, err)
		_, err = signingMethodSM2.Sign("msg", pri)
		assert.Error(t, err)
	})

	t.Run("Sign nil private key", func(t *testing.T) {
		var pri *sm2.PrivateKey
		_, err := signingMethodSM2.Sign("msg", pri)
		assert.Error(t, err)
	})

	t.Run("Sign private key without public point", func(t *testing.T) {
		pri := &sm2.PrivateKey{}
		pri.D = key.PriKey.D
		pri.Curve = sm2.P256()
		_, err := signingMethodSM2.Sign("msg", pri)
		assert.Error(t, err)
	})

	t.Run("Sign signer with non-ECDSA public key", func(t *testing.T) {
		_, edPri, err := ed25519.GenerateKey(nil)
		require.NoError(t, err)
		_, err = signingMethodSM2.Sign("msg", edPri)
		assert.Error(t, err)
	})

	t.Run("Sign and verify via crypto.Signer", func(t *testing.T) {
		sig, err := signingMethodSM2.Sign("msg", sm2TestSigner{pri: key.PriKey})
		require.NoError(t, err)
		require.NoError(t, signingMethodSM2.Verify("msg", sig, key.PubKey))
	})
}
