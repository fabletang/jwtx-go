package jwtx

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type testKey struct {
	Name      string
	Kid       int16
	PriKey    interface{}
	PubKey    interface{}
	PriKeyPEM string
	PubKeyPEM string
}

func generateEd25519Key(t *testing.T) testKey {
	t.Helper()
	pub, pri, err := ed25519.GenerateKey(nil)
	require.NoError(t, err)

	priBytes, err := x509.MarshalPKCS8PrivateKey(pri)
	require.NoError(t, err)
	priPEM := string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: priBytes}))

	pubBytes, err := x509.MarshalPKIXPublicKey(pub)
	require.NoError(t, err)
	pubPEM := string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: pubBytes}))

	return testKey{
		Name:      "Ed25519",
		Kid:       1101,
		PriKey:    pri,
		PubKey:    pub,
		PriKeyPEM: priPEM,
		PubKeyPEM: pubPEM,
	}
}

func generateEcdsaKey(t *testing.T) testKey {
	t.Helper()
	pri, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)

	priBytes, err := x509.MarshalECPrivateKey(pri)
	require.NoError(t, err)
	priPEM := string(pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: priBytes}))

	pubBytes, err := x509.MarshalPKIXPublicKey(&pri.PublicKey)
	require.NoError(t, err)
	pubPEM := string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: pubBytes}))

	return testKey{
		Name:      "ECDSA",
		Kid:       2101,
		PriKey:    pri,
		PubKey:    &pri.PublicKey,
		PriKeyPEM: priPEM,
		PubKeyPEM: pubPEM,
	}
}

func TestGetEd25519Key(t *testing.T) {
	t.Parallel()
	k := generateEd25519Key(t)

	t.Run("success", func(t *testing.T) {
		key, err := GetEd25519Key(k.PriKeyPEM, k.PubKeyPEM)
		require.NoError(t, err)
		assert.NotNil(t, key)
		assert.NotNil(t, key.PriKey)
		assert.NotNil(t, key.PubKey)
	})

	t.Run("invalid private key", func(t *testing.T) {
		_, err := GetEd25519Key("invalid", k.PubKeyPEM)
		assert.Error(t, err)
	})

	t.Run("invalid public key", func(t *testing.T) {
		_, err := GetEd25519Key(k.PriKeyPEM, "invalid")
		assert.Error(t, err)
	})
}

func TestGetEcdsaKey(t *testing.T) {
	t.Parallel()
	k := generateEcdsaKey(t)

	t.Run("success", func(t *testing.T) {
		key, err := GetEcdsaKey(k.PriKeyPEM, k.PubKeyPEM)
		require.NoError(t, err)
		assert.NotNil(t, key)
		assert.NotNil(t, key.PriKey)
		assert.NotNil(t, key.PubKey)
	})

	t.Run("invalid private key", func(t *testing.T) {
		_, err := GetEcdsaKey("invalid", k.PubKeyPEM)
		assert.Error(t, err)
	})
}

func TestGenJwt(t *testing.T) {
	t.Parallel()

	keyEd := generateEd25519Key(t)
	keyEc := generateEcdsaKey(t)

	tests := []struct {
		name    string
		jwt     JwtX
		wantErr error
	}{
		{
			name: "Ed25519 success",
			jwt:  JwtX{Kid: keyEd.Kid, Id: 12345, PriKey: keyEd.PriKey, Exp: time.Now().Add(5 * time.Minute)},
		},
		{
			name: "ECDSA success",
			jwt:  JwtX{Kid: keyEc.Kid, Id: 67890, PriKey: keyEc.PriKey, Exp: time.Now().Add(5 * time.Minute)},
		},
		{
			name:    "missing private key",
			jwt:     JwtX{Kid: keyEd.Kid, Id: 12345, Exp: time.Now().Add(5 * time.Minute)},
			wantErr: ErrPriKeyInavailable,
		},
		{
			name:    "Kid too low",
			jwt:     JwtX{Kid: 1000, Id: 12345, PriKey: keyEd.PriKey, Exp: time.Now().Add(5 * time.Minute)},
			wantErr: ErrKidIllegal,
		},
		{
			name:    "Kid too high",
			jwt:     JwtX{Kid: 3000, Id: 12345, PriKey: keyEd.PriKey, Exp: time.Now().Add(5 * time.Minute)},
			wantErr: ErrKidIllegal,
		},
		{
			name: "TTL zero defaults to 3s expiry",
			jwt:  JwtX{Kid: keyEd.Kid, Id: 12345, PriKey: keyEd.PriKey, TTL: 0},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			token, err := tt.jwt.GenJwt()
			if tt.wantErr != nil {
				assert.ErrorIs(t, err, tt.wantErr)
				assert.Empty(t, token)
				return
			}
			require.NoError(t, err)
			assert.Greater(t, len(token), 100)

			header, err := CheckJwtStr(token)
			require.NoError(t, err)
			assert.Equal(t, tt.jwt.Kid, header.Kid)
		})
	}
}

func TestCheckJwtStr(t *testing.T) {
	t.Parallel()

	t.Run("valid", func(t *testing.T) {
		key := generateEd25519Key(t)
		j := JwtX{Kid: key.Kid, Id: 1, PriKey: key.PriKey}
		token, err := j.GenJwt()
		require.NoError(t, err)

		header, err := CheckJwtStr(token)
		require.NoError(t, err)
		assert.Equal(t, key.Kid, header.Kid)
	})

	t.Run("too short", func(t *testing.T) {
		_, err := CheckJwtStr("short")
		assert.ErrorIs(t, err, ErrJwtInavailable)
	})

	t.Run("too long", func(t *testing.T) {
		buf := make([]byte, 1001)
		_, err := CheckJwtStr(string(buf))
		assert.ErrorIs(t, err, ErrJwtInavailable)
	})

	t.Run("missing dots", func(t *testing.T) {
		_, err := CheckJwtStr("header.payloadWithExactlyTwoPartsButDefinitelyNotThreePartsSoThisShouldBeLongerThan100CharactersAlreadyYep")
		assert.ErrorIs(t, err, ErrJwtIllegal)
	})

	t.Run("invalid base64 header", func(t *testing.T) {
		_, err := CheckJwtStr("!!!.payload.signature")
		assert.Error(t, err)
	})

	t.Run("Kid out of range", func(t *testing.T) {
		h := JwtHeader{Alg: "EdDSA", Kid: 999, Typ: "JWT"}
		data, _ := json.Marshal(h)
		b64 := base64.RawURLEncoding.EncodeToString(data)
		_, err := CheckJwtStr(b64 + ".payload.signature")
		assert.Error(t, err)
	})
}

func TestParseJwt(t *testing.T) {
	t.Parallel()

	keyEd := generateEd25519Key(t)
	keyEc := generateEcdsaKey(t)

	t.Run("Ed25519 roundtrip", func(t *testing.T) {
		j := JwtX{
			Kid: keyEd.Kid, Id: 123456789, PriKey: keyEd.PriKey, PubKey: keyEd.PubKey,
			Sub: SubConfig{AttendeeId: 42, CanRefresh: true, OpenId: "open123"},
			Exp: time.Now().Add(5 * time.Minute), Issuer: 999,
		}
		token, err := j.GenJwt()
		require.NoError(t, err)

		result, err := j.ParseJwt(token)
		require.NoError(t, err)
		assert.Equal(t, j.Kid, result.Kid)
		assert.Equal(t, j.Id, result.Id)
		assert.Equal(t, j.Sub, result.Sub)
		assert.Equal(t, j.Issuer, result.Issuer)
	})

	t.Run("ECDSA roundtrip", func(t *testing.T) {
		j := JwtX{
			Kid: keyEc.Kid, Id: 987654321, PriKey: keyEc.PriKey, PubKey: keyEc.PubKey,
			Sub: SubConfig{AttendeeId: 7, CanRefresh: false, OpenId: "ecdsa_user"},
			Exp: time.Now().Add(10 * time.Minute), Issuer: 888,
		}
		token, err := j.GenJwt()
		require.NoError(t, err)

		result, err := j.ParseJwt(token)
		require.NoError(t, err)
		assert.Equal(t, j.Kid, result.Kid)
		assert.Equal(t, j.Id, result.Id)
		assert.Equal(t, j.Sub, result.Sub)
		assert.Equal(t, j.Issuer, result.Issuer)
	})

	t.Run("wrong public key", func(t *testing.T) {
		j := JwtX{Kid: keyEd.Kid, Id: 1, PriKey: keyEd.PriKey, PubKey: keyEd.PubKey}
		token, err := j.GenJwt()
		require.NoError(t, err)

		otherKey := generateEd25519Key(t)
		j.PubKey = otherKey.PubKey
		_, err = j.ParseJwt(token)
		assert.Error(t, err)
	})

	t.Run("missing public key", func(t *testing.T) {
		j := JwtX{Kid: keyEd.Kid, Id: 1, PriKey: keyEd.PriKey}
		token, err := j.GenJwt()
		require.NoError(t, err)

		_, err = j.ParseJwt(token)
		assert.ErrorIs(t, err, ErrPubKeyInavailable)
	})

	t.Run("invalid token string", func(t *testing.T) {
		j := JwtX{Kid: keyEd.Kid, PubKey: keyEd.PubKey}
		_, err := j.ParseJwt("invalid")
		assert.Error(t, err)
	})
}

func TestChangeIssuer(t *testing.T) {
	keyEd := generateEd25519Key(t)

	t.Run("allowed Kid%10==1, no side effect on original", func(t *testing.T) {
		j := JwtX{
			Kid: 1101, Id: 42, Issuer: 1000,
			PriKey: keyEd.PriKey, PubKey: keyEd.PubKey,
		}
		token, err := j.ChangeIssuer(2000)
		require.NoError(t, err)
		assert.NotEmpty(t, token)
		assert.Equal(t, int64(1000), j.Issuer)

		result, err := j.ParseJwt(token)
		require.NoError(t, err)
		assert.Equal(t, int64(2000), result.Issuer)
	})

	t.Run("denied Kid%10!=1", func(t *testing.T) {
		j := JwtX{Kid: 1102, Id: 42, Issuer: 1000, PriKey: keyEd.PriKey}
		_, err := j.ChangeIssuer(2000)
		assert.ErrorIs(t, err, ErrJwtChangeIssuer)
	})
}
