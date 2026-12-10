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
	"strings"
	"sync"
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
			jwt:     JwtX{Kid: 4000, Id: 12345, PriKey: keyEd.PriKey, Exp: time.Now().Add(5 * time.Minute)},
			wantErr: ErrKidIllegal,
		},
		{
			name: "Kid no-refresh parity",
			jwt:  JwtX{Kid: 1100, Id: 12345, PriKey: keyEd.PriKey, Exp: time.Now().Add(5 * time.Minute)},
		},
		{
			name: "TTL zero defaults to 3s expiry",
			jwt:  JwtX{Kid: keyEd.Kid, Id: 12345, PriKey: keyEd.PriKey, TTL: 0},
		},
		{
			name: "TTL >= 3 triggers subtract-1",
			jwt:  JwtX{Kid: keyEd.Kid, Id: 12345, PriKey: keyEd.PriKey, TTL: 10},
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
		_, err := CheckJwtStr("!!!.payload.signature_with_enough_chars_to_exceed_hundred_added_for_good_measure_abcdefghijklmnopqrstuvwxyz")
		assert.Error(t, err)
	})

	t.Run("Kid out of range", func(t *testing.T) {
		h := JwtHeader{Alg: "EdDSA", Kid: 999, Typ: "JWT"}
		data, _ := json.Marshal(h)
		b64 := base64.RawURLEncoding.EncodeToString(data)
		h2, err := CheckJwtStr(b64 + ".payload.signature_with_long_payload_to_make_sure_length_is_over_100_characters_easily_by_adding_more_text")
		assert.ErrorIs(t, err, ErrKidIllegal)
		assert.Equal(t, int16(999), h2.Kid)
	})

	t.Run("Kid no-refresh parity", func(t *testing.T) {
		h := JwtHeader{Alg: "EdDSA", Kid: 1100, Typ: "JWT"}
		data, _ := json.Marshal(h)
		b64 := base64.RawURLEncoding.EncodeToString(data)
		h2, err := CheckJwtStr(b64 + ".payload.signature_with_long_payload_to_make_sure_length_is_over_100_characters_easily_by_adding_more_text")
		require.NoError(t, err)
		assert.Equal(t, int16(1100), h2.Kid)
	})

	t.Run("alg does not match Kid", func(t *testing.T) {
		h := JwtHeader{Alg: "SM2", Kid: 1101, Typ: "JWT"}
		data, _ := json.Marshal(h)
		b64 := base64.RawURLEncoding.EncodeToString(data)
		_, err := CheckJwtStr(b64 + ".payload.signature_with_long_payload_to_make_sure_length_is_over_100_characters_easily_by_adding_more_text")
		assert.ErrorIs(t, err, ErrJwtAlgMismatch)
	})

	t.Run("typ missing", func(t *testing.T) {
		h := JwtHeader{Alg: "EdDSA", Kid: 1101}
		data, _ := json.Marshal(h)
		b64 := base64.RawURLEncoding.EncodeToString(data)
		_, err := CheckJwtStr(b64 + ".payload.signature_with_long_payload_to_make_sure_length_is_over_100_characters_easily_by_adding_more_text")
		assert.ErrorIs(t, err, ErrJwtTypMismatch)
	})

	t.Run("typ not JWT", func(t *testing.T) {
		h := JwtHeader{Alg: "EdDSA", Kid: 1101, Typ: "at+jwt"}
		data, _ := json.Marshal(h)
		b64 := base64.RawURLEncoding.EncodeToString(data)
		_, err := CheckJwtStr(b64 + ".payload.signature_with_long_payload_to_make_sure_length_is_over_100_characters_easily_by_adding_more_text")
		assert.ErrorIs(t, err, ErrJwtTypMismatch)
	})

	t.Run("crit unsupported", func(t *testing.T) {
		h := JwtHeader{Alg: "EdDSA", Kid: 1101, Typ: "JWT", Crit: []string{"b64"}}
		data, _ := json.Marshal(h)
		b64 := base64.RawURLEncoding.EncodeToString(data)
		_, err := CheckJwtStr(b64 + ".payload.signature_with_long_payload_to_make_sure_length_is_over_100_characters_easily_by_adding_more_text")
		assert.ErrorIs(t, err, ErrJwtCritUnsupported)
	})

	t.Run("header too long", func(t *testing.T) {
		token := strings.Repeat("a", maxHeaderLength+1) + "." + strings.Repeat("b", 100) + "." + strings.Repeat("c", 80)
		_, err := CheckJwtStr(token)
		assert.ErrorIs(t, err, ErrJwtInavailable)
	})

	t.Run("signature too long", func(t *testing.T) {
		token := "e30." + strings.Repeat("a", 100) + "." + strings.Repeat("b", maxSignatureLength+1)
		_, err := CheckJwtStr(token)
		assert.ErrorIs(t, err, ErrJwtInavailable)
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
			Kid: 2102, Id: 987654321, PriKey: keyEc.PriKey, PubKey: keyEc.PubKey,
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

	newClaims := func() *RegisteredClaims {
		return &RegisteredClaims{
			ID:        "1",
			Issuer:    "1",
			Subject:   "{}",
			ExpiresAt: NewNumericDate(time.Now().Add(time.Minute)),
			IssuedAt:  NewNumericDate(time.Now()),
		}
	}

	t.Run("kid does not match expected Kid", func(t *testing.T) {
		token := signToken(t, 1101, newClaims(), keyEd.PriKey)
		m := JwtX{Kid: 2101, PubKey: keyEd.PubKey}
		_, err := m.ParseJwt(token)
		assert.ErrorIs(t, err, ErrKidMismatch)
	})

	t.Run("expired token", func(t *testing.T) {
		claims := newClaims()
		claims.ExpiresAt = NewNumericDate(time.Now().Add(-time.Minute))
		token := signToken(t, 1101, claims, keyEd.PriKey)
		m := JwtX{Kid: 1101, PubKey: keyEd.PubKey}
		_, err := m.ParseJwt(token)
		assert.ErrorIs(t, err, ErrJwtExpired)
	})

	t.Run("not yet valid token", func(t *testing.T) {
		claims := newClaims()
		claims.NotBefore = NewNumericDate(time.Now().Add(time.Minute))
		token := signToken(t, 1101, claims, keyEd.PriKey)
		m := JwtX{Kid: 1101, PubKey: keyEd.PubKey}
		_, err := m.ParseJwt(token)
		assert.ErrorIs(t, err, ErrJwtNotYetValid)
	})

	t.Run("missing exp", func(t *testing.T) {
		claims := newClaims()
		claims.ExpiresAt = nil
		token := signToken(t, 1101, claims, keyEd.PriKey)
		m := JwtX{Kid: 1101, PubKey: keyEd.PubKey}
		_, err := m.ParseJwt(token)
		assert.ErrorIs(t, err, ErrExpLost)
	})

	t.Run("missing iat", func(t *testing.T) {
		claims := newClaims()
		claims.IssuedAt = nil
		token := signToken(t, 1101, claims, keyEd.PriKey)
		m := JwtX{Kid: 1101, PubKey: keyEd.PubKey}
		_, err := m.ParseJwt(token)
		assert.ErrorIs(t, err, ErrIatLost)
	})
}

func TestJwtIatAndNbfRoundTrip(t *testing.T) {
	t.Parallel()

	key := generateEd25519Key(t)
	iat := time.Now().Add(-2 * time.Minute).Truncate(time.Second)
	nbf := time.Now().Add(-time.Minute).Truncate(time.Second)
	j := JwtX{
		Kid: key.Kid, Id: 1, PriKey: key.PriKey, PubKey: key.PubKey,
		Iat: iat, Nob: nbf, Exp: time.Now().Add(5 * time.Minute),
	}

	token, err := j.GenJwt()
	require.NoError(t, err)

	result, err := j.ParseJwt(token)
	require.NoError(t, err)
	assert.Equal(t, iat, result.Iat)
	assert.Equal(t, nbf, result.Nob)
}

func TestParseJwtConcurrent(t *testing.T) {
	t.Parallel()

	key := generateEd25519Key(t)
	j := JwtX{
		Kid: key.Kid, Id: 1, PriKey: key.PriKey, PubKey: key.PubKey,
		Exp: time.Now().Add(5 * time.Minute),
	}
	token, err := j.GenJwt()
	require.NoError(t, err)

	const workers = 8
	errCh := make(chan error, workers)
	var wg sync.WaitGroup
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if _, err := j.ParseJwt(token); err != nil {
				errCh <- err
			}
		}()
	}
	wg.Wait()
	close(errCh)

	for err := range errCh {
		require.NoError(t, err)
	}
}

func TestGenJwtForcesCanRefreshWithoutMutatingCaller(t *testing.T) {
	t.Parallel()

	key := generateEd25519Key(t)
	j := JwtX{
		Kid: 1101, Id: 1, PriKey: key.PriKey, PubKey: key.PubKey,
		Sub: SubConfig{CanRefresh: false, OpenId: "open"},
		Exp: time.Now().Add(5 * time.Minute),
	}

	token, err := j.GenJwt()
	require.NoError(t, err)

	result, err := j.ParseJwt(token)
	require.NoError(t, err)
	assert.True(t, result.Sub.CanRefresh)
	assert.False(t, j.Sub.CanRefresh)
}

func TestKidNoRefreshSemantics(t *testing.T) {
	t.Parallel()

	key := generateEd25519Key(t)
	j := JwtX{
		Kid: 1100, Id: 1, PriKey: key.PriKey, PubKey: key.PubKey,
		Sub: SubConfig{CanRefresh: true, OpenId: "no-refresh"},
		Exp: time.Now().Add(5 * time.Minute),
	}

	token, err := j.GenJwt()
	require.NoError(t, err)

	header, err := CheckJwtStr(token)
	require.NoError(t, err)
	assert.Equal(t, int16(1100), header.Kid)

	result, err := j.ParseJwt(token)
	require.NoError(t, err)
	assert.False(t, result.Sub.CanRefresh)

	_, err = j.ChangeIssuer(2)
	assert.ErrorIs(t, err, ErrJwtChangeIssuer)
}

func TestParseJwtNormalizesCanRefresh(t *testing.T) {
	t.Parallel()

	key := generateEd25519Key(t)
	sign := func(kid int16, canRefresh bool) string {
		sub, err := json.Marshal(SubConfig{CanRefresh: canRefresh, OpenId: "x"})
		require.NoError(t, err)
		claims := &RegisteredClaims{
			ID:        "1",
			Issuer:    "1",
			Subject:   string(sub),
			ExpiresAt: NewNumericDate(time.Now().Add(time.Minute)),
			IssuedAt:  NewNumericDate(time.Now()),
		}
		tok := NewWithClaims(signingMethodEdDSA, claims)
		tok.Header["kid"] = kid
		token, err := tok.SignedString(key.PriKey)
		require.NoError(t, err)
		return token
	}

	t.Run("kid 0 forces CanRefresh false", func(t *testing.T) {
		m := JwtX{Kid: 1100, PubKey: key.PubKey}
		result, err := m.ParseJwt(sign(1100, true))
		require.NoError(t, err)
		assert.False(t, result.Sub.CanRefresh)
	})

	t.Run("kid 2 forces CanRefresh false", func(t *testing.T) {
		m := JwtX{Kid: 1102, PubKey: key.PubKey}
		result, err := m.ParseJwt(sign(1102, true))
		require.NoError(t, err)
		assert.False(t, result.Sub.CanRefresh)
	})

	t.Run("kid 1 preserves false claim", func(t *testing.T) {
		m := JwtX{Kid: 1101, PubKey: key.PubKey}
		result, err := m.ParseJwt(sign(1101, false))
		require.NoError(t, err)
		assert.False(t, result.Sub.CanRefresh)
	})
}

func TestJwtAudienceRoundTrip(t *testing.T) {
	t.Parallel()

	key := generateEd25519Key(t)
	j := JwtX{
		Kid: key.Kid, Id: 1, PriKey: key.PriKey, PubKey: key.PubKey,
		Audience: ClaimStrings{"api-a"}, Exp: time.Now().Add(5 * time.Minute),
	}
	token, err := j.GenJwt()
	require.NoError(t, err)

	result, err := j.ParseJwt(token)
	require.NoError(t, err)
	assert.Equal(t, ClaimStrings{"api-a"}, result.Audience)
}

func TestJwtAudienceMismatch(t *testing.T) {
	t.Parallel()

	key := generateEd25519Key(t)
	j := JwtX{
		Kid: key.Kid, Id: 1, PriKey: key.PriKey, PubKey: key.PubKey,
		Audience: ClaimStrings{"api-a"}, Exp: time.Now().Add(5 * time.Minute),
	}
	token, err := j.GenJwt()
	require.NoError(t, err)

	verifier := JwtX{
		Kid: key.Kid, PubKey: key.PubKey,
		Audience: ClaimStrings{"api-b"},
	}
	_, err = verifier.ParseJwt(token)
	assert.ErrorIs(t, err, ErrJwtAudienceMismatch)

	verifier.Audience = ClaimStrings{"api-a"}
	_, err = verifier.ParseJwt(token)
	require.NoError(t, err)
}

func TestClaimStringsUnmarshalJSON(t *testing.T) {
	t.Parallel()

	var c ClaimStrings
	require.NoError(t, json.Unmarshal([]byte(`"api"`), &c))
	assert.Equal(t, ClaimStrings{"api"}, c)

	require.NoError(t, json.Unmarshal([]byte(`["a","b"]`), &c))
	assert.Equal(t, ClaimStrings{"a", "b"}, c)

	require.NoError(t, json.Unmarshal([]byte(`null`), &c))
	assert.Nil(t, c)

	assert.Error(t, json.Unmarshal([]byte(`123`), &c))
}

func TestParseJwtResultDoesNotCarryPrivateKey(t *testing.T) {
	t.Parallel()

	key := generateEd25519Key(t)
	j := JwtX{
		Kid: key.Kid, Id: 1, PriKey: key.PriKey, PubKey: key.PubKey,
		Exp: time.Now().Add(5 * time.Minute),
	}
	token, err := j.GenJwt()
	require.NoError(t, err)

	result, err := j.ParseJwt(token)
	require.NoError(t, err)
	assert.Nil(t, result.PriKey)
	assert.NotNil(t, result.PubKey)
}

func TestParseJwtRejectsNonJWTType(t *testing.T) {
	t.Parallel()

	key := generateEd25519Key(t)
	claims := &RegisteredClaims{
		ID:        "1",
		Issuer:    "1",
		Subject:   "{}",
		ExpiresAt: NewNumericDate(time.Now().Add(time.Minute)),
		IssuedAt:  NewNumericDate(time.Now()),
	}
	tok := NewWithClaims(signingMethodEdDSA, claims)
	tok.Header["kid"] = key.Kid
	tok.Header["typ"] = "at+jwt"
	token, err := tok.SignedString(key.PriKey)
	require.NoError(t, err)

	m := JwtX{Kid: key.Kid, PubKey: key.PubKey}
	_, err = m.ParseJwt(token)
	assert.ErrorIs(t, err, ErrJwtTypMismatch)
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

func TestCheckPara(t *testing.T) {
	t.Run("Kid%10==0 is allowed", func(t *testing.T) {
		m := JwtX{Kid: 1100, PubKey: ed25519.PublicKey{}}
		err := m.checkPara()
		assert.NoError(t, err)
	})

	t.Run("Kid out of bounds returns ErrKidIllegal", func(t *testing.T) {
		m := JwtX{Kid: 1000, PubKey: ed25519.PublicKey{}}
		err := m.checkPara()
		assert.ErrorIs(t, err, ErrKidIllegal)
	})
}

func TestCheckJwtStr_JSONError(t *testing.T) {
	t.Run("invalid base64 padding", func(t *testing.T) {
		b64 := base64.RawURLEncoding.EncodeToString([]byte("not valid json but valid b64"))
		_, err := CheckJwtStr(b64 + ".payload.signature_with_more_length_so_it_should_definitely_be_longer_than_a_hundred_characters_abcdefghijklmnopqrstuvwxyz")
		assert.Error(t, err)
	})

	t.Run("bad JSON in header after valid base64", func(t *testing.T) {
		b64 := base64.RawURLEncoding.EncodeToString([]byte("{not-json}"))
		_, err := CheckJwtStr(b64 + ".payload.signature_with_more_length_so_it_should_definitely_be_longer_than_a_hundred_characters_abcdefghijklmnopqrstuvwxyz")
		assert.Error(t, err)
	})
}

func TestGetEcdsaKey_PKCS8(t *testing.T) {
	pri, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	priBytes, err := x509.MarshalPKCS8PrivateKey(pri)
	require.NoError(t, err)
	priPEM := string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: priBytes}))
	pubBytes, err := x509.MarshalPKIXPublicKey(&pri.PublicKey)
	require.NoError(t, err)
	pubPEM := string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: pubBytes}))
	key, err := GetEcdsaKey(priPEM, pubPEM)
	require.NoError(t, err)
	assert.NotNil(t, key)
	assert.NotNil(t, key.PriKey)
	assert.NotNil(t, key.PubKey)
}

func TestGetEcdsaKey_PublicKeyErrors(t *testing.T) {
	pri, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	priBytes, err := x509.MarshalECPrivateKey(pri)
	require.NoError(t, err)
	priPEM := string(pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: priBytes}))

	t.Run("invalid public key PEM", func(t *testing.T) {
		_, err := GetEcdsaKey(priPEM, "invalid")
		assert.ErrorContains(t, err, "PEM encoded")
	})

	t.Run("non-ECDSA public key type", func(t *testing.T) {
		edPub, _, err := ed25519.GenerateKey(nil)
		require.NoError(t, err)
		edPubBytes, err := x509.MarshalPKIXPublicKey(edPub)
		require.NoError(t, err)
		edPubPEM := string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: edPubBytes}))
		_, err = GetEcdsaKey(priPEM, edPubPEM)
		assert.ErrorContains(t, err, "not a valid ECDSA public key")
	})
}

func TestGetEcdsaKey_PKCS8Errors(t *testing.T) {
	t.Run("PKCS8 parse error", func(t *testing.T) {
		badPriPEM := string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: []byte("invalid DER")}))
		pub, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		require.NoError(t, err)
		pubBytes, err := x509.MarshalPKIXPublicKey(&pub.PublicKey)
		require.NoError(t, err)
		pubPEM := string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: pubBytes}))
		_, err = GetEcdsaKey(badPriPEM, pubPEM)
		assert.Error(t, err)
	})

	t.Run("non-ECDSA PKCS8 private key", func(t *testing.T) {
		_, edPri, err := ed25519.GenerateKey(nil)
		require.NoError(t, err)
		edBytes, err := x509.MarshalPKCS8PrivateKey(edPri)
		require.NoError(t, err)
		edPriPEM := string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: edBytes}))
		pub, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		require.NoError(t, err)
		pubBytes, err := x509.MarshalPKIXPublicKey(&pub.PublicKey)
		require.NoError(t, err)
		pubPEM := string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: pubBytes}))
		_, err = GetEcdsaKey(edPriPEM, pubPEM)
		assert.ErrorContains(t, err, "not a valid ECDSA private key")
	})

	t.Run("invalid public key DER in PKIX", func(t *testing.T) {
		pri, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		require.NoError(t, err)
		priBytes, err := x509.MarshalECPrivateKey(pri)
		require.NoError(t, err)
		priPEM := string(pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: priBytes}))
		badPubPEM := string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: []byte("invalid DER")}))
		_, err = GetEcdsaKey(priPEM, badPubPEM)
		assert.Error(t, err)
	})
}

func TestParseEdKeyErrors(t *testing.T) {
	t.Run("parseEdPrivateKeyFromPEM invalid PEM", func(t *testing.T) {
		_, err := parseEdPrivateKeyFromPEM([]byte("invalid"))
		assert.Error(t, err)
	})

	t.Run("parseEdPrivateKeyFromPEM wrong key type", func(t *testing.T) {
		_, pri, err := ed25519.GenerateKey(nil)
		require.NoError(t, err)
		ecKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		require.NoError(t, err)
		ecBytes, err := x509.MarshalPKCS8PrivateKey(ecKey)
		require.NoError(t, err)
		ecPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: ecBytes})
		_, err = parseEdPrivateKeyFromPEM(ecPEM)
		assert.Error(t, err)
		_ = pri
	})

	t.Run("parseEdPublicKeyFromPEM invalid PEM", func(t *testing.T) {
		_, err := parseEdPublicKeyFromPEM([]byte("invalid"))
		assert.Error(t, err)
	})

	t.Run("parseEdPublicKeyFromPEM wrong key type", func(t *testing.T) {
		ecKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		require.NoError(t, err)
		ecPubBytes, err := x509.MarshalPKIXPublicKey(&ecKey.PublicKey)
		require.NoError(t, err)
		ecPubPEM := pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: ecPubBytes})
		_, err = parseEdPublicKeyFromPEM(ecPubPEM)
		assert.Error(t, err)
	})

	t.Run("parseEdPrivateKeyFromPEM PKCS8 parse error", func(t *testing.T) {
		p := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: []byte("invalid DER")})
		_, err := parseEdPrivateKeyFromPEM(p)
		assert.Error(t, err)
	})

	t.Run("parseEdPublicKeyFromPEM PKIX parse error", func(t *testing.T) {
		p := pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: []byte("invalid DER")})
		_, err := parseEdPublicKeyFromPEM(p)
		assert.Error(t, err)
	})
}

func TestMarshalToStringError(t *testing.T) {
	_, err := marshalToString(make(chan int))
	assert.Error(t, err)
}

func TestNewToken_SupportedKidCoverage(t *testing.T) {
	t.Run("Ed25519 path", func(t *testing.T) {
		keyEd := generateEd25519Key(t)
		m := &JwtX{Kid: 1101, Id: 1, PriKey: keyEd.PriKey, Exp: time.Now().Add(time.Minute)}
		tok, err := m.newToken()
		require.NoError(t, err)
		assert.Equal(t, "EdDSA", tok.Method.Alg())
	})

	t.Run("ES256 path", func(t *testing.T) {
		keyEc := generateEcdsaKey(t)
		m := &JwtX{Kid: 2101, Id: 1, PriKey: keyEc.PriKey, Exp: time.Now().Add(time.Minute)}
		tok, err := m.newToken()
		require.NoError(t, err)
		assert.Equal(t, "ES256", tok.Method.Alg())
	})

	t.Run("SM2 path", func(t *testing.T) {
		keySM2, err := GenSM2Key()
		require.NoError(t, err)
		m := &JwtX{Kid: 3101, Id: 1, PriKey: keySM2.PriKey, Exp: time.Now().Add(time.Minute)}
		tok, err := m.newToken()
		require.NoError(t, err)
		assert.Equal(t, "SM2", tok.Method.Alg())
	})
}

func TestKidAlgHelpers(t *testing.T) {
	t.Parallel()

	cases := []struct {
		kid int16
		alg string
	}{
		{1101, "EdDSA"},
		{2101, "ES256"},
		{3101, "SM2"},
	}
	for _, tc := range cases {
		method, ok := signingMethodForKid(tc.kid)
		require.True(t, ok)
		assert.Equal(t, tc.alg, method.Alg())

		alg, ok := kidExpectedAlg(tc.kid)
		require.True(t, ok)
		assert.Equal(t, tc.alg, alg)
	}

	_, ok := signingMethodForKid(4000)
	assert.False(t, ok)
	_, ok = kidExpectedAlg(4000)
	assert.False(t, ok)
}

func signToken(t *testing.T, kid int16, claims *RegisteredClaims, key any) string {
	t.Helper()
	var method SigningMethod
	switch kid / 1000 {
	case 1:
		method = signingMethodEdDSA
	case 2:
		method = signingMethodES256
	case 3:
		method = signingMethodSM2
	default:
		t.Fatal("invalid kid")
	}
	tok := NewWithClaims(method, claims)
	tok.Header["kid"] = kid
	s, err := tok.SignedString(key)
	require.NoError(t, err)
	return s
}

func TestParseJwt_ClaimParseErrors(t *testing.T) {
	keyEd := generateEd25519Key(t)

	t.Run("invalid ID", func(t *testing.T) {
		claims := &RegisteredClaims{
			ID:        "not-an-int",
			ExpiresAt: NewNumericDate(time.Now().Add(time.Minute)),
			IssuedAt:  NewNumericDate(time.Now()),
		}
		token := signToken(t, keyEd.Kid, claims, keyEd.PriKey)
		m := JwtX{Kid: keyEd.Kid, PubKey: keyEd.PubKey}
		_, err := m.ParseJwt(token)
		assert.Error(t, err)
	})

	t.Run("invalid subject JSON", func(t *testing.T) {
		claims := &RegisteredClaims{
			ID:        "1",
			Subject:   "not-valid-json",
			ExpiresAt: NewNumericDate(time.Now().Add(time.Minute)),
			IssuedAt:  NewNumericDate(time.Now()),
		}
		token := signToken(t, keyEd.Kid, claims, keyEd.PriKey)
		m := JwtX{Kid: keyEd.Kid, PubKey: keyEd.PubKey}
		_, err := m.ParseJwt(token)
		assert.Error(t, err)
	})

	t.Run("invalid issuer", func(t *testing.T) {
		claims := &RegisteredClaims{
			ID:        "1",
			Subject:   `{"openId":"test"}`,
			Issuer:    "not-an-int",
			ExpiresAt: NewNumericDate(time.Now().Add(time.Minute)),
			IssuedAt:  NewNumericDate(time.Now()),
		}
		token := signToken(t, keyEd.Kid, claims, keyEd.PriKey)
		m := JwtX{Kid: keyEd.Kid, PubKey: keyEd.PubKey}
		_, err := m.ParseJwt(token)
		assert.Error(t, err)
	})
}
