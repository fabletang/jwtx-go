package jwtx

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"testing"
	"time"
)

func BenchmarkGenJwt_Ed25519(b *testing.B) {
	_, pri, err := ed25519.GenerateKey(nil)
	if err != nil {
		b.Fatal(err)
	}
	m := &JwtX{Kid: 1101, Id: 12345, PriKey: pri, Exp: time.Now().Add(5 * time.Minute)}
	b.ResetTimer()
	for b.Loop() {
		_, err := m.GenJwt()
		if err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkGenJwt_ECDSA(b *testing.B) {
	pri, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		b.Fatal(err)
	}
	m := &JwtX{Kid: 2101, Id: 12345, PriKey: pri, Exp: time.Now().Add(5 * time.Minute)}
	b.ResetTimer()
	for b.Loop() {
		_, err := m.GenJwt()
		if err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkGenJwt_SM2(b *testing.B) {
	key, err := GenSM2Key()
	if err != nil {
		b.Fatal(err)
	}
	m := &JwtX{Kid: 3101, Id: 12345, PriKey: key.PriKey, Exp: time.Now().Add(5 * time.Minute)}
	b.ResetTimer()
	for b.Loop() {
		_, err := m.GenJwt()
		if err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkParseJwt_Ed25519(b *testing.B) {
	_, pri, err := ed25519.GenerateKey(nil)
	if err != nil {
		b.Fatal(err)
	}
	m := &JwtX{Kid: 1101, Id: 12345, PriKey: pri, PubKey: ed25519.PublicKey(pri.Public().(ed25519.PublicKey)), Exp: time.Now().Add(5 * time.Minute)}
	token, err := m.GenJwt()
	if err != nil {
		b.Fatal(err)
	}
	b.ResetTimer()
	for b.Loop() {
		_, err := m.ParseJwt(token)
		if err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkParseJwt_ECDSA(b *testing.B) {
	pri, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		b.Fatal(err)
	}
	m := &JwtX{Kid: 2101, Id: 12345, PriKey: pri, PubKey: &pri.PublicKey, Exp: time.Now().Add(5 * time.Minute)}
	token, err := m.GenJwt()
	if err != nil {
		b.Fatal(err)
	}
	b.ResetTimer()
	for b.Loop() {
		_, err := m.ParseJwt(token)
		if err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkParseJwt_SM2(b *testing.B) {
	key, err := GenSM2Key()
	if err != nil {
		b.Fatal(err)
	}
	m := &JwtX{Kid: 3101, Id: 12345, PriKey: key.PriKey, PubKey: key.PubKey, Exp: time.Now().Add(5 * time.Minute)}
	token, err := m.GenJwt()
	if err != nil {
		b.Fatal(err)
	}
	b.ResetTimer()
	for b.Loop() {
		_, err := m.ParseJwt(token)
		if err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkSignedString_Ed25519(b *testing.B) {
	_, pri, err := ed25519.GenerateKey(nil)
	if err != nil {
		b.Fatal(err)
	}
	m := &JwtX{Kid: 1101, Id: 12345, PriKey: pri, Exp: time.Now().Add(5 * time.Minute)}
	tok, err := m.newToken()
	if err != nil {
		b.Fatal(err)
	}
	b.ResetTimer()
	for b.Loop() {
		_, err := tok.SignedString(pri)
		if err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkSignedString_ECDSA(b *testing.B) {
	pri, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		b.Fatal(err)
	}
	m := &JwtX{Kid: 2101, Id: 12345, PriKey: pri, Exp: time.Now().Add(5 * time.Minute)}
	tok, err := m.newToken()
	if err != nil {
		b.Fatal(err)
	}
	b.ResetTimer()
	for b.Loop() {
		_, err := tok.SignedString(pri)
		if err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkSignedString_SM2(b *testing.B) {
	key, err := GenSM2Key()
	if err != nil {
		b.Fatal(err)
	}
	m := &JwtX{Kid: 3101, Id: 12345, PriKey: key.PriKey, Exp: time.Now().Add(5 * time.Minute)}
	tok, err := m.newToken()
	if err != nil {
		b.Fatal(err)
	}
	b.ResetTimer()
	for b.Loop() {
		_, err := tok.SignedString(key.PriKey)
		if err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkCheckJwtStr(b *testing.B) {
	_, pri, err := ed25519.GenerateKey(nil)
	if err != nil {
		b.Fatal(err)
	}
	m := &JwtX{Kid: 1101, Id: 12345, PriKey: pri, Exp: time.Now().Add(5 * time.Minute)}
	token, err := m.GenJwt()
	if err != nil {
		b.Fatal(err)
	}
	b.ResetTimer()
	for b.Loop() {
		_, err := CheckJwtStr(token)
		if err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkParseWithClaims_Ed25519(b *testing.B) {
	_, pri, err := ed25519.GenerateKey(nil)
	if err != nil {
		b.Fatal(err)
	}
	pub := ed25519.PublicKey(pri.Public().(ed25519.PublicKey))
	m := &JwtX{Kid: 1101, Id: 12345, PriKey: pri, Exp: time.Now().Add(5 * time.Minute)}
	token, err := m.GenJwt()
	if err != nil {
		b.Fatal(err)
	}
	claims := &RegisteredClaims{}
	b.ResetTimer()
	for b.Loop() {
		_, err := ParseWithClaims(token, claims, func(t *Token) (any, error) { return pub, nil })
		if err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkSplitToken(b *testing.B) {
	token := "eyJhbGciOiJFZERTQSIsImtpZCI6MTEwMSwidHlwIjoiSldUIn0.eyJleHAiOjE3NTQzMjEwMDAsImlhdCI6MTc1NDMyMTAwMCwiaXNzIjoiMTIzNDUiLCJzdWIiOiJ7XCJhdHRlbmRlZUlkXCI6MCxcImNhblJlZnJlc2hcIjpmYWxzZSxcIm9wZW5JZFwiOlwiXCJ9IiwianRpIjoiMTIzNDUifQ.signature"
	for b.Loop() {
		splitToken(token)
	}
}

func BenchmarkSigningMethodEd25519_Sign(b *testing.B) {
	_, pri, err := ed25519.GenerateKey(nil)
	if err != nil {
		b.Fatal(err)
	}
	data := []byte("benchmark-signing-string")
	for b.Loop() {
		_, err := signingMethodEdDSA.Sign(string(data), pri)
		if err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkSigningMethodEd25519_Verify(b *testing.B) {
	pub, pri, err := ed25519.GenerateKey(nil)
	if err != nil {
		b.Fatal(err)
	}
	data := []byte("benchmark-signing-string")
	sig, err := pri.Sign(rand.Reader, data, crypto.Hash(0))
	if err != nil {
		b.Fatal(err)
	}
	for b.Loop() {
		err := signingMethodEdDSA.Verify(string(data), sig, pub)
		if err != nil {
			b.Fatal(err)
		}
	}
}
