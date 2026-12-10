package jwtx

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/rand"
	"errors"

	"github.com/emmansun/gmsm/sm2"
)

// SigningMethodSM2 implements the "SM2" JWT signing algorithm.
//
// The JWT signing string is treated as the raw message and signed according to
// GB/T 32918.2-2016: the SM3 hash is computed over ZA (derived from the public
// key and the standard user ID 1234567812345678) concatenated with the message.
// Signatures are ASN.1 DER encoded.
type SigningMethodSM2 struct{}

var signingMethodSM2 = &SigningMethodSM2{}

func (m *SigningMethodSM2) Alg() string { return "SM2" }

func validSM2PublicKey(pub *ecdsa.PublicKey) bool {
	return pub != nil &&
		sm2.IsSM2PublicKey(pub) &&
		pub.X != nil && pub.Y != nil &&
		pub.Curve.IsOnCurve(pub.X, pub.Y)
}

func (m *SigningMethodSM2) Verify(signingString string, sig []byte, key any) error {
	pubKey, ok := key.(*ecdsa.PublicKey)
	if !ok {
		return errors.New("SM2 verify expects *ecdsa.PublicKey")
	}
	if !validSM2PublicKey(pubKey) {
		return errors.New("SM2 verify expects an SM2 public key")
	}
	if !sm2.VerifyASN1WithSM2(pubKey, nil, []byte(signingString), sig) {
		return errors.New("sm2: verification error")
	}
	return nil
}

func (m *SigningMethodSM2) Sign(signingString string, key any) ([]byte, error) {
	if priKey, ok := key.(*sm2.PrivateKey); ok {
		if priKey == nil || priKey.D == nil || priKey.D.Sign() <= 0 ||
			!validSM2PublicKey(&priKey.PublicKey) {
			return nil, errors.New("SM2 sign expects a valid *sm2.PrivateKey")
		}
		return sm2.SignASN1(rand.Reader, priKey, []byte(signingString), sm2.DefaultSM2SignerOpts)
	}
	signer, ok := key.(crypto.Signer)
	if !ok {
		return nil, errors.New("SM2 sign expects *sm2.PrivateKey")
	}
	pubKey, ok := signer.Public().(*ecdsa.PublicKey)
	if !ok || !validSM2PublicKey(pubKey) {
		return nil, errors.New("SM2 sign expects *sm2.PrivateKey")
	}
	return signer.Sign(rand.Reader, []byte(signingString), sm2.DefaultSM2SignerOpts)
}
