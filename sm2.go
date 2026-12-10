package jwtx

import (
	"crypto/ecdsa"
	"crypto/rand"
	"encoding/pem"
	"errors"

	"github.com/emmansun/gmsm/sm2"
	"github.com/emmansun/gmsm/smx509"
)

// SM2Key holds an SM2 key pair. gmsm represents SM2 public keys with the
// standard *ecdsa.PublicKey type, whose Curve is the SM2 curve.
type SM2Key struct {
	PubKey *ecdsa.PublicKey `json:"-"`
	PriKey *sm2.PrivateKey  `json:"-"`
}

// GenSM2Key generates a new SM2 key pair.
func GenSM2Key() (*SM2Key, error) {
	pri, err := sm2.GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	return &SM2Key{PubKey: &pri.PublicKey, PriKey: pri}, nil
}

// GenSM2KeyPEM generates a new SM2 key pair and returns both keys PEM encoded:
// the private key as PKCS#8 ("PRIVATE KEY") and the public key as PKIX
// ("PUBLIC KEY").
func GenSM2KeyPEM() (priPEM string, pubPEM string, err error) {
	key, err := GenSM2Key()
	if err != nil {
		return "", "", err
	}
	return key.MarshalPEM()
}

// MarshalPEM encodes the key pair as PEM: PKCS#8 for the private key and PKIX
// for the public key.
func (k *SM2Key) MarshalPEM() (priPEM string, pubPEM string, err error) {
	if k == nil || k.PriKey == nil || k.PubKey == nil {
		return "", "", errors.New("SM2 key pair is incomplete")
	}
	priBytes, err := smx509.MarshalPKCS8PrivateKey(k.PriKey)
	if err != nil {
		return "", "", err
	}
	pubBytes, err := smx509.MarshalPKIXPublicKey(k.PubKey)
	if err != nil {
		return "", "", err
	}
	priPEM = string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: priBytes}))
	pubPEM = string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: pubBytes}))
	return
}

// GetSM2Key parses an SM2 key pair from PEM encoded keys. The private key may
// be PKCS#8 ("PRIVATE KEY") or SEC1 ("EC PRIVATE KEY"); the public key must be
// PKIX ("PUBLIC KEY").
//
// Note that the Go standard library's crypto/x509 cannot parse SM2 keys, so
// smx509 from gmsm is used here.
func GetSM2Key(priStr string, pubStr string) (key *SM2Key, err error) {
	key = &SM2Key{}
	block, _ := pem.Decode([]byte(priStr))
	if block == nil {
		return nil, errors.New("key must be PEM encoded")
	}
	parsedKey, err := smx509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		parsedKey, err = smx509.ParseSM2PrivateKey(block.Bytes)
		if err != nil {
			return nil, err
		}
	}
	priKey, ok := parsedKey.(*sm2.PrivateKey)
	if !ok {
		return nil, errors.New("key is not a valid SM2 private key")
	}
	key.PriKey = priKey

	block, _ = pem.Decode([]byte(pubStr))
	if block == nil {
		return nil, errors.New("key must be PEM encoded")
	}
	parsedPub, err := smx509.ParsePKIXPublicKey(block.Bytes)
	if err != nil {
		return nil, err
	}
	pubKey, ok := parsedPub.(*ecdsa.PublicKey)
	if !ok || !validSM2PublicKey(pubKey) {
		return nil, errors.New("key is not a valid SM2 public key")
	}
	key.PubKey = pubKey
	return
}
