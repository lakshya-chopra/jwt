package jwt

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	// "encoding/asn1"
	"encoding/pem"
	"errors"
	// "fmt"

	// circlPki "github.com/cloudflare/circl/pki"
	circlSign "github.com/cloudflare/circl/sign"
	// "github.com/cloudflare/circl/sign/schemes"
)

var (
	ErrUnsupportedKeyType = errors.New("unsupported key type")
)

type pkcs8 struct {
	Version    int
	Algo       pkix.AlgorithmIdentifier
	PrivateKey []byte
}

func ParsePrivateKeyFromPem(key []byte) (any, error) {

	block, _ := pem.Decode(key)
	if block == nil {
		return nil, ErrKeyMustBePEMEncoded
	}

	/* PKCS#1 outdated */
	if key, err := x509.ParsePKCS1PrivateKey(block.Bytes); err == nil {
		return key, nil
	}
	if key, err := x509.ParseECPrivateKey(block.Bytes); err == nil {
		return key, nil
	}
	/* PKCS#8 is the general method */
	if key, err := x509.ParsePKCS8PrivateKey(block.Bytes); err == nil {
		switch key := key.(type) {
		case *rsa.PrivateKey, *ecdsa.PrivateKey, ed25519.PrivateKey, circlSign.PrivateKey:
			return key, nil
		}
	}

	return nil, ErrUnsupportedKeyType
}

func ParsePublicKeyFromPem(key []byte) (any, error) {

	block, _ := pem.Decode(key)
	if block == nil {
		return nil, ErrKeyMustBePEMEncoded
	}

	if key, err := x509.ParsePKIXPublicKey(block.Bytes); err == nil {
		switch key := key.(type) {
		case *rsa.PublicKey, *ecdsa.PublicKey, ed25519.PublicKey, circlSign.PublicKey:
			return key, nil
		}
	}

	/*if the pub key is stored in an x509 certificate*/
	if cert, err := x509.ParseCertificate(block.Bytes); err == nil {
		return cert.PublicKey, nil
	}

	return nil, ErrUnsupportedKeyType

}
