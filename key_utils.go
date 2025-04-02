package jwt

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rsa"
	"crypto/x509"
	"encoding/pem"
	"errors"

	circlSign "github.com/cloudflare/circl/sign"
	"github.com/cloudflare/circl/sign/schemes"
)

var (
	ErrUnsupportedKeyType = errors.New("unsupported key type")
)

func ParsePrivateKeyFromPem(key []byte, circlType bool, schemeName string) (any, error) {

	block, _ := pem.Decode(key)
	if block == nil {
		return nil, ErrKeyMustBePEMEncoded
	}

	if !circlType {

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
			case *rsa.PrivateKey, *ecdsa.PrivateKey, ed25519.PrivateKey:
				return key, nil
			}
		}
	} else {

		if schemeName != "" {

			scheme := schemes.ByName(schemeName)

			circlPriv, err := scheme.UnmarshalBinaryPrivateKey(block.Bytes)
			if err == nil {
				return circlPriv, nil
			}

			return nil, errors.New("failed to parse Circl private key")

		} else {
			return nil, errors.New("pass scheme name")
		}
	}

	return nil, ErrUnsupportedKeyType

}

func ParsePublicKeyFromPem(key []byte, circlType bool, schemeName string) (any, error) {

	block, _ := pem.Decode(key)
	if block == nil {
		return nil, ErrKeyMustBePEMEncoded
	}

	if !circlType {

		/* unsure about PKIX for PQ keys yet */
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
	} else {

		if schemeName != "" {

			scheme := schemes.ByName(schemeName)

			circlPub, err := scheme.UnmarshalBinaryPublicKey(block.Bytes)
			if err == nil {
				return circlPub, nil
			}

			if cert, err := x509.ParseCertificate(block.Bytes); err == nil {
				return cert.PublicKey, nil
			}

			return nil, errors.New("failed to parse Circl public key")

		} else {
			return nil, errors.New("pass scheme name")
		}
	}

	return nil, ErrUnsupportedKeyType

}
