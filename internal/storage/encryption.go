package storage

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"fmt"
)

type EncryptedPayload struct {
	Nonce      []byte
	AuthTag    []byte
	Ciphertext []byte
}

func Encrypt(plaintext []byte, key [32]byte) (EncryptedPayload, error) {
	block, err := aes.NewCipher(key[:])
	if err != nil {
		return EncryptedPayload{}, err
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return EncryptedPayload{}, err
	}

	nonce := make([]byte, aead.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return EncryptedPayload{}, err
	}

	sealed := aead.Seal(nil, nonce, plaintext, nil)
	l := len(sealed) - aead.Overhead()
	authTag := make([]byte, aead.Overhead())
	copy(authTag, sealed[l:])

	cipthertext := make([]byte, l)
	copy(cipthertext, sealed[:l])

	return EncryptedPayload{
		Nonce:      nonce,
		AuthTag:    authTag,
		Ciphertext: cipthertext,
	}, nil
}

func Decrypt(payload EncryptedPayload, key [32]byte) ([]byte, error) {
	if len(payload.Nonce) != 12 || len(payload.AuthTag) != 16 {
		return nil, fmt.Errorf("No valid information received")
	}

	block, err := aes.NewCipher(key[:])
	if err != nil {
		return nil, err
	}
	aesgcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	ciphertext := make([]byte, 0)
	ciphertext = append(ciphertext, payload.Ciphertext...)
	ciphertext = append(ciphertext, payload.AuthTag...)

	text, err := aesgcm.Open(nil, payload.Nonce, ciphertext, nil)
	if err != nil {
		return nil, err
	}
	return text, nil
}
