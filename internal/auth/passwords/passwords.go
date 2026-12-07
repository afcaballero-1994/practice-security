package passwords

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"fmt"
	"unicode/utf8"

	"golang.org/x/crypto/argon2"
)

const MaxLength = 128

func Hash(password string) (string, error) {
	if utf8.RuneCountInString(password) > MaxLength {
		return "", fmt.Errorf("password must not exceed %d characters", MaxLength)
	}

	salt := make([]byte, 16)
	if _, err := rand.Read(salt); err != nil {
		return "", err
	}
	derivedKey := argon2.IDKey([]byte(password), salt, 2, 19*1024, 1, 32)
	dhash := argon2idHash{
		version:     argon2.Version,
		memoryKiB:   19 * 1024,
		iterations:  2,
		parallelism: 1,
		salt:        salt,
		derivedKey:  derivedKey,
	}
	passwordHash := encodeArgon2idHash(dhash)

	return passwordHash, nil
}

func Verify(password, encodedHash string) bool {
	if utf8.RuneCountInString(password) > MaxLength {
		return false
	}
	expectedHash, ok := decodeLegacyHash(encodedHash)
	if ok {
		candidateHash := sha256.Sum256([]byte(password))
		return subtle.ConstantTimeCompare(candidateHash[:], expectedHash) == 1
	}

	argon2hash, ok := parseArgon2idHash(encodedHash)
	if !ok {
		return false
	}
	if argon2hash.version != argon2.Version {
		return false
	}
	lenkey := len(argon2hash.derivedKey)
	hash := argon2.IDKey([]byte(password), argon2hash.salt,
		argon2hash.iterations, argon2hash.memoryKiB,
		argon2hash.parallelism, uint32(lenkey))
	return subtle.ConstantTimeCompare(argon2hash.derivedKey, hash) == 1
}

func NeedsRehash(string) bool {
	return false
}
