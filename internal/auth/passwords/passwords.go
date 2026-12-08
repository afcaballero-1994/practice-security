package passwords

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"fmt"
	"unicode/utf8"

	"golang.org/x/crypto/argon2"
)

const (
	MaxLength   = 128
	memoryKiB   = 19 * 1024
	iterations  = 2
	parallelism = 1
	keyLen      = 32
)

func Hash(password string) (string, error) {
	if utf8.RuneCountInString(password) > MaxLength {
		return "", fmt.Errorf("password must not exceed %d characters", MaxLength)
	}

	salt := make([]byte, 16)
	if _, err := rand.Read(salt); err != nil {
		return "", err
	}
	derivedKey := argon2.IDKey([]byte(password), salt, iterations, memoryKiB, parallelism, keyLen)
	dhash := argon2idHash{
		version:     argon2.Version,
		memoryKiB:   memoryKiB,
		iterations:  iterations,
		parallelism: parallelism,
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

func NeedsRehash(hashed string) bool {
	_, ok := decodeLegacyHash(hashed)
	if ok {
		return true
	}

	p, ok := parseArgon2idHash(hashed)
	if !ok {
		return false
	}
	if p.iterations != iterations || p.memoryKiB != memoryKiB || p.parallelism != parallelism ||
		len(p.derivedKey) != keyLen || p.version != argon2.Version {
		return true
	}
	
	return false
}
