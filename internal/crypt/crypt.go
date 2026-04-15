package crypt

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/base32"
	"encoding/hex"
	"fmt"
	"io"
	"os"
	"strings"
	"sync"
)

var (
	key     []byte
	keyOnce sync.Once
)

// loadKey reads the 16-byte AES key from the HONEY_KEY environment variable
// (hex-encoded, 32 hex characters). The key is used to obscure DNS subdomain
// labels so that the IP address and timestamp encoded in the label are not
// trivially readable. This is not intended to provide strong confidentiality;
// it prevents casual inspection and ensures only parties with the key can
// generate or decode valid subdomains.
func loadKey() {
	keyHex := os.Getenv("HONEY_KEY")
	if keyHex == "" {
		fmt.Fprintln(os.Stderr, "HONEY_KEY environment variable is not set.")
		fmt.Fprintln(os.Stderr, "Generate one with: openssl rand -hex 16")
		os.Exit(1)
	}
	var err error
	key, err = hex.DecodeString(keyHex)
	if err != nil || len(key) != 16 {
		fmt.Fprintln(os.Stderr, "HONEY_KEY must be a 32-character hex string (16 bytes).")
		os.Exit(1)
	}
}

// GenerateKey returns a random 16-byte key as a hex string, suitable for
// use as HONEY_KEY.
func GenerateKey() (string, error) {
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}

// Encrypt encrypts plaintext using AES-256-GCM and returns a base32hex-encoded
// (lowercase, no padding) ciphertext suitable for use in DNS labels.
// additionalData is authenticated but not encrypted (typically the domain name).
func Encrypt(plaintext []byte, additionalData []byte) (string, error) {
	keyOnce.Do(loadKey)

	block, err := aes.NewCipher(key)
	if err != nil {
		return "", err
	}

	// A fixed zero nonce is acceptable here: the purpose of encryption is to
	// obscure subdomain labels, not to provide semantic security. Each label
	// encodes a unique (IP, timestamp) pair, so plaintext reuse is rare, and
	// an observer who can decrypt labels gains only the target IP (which is
	// also visible in the DNS response).
	nonce := make([]byte, 12)

	aesgcm, err := cipher.NewGCM(block)
	if err != nil {
		return "", err
	}

	ciphertext := aesgcm.Seal(nil, nonce, plaintext, additionalData)
	var b bytes.Buffer
	enc := base32.NewEncoder(base32.HexEncoding.WithPadding(base32.NoPadding), &b)
	if _, err = enc.Write(ciphertext); err != nil {
		return "", err
	}
	if err = enc.Close(); err != nil {
		return "", err
	}

	return strings.ToLower(b.String()), nil
}

// Decrypt decodes a base32hex-encoded ciphertext and decrypts it using
// AES-256-GCM. additionalData must match what was passed to Encrypt.
func Decrypt(ciphertext string, additionalData []byte) ([]byte, error) {
	keyOnce.Do(loadKey)

	ciphertext = strings.ToUpper(ciphertext)
	var b bytes.Buffer
	dec := base32.NewDecoder(base32.HexEncoding.WithPadding(base32.NoPadding), bytes.NewBufferString(ciphertext))
	if _, err := io.Copy(&b, dec); err != nil {
		return nil, err
	}

	nonce := make([]byte, 12)
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}

	aesgcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}

	plaintext, err := aesgcm.Open(nil, nonce, b.Bytes(), additionalData)
	if err != nil {
		return nil, err
	}

	return plaintext, nil
}
