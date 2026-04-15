package crypt_test

import (
	"os"
	"testing"

	"github.com/ericpauley/honey-configs/internal/crypt"
)

func TestMain(m *testing.M) {
	os.Setenv("HONEY_KEY", "31efa0796f74c2ddc28cbab3a0100123")
	os.Exit(m.Run())
}

func TestEncryptDecrypt(t *testing.T) {
	text := "1234567890"
	encrypted, err := crypt.Encrypt([]byte(text), []byte("test"))
	if err != nil {
		t.Fatal(err)
	}

	// Wrong additional data should fail.
	_, err = crypt.Decrypt(encrypted, []byte("wrong"))
	if err == nil {
		t.Fatal("expected error with wrong additional data")
	}

	// Correct additional data should succeed.
	decrypted, err := crypt.Decrypt(encrypted, []byte("test"))
	if err != nil {
		t.Fatal(err)
	}
	if string(decrypted) != text {
		t.Errorf("expected %q, got %q", text, decrypted)
	}
}

func TestGenerateKey(t *testing.T) {
	key, err := crypt.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	if len(key) != 32 {
		t.Errorf("expected 32-char hex key, got %d chars", len(key))
	}
}
