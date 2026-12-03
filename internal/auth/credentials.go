package auth

import (
	"crypto/pbkdf2"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"net/mail"
	"os"
	"path/filepath"
	"strings"
	"unicode/utf8"
)

const (
	hashRounds       = 600_000
	saltBytes        = 16
	maxPasswordBytes = 1024
)

type credentials struct {
	Email string `json:"email"`
	Salt  []byte `json:"salt"`
	Hash  []byte `json:"hash"`
}

func normalizeEmail(email string) string {
	return strings.ToLower(strings.TrimSpace(email))
}

func validEmail(email string) bool {
	address, err := mail.ParseAddress(email)
	return err == nil && address.Address == email && strings.Contains(email, "@")
}

func validPassword(password string) bool {
	return len(password) <= maxPasswordBytes && utf8.RuneCountInString(password) >= 12
}

func derive(password string, salt []byte) []byte {
	hash, err := pbkdf2.Key(sha256.New, password, salt, hashRounds, sha256.Size)
	if err != nil {
		panic(err)
	}
	return hash
}

func newCredentials(email, password string) credentials {
	salt := make([]byte, saltBytes)
	rand.Read(salt)
	return credentials{Email: email, Salt: salt, Hash: derive(password, salt)}
}

func (c credentials) check(password string) bool {
	return subtle.ConstantTimeCompare(c.Hash, derive(password, c.Salt)) == 1
}

func loadCredentials(path string) (credentials, error) {
	file, err := os.Open(path)
	if err != nil {
		return credentials{}, err
	}
	defer file.Close()
	info, err := file.Stat()
	if err != nil {
		return credentials{}, err
	}
	if !info.Mode().IsRegular() || info.Size() > 4096 || info.Mode().Perm()&0o077 != 0 {
		return credentials{}, errors.New("admin.json must be a private regular file")
	}
	var c credentials
	if err := json.NewDecoder(file).Decode(&c); err != nil {
		return credentials{}, err
	}
	if !validEmail(c.Email) || len(c.Salt) != saltBytes || len(c.Hash) != sha256.Size {
		return credentials{}, errors.New("invalid admin credentials")
	}
	return c, nil
}

func saveCredentials(path string, c credentials, bootstrap bool) error {
	file, err := os.CreateTemp(filepath.Dir(path), ".admin-*")
	if err != nil {
		return err
	}
	defer os.Remove(file.Name())
	defer file.Close()
	if err := json.NewEncoder(file).Encode(c); err != nil {
		return err
	}
	if err := file.Sync(); err != nil {
		return err
	}
	if err := file.Close(); err != nil {
		return err
	}
	if bootstrap {
		return os.Link(file.Name(), path)
	}
	return os.Rename(file.Name(), path)
}

func setupCredentials(dir, email, password string) (credentials, error) {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return credentials{}, err
	}
	path := filepath.Join(dir, "admin.json")
	c, err := loadCredentials(path)
	if err == nil || !errors.Is(err, os.ErrNotExist) {
		return c, err
	}
	email = normalizeEmail(email)
	if !validEmail(email) || !validPassword(password) {
		return credentials{}, errors.New("first start requires a valid administrator email and a password of 12 characters or more")
	}
	c = newCredentials(email, password)
	err = saveCredentials(path, c, true)
	if errors.Is(err, os.ErrExist) {
		return loadCredentials(path)
	}
	if err != nil {
		return credentials{}, fmt.Errorf("save administrator credentials: %w", err)
	}
	return c, nil
}
