package issuer

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/go-acme/lego/v5/acme"
	"github.com/go-acme/lego/v5/lego"
)

type account struct {
	dir          string
	email        string
	key          crypto.Signer
	registration *acme.ExtendedAccount
}

func (a *account) GetEmail() string                       { return a.email }
func (a *account) GetPrivateKey() crypto.Signer           { return a.key }
func (a *account) GetRegistration() *acme.ExtendedAccount { return a.registration }

func (c Client) acmeClient(createAccount bool) (*lego.Client, *account, error) {
	environment := "production"
	directory := "https://acme-v02.api.letsencrypt.org/directory"
	if c.Staging {
		environment = "staging"
		directory = "https://acme-staging-v02.api.letsencrypt.org/directory"
	}
	user, err := c.loadAccount(environment, createAccount)
	if err != nil {
		return nil, nil, err
	}
	config := lego.NewConfig(user)
	config.CADirURL = directory
	config.UserAgent = "CertRelay"
	config.HTTPClient = upstreamHTTP()
	client, err := lego.NewClient(config)
	return client, user, err
}

func (c Client) loadAccount(environment string, create bool) (*account, error) {
	if c.DataDir == "" {
		return nil, errors.New("未配置 ACME 数据目录")
	}
	dir := filepath.Join(c.DataDir, "acme", environment)
	keyPath := filepath.Join(dir, "account.pem")
	keyPEM, err := os.ReadFile(keyPath)
	if errors.Is(err, os.ErrNotExist) && create {
		if err := initializeKey(dir, keyPath); err != nil {
			return nil, fmt.Errorf("创建 ACME 账户密钥：%w", err)
		}
		keyPEM, err = os.ReadFile(keyPath)
	}
	if err != nil {
		return nil, fmt.Errorf("读取 ACME 账户密钥：%w", err)
	}
	block, _ := pem.Decode(keyPEM)
	if block == nil || block.Type != "EC PRIVATE KEY" {
		return nil, errors.New("ACME 账户密钥文件格式无效")
	}
	key, err := x509.ParseECPrivateKey(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("解析 ACME 账户密钥：%w", err)
	}
	user := &account{dir: dir, email: strings.TrimSpace(c.Email), key: key}
	raw, err := os.ReadFile(filepath.Join(dir, "registration.json"))
	switch {
	case errors.Is(err, os.ErrNotExist):
		return user, nil
	case err != nil:
		return nil, fmt.Errorf("读取 ACME 账户注册信息：%w", err)
	}
	var registration acme.ExtendedAccount
	if err := json.Unmarshal(raw, &registration); err != nil || registration.Location == "" {
		return nil, errors.New("ACME 账户注册文件格式无效")
	}
	user.registration = &registration
	return user, nil
}

func initializeKey(dir, target string) error {
	if err := os.MkdirAll(dir, 0700); err != nil {
		return err
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return err
	}
	der, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		return err
	}
	file, err := writeTemp(dir, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: der}))
	if err != nil {
		return err
	}
	defer os.Remove(file)
	// A racing process can use the winning key as soon as the link is visible.
	if err := os.Link(file, target); err != nil && !errors.Is(err, os.ErrExist) {
		return err
	}
	return nil
}

func (a *account) saveRegistration(record *acme.ExtendedAccount) error {
	if record == nil || record.Location == "" {
		return errors.New("Let's Encrypt 未返回有效的账户地址")
	}
	data, err := json.Marshal(record)
	if err != nil {
		return err
	}
	file, err := writeTemp(a.dir, data)
	if err != nil {
		return fmt.Errorf("保存 ACME 账户注册信息：%w", err)
	}
	defer os.Remove(file)
	if err := os.Rename(file, filepath.Join(a.dir, "registration.json")); err != nil {
		return fmt.Errorf("更新 ACME 账户注册信息：%w", err)
	}
	a.registration = record
	return nil
}

func writeTemp(dir string, data []byte) (string, error) {
	file, err := os.CreateTemp(dir, ".acme-*")
	if err != nil {
		return "", err
	}
	name := file.Name()
	_, writeErr := file.Write(data)
	if writeErr == nil {
		writeErr = file.Sync()
	}
	if err := errors.Join(writeErr, file.Close()); err != nil {
		_ = os.Remove(name)
		return "", err
	}
	return name, nil
}
