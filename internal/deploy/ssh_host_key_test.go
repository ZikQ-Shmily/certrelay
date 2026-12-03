package deploy

import (
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"errors"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
)

func testSSHSigner(t *testing.T, privateKey any) ssh.Signer {
	t.Helper()
	signer, err := ssh.NewSignerFromKey(privateKey)
	if err != nil {
		t.Fatal(err)
	}
	return signer
}

func testEd25519Signer(t *testing.T) ssh.Signer {
	t.Helper()
	_, privateKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return testSSHSigner(t, privateKey)
}

func TestConnectNodeAcceptsPinnedHostKeys(t *testing.T) {
	ecdsaKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	ecdsaHost := testSSHSigner(t, ecdsaKey)
	ed25519Host := testEd25519Signer(t)
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	rsaSigner := testSSHSigner(t, rsaKey).(ssh.AlgorithmSigner)
	rsaHost, err := ssh.NewSignerWithAlgorithms(rsaSigner, []string{ssh.KeyAlgoRSASHA512})
	if err != nil {
		t.Fatal(err)
	}
	client := &Client{signer: testEd25519Signer(t)}
	var authAttempts atomic.Int32
	config := &ssh.ServerConfig{
		PublicKeyCallback: func(conn ssh.ConnMetadata, key ssh.PublicKey) (*ssh.Permissions, error) {
			authAttempts.Add(1)
			if conn.User() != "deploy" || ssh.FingerprintSHA256(key) != ssh.FingerprintSHA256(client.signer.PublicKey()) {
				return nil, errors.New("unexpected deployment credentials")
			}
			return nil, nil
		},
	}
	config.AddHostKey(ecdsaHost)
	config.AddHostKey(ed25519Host)
	config.AddHostKey(rsaHost)

	listener, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	var server sync.WaitGroup
	server.Go(func() {
		for {
			conn, err := listener.AcceptTCP()
			if err != nil {
				return
			}
			server.Go(func() {
				defer conn.Close()
				_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
				sshConn, _, _, err := ssh.NewServerConn(conn, config)
				if err == nil {
					_ = sshConn.Wait()
				}
			})
		}
	})
	t.Cleanup(func() {
		listener.Close()
		server.Wait()
	})
	address := listener.Addr().(*net.TCPAddr)
	connect := func(t *testing.T, hostKey ssh.PublicKey) (*ssh.Client, error) {
		t.Helper()
		ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
		t.Cleanup(cancel)
		return client.connectNode(ctx, Node{
			Host: address.IP.String(), Port: address.Port, Username: "deploy", Fingerprint: ssh.FingerprintSHA256(hostKey),
		})
	}
	for _, test := range []struct {
		host      ssh.Signer
		algorithm string
	}{
		{ecdsaHost, ssh.KeyAlgoECDSA256},
		{ed25519Host, ssh.KeyAlgoED25519},
		{rsaHost, ssh.KeyAlgoRSASHA512},
	} {
		t.Run(test.algorithm, func(t *testing.T) {
			before := authAttempts.Load()
			conn, err := connect(t, test.host.PublicKey())
			if err != nil {
				t.Fatal(err)
			}
			defer conn.Close()
			if algorithm := conn.Conn.(ssh.AlgorithmsConnMetadata).Algorithms().HostKey; algorithm != test.algorithm {
				t.Fatalf("negotiated host key algorithm = %s, want %s", algorithm, test.algorithm)
			}
			if authAttempts.Load() <= before {
				t.Fatal("verified host never authenticated the deployment user")
			}
		})
	}
	t.Run("unknown fingerprint", func(t *testing.T) {
		before := authAttempts.Load()
		conn, err := connect(t, testEd25519Signer(t).PublicKey())
		if conn != nil {
			conn.Close()
		}
		if !errors.Is(err, errHostKey) {
			t.Fatalf("connect error = %v, want host key mismatch", err)
		}
		if calls := authAttempts.Load() - before; calls != 0 {
			t.Fatalf("unverified host attempted deployment authentication %d times", calls)
		}
	})
}
