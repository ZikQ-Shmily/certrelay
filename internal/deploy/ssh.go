package deploy

import (
	"archive/tar"
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"encoding/pem"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"
)

type Node struct {
	Host, Username, Fingerprint, Directory, Mode string
	Port                                         int
}

type Client struct {
	signer    ssh.Signer
	PublicKey string
}

func Open(dataDir string) (*Client, error) {
	filename := filepath.Join(dataDir, "deploy_ed25519")
	key, err := os.ReadFile(filename)
	if errors.Is(err, os.ErrNotExist) {
		_, privateKey, genErr := ed25519.GenerateKey(rand.Reader)
		if genErr != nil {
			return nil, genErr
		}
		block, marshalErr := ssh.MarshalPrivateKey(privateKey, "certrelay@manager")
		if marshalErr != nil {
			return nil, marshalErr
		}
		key = pem.EncodeToMemory(block)
		tmp, fileErr := os.CreateTemp(dataDir, ".deploy-key-*")
		if fileErr != nil {
			return nil, fileErr
		}
		defer os.Remove(tmp.Name())
		_, writeErr := tmp.Write(key)
		syncErr := tmp.Sync()
		closeErr := tmp.Close()
		if err := errors.Join(writeErr, syncErr, closeErr); err != nil {
			return nil, err
		}
		if err := os.Link(tmp.Name(), filename); !errors.Is(err, os.ErrExist) && err != nil {
			return nil, err
		}
		key, err = os.ReadFile(filename)
	}
	if err != nil {
		return nil, err
	}
	signer, err := ssh.ParsePrivateKey(key)
	if err != nil {
		return nil, fmt.Errorf("read deployment key: %w", err)
	}
	return &Client{signer: signer, PublicKey: strings.TrimSpace(string(ssh.MarshalAuthorizedKey(signer.PublicKey()))) + " certrelay@manager"}, nil
}

var errHostKey = errors.New("节点 SSH 主机指纹不匹配")
var errAuth = errors.New("SSH 公钥登录失败，请检查节点部署用户和 authorized_keys")
var errDial = errors.New("无法连接节点 SSH，请检查地址、端口和网络")
var errConnectTimeout = errors.New("SSH 连接超时")

type hostKeyMismatch struct{ keyFormat string }

func (e *hostKeyMismatch) Error() string { return errHostKey.Error() }
func (e *hostKeyMismatch) Unwrap() error { return errHostKey }

func hostKeyFormat(algorithm string) string {
	switch algorithm {
	case ssh.KeyAlgoRSASHA256, ssh.KeyAlgoRSASHA512:
		return ssh.KeyAlgoRSA
	case ssh.CertAlgoRSASHA256v01, ssh.CertAlgoRSASHA512v01:
		return ssh.CertAlgoRSAv01
	default:
		return algorithm
	}
}

func dialSSH(ctx context.Context, address string, config *ssh.ClientConfig) (*ssh.Client, error) {
	dialer := net.Dialer{Timeout: 8 * time.Second}
	conn, err := dialer.DialContext(ctx, "tcp", address)
	if err != nil {
		return nil, errDial
	}
	stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
	defer stop()
	if deadline, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(deadline)
	}
	transport, channels, requests, err := ssh.NewClientConn(conn, address, config)
	if err != nil {
		return nil, err
	}
	return ssh.NewClient(transport, channels, requests), nil
}

func (c *Client) connectNode(ctx context.Context, node Node) (*ssh.Client, error) {
	address := net.JoinHostPort(node.Host, strconv.Itoa(node.Port))
	expected := strings.TrimSuffix(node.Fingerprint, "=")
	config := &ssh.ClientConfig{
		User: node.Username,
		Auth: []ssh.AuthMethod{ssh.PublicKeys(c.signer)},
		HostKeyCallback: func(_ string, _ net.Addr, key ssh.PublicKey) error {
			if ssh.FingerprintSHA256(key) != expected {
				return &hostKeyMismatch{keyFormat: key.Type()}
			}
			return nil
		},
	}
	for {
		client, err := dialSSH(ctx, address, config)
		if err == nil {
			return client, nil
		}
		if ctx.Err() != nil {
			return nil, errConnectTimeout
		}
		if errors.Is(err, errDial) {
			return nil, err
		}
		var mismatch *hostKeyMismatch
		if errors.As(err, &mismatch) {
			// Keep the library defaults on the first dial. Retry with the same
			// fingerprint pin and omit the host key format already rejected.
			algorithms := ssh.SupportedAlgorithms().HostKeys
			if config.HostKeyAlgorithms != nil {
				algorithms = slices.Clone(config.HostKeyAlgorithms)
			}
			remaining := slices.DeleteFunc(algorithms, func(algorithm string) bool {
				return hostKeyFormat(algorithm) == mismatch.keyFormat
			})
			if len(remaining) == 0 || (config.HostKeyAlgorithms != nil && len(remaining) == len(algorithms)) {
				return nil, errHostKey
			}
			config.HostKeyAlgorithms = remaining
			continue
		}
		var negotiation *ssh.AlgorithmNegotiationError
		if config.HostKeyAlgorithms != nil && errors.As(err, &negotiation) && negotiation.What == "host key" {
			return nil, errHostKey
		}
		return nil, errAuth
	}
}

func (c *Client) execute(ctx context.Context, node Node, command string, input *bytes.Buffer) error {
	ctx, cancel := context.WithTimeout(ctx, 45*time.Second)
	defer cancel()
	client, err := c.connectNode(ctx, node)
	if err != nil {
		return err
	}
	defer client.Close()
	stop := context.AfterFunc(ctx, func() { _ = client.Close() })
	defer stop()
	session, err := client.NewSession()
	if err != nil {
		return errors.New("无法开启 SSH 会话")
	}
	defer session.Close()
	if input != nil {
		session.Stdin = input
	}
	err = session.Run(command)
	if err == nil {
		return nil
	}
	if ctx.Err() != nil {
		return errors.New("SSH 操作超时，请检测节点状态后重试")
	}
	if errors.Is(err, errHostKey) {
		return errHostKey
	}
	var exit *ssh.ExitError
	if errors.As(err, &exit) {
		switch exit.ExitStatus() {
		case 10:
			return errors.New("节点证书目录不存在或不可写")
		case 11:
			return errors.New("节点缺少证书部署所需的 Linux 工具")
		case 12:
			return errors.New("部署用户缺少 Nginx 检查或重载权限")
		case 13:
			return errors.New("证书上传或完整性校验失败")
		case 14:
			return errors.New("Nginx 检查或重载失败，已恢复原证书文件")
		case 15:
			return errors.New("证书文件替换失败，请检查节点目录及权限")
		case 16:
			return errors.New("新证书未生效且回退失败，请检查节点")
		case 17:
			return errors.New("目标目录已有其他证书或未受管理的证书文件，请使用该证书的专用目录")
		case 18:
			return errors.New("Nginx 配置检查失败，请检查配置和 sudo 权限")
		case 19:
			return errors.New("Nginx 重载失败，请检查服务状态和 sudo 权限")
		}
	}
	return errors.New("节点证书操作失败，请检查节点权限及可用空间")
}

func quote(value string) string {
	return "'" + strings.ReplaceAll(value, "'", "'\"'\"'") + "'"
}

func nodeCommand(script string, node Node, certificateID string) string {
	return "sh -c " + quote(script) + " certrelay " + quote(node.Directory) + " " + quote(node.Mode) + " " + quote(certificateID)
}

const checkScript = `
cd "$1" && [ -w . ] || exit 10
for tool in tar mktemp sha256sum flock cp mv; do
	command -v "$tool" >/dev/null 2>&1 || exit 11
done
if [ "$2" = nginx ]; then
	sudo -n -l -- /usr/local/sbin/certrelay-nginx check >/dev/null 2>&1 &&
	sudo -n -l -- /usr/local/sbin/certrelay-nginx reload >/dev/null 2>&1 || exit 12
fi
`

const installScript = `set -eu
` + checkScript + `
umask 077
[ ! -L .certrelay.lock ] || exit 15
exec 9>>.certrelay.lock
flock -w 15 9 || exit 15
owner=.certrelay-owner
pending=.certrelay-pending
files="fullchain.pem privkey.pem SHA256SUMS $owner"
scratch=$(mktemp -d .certrelay-deploy-XXXXXXXX) || exit 10
active=0

exists() {
	[ -e "$1" ] || [ -L "$1" ]
}

nginx() {
	sudo -n /usr/local/sbin/certrelay-nginx "$1"
}

restore() {
	[ -d "$pending/old" ] && [ ! -L "$pending" ] || return 1
	for file in $files; do
		if exists "$pending/old/$file"; then
			cp -a -- "$pending/old/$file" "$scratch/restore" &&
				mv -Tf -- "$scratch/restore" "$file" || return 1
		else
			rm -f -- "$file" || return 1
		fi
	done
	if [ -f "$pending/reload" ] && [ -f "$pending/old/fullchain.pem" ] && [ -f "$pending/old/privkey.pem" ]; then
		nginx check && nginx reload || return 1
	fi
}

cleanup() {
	status=$?
	trap - EXIT HUP INT TERM
	if [ "$active" = 1 ] && exists "$pending"; then
		restore && mv -Tf -- "$pending" "$scratch/rolled-back" || status=16
	fi
	rm -rf -- "$scratch"
	exit "$status"
}
trap cleanup EXIT
trap 'exit 15' HUP INT TERM

# An interrupted installation leaves its backups in the target directory.
if exists "$pending"; then
	restore && mv -Tf -- "$pending" "$scratch/interrupted" || exit 16
fi

if exists "$owner"; then
	[ -f "$owner" ] && [ ! -L "$owner" ] || exit 17
	IFS= read -r certificate_id < "$owner" || exit 17
	[ "$certificate_id" = "$3" ] || exit 17
else
	for file in fullchain.pem privkey.pem SHA256SUMS; do
		if exists "$file"; then exit 17; fi
	done
fi

prepared="$scratch/prepared"
mkdir -p -- "$prepared/new" "$prepared/old" || exit 10
tar -xf - -C "$prepared/new" || exit 13
(cd "$prepared/new" && sha256sum -c SHA256SUMS >/dev/null) || exit 13
chmod 644 -- "$prepared/new/fullchain.pem" || exit 15
chmod 600 -- "$prepared/new/privkey.pem" || exit 15
printf '%s\n' "$3" > "$prepared/new/$owner" || exit 15

for file in $files; do
	if exists "$file"; then
		[ -f "$file" ] && [ ! -L "$file" ] && cp -a -- "$file" "$prepared/old/$file" || exit 15
	fi
done

active=1
mv -Tf -- "$prepared" "$pending" || exit 15
for file in $files; do
	mv -Tf -- "$pending/new/$file" "$file" || exit 15
done
if [ "$2" = nginx ]; then
	nginx check || exit 14
	: > "$pending/reload" || exit 15
	nginx reload || exit 14
fi
mv -Tf -- "$pending" "$scratch/committed" || exit 15
`

func (c *Client) Check(ctx context.Context, node Node) error {
	return c.execute(ctx, node, nodeCommand(checkScript, node, ""), nil)
}

func (c *Client) ReloadNginx(ctx context.Context, node Node) error {
	const command = `sh -c 'sudo -n /usr/local/sbin/certrelay-nginx check || exit 18
sudo -n /usr/local/sbin/certrelay-nginx reload || exit 19'`
	return c.execute(ctx, node, command, nil)
}

func (c *Client) Install(ctx context.Context, node Node, certificateID string, chain, privateKey []byte) error {
	if len(certificateID) != 32 || strings.Trim(certificateID, "0123456789abcdef") != "" {
		return errors.New("证书 ID 无效")
	}
	if _, err := tls.X509KeyPair(chain, privateKey); err != nil {
		return errors.New("证书与私钥不匹配")
	}
	var archive bytes.Buffer
	writer := tar.NewWriter(&archive)
	files := []struct {
		name string
		data []byte
	}{{"fullchain.pem", chain}, {"privkey.pem", privateKey}, {"SHA256SUMS", sums(chain, privateKey)}}
	for _, file := range files {
		if err := writer.WriteHeader(&tar.Header{Name: file.name, Mode: 0600, Size: int64(len(file.data))}); err != nil {
			return err
		}
		if _, err := writer.Write(file.data); err != nil {
			return err
		}
	}
	if err := writer.Close(); err != nil {
		return err
	}
	return c.execute(ctx, node, nodeCommand(installScript, node, certificateID), &archive)
}
