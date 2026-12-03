package issuer

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/go-acme/lego/v5/acme/api"
	"github.com/go-acme/lego/v5/certcrypto"
	"github.com/go-acme/lego/v5/certificate"
	"github.com/go-acme/lego/v5/challenge/dns01"
	"github.com/go-acme/lego/v5/providers/dns/cloudflare"
	"github.com/go-acme/lego/v5/registration"
)

const cloudflareAPI = "https://api.cloudflare.com/client/v4"

// Client requests certificates against a Cloudflare-managed DNS zone.
// The Token comes from the management machine's runtime secret.
type Client struct {
	DataDir     string
	Email       string
	Token       string
	Staging     bool
	AcceptTerms bool
}

type Bundle struct {
	Fullchain  []byte
	PrivateKey []byte
	NotBefore  time.Time
	NotAfter   time.Time
}

// Verify reads the named zone with the supplied bearer token. DNS write
// permission is exercised when lego creates a TXT record for a challenge.
func (c Client) Verify(ctx context.Context, zone string) error {
	token := strings.TrimSpace(c.Token)
	if token == "" {
		return errors.New("Cloudflare API Token 未挂载")
	}
	if !isDomain(zone) {
		return errors.New("请填写有效的 Cloudflare DNS 区域")
	}
	query := url.Values{"name": {zone}, "per_page": {"1"}}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, cloudflareAPI+"/zones?"+query.Encode(), nil)
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+token)
	res, err := upstreamHTTP().Do(req)
	if err != nil {
		return errors.New("无法连接 Cloudflare API")
	}
	defer res.Body.Close()

	switch res.StatusCode {
	case http.StatusUnauthorized, http.StatusForbidden:
		return errors.New("Cloudflare 拒绝访问，请检查 Token 和 Zone Read 权限")
	case http.StatusOK:
	default:
		return fmt.Errorf("Cloudflare 区域读取失败（HTTP %d）", res.StatusCode)
	}
	var response struct {
		Success bool `json:"success"`
		Zones   []struct {
			Name string `json:"name"`
		} `json:"result"`
	}
	if err := json.NewDecoder(io.LimitReader(res.Body, 1<<20)).Decode(&response); err != nil {
		return errors.New("Cloudflare 返回了无效的区域响应")
	}
	if !response.Success || !slices.ContainsFunc(response.Zones, func(candidate struct {
		Name string `json:"name"`
	}) bool {
		return candidate.Name == zone
	}) {
		return errors.New("Cloudflare Token 无法读取所选 DNS 区域")
	}
	return nil
}

// Issue uses DNS-01 for both single-domain and wildcard certificates.
// priorPEM, when present, is the last certificate issued under this account
// and CA environment for the same names.
func (c Client) Issue(ctx context.Context, zone string, names []string, propagationSeconds int, priorPEM []byte) (Bundle, error) {
	if err := validateNames(zone, names); err != nil {
		return Bundle{}, err
	}
	if propagationSeconds < 1 || propagationSeconds > 900 {
		return Bundle{}, errors.New("DNS 传播超时须为 1 至 900 秒")
	}
	ctx, cancel := context.WithTimeout(ctx, time.Duration(propagationSeconds)*time.Second+4*time.Minute)
	defer cancel()
	if err := c.Verify(ctx, zone); err != nil {
		return Bundle{}, err
	}
	client, user, err := c.acmeClient(true)
	if err != nil {
		return Bundle{}, err
	}
	if user.registration == nil {
		if !c.AcceptTerms {
			return Bundle{}, errors.New("请阅读 Let's Encrypt 服务条款，并在管理机设置 CERTRELAY_ACME_ACCEPT_TERMS=true")
		}
		record, err := client.Registration.Register(ctx, registration.RegisterOptions{TermsOfServiceAgreed: true})
		if err != nil {
			return Bundle{}, c.safeError("Let's Encrypt 账户注册失败", err)
		}
		if err := user.saveRegistration(record); err != nil {
			return Bundle{}, err
		}
	}

	config := cloudflare.NewDefaultConfig()
	config.AuthToken = strings.TrimSpace(c.Token)
	config.PropagationTimeout = time.Duration(propagationSeconds) * time.Second
	config.HTTPClient = upstreamHTTP()
	provider, err := cloudflare.NewDNSProviderConfig(config)
	if err != nil {
		return Bundle{}, c.safeError("Cloudflare DNS 验证配置无效", err)
	}
	// Recursive resolvers can cache NXDOMAIN from lookups before the TXT write.
	// Keep the authoritative check and let the CA perform independent validation.
	if err := client.Challenge.SetDNS01Provider(provider, dns01.DisableRecursiveNSsPropagationRequirement()); err != nil {
		return Bundle{}, err
	}
	order := certificate.ObtainRequest{Domains: names, Bundle: true, KeyType: certcrypto.EC256}
	if prior, err := leafCertificate(priorPEM); err == nil && sameNames(prior.DNSNames, names) {
		// The CA may issue a normal renewal if a prior certificate has already
		// been replaced or its identifiers cannot be used for ARI.
		order.ReplacesCertID, _ = api.MakeARICertID(prior)
	}
	cert, err := client.Certificate.Obtain(ctx, order)
	if err != nil {
		return Bundle{}, c.safeError("证书签发失败", err)
	}
	pair, err := tls.X509KeyPair(cert.Certificate, cert.PrivateKey)
	if err != nil || pair.Leaf == nil || !sameNames(pair.Leaf.DNSNames, names) {
		return Bundle{}, errors.New("签发结果与所选域名或私钥不匹配")
	}
	return Bundle{
		Fullchain: cert.Certificate, PrivateKey: cert.PrivateKey,
		NotBefore: pair.Leaf.NotBefore, NotAfter: pair.Leaf.NotAfter,
	}, nil
}

// RenewalTime picks a stable instant in the CA's suggested renewal window.
// If ARI is unavailable, the caller's expiry-based fallback remains in effect.
func (c Client) RenewalTime(ctx context.Context, fullchainPEM []byte, fallback time.Time) time.Time {
	leaf, err := leafCertificate(fullchainPEM)
	if err != nil {
		return fallback
	}
	client, _, err := c.acmeClient(false)
	if err != nil {
		return fallback
	}
	ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	info, err := client.Certificate.GetRenewalInfo(ctx, leaf)
	if err != nil {
		return fallback
	}
	start := info.SuggestedWindow.Start
	end := info.SuggestedWindow.End
	if end.After(leaf.NotAfter) {
		end = leaf.NotAfter
	}
	window := end.Sub(start)
	if start.IsZero() || window <= 0 {
		return fallback
	}
	sum := sha256.Sum256(leaf.Raw)
	return start.Add(time.Duration(binary.BigEndian.Uint64(sum[:8]) % uint64(window)))
}

func upstreamHTTP() *http.Client {
	return &http.Client{
		Timeout: 25 * time.Second,
		CheckRedirect: func(_ *http.Request, _ []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
}

func leafCertificate(chain []byte) (*x509.Certificate, error) {
	block, _ := pem.Decode(chain)
	if block == nil || block.Type != "CERTIFICATE" {
		return nil, errors.New("missing leaf certificate")
	}
	return x509.ParseCertificate(block.Bytes)
}

func sameNames(first, second []string) bool {
	return len(first) == len(second) && slices.Equal(sortedNames(first), sortedNames(second))
}

func sortedNames(names []string) []string {
	values := slices.Clone(names)
	slices.Sort(values)
	return values
}

func validateNames(zone string, names []string) error {
	if !isDomain(zone) || len(names) == 0 {
		return errors.New("请填写签发域名和有效的 Cloudflare DNS 区域")
	}
	seen := make(map[string]bool, len(names))
	for _, name := range names {
		base := strings.TrimPrefix(name, "*.")
		if !isDomain(base) || (base != zone && !strings.HasSuffix(base, "."+zone)) {
			return fmt.Errorf("域名 %q 不属于配置的 Cloudflare DNS 区域", name)
		}
		if seen[name] {
			return fmt.Errorf("域名 %q 重复", name)
		}
		seen[name] = true
	}
	return nil
}

func isDomain(name string) bool {
	if len(name) > 253 || !strings.Contains(name, ".") {
		return false
	}
	for _, label := range strings.Split(name, ".") {
		if len(label) == 0 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for _, char := range label {
			if !(char >= 'a' && char <= 'z' || char >= '0' && char <= '9' || char == '-') {
				return false
			}
		}
	}
	return true
}

func (c Client) safeError(step string, err error) error {
	message := err.Error()
	if token := strings.TrimSpace(c.Token); token != "" {
		message = strings.ReplaceAll(message, token, "[redacted]")
	}
	return fmt.Errorf("%s：%s", step, message)
}
