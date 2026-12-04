package main

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"log"
	"net"
	"net/http"
	"path"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"certrelay/internal/deploy"
	"certrelay/internal/issuer"
)

type application struct {
	mu                   sync.Mutex
	workers              sync.WaitGroup
	ctx                  context.Context
	db                   *sql.DB
	state                state
	ssh                  *deploy.Client
	issuer               issuer.Client
	dataDir, environment string
	reloading            bool // protected by mu
}

func send(w http.ResponseWriter, status int, value any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(value)
}

func fail(w http.ResponseWriter, code int, message string) {
	send(w, code, map[string]string{"error": message})
}

func read(w http.ResponseWriter, r *http.Request, output any) bool {
	decoder := json.NewDecoder(http.MaxBytesReader(w, r.Body, 32<<10))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(output); err != nil {
		fail(w, 400, "请求参数无效")
		return false
	}
	if err := decoder.Decode(new(any)); !errors.Is(err, io.EOF) {
		fail(w, 400, "请求只能包含一个 JSON 对象")
		return false
	}
	return true
}

func ok(w http.ResponseWriter) { send(w, 200, map[string]bool{"ok": true}) }

func id() string {
	return hex.EncodeToString(randBytes())
}

func randBytes() []byte {
	buffer := make([]byte, 16)
	// crypto/rand.Read fills the buffer or terminates the process.
	_, _ = rand.Read(buffer)
	return buffer
}

func (a *application) register(mux *http.ServeMux, require func(http.Handler) http.Handler) {
	for pattern, handler := range map[string]http.HandlerFunc{
		"GET /api/state":                     a.getState,
		"PUT /api/cloudflare":                a.saveCloudflare,
		"POST /api/cloudflare/check":         a.checkCloudflare,
		"POST /api/nodes":                    a.saveNode,
		"POST /api/nodes/check":              a.checkNodeDraft,
		"PUT /api/nodes/order":               a.reorderNodes,
		"PUT /api/nodes/{id}":                a.saveNode,
		"DELETE /api/nodes/{id}":             a.deleteNode,
		"POST /api/nodes/{id}/check":         a.checkNode,
		"POST /api/nodes/{id}/reload":        a.reloadNode,
		"POST /api/certificates":             a.issue,
		"PATCH /api/certificates/{id}":       a.policy,
		"POST /api/certificates/{id}/renew":  a.renew,
		"POST /api/certificates/{id}/deploy": a.distribute,
	} {
		mux.Handle(pattern, require(handler))
	}
}

func (a *application) getState(w http.ResponseWriter, r *http.Request) {
	a.mu.Lock()
	defer a.mu.Unlock()
	send(w, 200, struct {
		state
		Cloudflare   any    `json:"cloudflare"`
		SSHPublicKey string `json:"sshPublicKey"`
	}{a.state, map[string]any{
		"zone": a.state.Cloudflare.Zone, "timeout": a.state.Cloudflare.Timeout,
		"staging": a.issuer.Staging, "tokenConfigured": a.issuer.Token != "",
		"configured": a.state.Cloudflare.Zone != "" && a.issuer.Token != "" && a.issuer.Email != "",
	}, a.ssh.PublicKey})
}

// All state writers hold mu. An unsuccessful write leaves the previous snapshot active.
func (a *application) change(edit func(*state)) error {
	var next state
	body, err := json.Marshal(a.state)
	if err != nil {
		return err
	}
	if err := json.Unmarshal(body, &next); err != nil {
		return err
	}
	edit(&next)
	if err := writeState(a.db, next); err != nil {
		return err
	}
	a.state = next
	return nil
}

func (a *application) update(w http.ResponseWriter, edit func(*state)) bool {
	if err := a.change(edit); err != nil {
		log.Printf("save state: %v", err)
		fail(w, 500, "无法保存数据")
		return false
	}
	return true
}

func (a *application) idle(w http.ResponseWriter) bool {
	if a.ctx.Err() != nil {
		fail(w, 503, "服务正在关闭")
		return false
	}
	if a.running() {
		fail(w, 409, "有证书任务正在运行，请稍后重试")
		return false
	}
	if a.reloading {
		fail(w, 409, "正在重载 Nginx，请稍后重试")
		return false
	}
	return true
}

func canonicalDomain(value string) string {
	return strings.TrimSuffix(strings.ToLower(strings.TrimSpace(value)), ".")
}

var labelPattern = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`)

func validDomain(value string) bool {
	return len(value) <= 253 && strings.Contains(value, ".") && net.ParseIP(value) == nil && validHostName(value)
}

func validHostName(value string) bool {
	if len(value) > 253 {
		return false
	}
	for _, label := range strings.Split(value, ".") {
		if !labelPattern.MatchString(label) {
			return false
		}
	}
	return true
}

func covers(zone, domain string) bool {
	return zone != "" && (domain == zone || strings.HasSuffix(domain, "."+zone))
}

func (a *application) saveCloudflare(w http.ResponseWriter, r *http.Request) {
	var input cloudflareSettings
	if !read(w, r, &input) {
		return
	}
	input.Zone = canonicalDomain(input.Zone)
	if !validDomain(input.Zone) || input.Timeout < 10 || input.Timeout > 900 {
		fail(w, 400, "请输入有效的 DNS 区域，传播超时为 10–900 秒")
		return
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.idle(w) && a.update(w, func(s *state) { s.Cloudflare = input }) {
		ok(w)
	}
}

func (a *application) checkCloudflare(w http.ResponseWriter, r *http.Request) {
	var input struct {
		Zone string `json:"zone"`
	}
	if !read(w, r, &input) {
		return
	}
	input.Zone = canonicalDomain(input.Zone)
	if !validDomain(input.Zone) {
		fail(w, 400, "请输入有效的 DNS 区域")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 20*time.Second)
	defer cancel()
	if err := a.issuer.Verify(ctx, input.Zone); err != nil {
		fail(w, 422, err.Error())
		return
	}
	send(w, 200, map[string]any{"ok": true, "message": "Token 有效，区域可读取。DNS 写入权限在签发时验证"})
}

type nodeInput struct {
	Name        string `json:"name"`
	Host        string `json:"host"`
	Port        int    `json:"port"`
	Username    string `json:"username"`
	Directory   string `json:"directory"`
	Mode        string `json:"mode"`
	Fingerprint string `json:"fingerprint"`
	Enabled     *bool  `json:"enabled"`
}

var fingerprintPattern = regexp.MustCompile(`^SHA256:[a-zA-Z0-9+/]{43}=?$`)
var usernamePattern = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9_.-]{0,63}$`)

func (v nodeInput) parse() (node, error) {
	n := node{
		Name: strings.TrimSpace(v.Name), Host: canonicalDomain(strings.Trim(strings.TrimSpace(v.Host), "[]")),
		Port: v.Port, Username: strings.TrimSpace(v.Username), Directory: strings.TrimSpace(v.Directory),
		Mode: v.Mode, Fingerprint: strings.TrimSuffix(strings.TrimSpace(v.Fingerprint), "="), Enabled: true,
	}
	if n.Name == "" || len(n.Name) > 192 || strings.ContainsAny(n.Name, "\r\n\x00") {
		return n, errors.New("请输入有效的节点名称")
	}
	if !validHostName(n.Host) && net.ParseIP(n.Host) == nil {
		return n, errors.New("请输入节点域名或 IP 地址，端口单独填写")
	}
	if n.Port < 1 || n.Port > 65535 || !usernamePattern.MatchString(n.Username) {
		return n, errors.New("SSH 端口或部署用户无效")
	}
	if !path.IsAbs(n.Directory) || path.Clean(n.Directory) == "/" || len(n.Directory) > 2048 || strings.ContainsAny(n.Directory, "\r\n\x00") {
		return n, errors.New("请输入专用的绝对证书目录")
	}
	n.Directory = path.Clean(n.Directory)
	if n.Mode != "files" && n.Mode != "nginx" {
		return n, errors.New("不支持此部署方式")
	}
	if !fingerprintPattern.MatchString(n.Fingerprint) {
		return n, errors.New("请填写核对后的 SSH SHA256 主机指纹")
	}
	if v.Enabled != nil {
		n.Enabled = *v.Enabled
	}
	return n, nil
}

func nodeIndex(s state, id string) int {
	return slices.IndexFunc(s.Nodes, func(n node) bool { return n.ID == id })
}

func (n node) endpoint() deploy.Node {
	return deploy.Node{Host: n.Host, Port: n.Port, Username: n.Username, Directory: n.Directory, Mode: n.Mode, Fingerprint: n.Fingerprint}
}

func (a *application) reorderNodes(w http.ResponseWriter, r *http.Request) {
	var input struct {
		IDs []string `json:"ids"`
	}
	if !read(w, r, &input) {
		return
	}
	if input.IDs == nil {
		fail(w, 400, "请提供节点顺序")
		return
	}

	a.mu.Lock()
	defer a.mu.Unlock()
	if a.ctx.Err() != nil {
		fail(w, 503, "服务正在关闭")
		return
	}
	const staleMessage = "节点清单已变更，请刷新后重新排序"
	if len(input.IDs) != len(a.state.Nodes) {
		fail(w, 409, staleMessage)
		return
	}
	positions := make(map[string]int, len(a.state.Nodes))
	for index, n := range a.state.Nodes {
		positions[n.ID] = index
	}
	order := make([]int, len(input.IDs))
	for index, id := range input.IDs {
		position, found := positions[id]
		if !found {
			fail(w, 409, staleMessage)
			return
		}
		order[index] = position
		delete(positions, id)
	}
	if a.update(w, func(s *state) {
		sorted := make([]node, len(order))
		for index, position := range order {
			sorted[index] = s.Nodes[position]
		}
		s.Nodes = sorted
	}) {
		ok(w)
	}
}

func (a *application) saveNode(w http.ResponseWriter, r *http.Request) {
	var input nodeInput
	if !read(w, r, &input) {
		return
	}
	n, err := input.parse()
	if err != nil {
		fail(w, 400, err.Error())
		return
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if !a.idle(w) {
		return
	}
	n.ID = r.PathValue("id")
	index := nodeIndex(a.state, n.ID)
	if n.ID != "" && index < 0 {
		fail(w, 404, "节点不存在")
		return
	}
	for _, existing := range a.state.Nodes {
		if existing.ID == n.ID {
			continue
		}
		if strings.EqualFold(existing.Name, n.Name) {
			fail(w, 409, "节点名称已存在")
			return
		}
		if existing.Host == n.Host && existing.Port == n.Port && existing.Directory == n.Directory {
			fail(w, 409, "这个节点目录已配置")
			return
		}
	}
	if index >= 0 {
		previous := a.state.Nodes[index]
		if previous.endpoint() == n.endpoint() {
			n.Check = previous.Check
		}
		if input.Enabled == nil {
			n.Enabled = previous.Enabled
		}
	} else {
		n.ID = id()
	}
	if a.update(w, func(s *state) {
		if index >= 0 {
			s.Nodes[index] = n
		} else {
			s.Nodes = append(s.Nodes, n)
		}
	}) {
		send(w, 200, map[string]any{"ok": true, "id": n.ID})
	}
}

func (a *application) deleteNode(w http.ResponseWriter, r *http.Request) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if !a.idle(w) {
		return
	}
	id := r.PathValue("id")
	index := nodeIndex(a.state, id)
	if index < 0 {
		fail(w, 404, "节点不存在")
		return
	}
	if a.update(w, func(s *state) {
		s.Nodes = slices.Delete(s.Nodes, index, index+1)
		for i := range s.Certificates {
			cert := &s.Certificates[i]
			cert.Targets = slices.DeleteFunc(cert.Targets, func(target string) bool { return target == id })
		}
	}) {
		ok(w)
	}
}

func (a *application) checkNodeDraft(w http.ResponseWriter, r *http.Request) {
	var input nodeInput
	if !read(w, r, &input) {
		return
	}
	n, err := input.parse()
	if err != nil {
		fail(w, 400, err.Error())
		return
	}
	send(w, 200, a.probeNode(r.Context(), n))
}

func (a *application) probeNode(ctx context.Context, n node) nodeCheck {
	probe := nodeCheck{OK: true, At: time.Now(), Message: "SSH 公钥认证及部署目录检查通过"}
	if n.Mode == "nginx" {
		probe.Message += "，已检查 Nginx sudo 权限"
	}
	if err := a.ssh.Check(ctx, n.endpoint()); err != nil {
		probe.OK, probe.Message = false, err.Error()
	}
	return probe
}

func (a *application) checkNode(w http.ResponseWriter, r *http.Request) {
	a.mu.Lock()
	index := nodeIndex(a.state, r.PathValue("id"))
	if index < 0 {
		a.mu.Unlock()
		fail(w, 404, "节点不存在")
		return
	}
	n := a.state.Nodes[index]
	a.mu.Unlock()
	probe := a.probeNode(r.Context(), n)
	a.mu.Lock()
	defer a.mu.Unlock()
	index = nodeIndex(a.state, n.ID)
	if index < 0 || a.state.Nodes[index].endpoint() != n.endpoint() {
		fail(w, 409, "节点配置已更改，请重新检测")
		return
	}
	if a.update(w, func(s *state) { s.Nodes[index].Check = &probe }) {
		send(w, 200, probe)
	}
}

func (a *application) reloadNode(w http.ResponseWriter, r *http.Request) {
	a.mu.Lock()
	if !a.idle(w) {
		a.mu.Unlock()
		return
	}
	index := nodeIndex(a.state, r.PathValue("id"))
	if index < 0 {
		a.mu.Unlock()
		fail(w, 404, "节点不存在")
		return
	}
	n := a.state.Nodes[index]
	if !n.Enabled || n.Mode != "nginx" {
		a.mu.Unlock()
		fail(w, 422, "仅可重载已启用且配置了 Nginx 重载的节点")
		return
	}
	a.reloading = true
	a.mu.Unlock()
	defer func() {
		a.mu.Lock()
		a.reloading = false
		a.mu.Unlock()
	}()

	ctx, cancel := context.WithCancel(r.Context())
	defer cancel()
	stop := context.AfterFunc(a.ctx, cancel)
	defer stop()
	result := nodeCheck{OK: true, Message: "Nginx 配置检查通过，已重载"}
	if err := a.ssh.ReloadNginx(ctx, n.endpoint()); err != nil {
		result.OK, result.Message = false, err.Error()
	}
	result.At = time.Now()
	send(w, 200, result)
}

func certificateIndex(s state, id string) int {
	return slices.IndexFunc(s.Certificates, func(c certificate) bool { return c.ID == id })
}

func displayAddress(n node) string {
	return n.Username + "@" + net.JoinHostPort(n.Host, strconv.Itoa(n.Port))
}
