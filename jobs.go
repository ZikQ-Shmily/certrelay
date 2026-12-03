package main

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/http"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"certrelay/internal/issuer"
)

type issueInput struct {
	Domain      string   `json:"domain"`
	Wildcard    bool     `json:"wildcard"`
	IncludeRoot bool     `json:"includeRoot"`
	Renew       bool     `json:"renew"`
	Targets     []string `json:"targets"`
}

func (a *application) issue(w http.ResponseWriter, r *http.Request) {
	var input issueInput
	if !read(w, r, &input) {
		return
	}
	input.Domain = canonicalDomain(input.Domain)
	if !validDomain(input.Domain) {
		fail(w, 400, "请输入完整域名，国际域名请使用 Punycode")
		return
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if !a.idle(w) {
		return
	}
	if !a.zoneReady(w, input.Domain) || !a.validateTargets(w, input.Targets) {
		return
	}
	names := []string{input.Domain}
	if input.Wildcard {
		names[0] = "*." + input.Domain
		if input.IncludeRoot {
			names = append(names, input.Domain)
		}
	}
	for _, existing := range a.state.Certificates {
		if slices.Equal(existing.Names, names) {
			fail(w, 409, "这组域名已签发，请在证书管理中续期或分发")
			return
		}
	}
	c := certificate{ID: id(), Domain: input.Domain, Names: names, Renew: input.Renew, Targets: append([]string{}, input.Targets...), Versions: []version{}}
	settings := a.state.Cloudflare
	task, err := a.start("签发证书", c.ID, func(task job) { a.issueVersion(task, c, settings, "首次签发") })
	a.replyJob(w, task, err)
}

func (a *application) renew(w http.ResponseWriter, r *http.Request) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if !a.idle(w) {
		return
	}
	i := certificateIndex(a.state, r.PathValue("id"))
	if i < 0 {
		fail(w, 404, "证书不存在")
		return
	}
	c := a.state.Certificates[i]
	if !a.zoneReady(w, c.Domain) {
		return
	}
	task, err := a.startRenewal(c, false)
	a.replyJob(w, task, err)
}

func (a *application) policy(w http.ResponseWriter, r *http.Request) {
	var input struct {
		Renew *bool `json:"renew"`
	}
	if !read(w, r, &input) {
		return
	}
	if input.Renew == nil {
		fail(w, 400, "请选择续期策略")
		return
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if !a.idle(w) {
		return
	}
	i := certificateIndex(a.state, r.PathValue("id"))
	if i < 0 {
		fail(w, 404, "证书不存在")
		return
	}
	if a.update(w, func(s *state) { s.Certificates[i].Renew = *input.Renew }) {
		ok(w)
	}
}

func (a *application) distribute(w http.ResponseWriter, r *http.Request) {
	var input struct {
		Targets []string `json:"targets"`
	}
	if !read(w, r, &input) {
		return
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if !a.idle(w) {
		return
	}
	i := certificateIndex(a.state, r.PathValue("id"))
	if i < 0 {
		fail(w, 404, "证书不存在")
		return
	}
	c := a.state.Certificates[i]
	latest := c.Versions[len(c.Versions)-1]
	if !latest.ExpiresAt.After(time.Now()) {
		fail(w, 422, "证书已到期，请先续期")
		return
	}
	if len(input.Targets) == 0 {
		fail(w, 400, "请至少选择一个节点")
		return
	}
	if !a.validateTargets(w, input.Targets) {
		return
	}
	task, err := a.start("分发证书", c.ID, func(task job) { a.deployVersion(task, c.ID, latest.Number, input.Targets, true) })
	a.replyJob(w, task, err)
}

func (a *application) zoneReady(w http.ResponseWriter, domain string) bool {
	if a.issuer.Token == "" || a.issuer.Email == "" {
		fail(w, 422, "请先配置 Cloudflare Token 和 ACME 邮箱")
		return false
	}
	if !covers(a.state.Cloudflare.Zone, domain) {
		fail(w, 422, "当前 Cloudflare 区域未覆盖此域名")
		return false
	}
	return true
}

func (a *application) validateTargets(w http.ResponseWriter, ids []string) bool {
	seen := make(map[string]bool, len(ids))
	for _, id := range ids {
		if seen[id] {
			fail(w, 400, "目标节点重复")
			return false
		}
		seen[id] = true
		i := nodeIndex(a.state, id)
		if i < 0 || unavailable(a.state.Nodes[i]) != "" {
			fail(w, 422, "目标节点不存在、已停用或未通过 SSH 检测")
			return false
		}
	}
	return true
}

func unavailable(n node) string {
	if !n.Enabled {
		return "节点已停用"
	}
	if n.Check == nil || !n.Check.OK {
		return "节点尚未通过 SSH 检测"
	}
	return ""
}

func (a *application) replyJob(w http.ResponseWriter, task job, err error) {
	if err != nil {
		log.Printf("start task: %v", err)
		fail(w, 500, "无法创建证书任务")
		return
	}
	send(w, 202, task)
}

func (a *application) running() bool {
	return len(a.state.Jobs) > 0 && a.state.Jobs[0].Status == "running"
}

func (a *application) start(kind, certID string, work func(job)) (job, error) {
	task := job{ID: id(), Kind: kind, Status: "running", Message: kind + "中", CertificateID: certID, CreatedAt: time.Now()}
	if err := a.change(func(s *state) {
		s.Jobs = append([]job{task}, s.Jobs...)
		if len(s.Jobs) > 40 {
			s.Jobs = s.Jobs[:40]
		}
	}); err != nil {
		return job{}, err
	}
	a.workers.Go(func() { work(task) })
	return task, nil
}

func (a *application) startRenewal(c certificate, automatic bool) (job, error) {
	event := "手动续期"
	if automatic {
		event = "自动续期"
	}
	settings := a.state.Cloudflare
	return a.start(event, c.ID, func(task job) { a.issueVersion(task, c, settings, event) })
}

func (a *application) finish(task job, status, message string) {
	a.mu.Lock()
	defer a.mu.Unlock()
	err := a.change(func(s *state) {
		for i := range s.Jobs {
			if s.Jobs[i].ID != task.ID {
				continue
			}
			s.Jobs[i].Status, s.Jobs[i].Message = status, message
			break
		}
		if status == "failed" && (task.Kind == "自动续期" || task.Kind == "手动续期") {
			i := certificateIndex(*s, task.CertificateID)
			if i >= 0 {
				s.Certificates[i].RetryAfter = time.Now().Add(time.Hour)
			}
		}
	})
	if err != nil {
		log.Printf("record task result: %v", err)
	}
}

func (a *application) bundlePath(cert string, version int) string {
	return filepath.Join(a.dataDir, "bundles", a.environment, cert, fmt.Sprintf("v%d.json", version))
}

func loadBundle(filename string) (issuer.Bundle, error) {
	var bundle issuer.Bundle
	data, err := os.ReadFile(filename)
	if err != nil {
		return bundle, err
	}
	err = json.Unmarshal(data, &bundle)
	return bundle, err
}

func writeBundle(filename string, bundle issuer.Bundle) error {
	dir := filepath.Dir(filename)
	if err := os.MkdirAll(dir, 0700); err != nil {
		return err
	}
	file, err := os.CreateTemp(dir, ".bundle-*")
	if err != nil {
		return err
	}
	defer os.Remove(file.Name())
	encodeErr := json.NewEncoder(file).Encode(bundle)
	syncErr := file.Sync()
	closeErr := file.Close()
	if err := errors.Join(encodeErr, syncErr, closeErr); err != nil {
		return err
	}
	return os.Rename(file.Name(), filename)
}

func (a *application) issueVersion(task job, c certificate, settings cloudflareSettings, event string) {
	var prior []byte
	number := len(c.Versions) + 1
	if number > 1 {
		old, err := loadBundle(a.bundlePath(c.ID, number-1))
		if err != nil {
			a.finish(task, "failed", "无法读取上一版本证书")
			return
		}
		prior = old.Fullchain
	}
	ctx, cancel := context.WithTimeout(a.ctx, time.Duration(settings.Timeout+150)*time.Second)
	defer cancel()
	bundle, err := a.issuer.Issue(ctx, settings.Zone, c.Names, settings.Timeout, prior)
	if err != nil {
		a.finish(task, "failed", shortMessage(err.Error()))
		return
	}
	if _, err := tls.X509KeyPair(bundle.Fullchain, bundle.PrivateKey); err != nil {
		a.finish(task, "failed", "签发返回的证书与私钥不匹配")
		return
	}
	if err := writeBundle(a.bundlePath(c.ID, number), bundle); err != nil {
		log.Printf("write issued certificate: %v", err)
		a.finish(task, "failed", "签发成功但无法保存证书")
		return
	}
	fallback := bundle.NotAfter.Add(-bundle.NotAfter.Sub(bundle.NotBefore) / 3)
	ariCtx, stop := context.WithTimeout(a.ctx, 8*time.Second)
	renewAt := a.issuer.RenewalTime(ariCtx, bundle.Fullchain, fallback)
	stop()
	v := version{Number: number, Event: event, IssuedAt: bundle.NotBefore, ExpiresAt: bundle.NotAfter, RenewAt: renewAt, Results: []result{}}
	a.mu.Lock()
	err = a.change(func(s *state) {
		i := certificateIndex(*s, c.ID)
		if i < 0 {
			c.Versions = []version{v}
			s.Certificates = append([]certificate{c}, s.Certificates...)
			return
		}
		s.Certificates[i].Versions = append(s.Certificates[i].Versions, v)
		s.Certificates[i].RetryAfter = time.Time{}
	})
	a.mu.Unlock()
	if err != nil {
		a.finish(task, "failed", "签发成功但无法保存版本记录")
		return
	}
	if len(c.Targets) == 0 {
		a.finish(task, "success", "证书已签发并保存")
		return
	}
	a.deployVersion(task, c.ID, number, c.Targets, false)
}

func upsertResult(v *version, item result) {
	i := slices.IndexFunc(v.Results, func(prior result) bool { return prior.NodeID == item.NodeID })
	if i < 0 {
		v.Results = append(v.Results, item)
	} else {
		v.Results[i] = item
	}
}

func (a *application) deployVersion(task job, id string, number int, ids []string, addBinding bool) {
	bundle, err := loadBundle(a.bundlePath(id, number))
	if err != nil {
		a.finish(task, "failed", "无法读取证书文件")
		return
	}
	a.mu.Lock()
	var targets []node
	for _, target := range ids {
		i := nodeIndex(a.state, target)
		if i >= 0 {
			targets = append(targets, a.state.Nodes[i])
		}
	}
	a.mu.Unlock()
	var succeeded, failed, skipped int
	for _, n := range targets {
		item := result{NodeID: n.ID, Name: n.Name, Address: displayAddress(n), Mode: n.Mode, Status: "pending"}
		if err := a.saveDeployment(id, number, item, addBinding); err != nil {
			a.finish(task, "failed", "无法保存分发任务")
			return
		}
		if blocked := unavailable(n); blocked != "" {
			item.Status, item.Detail = "skipped", blocked
			skipped++
		} else if err := a.ssh.Install(a.ctx, n.endpoint(), id, bundle.Fullchain, bundle.PrivateKey); err != nil {
			item.Status, item.Detail = "failed", err.Error()
			failed++
		} else {
			item.Status, item.Detail = "deployed", "证书文件已部署"
			if n.Mode == "nginx" {
				item.Detail = "证书已部署，Nginx 已重载"
			}
			item.Detail += " · " + path.Join(n.Directory, id, "current")
			succeeded++
		}
		if err := a.saveDeployment(id, number, item, addBinding); err != nil {
			a.finish(task, "failed", "节点操作完成，但保存结果失败")
			return
		}
	}
	status := "success"
	if failed > 0 {
		status = "failed"
	}
	prefix := "分发完成"
	if task.Kind != "分发证书" {
		prefix = "证书已签发并保存"
	}
	a.finish(task, status, fmt.Sprintf("%s · %d 台成功，%d 台失败，%d 台跳过", prefix, succeeded, failed, skipped))
}

func (a *application) saveDeployment(id string, number int, item result, addBinding bool) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.change(func(s *state) {
		c := &s.Certificates[certificateIndex(*s, id)]
		if addBinding && !slices.Contains(c.Targets, item.NodeID) {
			c.Targets = append(c.Targets, item.NodeID)
		}
		upsertResult(&c.Versions[number-1], item)
	})
}

func (a *application) schedule() {
	ticker := time.NewTicker(2 * time.Minute)
	defer ticker.Stop()
	for {
		select {
		case <-a.ctx.Done():
			return
		case <-ticker.C:
			a.scheduleOne()
		}
	}
}

func (a *application) scheduleOne() {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.ctx.Err() != nil || a.running() || a.issuer.Token == "" || a.issuer.Email == "" {
		return
	}
	now := time.Now()
	for _, c := range a.state.Certificates {
		if !c.Renew || c.RetryAfter.After(now) || !covers(a.state.Cloudflare.Zone, c.Domain) {
			continue
		}
		v := c.Versions[len(c.Versions)-1]
		due := v.RenewAt
		if due.IsZero() {
			due = v.ExpiresAt.Add(-v.ExpiresAt.Sub(v.IssuedAt) / 3)
		}
		if now.Before(due) {
			continue
		}
		if _, err := a.startRenewal(c, true); err != nil {
			log.Printf("schedule renewal: %v", err)
		}
		return
	}
}

// Keep user-visible CA errors to a consistent single line.
func shortMessage(value string) string {
	return strings.Join(strings.Fields(value), " ")
}
