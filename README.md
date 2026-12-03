# CertRelay

部署在单台 Linux 管理机上的证书管理台。使用 Cloudflare DNS-01 和 Let's Encrypt 签发单域名或泛域名证书，按证书管理自动续期、历史版本及 SSH 分发记录。管理台使用单一管理员邮箱和密码。登录后可修改密码，修改后需要重新登录。

## Docker 部署

准备 Docker Engine、Compose v2 和 HTTPS 反向代理。在管理机准备本仓库的 `compose.yaml` 和 `.env.example`。

```sh
cp .env.example .env
install -d -m 0700 secrets
```

1. 在 `.env` 中设置管理员邮箱。ACME 联系邮箱默认使用管理员邮箱，也可单独设置 `CERTRELAY_ACME_EMAIL`。
2. 在管理机创建 `secrets/admin_password` 和 `secrets/cloudflare_dns_api_token`。管理员初始密码至少 12 字符。Token 授权目标 Cloudflare 区域的 **Zone Read** 和 **DNS Edit / DNS Write**。先体验登录时，Token 文件可留空。
3. 两个文件应由容器用户 UID 10001 可读，例如在 Linux 管理机执行 `sudo chown 10001:10001 secrets/admin_password secrets/cloudflare_dns_api_token`，再执行 `sudo chmod 0400 secrets/admin_password secrets/cloudflare_dns_api_token`。Compose 使用单文件挂载，权限由宿主机文件决定。
4. 首次签发前阅读 [Let's Encrypt 服务条款](https://letsencrypt.org/repository/)，接受后在 `.env` 设置 `CERTRELAY_ACME_ACCEPT_TERMS=true`。
5. 对于私有 GHCR 镜像，先用具备镜像读取权限的账号执行 `docker login ghcr.io`。然后运行 `docker compose pull` 和 `docker compose up -d --wait`。
6. 反向代理到 `127.0.0.1:8080`，保留访问域名的 `Host` 请求头，并保留 `CERTRELAY_SECURE_COOKIE=true`。仅本机 HTTP 试用时设为 `false`。登录后进入「Cloudflare 设置」，保存 DNS 区域并测试连接。

镜像以 UID 10001 运行。已有管理员的密码保存在数据卷，重启或更改初始密码文件不会重置。更新前备份 `certrelay-data`，其中包含管理员校验数据、SQLite、ACME 账户、SSH 密钥及证书私钥。管理机的 Cloudflare Token 文件需单独备份或重新生成。

默认 `CERTRELAY_STAGING=true`，用于测试。测试证书只应分发到测试节点。生产设置 `CERTRELAY_STAGING=false`，重新创建容器后为生产环境配置 DNS 区域和节点；两个环境的 SQLite、ACME 账户和证书文件分别保存。

## 节点接入

节点可填写域名、IPv4 或 IPv6 地址。SSH 端口默认填写 `22`。在目标 Linux 节点上准备专用部署用户，以及此用户可写的证书目录，例如 `/srv/tls/certrelay`。节点需要 GNU `tar`、`mktemp`、`sha256sum`、`flock`、`mv`、`ln`、`readlink`。

1. 把节点管理页显示的管理机公钥添加到部署用户的 `~/.ssh/authorized_keys`。
2. 从节点控制台用 `ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub` 查看并核对 SSH 主机公钥指纹，再填入管理台。使用其他主机密钥类型时，选用协商所用的公钥文件。
3. 保存后点击「测试连接」。通过检测且处于启用状态的节点可参与分发。
4. 首次使用 Nginx 时先用「仅写入文件」部署一版。分发记录显示真实路径 `<证书目录>/<证书 ID>/current`。将 Nginx 指向该目录下的 `fullchain.pem` 和 `privkey.pem`，并确保 Nginx 主进程可以读取。
5. 使用系统 Nginx 重载模式时，安装此仓库的 `deploy/certrelay-nginx` 到节点的 `/usr/local/sbin/certrelay-nginx`，设置 `root:root` 属主和 `0755` 权限。用 `visudo` 给部署用户开放两条固定命令，将下例的 `deploy` 换成真实用户。

```sudoers
deploy ALL=(root) NOPASSWD: /usr/local/sbin/certrelay-nginx check, /usr/local/sbin/certrelay-nginx reload
```

助手脚本调用 `/usr/sbin/nginx` 和 `/usr/bin/systemctl`。路径不同的系统可由管理员调整脚本。节点分发使用独立版本目录和原子链接切换，Nginx 检测或重载失败时尝试恢复旧版。删除节点只解除以后的分发绑定，保留历史记录和节点磁盘中的证书文件。

## 签发和续期

- 泛域证书可勾选包含基础域名。泛域名覆盖一级子域。国际化域名使用 Punycode。
- 签发可仅保存到管理机，也可分发到多个节点。后续为已有证书增加节点时，会同步更新其续期目标。
- 自动续期优先使用 CA 的建议窗口，无法取得时按证书实际有效期计算。续期签发失败时保留已有证书，分发失败可以按节点重试当前版本。
- 控制台显示后台任务、续期策略和每个节点的部署结果。一次运行一个证书任务。

## 本地开发与 CI

需要 Go 1.26。运行 `go test -race ./...` 和 `go vet ./...`。本机启动时指定 `CERTRELAY_ADMIN_EMAIL`、`CERTRELAY_ADMIN_PASSWORD`、`CERTRELAY_SECURE_COOKIE=false`，执行 `go run .`。默认监听 `:8080`，建议本机开发设为 `CERTRELAY_ADDR=127.0.0.1:8080`。

推送 `main` 或 `v*` 标签时，GitHub Actions 运行测试和容器启动检查，并发布 `linux/amd64`、`linux/arm64` 镜像到 `ghcr.io/zikq-shmily/certrelay`。生产管理机可通过 `CERTRELAY_IMAGE` 固定版本标签或镜像摘要。
