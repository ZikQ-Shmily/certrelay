# CertRelay

部署在单台 Linux 管理机上的证书管理台。使用 Cloudflare DNS-01 和 Let's Encrypt 签发单域名或泛域名证书，按证书管理自动续期、历史版本及 SSH 分发记录。管理台使用单一管理员邮箱和密码。登录后可修改密码，修改后需要重新登录。

## Docker 部署

在 Linux 管理机安装 Docker Engine 和 Compose v2。公开镜像 `ghcr.io/zikq-shmily/certrelay:latest` 支持 AMD64 和 ARM64，可直接拉取。

### 1. 准备 Compose 和 `.env`

首次部署时，在管理机创建部署目录并下载配置。拉取或启动镜像不会生成 `.env` 或 `.env.example`。Compose 会在启动时读取部署目录里的 `.env`。

```sh
mkdir -p certrelay
cd certrelay
curl -fsSL https://raw.githubusercontent.com/ZikQ-Shmily/certrelay/main/compose.yaml -o compose.yaml
curl -fsSL https://raw.githubusercontent.com/ZikQ-Shmily/certrelay/main/.env.example -o .env.example
test -e .env || install -m 0600 .env.example .env
```

### 2. 填写部署配置

编辑部署目录下的 `.env`，保持文件权限为 `0600`。`.env` 包含明文凭据，请留在管理机并限制访问。密码含 `$` 或 `#` 时，可以使用 Compose 的单引号写法，例如 `CERTRELAY_ADMIN_PASSWORD='your-password'`。

| 变量 | 用途 |
| --- | --- |
| `CERTRELAY_ADMIN_EMAIL` | 管理员邮箱。 |
| `CERTRELAY_ADMIN_PASSWORD` | 首次启动使用的管理员密码，至少 12 个字符。 |
| `CF_DNS_API_TOKEN` | Cloudflare API Token，授权目标 DNS 区域的 **Zone Read** 与 **DNS Edit / DNS Write**。仅体验登录时可留空。 |
| `CERTRELAY_ACME_EMAIL` | 可选的 ACME 联系邮箱，默认使用管理员邮箱。 |
| `CERTRELAY_ACME_ACCEPT_TERMS` | 首次签发前阅读并接受 Let's Encrypt 服务条款后设为 `true`。[Let's Encrypt 服务条款](https://letsencrypt.org/repository/) |
| `CERTRELAY_STAGING` | 默认 `true`，使用测试环境。确认签发流程后设为 `false`，重建容器并配置生产环境的 DNS 区域和节点。两个环境分别存放 SQLite、ACME 账户和证书。 |
| `CERTRELAY_SECURE_COOKIE` | HTTPS 反向代理使用 `true`。仅通过管理机本地 HTTP 试用时设为 `false`。 |

### 3. 启动和检查

```sh
docker compose config --quiet
docker compose pull certrelay
docker compose up -d --wait certrelay
docker compose ps certrelay
```

默认绑定管理机的 `127.0.0.1:8080`。HTTPS 反向代理指向该地址并保留原始 `Host` 请求头。需要将管理机监听端口改为 `8989` 时，把 `compose.yaml` 的端口映射改为 `127.0.0.1:8989:8080`，同时调整反向代理。登录后打开「Cloudflare 设置」，保存 DNS 区域并测试连接。

查看容器日志可运行 `docker compose logs --tail=100 certrelay`。证书签发、续期和分发任务可在控制台的「操作日志」查看。

### 4. 更新与迁移

在原 Compose 目录执行更新，沿用原项目名和 `certrelay-data` 数据卷。

```sh
docker compose up -d --pull always --wait certrelay
```

从旧的文件型 Secret 配置迁移时，先把 Cloudflare Token 填到 `.env`，再更新 Compose 的 `environment` 配置。如果已有管理员，继续用原来的密码登录，`.env` 中的初始密码可以留空。备份 `certrelay-data` 可保留管理员校验数据、SQLite、ACME 账户、SSH 密钥和证书私钥。`.env` 需单独妥善保管。

## 节点接入

节点可填写域名、IPv4 或 IPv6 地址。SSH 端口默认填写 `22`。在目标 Linux 节点上准备专用部署用户，以及此用户可写的证书目录，例如 `/srv/tls/example.com`。每个目录用于一张证书，首次分发时使用未放置同名证书文件的目录。节点需要 Linux 上的 `tar`、`mktemp`、`sha256sum`、`flock`、`cp`、`mv`。

1. 在节点管理页点「复制管理机公钥」，把整行追加到**目标节点部署用户**的 `~/.ssh/authorized_keys`。
2. 在**目标节点控制台**查询 SSH 主机公钥指纹，把 SSH 服务已启用的 Ed25519、ECDSA 或 RSA（RSA-SHA2）密钥对应的完整 `SHA256:…` 填入节点表单。CertRelay 会核对所填指纹。SSH 配置使用自定义主机密钥路径时，请查询对应的 `.pub` 文件。

   ```sh
   for key in /etc/ssh/ssh_host_*_key.pub; do
     [ ! -f "$key" ] || ssh-keygen -E sha256 -lf "$key"
   done
   ```

3. 填完表单可先点「检测连接」验证当前填写的信息。保存后，在节点清单检测已保存的配置。通过检测且处于启用状态的节点可参与分发。
4. 首次使用 Nginx 时先用「仅写入文件」部署一版。将 Nginx 指向节点配置目录下的 `fullchain.pem` 和 `privkey.pem`，并确保 Nginx 主进程可以读取。
5. 使用系统 Nginx 重载模式时，安装此仓库的 `deploy/certrelay-nginx` 到节点的 `/usr/local/sbin/certrelay-nginx`，设置 `root:root` 属主和 `0755` 权限。用 `visudo` 给部署用户开放两条固定命令，将下例的 `deploy` 换成真实用户。

```sudoers
deploy ALL=(root) NOPASSWD: /usr/local/sbin/certrelay-nginx check, /usr/local/sbin/certrelay-nginx reload
```

助手脚本调用 `/usr/sbin/nginx` 和 `/usr/bin/systemctl`。路径不同的系统可由管理员调整脚本。分发先在目标目录内暂存并校验证书和私钥，再更新目标文件。Nginx 检测或重载失败时尝试恢复旧文件。删除节点只解除以后的分发绑定，保留历史记录和节点磁盘中的证书文件。

节点管理中的「一键检测连接」会检查所有启用节点。「一键批量重载 Nginx」会依次对启用且部署方式为「写入后重载 Nginx」的节点执行配置检查，检查通过后重载服务。两项操作均在节点管理页显示逐台结果。

拖动节点名称旁的手柄可调整列表顺序。使用键盘时，聚焦手柄后按上下方向键。顺序会自动保存。

CertRelay 首次启动时自动生成管理机 SSH 密钥，私钥保存在 `certrelay-data` 数据卷的 `/data/deploy_ed25519`。在管理机的 Compose 目录查看文件权限和状态。

```sh
docker compose exec certrelay ls -l /data/deploy_ed25519
```

## 签发和续期

- 泛域证书可勾选包含基础域名。泛域名覆盖一级子域。国际化域名使用 Punycode。
- 签发可仅保存到管理机，也可分发到多个节点。后续为已有证书增加节点时，会同步更新其续期目标。
- 自动续期优先使用 CA 的建议窗口，无法取得时按证书实际有效期计算。续期签发失败时保留已有证书，分发失败可以按节点重试当前版本。
- 控制台显示后台任务、续期策略和每个节点的部署结果。一次运行一个证书任务。

## 本地开发与 CI

需要 Go 1.26。运行 `go test -race ./...` 和 `go vet ./...`。本机启动时指定 `CERTRELAY_ADMIN_EMAIL`、`CERTRELAY_ADMIN_PASSWORD`、`CERTRELAY_SECURE_COOKIE=false`，执行 `go run .`。默认监听 `:8080`，建议本机开发设为 `CERTRELAY_ADDR=127.0.0.1:8080`。

推送 `main` 或 `v*` 标签时，GitHub Actions 运行测试和容器启动检查，并发布 `linux/amd64`、`linux/arm64` 镜像到 `ghcr.io/zikq-shmily/certrelay`。生产管理机可通过 `CERTRELAY_IMAGE` 固定版本标签或镜像摘要。
