# osmium-server

兼容 [Osmium](https://github.com/OsmiumRemote/Osmium) 桌面、Android 与 Web 客户端的后端。一个进程同时提供账号 HTTP、设备信令、音视频中继和 STUN。客户端仍走 P2P；只有打洞失败时才把媒体交给这里的中继。

## 能力

- **账号。** 邮箱注册与登录、验证码、TOTP 两步验证、登录密钥、扫码登录、设备列表、登录与远控记录、黑名单、快捷启动、远程电源指令。
- **信令。** 设备注册与在线状态、连接握手、WebRTC 信令转发、P2P 失败后签发一次性中继票据。
- **中继。** 视频与音频分路。服务端不解析媒体，只按票据把二进制帧转给对端。
- **STUN。** 经典 Binding 响应。请求带 RFC 5389 magic cookie 时返回 XOR-MAPPED-ADDRESS，否则返回 MAPPED-ADDRESS。当前只回答 IPv4。

在线 WebSocket 只活在本进程里。重启时会清掉 Redis 里的 `osmium:presence:*`，避免已经退出的进程继续把设备标成在线。多实例部署需要会话粘滞，这版没有做。

## 依赖

- 当前 stable Rust（edition 2021）
- MySQL 8。启动时自动创建 `osmium_*` 表，可以和别的业务共用一个库
- Redis。验证码、邮箱验证码、在线状态、中继票据和计数器都放这里，键前缀是 `osmium:`

密码用 Argon2id。令牌和设备密钥只存 SHA-256，比对走常量时间。

## 启动

```bash
export OSMIUM_MYSQL_URL='mysql://USER:PASSWORD@127.0.0.1:3306/app?charset=utf8mb4'
export OSMIUM_REDIS_URL='redis://:PASSWORD@127.0.0.1:6379/0'
export OSMIUM_HMAC_KEY='replace-with-a-long-random-string'
export OSMIUM_PUBLIC_BASE='https://your-host.example'
export OSMIUM_BIND='0.0.0.0:8787'
export OSMIUM_STUN_BIND='0.0.0.0:3478'

cargo run --release
```

健康检查：

```bash
curl -s http://127.0.0.1:8787/health
# {"ok":true}
```

未设置的变量会落到 `src/config.rs` 里的本地默认值。对外发布前至少改掉 `OSMIUM_PUBLIC_BASE`、`OSMIUM_HMAC_KEY`、`OSMIUM_MYSQL_URL` 和 `OSMIUM_REDIS_URL`。`OSMIUM_PUBLIC_BASE` 会写进二维码和 OAuth 链接。

## 环境变量

| 变量 | 作用 | 未设置时 |
| --- | --- | --- |
| `OSMIUM_BIND` | HTTP 与 WebSocket 监听地址 | `0.0.0.0:8787` |
| `OSMIUM_STUN_BIND` | STUN UDP 监听地址。端口被占用时改绑临时端口 | `0.0.0.0:3478` |
| `OSMIUM_PUBLIC_BASE` | 写进二维码和 OAuth 链接的 HTTP 源 | 源码中的本地默认值 |
| `OSMIUM_MYSQL_URL` | 账号库 DSN，需带库名 | 源码中的本地默认值 |
| `OSMIUM_REDIS_URL` | 临时状态 DSN | 源码中的本地默认值 |
| `OSMIUM_HMAC_KEY` | 二维码查询串签名 | 源码中的本地默认值 |
| `OSMIUM_DEV_EXPOSE_OTP` | `1` / `true` / `yes` / `on` 时，把验证码打进日志和轮询体的 `dev_code`，并打开 `/api/dev` | 关闭 |
| `OSMIUM_OAUTH_DEV` | 同上取值时，用本地同意页代替真实的 Google / QQ / 微信 | 关闭 |
| `OSMIUM_UPDATE_VERSION` | 非空时 `/api/update` 报告有新版本 | 空，表示没有更新 |
| `RUST_LOG` | `tracing` 过滤规则 | 默认 |

`OSMIUM_DEV_EXPOSE_OTP` 和 `OSMIUM_OAUTH_DEV` 只用于本机联调。

## 监听面

| 路径 | 协议 | 作用 |
| --- | --- | --- |
| `/` | WebSocket 文本帧 | 信令。第一帧必须是 `register` |
| `/relay` | WebSocket | 视频中继 |
| `/relay-audio` | WebSocket | 音频中继 |
| `/health` | HTTP | 存活检查 |
| `/api/*` | HTTP JSON | 账号与更新清单 |
| UDP `3478` | STUN | Binding |

中继查询串：`sessionId`、`role`（`client` 或 `host`）、`token`、可选 `flow=1`。`flow=1` 时，控制端在视频路上把 `relay_ack` 转给主机。票据用过一次就不能再被第三方加入。

## HTTP

请求体是 JSON。验证码提交和开发用 OAuth 表单也接受 `application/x-www-form-urlencoded`。凭证只走请求头，没有 Cookie：

- `X-LToken`：短时访问令牌
- `X-SToken`：换发短时令牌时使用
- `X-Challenge-Secret`、`X-Qr-Poll-Secret`、`X-Qr-Confirm-Token`、`X-Oauth-Secret`：对应流程的一次性秘密

普通业务拒绝仍是 HTTP 200，正文里带整数 `code`。登录在密码正确时也先返回 **202**，客户端要先走完验证码轮询。403 表示令牌失效，423 表示账号锁定，429 表示触发每 IP 限流（默认每分钟 600 次）。

路由按用途分组：

- `/api/auth/*`：注册、登录、两步验证、登录密钥、登出、找回、验证码、扫码、OAuth
- `/api/account/*`：资料、邮箱、密码、锁定、设备、历史、快捷启动、黑名单、2FA
- `/api/update`：按 `platform` 返回安装包清单
- `/api/dev/quota`、`/api/dev/purge`：仅在 `OSMIUM_DEV_EXPOSE_OTP` 打开时可用

## 信令

连上 `/` 之后，第一帧必须是 `register`（带 `deviceId`、`deviceSecret`、设备名和可选的 `ltoken`）。服务端回 `registered`，其中包含分配到的设备号、STUN 地址和观测到的客户端 IP。之后接受的类型：

`ping`、`auth_update`、`update_status`、`connect_request`、`connect_reject`、`connect_challenge`、`connect_auth`、`connect_auth_verified`、`session_version_report`、`bridge_candidates`、`relay_fallback`、`webrtc_offer`、`webrtc_answer`、`webrtc_ice`、`session_confirm`、`session_end`、`account_force_disconnect`、`account_blacklist_user`，以及 `quick_launch_*`。

一次远控的顺序固定：主机先发 challenge，控制端再认证，双方交换候选地址后才签发中继票据。候选交换超过约 60 秒仍未完成的会话会被清掉。

## 数据

MySQL 表：`osmium_meta`、`osmium_users`、`osmium_devices`、`osmium_tokens`、`osmium_login_keys`、`osmium_blacklist`、`osmium_login_history`、`osmium_remote_history`、`osmium_quick_launch`、`osmium_oauth`。

`osmium_meta.schema` 与程序内版本不一致时，启动会删掉上述业务表并重建。同库里其他表不动。

## 验证码与 OAuth

邮箱验证码写入 Redis，有效期 10 分钟，输错 5 次作废。这版没有 SMTP，不会真正发信。打开 `OSMIUM_DEV_EXPOSE_OTP` 后，验证码出现在日志和轮询体的 `dev_code` 里。

`OSMIUM_OAUTH_DEV` 打开时，`google`、`qq`、`wechat` 三个名字可用，但完成登录的是本地同意页，不会请求这些厂商。关闭时相关接口返回业务码 `5007`。

## 测试

集成测试会连开发用的 MySQL 和 Redis，邮箱使用 `itest-` 前缀。

```bash
cargo test
```

## 发布

推送形如 `v0.1.0` 的标签后，GitHub Actions 会在 Ubuntu 上编译 Linux x86_64 二进制，并创建对应的 [Release](https://github.com/darkpath2011/osmium-server/releases)。附件是 `osmium-server-linux-x86_64.tar.gz` 和它的 SHA256。

```bash
git tag v0.1.0
git push origin v0.1.0
```

## 许可

MIT。
