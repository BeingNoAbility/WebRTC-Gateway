# 五分钟上手 (Quickstart Guide)

> [!TIP]
> **准备部署到公网和内网？** 不必自己逐项拼参数，直接打开 [交互式配置生成器](./config-generator)，按你的域名、反代和内网服务点选，即可生成两端完整配置、Nginx / Caddy 模板与上线前 `-check` 校验命令。

---

## 1. 先看懂你需要哪三样东西

WebRTC Gateway 只有两个程序，通常分别跑在两台机器上：

| 角色 | 运行在哪里 | 做什么 |
| :--- | :--- | :--- |
| **信令端 (`signal`)** | 1 台有公网 IP 和 1~2 个域名的 VPS | 提供浏览器门户页面，并帮浏览器和内网 Agent 牵线握手（**不转发业务数据**） |
| **内网端 (`agent`)** | 家里 NAS / 内网电脑（无需公网 IP） | 连接信令端待命，并代理本地 HTTP / HTTPS 服务或只读文件夹 |
| **访客浏览器** | 任意电脑或手机上的标准浏览器 | 打开 `https://你的门户域名/#节点代号`，输入密码后直接 P2P 访问，**无需安装软件** |

---

## 2. 本机 2 分钟体验（无需域名和服务器）

从 [GitHub Releases](https://github.com/BeingNoAbility/WebRTC-Gateway/releases) 下载对应系统的压缩包并解压（内含 `./signal` 和 `./agent`；若通过源码 `make build` 编译，二进制在 `./bin/signal` 与 `./bin/agent`），然后打开 3 个终端运行：

```bash
# 终端 1：启动本机信令服务端（-dev 仅用于本机回环；密钥不少于 16 字节）
SIGNAL_SECRET=dev-cluster-secret-16b \
./signal -addr 127.0.0.1:8888 -dev

# 终端 2：启动一个待代理的本地测试服务（若你已有 8080 等本地服务可跳过此步）
python3 -m http.server 8080 --bind 127.0.0.1

# 终端 3：启动 Agent 代理本地服务（分享文件夹时把 -target 换成 -dir /srv/share）
SIGNAL_SECRET=dev-cluster-secret-16b \
ACCESS_SECRET=change-me \
./agent \
  -id homeserver \
  -signal ws://127.0.0.1:8888/ws \
  -target http://127.0.0.1:8080
```

> [!NOTE]
> **Windows PowerShell 用户**：解压 `.zip` 后用 `$env:` 设置环境变量，例如：
> `$env:SIGNAL_SECRET="dev-cluster-secret-16b"; .\signal.exe -addr 127.0.0.1:8888 -dev`

在浏览器打开 `http://localhost:8888/#homeserver`，按提示输入 `change-me` 即可直连本地 `8080` 服务。

**想把某个页面或文件夹临时分享给朋友？** 连上后直接点击浏览器右下角悬浮球 → **「分享链接」**，选好有效期、路径和只读权限即可一键生成或随时撤销（无需敲命令行，也无需泄露主密码）。

---

## 3. 正式部署到公网与内网

正式环境需要公网域名与 HTTPS 证书（**2 个域名**，或 **1 个域名 + 泛域名证书**）。按你手里的条件直接点击下方预设，填入域名和内网地址即可导出文件：

| 你的场景 | 隔离档位 | 一键打开预设配置 |
| :--- | :--- | :--- |
| 有 2 个不同主域名 + 泛域名证书（最推荐） | **Tier 1 跨站通配符**（无提示条） | [双域名 + 泛域证书（推荐）](./config-generator?preset=tier1-dual-domain) |
| 只有 1 个主域名 + 泛域名证书（个人自用） | **Tier 2 同站通配符**（顶部有可关闭提示条） | [单域名 + 泛域证书](./config-generator?preset=tier2-single-domain) |
| 有 2 个普通域名，没有泛域名证书 | **Tier 2 固定单域跨站**（顶部有可关闭提示条） | [双普通域名（无泛域证书）](./config-generator?preset=tier2-no-wildcard) |
| 只读分享本地文件 / 目录，并给他人临时链接 | 可选任意档位 | [只读分享本地文件 / 目录](./config-generator?preset=file-share) |

正式启动前，建议先执行 `signal -config server.yaml -check` 与 `agent -config agent.yaml -check` 校验配置字段、域名策略与证书路径（只校验不落盘）。

> [!TIP]
> **我有好几个内网服务（NAS、Home Assistant、影音库、面板）怎么办？**
> 最简单的做法是共用同一台公网信令 VPS，在内网为每个服务各跑一个轻量 Agent 并起不同 `-id`（如 `#nas`、`#ha`、`#jellyfin`）；如果想收口到单个入口再按路径分发，也可搭配本机 Nginx / Caddy，详见 [Agent 典型用例](./agent-use-cases)。

---

## 4. 下一步

- 搞懂为什么需要“门户域名 + 沙箱域名”与 DNS 配置：[生产部署与域名规划](./deployment)。
- 查看单个参数说明：[Agent 与信令服务端配置参考](./agent-configuration)。
- 遇到无法连接（对称 NAT / TURN）、证书报错或启动失败：[故障排查与常见问题](./troubleshooting)。
- 了解安全边界与浏览器支持：[安全机制与密码学边界](./security) / [浏览器兼容性矩阵](./browser-compatibility)。
