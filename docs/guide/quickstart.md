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
| **访客浏览器** | 任意电脑或手机上的标准浏览器 | 打开 `https://你的门户域名/#节点代号`，输入口令后直接 P2P 访问，**无需安装软件** |

---

## 2. 本机 2 分钟体验（无需域名和服务器）

先在本机跑通全流程：从 [GitHub Releases](https://github.com/BeingNoAbility/WebRTC-Gateway/releases) 下载对应平台的 `signal` 与 `agent` 二进制（若从源码构建，先在仓库根目录执行 `make build`），然后在终端运行：

```bash
# 终端 1：启动本机信令服务端（-dev 仅用于本机回环；密钥不少于 16 字节）
SIGNAL_SECRET=dev-cluster-secret-16b \
./bin/signal -addr 127.0.0.1:8888 -dev

# 终端 2：启动一个待代理的本地测试服务（若你已有 8080 等本地服务可跳过此步）
python3 -m http.server 8080 --bind 127.0.0.1

# 终端 3：启动 Agent 代理本地服务（分享文件夹时把 -target 换成 -dir /srv/share）
SIGNAL_SECRET=dev-cluster-secret-16b \
ACCESS_SECRET=change-me \
./bin/agent \
  -id homeserver \
  -signal ws://127.0.0.1:8888/ws \
  -target http://127.0.0.1:8080
```

在浏览器打开 `http://localhost:8888/#homeserver`，按提示输入 `change-me` 即可直连本地 `8080` 服务。

---

## 3. 正式部署到公网与内网

正式环境需要公网域名与 HTTPS 证书。按你手里的条件直接点击下方预设，在生成器里填入你的域名和内网地址即可导出文件：

| 你的场景 | 隔离档位 | 一键打开预设配置 |
| :--- | :--- | :--- |
| 有 2 个不同主域名 + 泛域名证书（最推荐） | **Tier 1 跨站通配符**（无提示条） | [NAS / Web 应用（双域名 + Nginx）](./config-generator?preset=nas-tier1-nginx) |
| 只有 1 个主域名 + 泛域名证书（自用） | **Tier 2 同站通配符**（顶部有可关闭提示条） | [TrueNAS / PVE 后台（单域名 + 自签 HTTPS）](./config-generator?preset=truenas-single-domain) |
| 有 2 个普通域名，没有泛域名证书 | **Tier 2 固定单域跨站**（顶部有可关闭提示条） | [双普通域名 + Caddy](./config-generator?preset=no-wildcard-caddy) |
| 只读分享本地文件夹，并给他人临时链接 | 可选任意档位 | [只读目录分享 + 临时外链](./config-generator?preset=file-share) |

正式启动前，建议先执行 `signal -config server.yaml -check` 与 `agent -config agent.yaml -check` 校验配置字段、域名策略与证书路径（只校验不落盘）。

---

## 4. 下一步

- 了解域名、DNS 记录与两档沙箱的区别：[生产部署与域名规划](./deployment)。
- 查看单个参数说明：[Agent 与信令服务端配置参考](./agent-configuration)。
- 遇到无法连接、证书报错或跨网打洞问题：[故障排查与常见问题](./troubleshooting)。
- 了解安全边界与浏览器支持：[安全机制与密码学边界](./security) / [浏览器兼容性矩阵](./browser-compatibility)。
