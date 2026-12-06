# Expo-scan

> 一条命令，体检你自己的暴露面。

Expo-scan 检查**你自己的**服务器 / 家庭网络 / 容器的常见暴露风险：端口、管理界面、
TLS 证书、安全响应头、Docker 配置。每条结论都带证据和修复建议，**不做漏洞利用**。

```bash
$ python -m expo_scan 127.0.0.1:8888

Expo-scan 0.1.0
目标: 127.0.0.1:8888

· 127.0.0.1（loopback）
· 开放端口: 8888

── HIGH ──
🟠 127.0.0.1:8888  暴露了 Jupyter Notebook 管理界面
   编号: EXPO-HTTP-FINGERPRINT
   证据: HTTP 200，标题/响应头命中 Jupyter Notebook
   修复: 加认证并限制来源 IP；非必要不要对公网开放

🟠 127.0.0.1:8888  Jupyter 端口开放
   编号: EXPO-PORT-8888
   证据: TCP 端口开放
   修复: 加 token/密码，或只监听 127.0.0.1

── LOW ──
🟢 127.0.0.1:8888  缺少 4 个安全响应头
   编号: EXPO-HTTP-HEADERS
   证据: 缺少：CSP, X-Frame-Options, X-Content-Type-Options, Referrer-Policy
   修复: 在反向代理或应用里补齐安全响应头

🟢 127.0.0.1:8888  明文 HTTP 没有跳转到 HTTPS
   编号: EXPO-HTTP-NO-REDIRECT
   证据: HTTP 200，Location=无
   修复: 把所有 HTTP 请求 301 到 HTTPS

汇总: HIGH 2 · LOW 3
```

## 检查什么

| 类别 | 内容 |
|---|---|
| 端口暴露 | **56 个**常见风险端口（Redis / MongoDB / Docker API / Jupyter / Ollama / K8s / etcd / Vault / Webmin…），只做一次 TCP connect |
| 服务指纹 | 标题与响应头识别管理界面（Grafana、Portainer、Kibana、Jenkins、RabbitMQ…） |
| 安全响应头 | HSTS、CSP、X-Frame-Options、X-Content-Type-Options、Referrer-Policy |
| HTTP 细节 | 明文未跳转 HTTPS、Cookie 缺 Secure/HttpOnly/SameSite、CORS 通配、目录列表、版本泄露 |
| 敏感路径 | `--deep` 时检查 `/.git/config`、`/.env`、`/server-status`、`/actuator/env`、`/phpinfo.php`（命中特征才报） |
| TLS | 证书是否可信 / 过期时间 / 是否仍支持 TLS 1.0–1.1 / 弱加密套件 |
| Banner | SSH / FTP / SMTP 等文本协议的版本横幅 |
| Docker | docker.sock 挂载、privileged、host 网络、root 用户、端口发布到 0.0.0.0 |
| 本机监听 | Linux `/proc/net/tcp`：哪些服务绑在所有网卡上（含 IPv6） |

## 安装

```bash
# 方式一：pipx（推荐，隔离环境）
pipx install git+https://github.com/Zmjjkk0611/expo-scan

# 方式二：从源码
git clone https://github.com/Zmjjkk0611/expo-scan
cd expo-scan && pip install -e .
```

零第三方依赖，Python 3.9+。

## 用法

```bash
expo-scan                          # 默认扫本机常见端口
expo-scan 127.0.0.1:8888           # 只扫一个端口
expo-scan 192.168.1.10 --ports 80,443,8080
expo-scan 192.168.1.10 --md report.md --json
```

常见参数：

| 参数 | 作用 |
|---|---|
| `--ports` | 自定义端口，支持 `80,443,8000-8010` |
| `--workers` | 并发连接数，默认 64 |
| `--deep` | 额外检查固定敏感路径（不做枚举） |
| `--fail-on` | 达到该级别就返回 1（默认 high） |
| `--json` | 机器可读输出 |
| `--md PATH` | 同时写一份 Markdown 报告 |
| `--no-http` / `--no-docker` / `--no-local` | 跳过对应检查 |
| `--authorized` | 确认对公网目标有授权（默认拒绝扫公网） |

退出码：默认 `0` 没有 HIGH/CRITICAL，`1` 有高危项，`2` 用法/目标错误。
用 `--fail-on medium` 可以更严格，适合放进 CI。

## 性能

| 场景 | 耗时 |
|---|---|
| 本机 56 个端口（全部拒绝） | ~0.3s |
| 不可达主机 56 个端口（全部超时） | ~0.9s |
| `--deep` 5 个敏感路径 | 并发请求，约 1 个超时周期 |

端口扫描并发（默认 64），HTTP/TLS 按端口并发，敏感路径 5 路并发。

## 安全边界（重要）

- **只扫你拥有或获授权的资产**。默认只允许回环/内网地址；公网目标必须显式 `--authorized`。
- 只做 **TCP connect + 一次 `GET /` + TLS 握手**，不爆破、不利用、不提交任何数据。
- 不跟随跳转、不访问跳转后的第三方站点。
- Docker 检查只读本机 `docker ps` / `docker inspect`。

## 局限（诚实版）

- 不是漏洞扫描器：不判断 CVE，不验证未授权访问，不做目录爆破。
- `--deep` 只请求 5 个固定路径，不是路径枚举。
- 服务指纹靠标题/响应头，改过 banner 就识别不到。
- 端口表是常见服务，冷门端口需要 `--ports` 指定。
- 本机监听面解析依赖 Linux `/proc`，macOS/Windows 上自动跳过。

## 开发

```bash
python -m unittest discover -s tests -v   # 39 个离线测试
python examples/demo_server.py            # 起一个“裸奔 Jupyter”演示
python -m expo_scan 127.0.0.1:8888 --no-docker
```

## 路线图

- [ ] 配置文件（`.expo-scan.toml`）与忽略规则
- [ ] 对比上次结果，只报新增暴露
- [ ] HTML 报告 / 截图
- [ ] mDNS / 局域网设备发现（仍是自有网络）

## 许可

MIT
