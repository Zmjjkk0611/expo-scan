# Changelog

## v0.2.0

### 新增暴露面

- 端口目录 27 → **56**：Kubernetes API / Kubelet、etcd、Vault、RabbitMQ、Webmin、
  RDP、VNC、NFS、MSSQL、Oracle、Solr、ActiveMQ、WebLogic、AJP、Plex/Jellyfin 等
- HTTP：明文未跳转 HTTPS、Cookie 缺少 Secure/HttpOnly/SameSite、CORS 通配、
  `--deep` 固定敏感路径（`/.git/config`、`/.env`、`/server-status`、
  `/actuator/env`、`/phpinfo.php`，命中特征才报）
- Banner：SSH / FTP / SMTP / POP3 / IMAP 等文本协议版本横幅
- Docker：容器以 root 运行、`docker.sock` 作为目标路径挂载
- CLI：`--deep`、`--workers`、`--fail-on`

### 修复

- **IPv6 监听地址解码错误**（`/proc/net/tcp6` 的 32 位字按主机字节序解析）
- `host:` 这类结尾冒号的目标被当成主机名
- TLS 校验成功时不再二次握手取证书

### 性能

- 端口探测默认 64 并发；同机 56 端口约 0.3s，不可达主机约 0.9s
- HTTP/TLS 按端口并发，`--deep` 的 5 个路径并发请求
- DNS 解析在单次运行内缓存

### 测试

- 30 → **39** 个离线用例（IPv6、banner、CORS/Cookie、跳转、deep、Docker root）
