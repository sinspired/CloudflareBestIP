# Third-party notices

`worker-api.js` 是 CloudflareBestIP 自行维护的 Worker 实现。本目录没有包含、复制或在部署时下载 CMLiu、ToiCF 或其它项目的 Worker 源码。

实现参考了以下项目公开展示的检测行为和 API 结构：

- CMLiu / CF-Workers-CheckProxyIP：<https://github.com/cmliu/CF-Workers-CheckProxyIP>
- ToiCF / CF-Workers-CheckProxyIP：<https://github.com/ToiCF/CF-Workers-CheckProxyIP>

CloudflareBestIP 使用 Cloudflare Workers 官方提供的 `node:net` 和 `node:tls` 运行时 API 实现出站 TCP / TLS 探测；其中 `node:net` 底层使用 `cloudflare:sockets` 建立 TCP 连接。相关运行时能力及使用条件以 Cloudflare 文档为准：<https://developers.cloudflare.com/workers/runtime-apis/nodejs/net/>、<https://developers.cloudflare.com/workers/runtime-apis/nodejs/tls/>。
