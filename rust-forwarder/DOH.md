# DNS over HTTPS

DNS上游现在可混用数值IP:端口与HTTPS URL，例如：

```text
https://dns.alidns.com/dns-query,https://doh.pub/dns-query
```

旧的UDP/TCP端点配置继续可读，程序不会自动改写用户设置。最多4个端点，依次尝试。只有用户明确列出明文端点时才可能使用明文备用；全部为DoH时，失败不会隐式降级到默认53端口。

实现采用RFC8484的二进制POST，Content-Type/Accept为application/dns-message，HTTPS证书与主机名校验保持开启。禁用重定向与环境代理继承，复用连接池，连接超时3秒、请求总超时5秒、响应上限16KiB；收到响应后仍验证DNS ID、问题、类型和报文边界。DoH服务器域名首次解析仍依赖系统DNS；尚未提供自定义bootstrap地址。DoH保护上游查询传输，不会自动让手机原生支持IPv6，也不阻止手机应用自带DoH绕过热点DNS。

```powershell
.\rust-forwarder\target\release\hotspot-forwarder.exe config set --dns-servers https://dns.alidns.com/dns-query,https://doh.pub/dns-query
.\rust-forwarder\target\release\hotspot-forwarder.exe dns-probe --servers https://dns.alidns.com/dns-query
```

修改运行配置前先停止手机接管，保存后下次启动生效。dns-probe只发DNS查询，不安装驱动、不改Windows DNS。

自动TLS测试使用临时生成的本地证书与回环服务器，信任仅加到该测试HTTP客户端，不安装系统证书。覆盖正确TLS、未知证书拒绝、主机名不匹配拒绝、重定向拒绝、错误媒体类型、超长和截断响应。手机不在期间没有重新进行手机验收。

参考：[RFC8484](https://www.rfc-editor.org/rfc/rfc8484.html)、[reqwest ClientBuilder](https://docs.rs/reqwest/0.12.28/reqwest/struct.ClientBuilder.html)。
