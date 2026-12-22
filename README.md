> **自用声明**
>
> **本仓库为个人自用规则构建库，规则列表、目录结构及分流文件随时可能根据个人需求调整、重命名或删除，不保证向后兼容性，也不提供任何技术支持。**

自动化规则转换与同步仓库，定期从上游拉取规则并生成 **Surge**、**Loon**、**Quantumult X**、**Clash (mihomo)** 和 **sing-box** 原生可用的静态规则文件。

## 上游致谢

- 所有规则数据均自动同步自 **[SukkaW/Surge](https://github.com/SukkaW/Surge)**（[ruleset.skk.moe](https://ruleset.skk.moe)），遵循上游 **AGPL-3.0** 开源协议。感谢原作者 Sukka 的长期维护与分享。

## 目录说明

- `dist/surge/{domainset,non_ip,ip}/`：Surge 原生规则（`domainset/` 保持 `.conf` 纯域名格式，其余为 `.list`）。
- `dist/loon/{domainset,non_ip,ip,bundle}/`：Loon `.list` 规则，其中 `bundle/` 自动合并了同名 `domainset` 与 `non_ip` 规则。
- `dist/qx/{domainset,non_ip,ip,bundle}/`：Quantumult X `.list` 规则，其中 `bundle/` 自动合并了同名 `domainset` 与 `non_ip` 规则。
- `dist/clash/{domainset,non_ip,ip}/`：Clash (mihomo) `format: text` `.list` 规则，其中 `domainset/` 为 `behavior: domain`（`+.domain` / 精确域名），`non_ip/` 为 `behavior: classical`（自动过滤 `USER-AGENT`、`URL-REGEX`、`PROCESS-NAME` 及 `IP-ASN`），`ip/` 为 `behavior: ipcidr`（纯 CIDR，自动过滤 `IP-ASN`）。
- `dist/sing-box/{domainset,non_ip,ip,bundle}/`：sing-box `format: source`（`version: 2`，适配 1.10+ 且经 `sing-box rule-set compile` 可直接输出 v2 优化 `.srs`）`.json` 规则集，其中 `domainset/` 仅含 `domain` / `domain_suffix`，`non_ip/` 仅含非 IP 域名规则（自动将含通配符的 `DOMAIN-WILDCARD` 转换为 `domain_regex`、纯字面量归入 `domain`，并过滤 `IP-CIDR`、`IP-CIDR6`、`IP-ASN`、`USER-AGENT`、`URL-REGEX`、`PROCESS-NAME`、`DEST-PORT` 及复合 `AND` 等，可直接安全用于 `dns.rules` 与 `resolve` 前的路由匹配；空结果集自动跳过），`ip/` 仅含规范化后的 `ip_cidr`（自动过滤 `IP-ASN`），`bundle/` 自动合并了同名 `domainset` 与 `non_ip` 规则并清理被 `domain_suffix` 覆盖的冗余 `domain`。

## 本地运行

仅依赖 Python 3.11+ 标准库（零第三方依赖）：

```bash
python -m unittest discover -s tests -v
python -m scripts.build --dry-run
python -m scripts.build
```

## 快速引用示例（精简白名单模式）

> [!IMPORTANT]
> 请务必遵守 **非 IP 规则在前、IP 规则在后** 的顺序，避免域名请求过早触发 IP 规则导致额外的本地 DNS 解析。

### Surge

```ini
[Rule]
# 非 IP 规则在前
DOMAIN-SET,https://raw.githubusercontent.com/sandwicher/ruleset/main/dist/surge/domainset/reject.conf,REJECT
DOMAIN-SET,https://raw.githubusercontent.com/sandwicher/ruleset/main/dist/surge/domainset/cdn.conf,PROXY
RULE-SET,https://raw.githubusercontent.com/sandwicher/ruleset/main/dist/surge/non_ip/reject.list,REJECT
RULE-SET,https://raw.githubusercontent.com/sandwicher/ruleset/main/dist/surge/non_ip/cdn.list,PROXY
RULE-SET,https://raw.githubusercontent.com/sandwicher/ruleset/main/dist/surge/non_ip/domestic.list,DIRECT
RULE-SET,https://raw.githubusercontent.com/sandwicher/ruleset/main/dist/surge/non_ip/direct.list,DIRECT

# IP 规则在后
RULE-SET,https://raw.githubusercontent.com/sandwicher/ruleset/main/dist/surge/ip/lan.list,DIRECT
RULE-SET,https://raw.githubusercontent.com/sandwicher/ruleset/main/dist/surge/ip/china_ip.list,DIRECT
FINAL,PROXY,dns-failed
```

### Loon

```ini
[Rule]
# 非 IP 规则在前（可直接订阅 bundle/ 合并规则）
RULE-SET,https://raw.githubusercontent.com/sandwicher/ruleset/main/dist/loon/bundle/reject.list,REJECT
RULE-SET,https://raw.githubusercontent.com/sandwicher/ruleset/main/dist/loon/bundle/cdn.list,PROXY
RULE-SET,https://raw.githubusercontent.com/sandwicher/ruleset/main/dist/loon/non_ip/domestic.list,DIRECT
RULE-SET,https://raw.githubusercontent.com/sandwicher/ruleset/main/dist/loon/non_ip/direct.list,DIRECT

# IP 规则在后
RULE-SET,https://raw.githubusercontent.com/sandwicher/ruleset/main/dist/loon/ip/lan.list,DIRECT
RULE-SET,https://raw.githubusercontent.com/sandwicher/ruleset/main/dist/loon/ip/china_ip.list,DIRECT
FINAL,PROXY
```

### Quantumult X

```ini
[filter_remote]
# 非 IP 规则在前（可直接订阅 bundle/ 合并规则）
https://raw.githubusercontent.com/sandwicher/ruleset/main/dist/qx/bundle/reject.list, tag=Reject, force-policy=reject, enabled=true
https://raw.githubusercontent.com/sandwicher/ruleset/main/dist/qx/bundle/cdn.list, tag=CDN, force-policy=proxy, enabled=true
https://raw.githubusercontent.com/sandwicher/ruleset/main/dist/qx/non_ip/domestic.list, tag=Domestic, force-policy=direct, enabled=true
https://raw.githubusercontent.com/sandwicher/ruleset/main/dist/qx/non_ip/direct.list, tag=Direct, force-policy=direct, enabled=true

# IP 规则在后
https://raw.githubusercontent.com/sandwicher/ruleset/main/dist/qx/ip/lan.list, tag=LAN, force-policy=direct, enabled=true
https://raw.githubusercontent.com/sandwicher/ruleset/main/dist/qx/ip/china_ip.list, tag=ChinaIP, force-policy=direct, enabled=true

[filter_local]
final, proxy
```

### Clash (mihomo)

```yaml
rule-providers:
  reject_drop:
    type: http
    behavior: classical
    format: text
    url: https://raw.githubusercontent.com/sandwicher/ruleset/main/dist/clash/non_ip/reject-drop.list
    path: ./ruleset/non_ip/reject-drop.list
    interval: 86400
  cdn_domain:
    type: http
    behavior: domain
    format: text
    url: https://raw.githubusercontent.com/sandwicher/ruleset/main/dist/clash/domainset/cdn.list
    path: ./ruleset/domainset/cdn.list
    interval: 86400
  china_ip:
    type: http
    behavior: ipcidr
    format: text
    url: https://raw.githubusercontent.com/sandwicher/ruleset/main/dist/clash/ip/china_ip.list
    path: ./ruleset/ip/china_ip.list
    interval: 86400

rules:
  - RULE-SET,reject_drop,REJECT-DROP
  - RULE-SET,cdn_domain,PROXY
  - RULE-SET,china_ip,DIRECT
  - MATCH,PROXY
```

### sing-box

> [!NOTE]
> - **版本与前置条件**：路由规则 `action` 语法需要 `sing-box >= 1.11.0`；`>= 1.12.0` 需同时配置 `dns` 与 `route.default_domain_resolver`；`>= 1.14.0` 建议配合 `http_clients` + `route.default_http_client`（替代已弃用的 `download_detour`）拉取远程规则集。
> - **规则顺序**：顶部 `{"action": "sniff"}` 后紧接 `{"protocol": "dns", "action": "hijack-dns"}` 以劫持 TUN/透明代理 DNS 流量；`non_ip/global.json` 应置于 `domestic` / `direct` 之后、`{"action": "resolve"}` 之前（避免 `global` 中的裸 TLD 后缀误截断直连规则，同时确保已知境外域名直接交由 `PROXY` 远端解析，防止 `resolve` 本地解析失败中断连接）；IP 阶段直接使用内置 `ip_is_private` 与双栈 `china_ip` + `china_ip_ipv6`。
> - **内存提示**：`bundle/reject.json`（`format: "source"`）体积约 4.8 MB，在 iOS NetworkExtension（50 MB 内存限制）等受限环境建议改用轻量的 `non_ip/reject-drop.json` / `non_ip/reject-no-drop.json`，或先用 `sing-box rule-set compile` 编译为 `.srs` 二进制规则集。

```json
{
  "route": {
    "default_domain_resolver": "dns_direct",
    "rule_set": [
      {
        "tag": "reject",
        "type": "remote",
        "format": "source",
        "url": "https://raw.githubusercontent.com/sandwicher/ruleset/main/dist/sing-box/bundle/reject.json"
      },
      {
        "tag": "cdn",
        "type": "remote",
        "format": "source",
        "url": "https://raw.githubusercontent.com/sandwicher/ruleset/main/dist/sing-box/bundle/cdn.json"
      },
      {
        "tag": "global",
        "type": "remote",
        "format": "source",
        "url": "https://raw.githubusercontent.com/sandwicher/ruleset/main/dist/sing-box/non_ip/global.json"
      },
      {
        "tag": "domestic",
        "type": "remote",
        "format": "source",
        "url": "https://raw.githubusercontent.com/sandwicher/ruleset/main/dist/sing-box/non_ip/domestic.json"
      },
      {
        "tag": "direct",
        "type": "remote",
        "format": "source",
        "url": "https://raw.githubusercontent.com/sandwicher/ruleset/main/dist/sing-box/non_ip/direct.json"
      },
      {
        "tag": "china_ip",
        "type": "remote",
        "format": "source",
        "url": "https://raw.githubusercontent.com/sandwicher/ruleset/main/dist/sing-box/ip/china_ip.json"
      },
      {
        "tag": "china_ip_ipv6",
        "type": "remote",
        "format": "source",
        "url": "https://raw.githubusercontent.com/sandwicher/ruleset/main/dist/sing-box/ip/china_ip_ipv6.json"
      }
    ],
    "rules": [
      {
        "action": "sniff"
      },
      {
        "protocol": "dns",
        "action": "hijack-dns"
      },
      {
        "rule_set": ["reject"],
        "action": "reject"
      },
      {
        "rule_set": ["cdn"],
        "action": "route",
        "outbound": "PROXY"
      },
      {
        "rule_set": ["domestic", "direct"],
        "action": "route",
        "outbound": "DIRECT"
      },
      {
        "rule_set": ["global"],
        "action": "route",
        "outbound": "PROXY"
      },
      {
        "action": "resolve"
      },
      {
        "ip_is_private": true,
        "action": "route",
        "outbound": "DIRECT"
      },
      {
        "rule_set": ["china_ip", "china_ip_ipv6"],
        "action": "route",
        "outbound": "DIRECT"
      }
    ],
    "final": "PROXY"
  }
}
```
