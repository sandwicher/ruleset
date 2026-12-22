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
- `dist/sing-box/{domainset,non_ip,ip,bundle}/`：sing-box `format: source`（`version: 2`）`.json` 规则集，其中 `domainset/` 仅含 `domain` / `domain_suffix`，`non_ip/` 自动将 `DOMAIN-WILDCARD` 转换为 `domain_regex` 并过滤 `USER-AGENT`、`URL-REGEX`、`PROCESS-NAME` 及 `IP-ASN`，`ip/` 仅含 `ip_cidr`（自动过滤 `IP-ASN`），`bundle/` 自动合并了同名 `domainset` 与 `non_ip` 规则。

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
> `sing-box` 的 `{"action": "resolve"}` 会在 IP 规则之前对未命中域名执行本地解析，且解析失败时会直接中断连接；因此建议在顶部添加 `{"action": "sniff"}` 以支持 TUN/透明代理域名嗅探，并在 `resolve` 之前引入 `non_ip/global.json`，确保已知境外域名直接交由 `PROXY` 远端解析。

```json
{
  "route": {
    "rule_set": [
      {
        "tag": "reject",
        "type": "remote",
        "format": "source",
        "url": "https://raw.githubusercontent.com/sandwicher/ruleset/main/dist/sing-box/bundle/reject.json",
        "update_interval": "1d"
      },
      {
        "tag": "cdn",
        "type": "remote",
        "format": "source",
        "url": "https://raw.githubusercontent.com/sandwicher/ruleset/main/dist/sing-box/bundle/cdn.json",
        "update_interval": "1d"
      },
      {
        "tag": "global",
        "type": "remote",
        "format": "source",
        "url": "https://raw.githubusercontent.com/sandwicher/ruleset/main/dist/sing-box/non_ip/global.json",
        "update_interval": "1d"
      },
      {
        "tag": "domestic",
        "type": "remote",
        "format": "source",
        "url": "https://raw.githubusercontent.com/sandwicher/ruleset/main/dist/sing-box/non_ip/domestic.json",
        "update_interval": "1d"
      },
      {
        "tag": "direct",
        "type": "remote",
        "format": "source",
        "url": "https://raw.githubusercontent.com/sandwicher/ruleset/main/dist/sing-box/non_ip/direct.json",
        "update_interval": "1d"
      },
      {
        "tag": "lan",
        "type": "remote",
        "format": "source",
        "url": "https://raw.githubusercontent.com/sandwicher/ruleset/main/dist/sing-box/ip/lan.json",
        "update_interval": "1d"
      },
      {
        "tag": "china_ip",
        "type": "remote",
        "format": "source",
        "url": "https://raw.githubusercontent.com/sandwicher/ruleset/main/dist/sing-box/ip/china_ip.json",
        "update_interval": "1d"
      }
    ],
    "rules": [
      {
        "action": "sniff"
      },
      {
        "rule_set": ["reject"],
        "action": "reject"
      },
      {
        "rule_set": ["cdn", "global"],
        "action": "route",
        "outbound": "PROXY"
      },
      {
        "rule_set": ["domestic", "direct"],
        "action": "route",
        "outbound": "DIRECT"
      },
      {
        "action": "resolve"
      },
      {
        "rule_set": ["lan", "china_ip"],
        "action": "route",
        "outbound": "DIRECT"
      }
    ],
    "final": "PROXY"
  }
}
```
