# clash-rules-mrs

基于 [Loyalsoldier/clash-rules](https://github.com/Loyalsoldier/clash-rules) 纯文本规则集，每日定时同步并编译为 **Mihomo (Clash.Meta)** 原生二进制规则集（`.mrs` 格式）。

## 特性

- **二进制编译**：体积缩减 60% ~ 80%，降低内存占用与解析耗时。
- **自动发布**：每天北京时间 07:00（UTC 23:00）计划同步上游。更新主分支上的固定清单、构建脚本或发布工作流时也会构建。
- **结构规范**：源码保存在 `raw/<source>/`，构建产物输出至 `out/<source>/`。

## Bybit 和 Binance 固定直连

每次构建都会把[固定域名清单](rules/exchange-direct.txt)合入 `direct.mrs`，并从 `proxy.mrs`、`gfw.mrs` 和 `greatfire.mrs` 移除对应条目。清单覆盖官网、API、行情 WebSocket、静态资源及地区站点。原有广告拦截规则保留。

已订阅本仓库 `direct.mrs` 的用户可直接更新规则集。当代理规则排在直连规则之前，建议额外订阅 [exchange-direct.mrs](https://raw.githubusercontent.com/Forlooong/clash-rules-mrs/release/loyalsoldier/exchange-direct.mrs)，将下面的两部分合并到现有配置。把直连规则放在广告拦截之后、代理规则和 `MATCH` 之前。这样即使 `proxy` 包含整个 `github.io`，也只有清单中的 `bybit-exchange.github.io` 会优先直连。

```yaml
rule-providers:
  exchange-direct:
    type: http
    behavior: domain
    format: mrs
    url: "https://raw.githubusercontent.com/Forlooong/clash-rules-mrs/release/loyalsoldier/exchange-direct.mrs"
    path: ./ruleset/exchange-direct.mrs
    interval: 86400

rules:
  - RULE-SET,exchange-direct,DIRECT
```

维护时修改 `rules/exchange-direct.txt`，例如 `+.bybit.com` 匹配根域和所有子域，`bybit.ada.support` 仅匹配该主机。使用 Bash、curl、Python 3 和 Mihomo，执行 `bash scripts/build.sh` 即可在本地构建。脚本会用 Mihomo 回读改动过的 MRS，发现差异时停止发布。

---

## 推荐配置（白名单：绕过大陆模式）

适用于绝大多数“国内流量直连、其余流量走代理”的分流场景：

```yaml
rule-providers:
  private:
    type: http
    behavior: domain
    format: mrs
    url: "https://raw.githubusercontent.com/Forlooong/clash-rules-mrs/release/loyalsoldier/private.mrs"
    path: ./ruleset/private.mrs
    interval: 86400

  lancidr:
    type: http
    behavior: ipcidr
    format: mrs
    url: "https://raw.githubusercontent.com/Forlooong/clash-rules-mrs/release/loyalsoldier/lancidr.mrs"
    path: ./ruleset/lancidr.mrs
    interval: 86400

  direct:
    type: http
    behavior: domain
    format: mrs
    url: "https://raw.githubusercontent.com/Forlooong/clash-rules-mrs/release/loyalsoldier/direct.mrs"
    path: ./ruleset/direct.mrs
    interval: 86400

  cncidr:
    type: http
    behavior: ipcidr
    format: mrs
    url: "https://raw.githubusercontent.com/Forlooong/clash-rules-mrs/release/loyalsoldier/cncidr.mrs"
    path: ./ruleset/cncidr.mrs
    interval: 86400

rules:
  - RULE-SET,private,DIRECT
  - RULE-SET,lancidr,DIRECT,no-resolve
  - RULE-SET,direct,DIRECT
  - RULE-SET,cncidr,DIRECT
  - GEOIP,CN,DIRECT
  - MATCH,PROXY
```

---

## 规则集列表 (Loyalsoldier 源)

| 规则名称 | 规则类型 | 格式 | 订阅路径 | 说明 |
| :--- | :--- | :--- | :--- | :--- |
| `exchange-direct` | `domain` | `mrs` | `loyalsoldier/exchange-direct.mrs` | Bybit 和 Binance 固定直连 |
| `direct` | `domain` | `mrs` | `loyalsoldier/direct.mrs` | 常用直连域名，含固定清单 |
| `cncidr` | `ipcidr` | `mrs` | `loyalsoldier/cncidr.mrs` | 中国大陆 IPv4/IPv6 段 |
| `private` | `domain` | `mrs` | `loyalsoldier/private.mrs` | 私有网络域名 |
| `lancidr` | `ipcidr` | `mrs` | `loyalsoldier/lancidr.mrs` | 局域网 IP 段 |
| `gfw` | `domain` | `mrs` | `loyalsoldier/gfw.mrs` | GFW 域名列表 |
| `proxy` | `domain` | `mrs` | `loyalsoldier/proxy.mrs` | 常用代理域名 |
| `reject` | `domain` | `mrs` | `loyalsoldier/reject.mrs` | 广告及隐私追踪域名 |
| `apple` | `domain` | `mrs` | `loyalsoldier/apple.mrs` | 苹果常用服务域名 |
| `google` | `domain` | `mrs` | `loyalsoldier/google.mrs` | 谷歌服务域名 |
| `icloud` | `domain` | `mrs` | `loyalsoldier/icloud.mrs` | 苹果 iCloud 域名 |
| `tld-not-cn` | `domain` | `mrs` | `loyalsoldier/tld-not-cn.mrs` | 非 .cn 顶级域名 |
| `telegramcidr` | `ipcidr` | `mrs` | `loyalsoldier/telegramcidr.mrs` | Telegram IP 段 |
| `greatfire` | `domain` | `mrs` | `loyalsoldier/greatfire.mrs` | GreatFire 域名列表 |

---

## 全量 `rule-providers` 订阅模版（按需选用）

```yaml
rule-providers:
  reject:
    type: http
    behavior: domain
    format: mrs
    url: "https://raw.githubusercontent.com/Forlooong/clash-rules-mrs/release/loyalsoldier/reject.mrs"
    path: ./ruleset/reject.mrs
    interval: 86400

  exchange-direct:
    type: http
    behavior: domain
    format: mrs
    url: "https://raw.githubusercontent.com/Forlooong/clash-rules-mrs/release/loyalsoldier/exchange-direct.mrs"
    path: ./ruleset/exchange-direct.mrs
    interval: 86400

  icloud:
    type: http
    behavior: domain
    format: mrs
    url: "https://raw.githubusercontent.com/Forlooong/clash-rules-mrs/release/loyalsoldier/icloud.mrs"
    path: ./ruleset/icloud.mrs
    interval: 86400

  apple:
    type: http
    behavior: domain
    format: mrs
    url: "https://raw.githubusercontent.com/Forlooong/clash-rules-mrs/release/loyalsoldier/apple.mrs"
    path: ./ruleset/apple.mrs
    interval: 86400

  google:
    type: http
    behavior: domain
    format: mrs
    url: "https://raw.githubusercontent.com/Forlooong/clash-rules-mrs/release/loyalsoldier/google.mrs"
    path: ./ruleset/google.mrs
    interval: 86400

  proxy:
    type: http
    behavior: domain
    format: mrs
    url: "https://raw.githubusercontent.com/Forlooong/clash-rules-mrs/release/loyalsoldier/proxy.mrs"
    path: ./ruleset/proxy.mrs
    interval: 86400

  direct:
    type: http
    behavior: domain
    format: mrs
    url: "https://raw.githubusercontent.com/Forlooong/clash-rules-mrs/release/loyalsoldier/direct.mrs"
    path: ./ruleset/direct.mrs
    interval: 86400

  private:
    type: http
    behavior: domain
    format: mrs
    url: "https://raw.githubusercontent.com/Forlooong/clash-rules-mrs/release/loyalsoldier/private.mrs"
    path: ./ruleset/private.mrs
    interval: 86400

  gfw:
    type: http
    behavior: domain
    format: mrs
    url: "https://raw.githubusercontent.com/Forlooong/clash-rules-mrs/release/loyalsoldier/gfw.mrs"
    path: ./ruleset/gfw.mrs
    interval: 86400

  greatfire:
    type: http
    behavior: domain
    format: mrs
    url: "https://raw.githubusercontent.com/Forlooong/clash-rules-mrs/release/loyalsoldier/greatfire.mrs"
    path: ./ruleset/greatfire.mrs
    interval: 86400

  tld-not-cn:
    type: http
    behavior: domain
    format: mrs
    url: "https://raw.githubusercontent.com/Forlooong/clash-rules-mrs/release/loyalsoldier/tld-not-cn.mrs"
    path: ./ruleset/tld-not-cn.mrs
    interval: 86400

  telegramcidr:
    type: http
    behavior: ipcidr
    format: mrs
    url: "https://raw.githubusercontent.com/Forlooong/clash-rules-mrs/release/loyalsoldier/telegramcidr.mrs"
    path: ./ruleset/telegramcidr.mrs
    interval: 86400

  cncidr:
    type: http
    behavior: ipcidr
    format: mrs
    url: "https://raw.githubusercontent.com/Forlooong/clash-rules-mrs/release/loyalsoldier/cncidr.mrs"
    path: ./ruleset/cncidr.mrs
    interval: 86400

  lancidr:
    type: http
    behavior: ipcidr
    format: mrs
    url: "https://raw.githubusercontent.com/Forlooong/clash-rules-mrs/release/loyalsoldier/lancidr.mrs"
    path: ./ruleset/lancidr.mrs
    interval: 86400
```
