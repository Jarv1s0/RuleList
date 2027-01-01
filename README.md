# RuleList 规则产物

生成时间：2027-01-01 08:57:16（北京时间 UTC+08:00）

## 产物列表

### SteamCN

- Behavior: `domain`
- Sources: `3`
- `clash/SteamCN.txt`：28 lines，645 bytes，https://github.com/Jarv1s0/RuleList/raw/release/clash/SteamCN.txt
- `clash/SteamCN.mrs`：515 bytes，https://github.com/Jarv1s0/RuleList/raw/release/clash/SteamCN.mrs
- `loon/SteamCN.lsr`：28 lines，931 bytes，https://github.com/Jarv1s0/RuleList/raw/release/loon/SteamCN.lsr

### ad

- Behavior: `domain`
- Sources: `4`
- `clash/ad.txt`：253493 lines，5794340 bytes，https://github.com/Jarv1s0/RuleList/raw/release/clash/ad.txt
- `clash/ad.mrs`：2389293 bytes，https://github.com/Jarv1s0/RuleList/raw/release/clash/ad.mrs
- `loon/ad.lsr`：253493 lines，8836256 bytes，https://github.com/Jarv1s0/RuleList/raw/release/loon/ad.lsr

### cnIP

- Behavior: `ipcidr`
- Sources: `2`
- `clash/cnIP.txt`：5435 lines，87288 bytes，https://github.com/Jarv1s0/RuleList/raw/release/clash/cnIP.txt
- `clash/cnIP.mrs`：24759 bytes，https://github.com/Jarv1s0/RuleList/raw/release/clash/cnIP.mrs
- `loon/cnIP.lsr`：5435 lines，132085 bytes，https://github.com/Jarv1s0/RuleList/raw/release/loon/cnIP.lsr

## Mihomo rule-providers 配置

```yaml
rule-providers:
  SteamCN:
    type: http
    behavior: domain
    format: mrs
    url: "https://github.com/Jarv1s0/RuleList/raw/release/clash/SteamCN.mrs"
    path: ./ruleset/SteamCN.mrs
    interval: 86400
  ad:
    type: http
    behavior: domain
    format: mrs
    url: "https://github.com/Jarv1s0/RuleList/raw/release/clash/ad.mrs"
    path: ./ruleset/ad.mrs
    interval: 86400
  cnIP:
    type: http
    behavior: ipcidr
    format: mrs
    url: "https://github.com/Jarv1s0/RuleList/raw/release/clash/cnIP.mrs"
    path: ./ruleset/cnIP.mrs
    interval: 86400
```

## Loon 远程规则配置

```ini
[Rule]
RULE-SET,https://github.com/Jarv1s0/RuleList/raw/release/loon/SteamCN.lsr,POLICY
RULE-SET,https://github.com/Jarv1s0/RuleList/raw/release/loon/ad.lsr,POLICY
RULE-SET,https://github.com/Jarv1s0/RuleList/raw/release/loon/cnIP.lsr,POLICY,no-resolve
```
