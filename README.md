# RuleList 规则产物

生成时间：2026-12-31 10:40:45（北京时间 UTC+08:00）

## 产物列表

### SteamCN

- Behavior: `domain`
- Sources: `3`
- `SteamCN.txt`：28 lines，645 bytes，https://github.com/Jarv1s0/RuleList/raw/release/rules/SteamCN.txt
- `SteamCN.mrs`：515 bytes，https://github.com/Jarv1s0/RuleList/raw/release/rules/SteamCN.mrs
- `SteamCN.lsr`：28 lines，931 bytes，https://github.com/Jarv1s0/RuleList/raw/release/rules/SteamCN.lsr

### ad

- Behavior: `domain`
- Sources: `4`
- `ad.txt`：253043 lines，5784835 bytes，https://github.com/Jarv1s0/RuleList/raw/release/rules/ad.txt
- `ad.mrs`：2384533 bytes，https://github.com/Jarv1s0/RuleList/raw/release/rules/ad.mrs
- `ad.lsr`：253043 lines，8821351 bytes，https://github.com/Jarv1s0/RuleList/raw/release/rules/ad.lsr

### cnIP

- Behavior: `ipcidr`
- Sources: `2`
- `cnIP.txt`：5432 lines，87171 bytes，https://github.com/Jarv1s0/RuleList/raw/release/rules/cnIP.txt
- `cnIP.mrs`：24866 bytes，https://github.com/Jarv1s0/RuleList/raw/release/rules/cnIP.mrs
- `cnIP.lsr`：5432 lines，131932 bytes，https://github.com/Jarv1s0/RuleList/raw/release/rules/cnIP.lsr

## Mihomo rule-providers 配置

```yaml
rule-providers:
  SteamCN:
    type: http
    behavior: domain
    format: mrs
    url: "https://github.com/Jarv1s0/RuleList/raw/release/rules/SteamCN.mrs"
    path: ./ruleset/SteamCN.mrs
    interval: 86400
  ad:
    type: http
    behavior: domain
    format: mrs
    url: "https://github.com/Jarv1s0/RuleList/raw/release/rules/ad.mrs"
    path: ./ruleset/ad.mrs
    interval: 86400
  cnIP:
    type: http
    behavior: ipcidr
    format: mrs
    url: "https://github.com/Jarv1s0/RuleList/raw/release/rules/cnIP.mrs"
    path: ./ruleset/cnIP.mrs
    interval: 86400
```

## Loon 远程规则配置

```ini
[Rule]
RULE-SET,https://github.com/Jarv1s0/RuleList/raw/release/rules/SteamCN.lsr,POLICY
RULE-SET,https://github.com/Jarv1s0/RuleList/raw/release/rules/ad.lsr,POLICY
RULE-SET,https://github.com/Jarv1s0/RuleList/raw/release/rules/cnIP.lsr,POLICY,no-resolve
```
