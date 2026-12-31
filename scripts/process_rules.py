#!/usr/bin/env python3
import ipaddress
import json
import os
import re
import sys
from pathlib import Path


def get_clean_domain(domain_str: str) -> str:
    return re.sub(r"^[\+\*\.]+", "", domain_str.strip()).lower()


def domain_matches_target(domain_str: str, target_clean: str) -> bool:
    clean = get_clean_domain(domain_str)
    if not clean or not target_clean:
        return False
    return clean == target_clean or clean.endswith("." + target_clean)


def deduplicate_domains(raw_lines: list[str]) -> list[str]:
    """父域名优先去重：若父域名已存在，则剔除冗余子域名。"""
    sorted_lines = sorted(raw_lines, key=lambda x: (len(get_clean_domain(x)), x))
    roots: set[str] = set()
    result: list[str] = []

    for line in sorted_lines:
        clean = get_clean_domain(line)
        if not clean:
            continue
        parts = clean.split(".")
        is_redundant = clean in roots
        if not is_redundant:
            for i in range(1, len(parts)):
                if ".".join(parts[i:]) in roots:
                    is_redundant = True
                    break
        if not is_redundant:
            result.append(line)
            roots.add(clean)
    return result


def process_domain_rules(raw_lines: list[str], task_conf: dict) -> list[str]:
    rewrite_conf = task_conf.get("rewrite") or {}
    exclude_list = list(task_conf.get("exclude") or [])
    exclude_regex = list(task_conf.get("exclude_regex") or [])
    include_list = list(task_conf.get("include") or [])

    normalized_rewrites: list[tuple[str, str]] = []
    for key, replacement in rewrite_conf.items():
        if replacement is None or not isinstance(replacement, str) or not replacement.strip():
            raise ValueError(
                f"rewrite 配置非法: {key} 的替换值不能为空，请将删除规则写入 exclude"
            )
        target = get_clean_domain(str(key))
        if not target:
            raise ValueError(f"rewrite 匹配键非法: {key}")
        normalized_rewrites.append((target, replacement.strip()))

    domains = [line.strip() for line in raw_lines if line and line.strip()]
    domains.extend(str(item).strip() for item in include_list if item and str(item).strip())

    if normalized_rewrites:
        rewritten: list[str] = []
        for domain in domains:
            replaced = None
            for target, replacement in normalized_rewrites:
                if domain_matches_target(domain, target):
                    replaced = replacement
                    break
            rewritten.append(replaced if replaced is not None else domain)
        domains = rewritten

    if exclude_list:
        exclude_targets = [get_clean_domain(str(item)) for item in exclude_list if str(item).strip()]
        domains = [
            d
            for d in domains
            if not any(domain_matches_target(d, target) for target in exclude_targets)
        ]

    if exclude_regex:
        patterns = [re.compile(str(p)) for p in exclude_regex]
        domains = [d for d in domains if not any(p.search(d) for p in patterns)]

    return deduplicate_domains(domains)


def process_ipcidr_rules(raw_lines: list[str], task_conf: dict) -> list[str]:
    include_list = list(task_conf.get("include") or [])
    exclude_list = list(task_conf.get("exclude") or [])

    candidates = [line.strip() for line in raw_lines if line and line.strip()]
    candidates.extend(str(item).strip() for item in include_list if item and str(item).strip())

    ipv4_nets: list[ipaddress.IPv4Network] = []
    ipv6_nets: list[ipaddress.IPv6Network] = []
    for line in candidates:
        try:
            net = ipaddress.ip_network(line, strict=False)
        except ValueError:
            continue
        if net.version == 4:
            ipv4_nets.append(net)
        else:
            ipv6_nets.append(net)

    merged_v4 = sorted(ipaddress.collapse_addresses(ipv4_nets))
    merged_v6 = sorted(ipaddress.collapse_addresses(ipv6_nets))

    if exclude_list:
        exclude_v4: list[ipaddress.IPv4Network] = []
        exclude_v6: list[ipaddress.IPv6Network] = []
        for item in exclude_list:
            try:
                net = ipaddress.ip_network(str(item).strip(), strict=False)
            except ValueError:
                continue
            if net.version == 4:
                exclude_v4.append(net)
            else:
                exclude_v6.append(net)

        for ex in exclude_v4:
            next_v4: list[ipaddress.IPv4Network] = []
            for net in merged_v4:
                if net.overlaps(ex):
                    if not ex.supernet_of(net):
                        next_v4.extend(net.address_exclude(ex))
                else:
                    next_v4.append(net)
            merged_v4 = sorted(ipaddress.collapse_addresses(next_v4))

        for ex in exclude_v6:
            next_v6: list[ipaddress.IPv6Network] = []
            for net in merged_v6:
                if net.overlaps(ex):
                    if not ex.supernet_of(net):
                        next_v6.extend(net.address_exclude(ex))
                else:
                    next_v6.append(net)
            merged_v6 = sorted(ipaddress.collapse_addresses(next_v6))

    return [str(net) for net in merged_v4] + [str(net) for net in merged_v6]


def render_lsr(behavior: str, rules: list[str]) -> list[str]:
    """将清洗后的规则转换为 Loon .lsr 规则语法。"""
    lsr_lines: list[str] = []
    if behavior == "ipcidr":
        for rule in rules:
            try:
                net = ipaddress.ip_network(rule, strict=False)
            except ValueError:
                continue
            prefix = "IP-CIDR" if net.version == 4 else "IP-CIDR6"
            lsr_lines.append(f"{prefix},{net}")
        return lsr_lines

    for rule in rules:
        value = rule.strip()
        if not value:
            continue
        if "*" in value:
            lsr_lines.append(f"DOMAIN-WILDCARD,{value}")
        elif value.startswith("+.") or value.startswith("."):
            domain = value.lstrip("+.").strip()
            if domain:
                lsr_lines.append(f"DOMAIN-SUFFIX,{domain}")
        else:
            lsr_lines.append(f"DOMAIN,{value}")
    return lsr_lines


def main() -> None:
    if len(sys.argv) not in (4, 6) or (len(sys.argv) == 6 and sys.argv[4] != "--lsr"):
        print(
            "用法: process_rules.py <domain|ipcidr> <input_path> <output_path> [--lsr <lsr_output_path>]",
            file=sys.stderr,
        )
        sys.exit(1)

    behavior = sys.argv[1]
    input_path = Path(sys.argv[2])
    output_path = Path(sys.argv[3])
    lsr_output_path = Path(sys.argv[5]) if len(sys.argv) == 6 else None
    task_conf = json.loads(os.environ.get("TASK_CONFIG_JSON", "{}"))

    raw_lines: list[str] = []
    if input_path.exists():
        raw_lines = input_path.read_text(encoding="utf-8").splitlines()

    if behavior == "ipcidr":
        results = process_ipcidr_rules(raw_lines, task_conf)
    elif behavior == "domain":
        results = process_domain_rules(raw_lines, task_conf)
    else:
        raise ValueError(f"不支持的 behavior: {behavior}")

    output_path.write_text(
        "\n".join(results) + ("\n" if results else ""),
        encoding="utf-8",
        newline="\n",
    )

    if lsr_output_path is not None:
        lsr_lines = render_lsr(behavior, results)
        lsr_output_path.write_text(
            "\n".join(lsr_lines) + ("\n" if lsr_lines else ""),
            encoding="utf-8",
            newline="\n",
        )


if __name__ == "__main__":
    main()
