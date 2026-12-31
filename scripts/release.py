#!/usr/bin/env python3
import hashlib
import json
import os
from datetime import datetime, timezone
from pathlib import Path


def file_lines(path):
    if not path.exists() or path.suffix == ".mrs":
        return None
    with path.open("r", encoding="utf-8") as handle:
        return sum(1 for _ in handle)


def file_sha256(path):
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def format_list(value):
    if isinstance(value, list):
        return value
    if value is None:
        return []
    return [value]


def parse_formats(rule_format):
    return {item.strip() for item in str(rule_format).split(",") if item.strip()}


def artifact_files(output_dir, task_name, rule_format, clash_dir="clash", loon_dir="loon"):
    formats = parse_formats(rule_format)
    candidates = [
        (f"{clash_dir}/{task_name}.txt", output_dir / clash_dir / f"{task_name}.txt"),
    ]
    if "mrs" in formats:
        candidates.append(
            (f"{clash_dir}/{task_name}.mrs", output_dir / clash_dir / f"{task_name}.mrs")
        )
    if "lsr" in formats:
        candidates.append(
            (f"{loon_dir}/{task_name}.lsr", output_dir / loon_dir / f"{task_name}.lsr")
        )
    return [(rel_path, full_path) for rel_path, full_path in candidates if full_path.exists()]


def format_generated_at_display(generated_at, timezone_name):
    offset = generated_at.strftime("%z")
    offset_label = f"UTC{offset[:3]}:{offset[3:]}" if offset else "本地时区"
    if timezone_name == "Asia/Shanghai":
        timezone_label = f"北京时间 {offset_label}"
    elif timezone_name:
        timezone_label = f"{timezone_name} {offset_label}"
    else:
        timezone_label = offset_label

    return f"{generated_at:%Y-%m-%d %H:%M:%S}（{timezone_label}）"


def build_manifest(config, output_dir, publish_branch, clash_dir="clash", loon_dir="loon"):
    generated_at = datetime.now(timezone.utc).astimezone()
    timezone_name = (config.get("git") or {}).get("timezone") or os.environ.get("TZ") or "Asia/Shanghai"
    manifest = {
        "schema_version": 2,
        "generated_at": generated_at.isoformat(timespec="seconds"),
        "generated_at_display": format_generated_at_display(generated_at, timezone_name),
        "publish": {
            "branch": publish_branch,
            "clash_dir": clash_dir,
            "loon_dir": loon_dir,
        },
        "artifacts": {},
    }

    for task_name, task in sorted((config.get("tasks") or {}).items()):
        behavior = task.get("behavior") or "domain"
        rule_format = task.get("format") or "mrs,lsr"
        files = []
        for rel_path, path in artifact_files(output_dir, task_name, rule_format, clash_dir, loon_dir):
            files.append(
                {
                    "path": rel_path,
                    "bytes": path.stat().st_size,
                    "lines": file_lines(path),
                    "sha256": file_sha256(path),
                }
            )

        manifest["artifacts"][task_name] = {
            "behavior": behavior,
            "format": rule_format,
            "sources": format_list(task.get("src")),
            "files": files,
            "empty": not any((item.get("lines") or item["bytes"]) > 0 for item in files),
        }

    return manifest


def provider_format(file_name):
    if file_name.endswith(".mrs"):
        return "mrs"
    return "text"


def write_readme(path, manifest, raw_base_url):
    raw_base_url = raw_base_url.rstrip("/")
    lines = [
        "# RuleList 规则产物",
        "",
        f"生成时间：{manifest['generated_at_display']}",
        "",
        "## 产物列表",
        "",
    ]

    for task_name, item in manifest["artifacts"].items():
        lines.append(f"### {task_name}")
        lines.append("")
        lines.append(f"- Behavior: `{item['behavior']}`")
        lines.append(f"- Sources: `{len(item['sources'])}`")
        for file_info in item["files"]:
            raw_url = f"{raw_base_url}/{file_info['path']}"
            if file_info["lines"] is None:
                lines.append(f"- `{file_info['path']}`：{file_info['bytes']} bytes，{raw_url}")
            else:
                lines.append(
                    f"- `{file_info['path']}`：{file_info['lines']} lines，{file_info['bytes']} bytes，{raw_url}"
                )
        lines.append("")

    lines.extend(
        [
            "## Mihomo rule-providers 配置",
            "",
            "```yaml",
            "rule-providers:",
        ]
    )

    for task_name, item in manifest["artifacts"].items():
        mrs_file = next((f for f in item["files"] if f["path"].endswith(".mrs")), None)
        selected = mrs_file or (item["files"][0] if item["files"] else None)
        if selected is None:
            continue
        local_name = Path(selected["path"]).name
        lines.extend(
            [
                f"  {task_name}:",
                "    type: http",
                f"    behavior: {item['behavior']}",
                f"    format: {provider_format(selected['path'])}",
                f"    url: \"{raw_base_url}/{selected['path']}\"",
                f"    path: ./ruleset/{local_name}",
                "    interval: 86400",
            ]
        )

    lines.extend(["```", ""])

    lsr_items = []
    for task_name, item in manifest["artifacts"].items():
        lsr_file = next((f for f in item["files"] if f["path"].endswith(".lsr")), None)
        if lsr_file is not None:
            lsr_items.append((task_name, item["behavior"], lsr_file["path"]))

    if lsr_items:
        lines.extend(
            [
                "## Loon 远程规则配置",
                "",
                "```ini",
                "[Rule]",
            ]
        )
        for task_name, behavior, file_name in lsr_items:
            suffix = ",no-resolve" if behavior == "ipcidr" else ""
            lines.append(f"RULE-SET,{raw_base_url}/{file_name},POLICY{suffix}")
        lines.extend(["```", ""])

    path.write_text("\n".join(lines), encoding="utf-8", newline="\n")


def main():
    config = json.loads(os.environ["CONFIG_JSON"])
    output_dir = Path(os.environ["OUTPUT_DIR"])
    publish_branch = os.environ["PUBLISH_BRANCH"]
    clash_dir = os.environ.get("CLASH_DIR", "clash")
    loon_dir = os.environ.get("LOON_DIR", "loon")
    raw_base_url = os.environ["RAW_BASE_URL"]

    manifest = build_manifest(config, output_dir, publish_branch, clash_dir, loon_dir)
    (output_dir / "manifest.json").write_text(
        json.dumps(manifest, ensure_ascii=False, indent=2) + "\n",
        encoding="utf-8",
        newline="\n",
    )
    write_readme(output_dir / "README.md", manifest, raw_base_url)


if __name__ == "__main__":
    main()
