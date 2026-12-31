#!/bin/bash
set -e 

config_file="config.yaml"
if [ ! -f "$config_file" ]; then
    echo "错误: 找不到配置文件 $config_file"
    exit 1
fi

# 检查必要命令是否存在
for cmd in yq jq curl wget gunzip sha256sum git python3 mktemp; do
    if ! command -v $cmd &> /dev/null; then
        echo "错误: 系统未安装 $cmd，请先安装。"
        exit 1
    fi
done

work_dir=$(yq -r '.work_dir // "./tmp"' "$config_file")
rm -rf "$work_dir" || true
mkdir -p "$work_dir"

api_url=$(yq -r '.mihomo.api_url // "https://api.github.com/repos/MetaCubeX/mihomo/releases/latest"' "$config_file")
start_with=$(yq -r '.mihomo.start_with // "mihomo-linux-amd64-compatible-"' "$config_file")
end_with=$(yq -r '.mihomo.end_with // ".gz"' "$config_file")

if [ -z "$api_url" ] || [ "$api_url" == "null" ]; then
    echo "错误: 无法从 YAML 中解析配置，请检查配置文件格式。"
    exit 1
fi

echo "正在获取 API 信息..."
# 增加 -L 以跟随重定向，-f 以在 HTTP 错误时失败
if [ -n "$GITHUB_TOKEN" ]; then
  AUTH_HEADER="Authorization: token $GITHUB_TOKEN"
else
  AUTH_HEADER="User-Agent: curl"
fi
api_response=$(curl -sL -f -H "$AUTH_HEADER" "$api_url")
if [ $? -ne 0 ]; then
    echo "错误: 无法连接到 API 地址 (可能是速率限制或网络问题)。"
    exit 1
fi

# 使用 jq -c 强制单行输出，兼容 /releases (数组) 与 /releases/latest (单对象)
asset_info=$(echo "$api_response" | jq -c "(if type == \"array\" then .[] else . end) | .assets[] | select(.name | startswith(\"$start_with\") and endswith(\"$end_with\"))" | head -n 1)
if [ -z "$asset_info" ] || [ "$asset_info" == "null" ]; then
    echo "错误: 未找到符合条件 ($start_with ... $end_with) 的资源。"
    exit 1
fi
echo "解析到的资源信息: $asset_info"

download_url=$(echo "$asset_info" | jq -r '.browser_download_url')
echo "下载链接: $download_url"

# 处理 digest，兼容带 sha256: 前缀或不带的情况
expected_digest=$(echo "$asset_info" | jq -r '.digest' | cut -d ':' -f 2)
echo "预期校验和: $expected_digest"

if [ -z "$download_url" ] || [ "$download_url" == "null" ]; then
    echo "错误: JSON 中未找到下载链接。"
    exit 1
fi

echo "开始下载: $download_url"
wget -q -O "$work_dir/mihomo.gz" "$download_url"
if [ $? -ne 0 ]; then
    echo "错误: 下载文件失败。"
    exit 1
fi

echo "验证下载的文件"
# sha256sum 输出格式为 "hash  filename"，awk '{print $1}' 取第一列
actual_digest=$(sha256sum "$work_dir/mihomo.gz" | awk '{print $1}')

if [ "$actual_digest" != "$expected_digest" ]; then
    echo "错误: 文件校验失败！"
    echo "预期: $expected_digest"
    echo "实际: $actual_digest"
    exit 1
fi
echo "文件校验成功。"

echo "正在解压..."
gunzip -f "$work_dir/mihomo.gz"
if [ $? -ne 0 ]; then
    echo "错误: 解压文件失败。"
    exit 1
fi

chmod +x "$work_dir/mihomo"
echo "Mihomo 已就绪: $work_dir/mihomo"

output_dir=$(yq -r '.output_dir // "./out"' "$config_file")
rm -rf "$output_dir" || true

publish_branch=$(yq -r '.publish.branch // "release"' "$config_file")
clash_dir=$(yq -r '.publish.clash_dir // "clash"' "$config_file")
loon_dir=$(yq -r '.publish.loon_dir // "loon"' "$config_file")
raw_base_url=$(yq -r '.publish.raw_base_url // ""' "$config_file")

if [ -z "$clash_dir" ] || [ "$clash_dir" == "null" ]; then
    clash_dir="clash"
fi

if [ -z "$loon_dir" ] || [ "$loon_dir" == "null" ]; then
    loon_dir="loon"
fi

if [ -z "$publish_branch" ] || [ "$publish_branch" == "null" ]; then
    publish_branch="release"
fi

mkdir -p "$output_dir/$clash_dir" "$output_dir/$loon_dir"

if [ -z "$raw_base_url" ] || [ "$raw_base_url" == "null" ]; then
    origin_url=$(git config --get remote.origin.url || true)
    repo_path=$(echo "$origin_url" | sed -E 's#^git@github.com:##; s#^https://github.com/##; s#\.git$##')
    if [[ "$repo_path" == */* ]]; then
        raw_base_url="https://github.com/${repo_path}/raw/${publish_branch}"
    else
        raw_base_url="."
    fi
fi

echo "开始处理任务..."
# 遍历 tasks 下的所有键名
task_names=$(yq -r '.tasks | keys | .[]' "$config_file")

for task in $task_names; do
    echo "---------------------------------------"
    echo "正在处理任务: $task"
    rm -f "$work_dir/tmp.txt"
    : > "$work_dir/tmp.txt"

    behavior=$(yq -r ".tasks[\"$task\"].behavior // \"domain\"" "$config_file")
    rule_format=$(yq -r ".tasks[\"$task\"].format // \"mrs,lsr\"" "$config_file")

    case "$behavior" in
        domain|ipcidr)
            ;;
        *)
            echo "错误: 任务 $task 的 behavior=$behavior 不受支持，仅允许 domain 或 ipcidr。"
            exit 1
            ;;
    esac

    # 获取该 task 的所有来源（支持远程 URL 或仓库内本地路径）
    urls=$(yq -r "(.tasks[\"$task\"].src // []) | .[]" "$config_file")

    for src_item in $urls; do
        filename=$(basename "$src_item")
        download_path="$work_dir/$filename"

        if [[ "$src_item" == http://* || "$src_item" == https://* ]]; then
            echo "正在下载: $src_item"
            if ! wget -q -O "$download_path" "$src_item"; then
                echo "错误: 下载失败 $src_item，退出..."
                exit 1
            fi
        else
            echo "正在读取本地规则: $src_item"
            if [ ! -f "$src_item" ]; then
                echo "错误: 找不到本地规则文件 $src_item，退出..."
                exit 1
            fi
            cp "$src_item" "$download_path"
        fi

        # 处理不同格式
        sed -i -e '$a\' "$download_path"  # 确保文件以换行符结尾

        if [[ "$filename" == "pihole.txt" ]]; then
            echo "   -> 检测到 pihole.txt，正在添加 (+.) 前缀..."
            sed -i '/^[a-zA-Z0-9]/ s/^/+./' "$download_path"
        fi

        if [[ "$filename" == *.yaml ]]; then
            sed -n '/^payload:/,$ { /^[[:space:]]*-[[:space:]]*/ { s/^[[:space:]]*-[[:space:]]*//; s/['\'']//g; p } }' "$download_path" >> "$work_dir/tmp.txt"
        else
            cat "$download_path" >> "$work_dir/tmp.txt"
        fi
    done

    output_file="$output_dir/$clash_dir/${task}.txt"
    lsr_output_file="$output_dir/$loon_dir/${task}.lsr"
    mrs_output_file="$output_dir/$clash_dir/${task}.mrs"
    echo "清理格式、处理 Classical 规则前缀 (Domain & IP)..."
    
    # 1. 优先删除前导/尾随空格，删除注释和空行
    sed -i -e '/^[[:space:]]*#/d' -e '/^[[:space:]]*$/d' -e 's/^[[:space:]]*//;s/[[:space:]]*$//' "$work_dir/tmp.txt"
    
    # 2. 转换 Classical 格式，提取中间的 payload 并安全剥离尾部策略名
    # 将 DOMAIN-SUFFIX,google.com,Proxy 转换为 +.google.com
    sed -i -E 's/^(DOMAIN-SUFFIX)[,:]([^,]+).*/+.\2/gi' "$work_dir/tmp.txt"
    # 将 DOMAIN,google.com,Proxy 转换为 google.com
    sed -i -E 's/^(DOMAIN)[,:]([^,]+).*/\2/gi' "$work_dir/tmp.txt"
    # 将 IP-CIDR,1.1.1.0/24,no-resolve 转换为 1.1.1.0/24
    sed -i -E 's/^(IP-CIDR6?)[,:]([^,]+).*/\2/gi' "$work_dir/tmp.txt"

    need_mrs=$(echo ",$rule_format," | tr -d '[:space:]' | grep -q ",mrs," && echo "true" || echo "false")
    need_lsr=$(echo ",$rule_format," | tr -d '[:space:]' | grep -q ",lsr," && echo "true" || echo "false")

    task_json=$(yq -o=json ".tasks[\"$task\"]" "$config_file")
    if [ "$need_lsr" == "true" ]; then
        TASK_CONFIG_JSON="$task_json" python3 scripts/process_rules.py "$behavior" "$work_dir/tmp.txt" "$output_file" --lsr "$lsr_output_file"
        echo "生成文件: $output_file (总行数: $(wc -l < "$output_file"))"
        echo "生成文件: $lsr_output_file (总行数: $(wc -l < "$lsr_output_file"))"
    else
        TASK_CONFIG_JSON="$task_json" python3 scripts/process_rules.py "$behavior" "$work_dir/tmp.txt" "$output_file"
        echo "生成文件: $output_file (总行数: $(wc -l < "$output_file"))"
    fi

    if [ "$need_mrs" == "true" ]; then
        echo "转换为 mrs 格式"
        $work_dir/mihomo convert-ruleset $behavior text "$output_file" "$mrs_output_file"
        echo "生成文件: $mrs_output_file (文件大小: $(du -h "$mrs_output_file" | awk '{print $1}'))"
    fi
    rm -f "$work_dir/tmp.txt"
done

echo "---------------------------------------"
echo "所有任务处理完成！"
echo "---------------------------------------"

echo "正在生成产物清单和使用说明..."
CONFIG_JSON=$(yq -o=json '.' "$config_file")
export CONFIG_JSON OUTPUT_DIR="$output_dir" PUBLISH_BRANCH="$publish_branch" CLASH_DIR="$clash_dir" LOON_DIR="$loon_dir" RAW_BASE_URL="$raw_base_url"
python3 scripts/release.py

current_branch=$(git rev-parse --abbrev-ref HEAD)

echo "开始部署规则到分支: $publish_branch，目录: $clash_dir/, $loon_dir/"

if [ "$publish_branch" == "$current_branch" ]; then
    echo "错误: publish.branch 不能等于当前源码分支，否则会覆盖源码分支根目录 README.md。"
    echo "请将 publish.branch 配置为单独的发布分支，例如 release。"
    exit 1
fi

sync_dir_outputs() {
    src_dir="$1"
    target_dir="$2"
    mkdir -p "$target_dir"
    find "$target_dir" -mindepth 1 -maxdepth 1 -exec rm -rf {} +
    if [ -d "$src_dir" ]; then
        find "$src_dir" -maxdepth 1 -type f -exec cp {} "$target_dir/" \;
    fi
}

if [ -n "$GITHUB_TOKEN" ]; then
    git config --global user.name "$(yq -r '.git.user_name // "MiaoBot"' "$config_file")"
    git config --global user.email "$(yq -r '.git.user_email // "linkai0320@gmail.com"' "$config_file")"
fi

publish_worktree=$(mktemp -d)
cleanup_publish_worktree() {
    if [ -n "$publish_worktree" ] && [ -d "$publish_worktree" ]; then
        git worktree remove --force "$publish_worktree" >/dev/null 2>&1 || true
        rm -rf "$publish_worktree" >/dev/null 2>&1 || true
    fi
}
trap cleanup_publish_worktree EXIT

git worktree prune
git fetch origin "$publish_branch" || true

if git show-ref --verify --quiet "refs/remotes/origin/$publish_branch"; then
    git worktree add -B "$publish_branch" "$publish_worktree" "origin/$publish_branch"
else
    git worktree add --detach "$publish_worktree"
    (
        cd "$publish_worktree"
        git checkout --orphan "$publish_branch"
        git rm -rf . >/dev/null 2>&1 || true
    )
fi

sync_dir_outputs "$output_dir/$clash_dir" "$publish_worktree/$clash_dir"
sync_dir_outputs "$output_dir/$loon_dir" "$publish_worktree/$loon_dir"
rm -rf "$publish_worktree/rules"
cp "$output_dir/README.md" "$publish_worktree/README.md"
rm -f "$publish_worktree/artifacts-manifest.json"
cp "$output_dir/manifest.json" "$publish_worktree/manifest.json"

(
    cd "$publish_worktree"
    echo "正在准备 Git 提交..."
    git rm -f --ignore-unmatch artifacts-manifest.json >/dev/null 2>&1 || true
    git rm -rf --ignore-unmatch rules >/dev/null 2>&1 || true
    git add "$clash_dir" "$loon_dir" README.md manifest.json

    if git diff --staged --quiet; then
        echo "规则无变化，跳过提交和推送。"
        exit 0
    fi

    git commit -m "Auto Update Rules: $(date '+%Y-%m-%d %H:%M:%S')"

    if [ -n "$GITHUB_TOKEN" ]; then
        origin_url=$(git remote get-url origin)
        auth_url=$(echo "$origin_url" | sed "s/https:\/\//https:\/\/x-access-token:$GITHUB_TOKEN@/")
        git remote set-url origin "$auth_url"
    fi

    echo "正在推送到 GitHub 分支: $publish_branch"
    git push origin "$publish_branch"
)

git worktree remove --force "$publish_worktree"
trap - EXIT
echo "部署完成！"
