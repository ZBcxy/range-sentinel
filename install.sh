#!/usr/bin/env bash
# 把 sentinel.sh 挂进 ~/.bashrc —— 路径自动取脚本所在目录，不写死任何绝对路径。
#   bash install.sh                    # 安装/更新
#   bash install.sh --uninstall        # 移除
set -euo pipefail

DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
RC="${BASHRC:-$HOME/.bashrc}"
MARK="# range-sentinel 态势大屏"

if [ "${1:-}" = "--uninstall" ]; then
  sed -i '/range-sentinel/d' "$RC"
  echo "已从 $RC 移除"
  exit 0
fi

# 幂等：先清掉旧条目（幂等更新，换目录后重跑即可）
touch "$RC"
sed -i '/range-sentinel/d' "$RC"
{
  echo "$MARK"
  echo ": \"\${SENTINEL_HOME:=$DIR}\""
  echo '[ -f "$SENTINEL_HOME/sentinel.sh" ] && source "$SENTINEL_HOME/sentinel.sh"'
} >> "$RC"

echo "已写入 $RC"
tail -3 "$RC"
echo "提示：新开 shell 生效；当前 shell 可先 source \"$DIR/sentinel.sh\""
