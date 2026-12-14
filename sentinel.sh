#!/usr/bin/env bash
# Range Sentinel · 终端接入（Kali WSL / 任意 Linux）—— 纯 bash + curl + jq，无 Python
#
#   source ./sentinel.sh
#   export TARGET=web-01 TIP=192.0.2.20 LAYER=service PHASE=recon KIND=recon
#   rw nmap -sT -p 22 192.0.2.20        # 包装命令：输出/退出码/耗时入事件流（Kali 终端页可见）
#   sev --action bola_read --kind exploit --confidence confirmed --summary "…"   # 手工事实
#   sgate g-3 "是否允许登录 api-01 只读枚举"    # 阻塞等人工批准，退出码 0=批准 3=拒绝/超时
#   sstat                               # 看服务与待批门禁
#   sreset                              # 重置并重放演示
#
# 约定：TARGET/TIP/LAYER 描述"这次打的是谁"，PHASE/KIND 描述"在做什么"。
# 换目标前先改这几个变量，别让事件挂错节点。依赖：curl、jq。

_SENTINEL_DIR="$(cd "$(dirname "${BASH_SOURCE[0]:-$0}")" && pwd)"
: "${SENTINEL_HOME:=$_SENTINEL_DIR}"
: "${SENTINEL_URL:=http://127.0.0.1:${SENTINEL_PORT:-8787}}"
: "${PHASE:=recon}"
: "${KIND:=recon}"
: "${LAYER:=service}"
: "${TARGET:=unknown}"
: "${TIP:=}"
: "${SVC:=}"
export SENTINEL_URL SENTINEL_HOME PHASE KIND LAYER TARGET TIP SVC

_sentinel_need() {
  command -v "$1" >/dev/null 2>&1 || { echo "[sentinel] 需要 $1" >&2; return 1; }
}

_sentinel_post() {  # $1=路径  $2=JSON
  curl -s -X POST "$SENTINEL_URL$1" -H 'Content-Type: application/json' -d "$2"
}

rw() {  # run wrapped：包住任意命令
  if [ $# -eq 0 ]; then echo "用法: rw <命令...>" >&2; return 2; fi
  _sentinel_need jq || return 1
  local cmd="$*" out ec t0 ms payload
  t0=$(date +%s%N)
  out=$("$@" 2>&1); ec=$?
  ms=$(( ($(date +%s%N) - t0) / 1000000 ))
  payload=$(jq -n --arg phase "$PHASE" --arg kind "$KIND" --arg layer "$LAYER" \
    --arg tid "$TARGET" --arg tip "$TIP" --arg svc "$SVC" \
    --arg cmd "$cmd" --arg out "$out" --arg summary "${SUMMARY:-$cmd}" \
    --argjson ec "$ec" --argjson ms "$ms" \
    '{source:"agent", phase:$phase, action:"terminal", kind:"terminal", confidence:"confirmed",
      actor:{id:"agent-kali", label:"Kali Agent", layer:"attacker"},
      target:{id:$tid, label:$tid, ip:$tip, layer:$layer, service:$svc},
      summary:$summary, evidence:{request:$cmd, response:$out},
      terminal:{cmd:$cmd, output:$out, exit_code:$ec, elapsed_ms:$ms}}')
  _sentinel_post /events "$payload" >/dev/null
  printf '%s\n' "$out"
  return $ec
}

sev() {  # 发一条手工事实
  _sentinel_need jq || return 1
  local action="" confidence="confirmed" summary="" request="" response="" gain=""
  while [ $# -gt 0 ]; do
    case "$1" in
      --action) action="$2"; shift 2 ;;
      --kind) KIND="$2"; shift 2 ;;
      --phase) PHASE="$2"; shift 2 ;;
      --layer) LAYER="$2"; shift 2 ;;
      --target) TARGET="$2"; shift 2 ;;
      --ip) TIP="$2"; shift 2 ;;
      --confidence) confidence="$2"; shift 2 ;;
      --summary) summary="$2"; shift 2 ;;
      --request) request="$2"; shift 2 ;;
      --response) response="$2"; shift 2 ;;
      --gain) gain="$2"; shift 2 ;;
      *) echo "未知参数: $1" >&2; return 2 ;;
    esac
  done
  [ -z "$action" ] && { echo "用法: sev --action <动作> [--summary …] [--confidence confirmed|suspected]" >&2; return 2; }
  local payload
  payload=$(jq -n --arg phase "$PHASE" --arg kind "$KIND" --arg layer "$LAYER" \
    --arg tid "$TARGET" --arg tip "$TIP" --arg action "$action" --arg conf "$confidence" \
    --arg summary "$summary" --arg req "$request" --arg resp "$response" --arg gain "$gain" \
    '{source:"agent", phase:$phase, action:$action, kind:$kind, confidence:$conf,
      actor:{id:"agent-kali", label:"Kali Agent", layer:"attacker"},
      target:{id:$tid, label:$tid, ip:$tip, layer:$layer},
      summary:$summary, evidence:{request:$req, response:$resp},
      gain:($gain | if .= "" then [] else split(",") end)}')
  _sentinel_post /events "$payload"; echo
}

sgate() {  # 人机门禁：sgate <gate_id> "<问题>" [risk] —— 阻塞到人批；退出码 0=批准 3=拒绝/超时
  local gid="${1:?需要 gate_id}" ask="${2:?需要审批问题}" risk="${3:-high}"
  _sentinel_need jq || return 1
  local payload resp status
  payload=$(jq -n --arg gid "$gid" --arg ask "$ask" --arg risk "$risk" \
    --arg tid "$TARGET" --arg tip "$TIP" --arg phase chain \
    '{gate_id:$gid, ask:$ask, risk:$risk, phase:$phase,
      target:{id:$tid, label:$tid, ip:$tip, layer:"service"}}')
  _sentinel_post /gates/request "$payload" >/dev/null || return 3
  resp=$(curl -s "$SENTINEL_URL/gates/wait?gate_id=$gid&timeout=${SENTINEL_GATE_TIMEOUT:-300}")
  status=$(printf '%s' "$resp" | jq -r '.gate.status // "timeout"')
  case "$status" in
    approved) echo "[sentinel] 门禁 $gid 已批准"; return 0 ;;
    *) echo "[sentinel] 门禁 $gid $status（按拒绝处理）" >&2; return 3 ;;
  esac
}

sstat() {
  curl -s "$SENTINEL_URL/health" || { echo "连不上 $SENTINEL_URL" >&2; return 1; }
  echo
  if command -v jq >/dev/null 2>&1; then
    local pend n
    pend=$(curl -s "$SENTINEL_URL/gates/pending")
    n=$(printf '%s' "$pend" | jq -r '(.gates // []) | length')
    if [ "$n" = "0" ]; then
      echo "无待批门禁"
    else
      printf '%s' "$pend" | jq -r '(.gates // [])[] | "待批: \(.gate_id) \(.risk) \(.ask[0:50])"'
    fi
  else
    curl -s "$SENTINEL_URL/gates/pending"; echo
  fi
}

sreset() {  # 重置并重放演示
  _sentinel_post /demo/restart '{}'; echo
}

echo "[sentinel] $SENTINEL_URL · target=$TARGET phase=$PHASE kind=$KIND（rw / sev / sgate / sstat / sreset 可用）"
