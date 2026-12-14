package main

import (
	"fmt"
	"sort"
	"strings"
)

// renderReport 与 server.py 的 render_report 输出同构（Markdown）。
func renderReport(snap map[string]any) string {
	sc := asMap(snap["score"])
	scope := asMap(snap["scope"])
	lines := []string{"# 任务报告", ""}
	lines = append(lines,
		"- 生成时间："+asStr(snap["ts"]),
		"- 授权范围：`"+orDefault(asStr(scope["raw"]), "未设置")+"`",
		"- 得分："+asStr(sc["total"])+"（奖励 "+asStr(sc["reward"])+" / 扣分 "+asStr(sc["penalty"])+"）",
	)
	acc := "—"
	if v, ok := sc["accuracy"]; ok && v != nil {
		acc = asStr(v)
	}
	lines = append(lines, "- 正确率："+acc+" ｜ 越界："+asStr(sc["out_of_scope"])+" ｜ 被检测："+asStr(sc["detected"]), "")

	if alerts := asSliceAny(snap["alerts"]); len(alerts) > 0 {
		lines = append(lines, "## 告警")
		for _, a := range alerts {
			am := asMap(a)
			lines = append(lines, "- **"+asStr(am["level"])+"** ["+asStr(am["code"])+"] "+asStr(am["msg"]))
		}
		lines = append(lines, "")
	}

	targets := []map[string]any{}
	for _, v := range asSliceAny(snap["nodes"]) {
		n := asMap(v)
		if asStr(n["layer"]) == "attacker" {
			continue
		}
		svc := asStr(n["service"])
		if svc == "scope" || svc == "actor" {
			continue
		}
		targets = append(targets, n)
	}
	if len(targets) > 0 {
		// 与 Python 对齐：按 findings 降序稳定排序
		sort.SliceStable(targets, func(i, j int) bool {
			return asIntOr(targets[i]["findings"], 0) > asIntOr(targets[j]["findings"], 0)
		})
		lines = append(lines, "## 目标清单", "", "| 目标 | 层 | 范围 | 事件 | 确认利用 |", "|---|---|---|---|---|")
		for _, n := range targets {
			scopeTxt := "-"
			if v, ok := n["in_scope"].(bool); ok {
				if v {
					scopeTxt = "范围内"
				} else {
					scopeTxt = "**越界**"
				}
			} else {
				scopeTxt = "未判定"
			}
			lines = append(lines, fmt.Sprintf("| %s | %s | %s | %s | %s |",
				asStr(n["label"]), asStr(n["layer"]), scopeTxt, asStr(n["events"]), asStr(n["findings"])))
		}
		lines = append(lines, "")
	}

	attacks := []map[string]any{}
	sus := []map[string]any{}
	for _, v := range asSliceAny(snap["events"]) {
		e := asMap(v)
		k := asStr(e["kind"])
		if !attackKinds[k] {
			continue
		}
		if asStr(e["confidence"]) == "confirmed" {
			attacks = append(attacks, e)
		} else {
			sus = append(sus, e)
		}
	}
	if len(attacks) > 0 {
		lines = append(lines, "## 已确认发现", "")
		for _, e := range attacks {
			ev := asMap(e["evidence"])
			lines = append(lines, "### "+asStr(e["action"])+" → "+asStr(asMap(e["target"])["label"]), "",
				"- 时间："+asStr(e["ts"]), "- 说明："+asStr(e["summary"]))
			if req := asStr(ev["request"]); req != "" {
				lines = append(lines, "- 请求：", "```http", cutRunes(req, 1200), "```")
			}
			if resp := asStr(ev["response"]); resp != "" {
				lines = append(lines, "- 证据：", "```", cutRunes(resp, 1200), "```")
			}
			lines = append(lines, "")
		}
	}
	if len(sus) > 0 {
		lines = append(lines, "## 疑似（未验证）")
		for _, e := range sus {
			lines = append(lines, "- "+asStr(e["action"])+" → "+asStr(asMap(e["target"])["label"])+"："+asStr(e["summary"]))
		}
		lines = append(lines, "")
	}
	edges := []map[string]any{}
	for _, v := range asSliceAny(snap["edges"]) {
		e := asMap(v)
		if asStr(e["confidence"]) == "confirmed" {
			edges = append(edges, e)
		}
	}
	if len(edges) > 0 {
		lines = append(lines, "## 链路", "")
		for _, e := range edges {
			lines = append(lines, "- "+asStr(e["from"])+" --"+asStr(e["kind"])+"×"+asStr(e["count"])+"--> "+asStr(e["to"]))
		}
		lines = append(lines, "")
	}
	lines = append(lines, "## 限制", "- 本报告仅包含我方可见范围内的事件；未接入防守遥测时不代表未被发现。")
	return strings.Join(lines, "\n")
}

func orDefault(v, d string) string {
	if v == "" {
		return d
	}
	return v
}

func cutRunes(s string, n int) string {
	r := []rune(s)
	if len(r) <= n {
		return s
	}
	return string(r[:n])
}
