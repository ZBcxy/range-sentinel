package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"sync"
)

// 武器库：人机共享的白名单。勾选(auto=true)的 Agent 可自动使用；未勾选不下发给 Agent。
// 文件：<root>/weapons.json  {"weapons":[{id,name,tool,cmd_template,params,risk,maps,layer,auto,docs,...}]}

type weaponStore struct {
	mu   sync.Mutex
	path string
	list []map[string]any
}

func newWeaponStore(root string) *weaponStore {
	w := &weaponStore{path: filepath.Join(root, "weapons.json")}
	w.load()
	return w
}

func (w *weaponStore) load() {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.list = []map[string]any{}
	b, err := os.ReadFile(w.path)
	if err != nil {
		return
	}
	var raw any
	if json.Unmarshal(b, &raw) != nil {
		return
	}
	switch t := raw.(type) {
	case []any:
		for _, v := range t {
			if m, ok := v.(map[string]any); ok {
				w.list = append(w.list, normalizeWeapon(m))
			}
		}
	case map[string]any:
		if arr, ok := t["weapons"].([]any); ok {
			for _, v := range arr {
				if m, ok := v.(map[string]any); ok {
					w.list = append(w.list, normalizeWeapon(m))
				}
			}
		}
	}
}

func normalizeWeapon(m map[string]any) map[string]any {
	out := cloneMap(m)
	out["id"] = asStr(out["id"])
	out["name"] = orDefault(asStr(out["name"]), out["id"].(string))
	out["risk"] = orDefault(asStr(out["risk"]), "medium")
	risk := asStr(out["risk"])
	auto, ok := asBool(out["auto"])
	if !ok {
		auto = risk == "low" // 缺省：只有低风险默认勾选
	}
	out["auto"] = auto
	return out
}

func (w *weaponStore) all(enabledOnly bool) []any {
	w.mu.Lock()
	defer w.mu.Unlock()
	out := []any{}
	for _, it := range w.list {
		if enabledOnly {
			if a, ok := asBool(it["auto"]); !ok || !a {
				continue
			}
		}
		out = append(out, cloneMap(it))
	}
	return out
}

func (w *weaponStore) get(id string) map[string]any {
	w.mu.Lock()
	defer w.mu.Unlock()
	for _, it := range w.list {
		if asStr(it["id"]) == id {
			return it
		}
	}
	return nil
}

func (w *weaponStore) setEnabled(id string, enabled bool) (map[string]any, bool) {
	w.mu.Lock()
	defer w.mu.Unlock()
	for _, it := range w.list {
		if asStr(it["id"]) == id {
			it["auto"] = enabled
			w.saveLocked()
			return cloneMap(it), true
		}
	}
	return nil, false
}

func (w *weaponStore) saveLocked() {
	b, err := json.MarshalIndent(map[string]any{"weapons": w.list}, "", "  ")
	if err != nil {
		return
	}
	_ = os.WriteFile(w.path, append(b, '\n'), 0o644)
}

func (w *weaponStore) reload() {
	w.load()
}
