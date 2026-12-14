# sqlmap · 用法与看点

**用途**：SQL 注入验证

**命令模板**：见 `weapons.json` 中 `tool == "sqlmap"` 的条目（参数化，禁止自由 shell 拼接）。

**怎么读输出（看出问题）**：`Parameter: id (GET)` + `Type: boolean-based blind` + `Payload` 即确认；保持 `--level 1 --risk 1`。

**常见坑**：不要 `--dump` 全库；时间盲注会慢；`--batch` 避免交互等待。

**边界**：只在授权范围内、按 RoE 的速率与禁测项使用；结果先入事件流，确认（confirmed）后才写进报告，疑似项单独标注。
