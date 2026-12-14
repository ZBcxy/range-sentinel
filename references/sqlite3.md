# sqlite3 · 用法与看点

**用途**：SQLite 只读查询

**命令模板**：见 `weapons.json` 中 `tool == "sqlite3"` 的条目（参数化，禁止自由 shell 拼接）。

**怎么读输出（看出问题）**：`-readonly` 打开不会写文件；先看 sqlite_master 列表，再 LIMIT 取样。

**常见坑**：正在写入的库可能被锁；只读副本更安全。

**边界**：只在授权范围内、按 RoE 的速率与禁测项使用；结果先入事件流，确认（confirmed）后才写进报告，疑似项单独标注。
