# chisel · 用法与看点

**用途**：内网隧道

**命令模板**：见 `weapons.json` 中 `tool == "chisel"` 的条目（参数化，禁止自由 shell 拼接）。

**怎么读输出（看出问题）**：`chisel client <server> R:socks` 在本机开 1080 SOCKS；配合 proxychains 走内网。

**常见坑**：隧道是持久化行为，结束后要关闭；仅在授权目标间使用。

**边界**：只在授权范围内、按 RoE 的速率与禁测项使用；结果先入事件流，确认（confirmed）后才写进报告，疑似项单独标注。
