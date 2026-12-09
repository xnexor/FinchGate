# 更新日志

## 1.0.2

- 命令执行超时上限从 300 秒提高到 86400 秒（24 小时），支持长时间连续运行的任务。

## 1.0.1

- FinchGate 首个版本：更名与品牌更新。
- 修复 tray.rs 的 Rust 格式，使 CI 格式检查通过。
- 修复日志页时钟映射缺少波斯语区域设置导致 TypeScript 构建失败的问题。
- 重新以 RGBA 格式生成应用图标；托盘图标加载器不接受 RGB PNG。
- 打包的 exe 与构建产物现命名为 FinchGate（FinchGate.exe / finchgate-exe）。
