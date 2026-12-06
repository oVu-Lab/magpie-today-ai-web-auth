# magpie-today-ai-web-auth

适用于 [Magpie](https://github.com/magpie-community) 的独立非官方 **Today AI (`today.ai`)** 网页端供应商插件。

## 与 `hub-today`（`magpie-providers-hub`）的区别

社区仓库 `magpie-providers-hub` 中已包含多渠道聚合包里的 `hub-today`。本插件作为独立单供应商包维护，主要差异如下：

- **独立包生命周期**：仅包含 `today-ai` 单个供应商，可单独安装、升级或卸载，不捆绑其他渠道。
- **登录方式**：支持手动粘贴 `__Secure-better-auth.session_token` / Token，也提供可选的浏览器登录方式读取本地浏览器 Cookie（macOS 上会访问相应浏览器的 Safe Storage 钥匙串条目，可能触发钥匙串授权提示）。
- **每轮后消息删除与主聊影响说明**：每次请求以 `isMainChat: true` 发送至 Today 主聊天时间线，Today 的记忆功能仍会读取该对话；插件会在回复完成后尝试调用 `message-deletions` 删除本轮消息以减少界面堆积，但这**无法撤回服务端已吸收的记忆**，且在超时或删除请求失败时，消息仍会留在 Today 主聊天中。
- **工具调用支持**：当前声明 `tool_call: false`，不向模型透传工具调用与工具结果。

## 安装方式

在 Magpie 插件管理中添加：

```json
"magpie-today-ai-web-auth": "github:oVu-Lab/magpie-today-ai-web-auth"
```

## 账号隔离与使用说明

- 多账号使用时，请为每个账号分别配置独立的登录凭证，避免共享同一会话状态。
- 本项目为非官方适配，仅供学习与研究，请遵守 Today AI 相关服务条款。
