# dsh-go-browse-use-skill

在一台手机上驱动的浏览器驱动桥：**skill + CLI**，连接开启后桥常驻稳定（与 DSH 插件对齐），扩展零改动。

任意 Agent（Claude Code、Codex、dsh……）都能用。原有 DSH 插件形态保留在 `plugin/`，扩展保留在 `extensions/`。

[English](README.en.md)

## 组成

一个手机浏览器扩展（已发布 Firefox / Chromium 商店）+ 本仓库的桥接核心与 skill 交付物：

| 部分 | 位置 | 说明 |
|---|---|---|
| 浏览器扩展 | `extensions/`（Firefox/Edge 商店直装） | 在手机浏览器里执行命令、回报结果。**不修改** |
| 桥接核心 | `skill/bridge.cjs`（与插件 tgz 内逐字节一致） | 8790 端口 HTTP 服务：配对令牌、命令队列、结果脱敏落盘 |
| Skill 交付物 | `skill/` | Agent 按需加载；首次命令自动起常驻桥，之后秒达，off 关闭 |
| DSH 插件版 | `plugin/dsh-go-browse-use-1.13.0.tgz` | 原有形态：引擎内常驻桥 + `browser` 工具 + 面板 |

## 工作原理

扩展与桥之间是长轮询协议：

```
Agent ──stdio──> skill/cli.js ──HTTP──> bridge:8790 <──轮询── 手机浏览器扩展
```

- 扩展装上并配对一次（10 位配对码，免鉴权一次换令牌）
- 扩展轮询桥取命令，桥把结果脱敏（cookie 只回元数据、>2KB 落盘）回传给 Agent
- 令牌过期自动重连，无需再次配对

## Skill 用法

安装到 Claude Code：

```bash
mkdir -p ~/.claude/skills/dsh-go-browse-use && cp -r skill/* ~/.claude/skills/dsh-go-browse-use/
```

Codex 等其它 Agent：把 `skill/SKILL.md` 当手册，`skill/cli.js` 当工具调用即可（env `BB_PORT`/`BB_DATA_DIR` 可覆盖）。

```bash
node ~/.claude/skills/dsh-go-browse-use/cli.js '{"action":"status"}'
node ~/.claude/skills/dsh-go-browse-use/cli.js '{"action":"goto","url":"https://...","waitUntil":"load"}'
node ~/.claude/skills/dsh-go-browse-use/cli.js '{"action":"off"}'         # 关闭桥释放端口
```

首次命令自动起常驻 keeper 持有桥（TTL 默认 12h，`keep --ttl=30m` 可改），之后所有命令秒达热桥——扩展长轮询不断，行为对齐 DSH 插件；`off` 关闭。动作枚举、参数、挂起唤醒、导航探活等与 DSH 插件形态一致。

## 安全

- Cookie 真值永不出桥接进程（0600 落盘，只回元数据）
- 页面正文 >2KB 落盘 + 摘要路径，不进上下文（`file=true` 强制全文落盘）
- Origin 非扩展协议（moz/chrome-extension://）一律拒绝，防网页 CSRF
- eval/raw 等可绕脱敏的命令在设计上按每次必问处理

## License

MIT，见 [LICENSE](LICENSE)。
