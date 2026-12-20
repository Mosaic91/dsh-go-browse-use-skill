---
name: dsh-go-browse-use
description: 驱动本机手机上的浏览器（经 browser-bridge 扩展：Firefox/Chromium）。当用户要求操作手机浏览器——打开网页、搜索、读页面、点击、填表单、截图、提取链接——时使用。连接开启后桥常驻稳定（首次命令自动起，off 关闭），扩展自动重连无需配对码。
---

# dsh-go-browse-use（skill + CLI）

命令行驱动手机浏览器。桥（8790）与 dsh 插件同一份数据，扩展已自装已配对，令牌过期会自动重连，无需配码。

## 用法

CLI 在仓库 `skill/cli.js`（下称 `$CLI`）。桥常驻：首次命令自动起 keeper 持有（与 DSH 插件对齐，开后稳定直到 off/12h），之后命令秒达：

```bash
node $CLI '{"action":"status"}'        # 便宜、只读：连接状态，每轮浏览器任务先跑这个
node $CLI '{"action":"tabs"}'          # 标签列表
node $CLI '{"action":"text"}'          # 页面正文
node $CLI '{"action":"snapshot"}'      # 可交互元素清单（编号定位）
node $CLI '{"action":"click","selector":"aria-ref=e3"}'
node $CLI '{"action":"fill","selector":"aria-ref=e1","value":"..."}'
node $CLI '{"action":"goto","url":"https://..."}'
node $CLI '{"action":"shot"}'
node $CLI '{"action":"links"}'         # 页面链接
```

约定（生命周期与 DSH 插件对齐——**连接开启后稳定常驻，直到 off**）：

- **首次命令**：自动起常驻 keeper 持有桥，之后所有命令秒达热桥——扩展长轮询不断，
  不再「连一下断一下」。TTL 默认 12h，`keep --ttl=30m` 可自定义。
- **手动开关**：`node $CLI keep --ttl=12h` 开常驻桥；`node $CLI off` 关闭释放端口。
- dsh 插件已开桥时 CLI 直接复用（只连不关，提示会说明）。

- 参数与原插件 `browser` 工具一致（action 枚举、tab/selector/value/js/url/waitUntil/timeoutMs/text/limit/key/ms/op/scope 等），CLI 入参即 JSON。
- `--json` 输出 `{ok,text}` 信封；默认退出码：成功 0 / 失败 1，失败原因在 stdout 里。
- 检查退出码：非零时读 stdout 的失败文案再决定下一步，不要盲重发。

## 已知坑与恢复（实测过）

- **扩展被手机系统挂起**（后台页冻结）：命令报「扩展还被系统冻着，等了 75s 也没醒」。恢复：把手机浏览器切到前台晃一下，再重发同一条命令（CLI 每次重起桥、扩展自动重连，大概几秒）。
- **导航超时不等于失败**：先 `tabs` 确认目标页是否已打开；`goto` 不要重发——重发会多开一个标签。
- **snapshot 的 aria-ref 编号在页面刷新后失效**：知道文字就用 `selector: "text=文字"` 定位，不受刷新影响。
- **`fill` 不提交表单**：必应这类站点要再 `press` Enter 才提交。
- **扩展离线/没连上（NO_EXTENSION）**：先 `status`；文案会说明是「从没连上来过」还是「令牌过期会自动重连」——后者等待几秒重试即可。
- 大结果（>2KB）已被桥落盘为文件并回摘要路径，正文不进上下文；要全文时按路径读文件。

## 边界

- 凭据（cookie/PAT/token）**只回元数据**，桥与扩展的脱敏是设计红线：不要试图用 `eval`/`raw` 把凭据原值捞进上下文。
- 想关桥而 dsh 侧没开时，调 `{"action":"off"}` 释放 8790；dsh 插件已开桥时 CLI 只连不关。
