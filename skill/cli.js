#!/usr/bin/env node
/**
 * dsh-go-browse-use — skill 形式 CLI
 *
 *   node cli.js '{"action":"tabs"}'        # 用浏览器：桥没开则先常驻开启，再执行
 *   node cli.js tabs                       # 简写
 *   node cli.js keep --ttl=12h             # 手动开常驻桥（默认 12h），off 可提前关
 *   node cli.js '{"action":"off"}'          # 关闭桥，释放端口
 *
 * 生命周期（对齐 DSH 插件的稳定连接形态）：首次触达且无热桥时，起一个
 * detached keeper 子进程常驻持有桥（写 PID 文件），本进程转为远程客户端秒达。
 * 之后所有命令复用这座热桥 —— 扩展长轮询不断，命令到桥即达，直到 off/到期。
 * 这样扩展侧不再「连一下断一下」（旧版单命令生灭模式的通病）。
 */
import { spawn } from 'node:child_process'
import { createRequire } from 'node:module'
import fs from 'node:fs'
import os from 'node:os'
import path from 'node:path'
import { fileURLToPath } from 'node:url'

const HERE = path.dirname(fileURLToPath(import.meta.url))
const DATA_DIR = path.join(process.env.DSH_HOME || path.join(os.homedir(), '.dsh'), 'dsh-go', 'browser-bridge')
const PORT = Number(process.env.BB_PORT || 8790)

/** keeper 模式：`node cli.js keep --ttl=12h`（后台持有桥直到 off/到期） */
const KEEPER = process.argv[2] === 'keep'
const jsonOut = process.argv.includes('--json')
function parseTtl(defMs) {
  const raw = String(process.argv.find((a) => a.startsWith('--ttl='))?.slice(6) || '')
  const m = raw.match(/^(\d+)([smh]?)$/)
  if (!m) return defMs
  const n = Number(m[1])
  return n * ({ s: 1000, m: 60000, h: 3600000 }[m[2] || 'm'])
}
const args = (() => {
  const rest = process.argv.slice(2).filter((a) => a !== '--json' && !a.startsWith('--ttl='))
  if (rest.length === 0) return {}
  try {
    const j = JSON.parse(rest[0])
    if (j && typeof j === 'object') return j
  } catch { /* 简写：`node cli.js tabs` */ }
  return { action: rest[0], ...Object.fromEntries(rest.slice(1).map((kv) => kv.split('=', 2))) }
})()

/* ---------- 桥管理（与 MCP 版同一套逻辑） ---------- */

/** 取一个可用令牌：降级 HTTP 模式下 /rpc、/paircode 要鉴权。 */
function anyToken() {
  try {
    const j = JSON.parse(fs.readFileSync(path.join(DATA_DIR, 'tokens.json'), 'utf8'))
    return Object.keys(j || {})[0] || null
  } catch { return null }
}

function makeRemote() {
  const base = `http://127.0.0.1:${PORT}`
  const tok = anyToken()
  const call = async (p, init) => {
    const r = await fetch(base + p, {
      ...init,
      headers: { 'x-bb-token': tok || '', ...(init?.headers || {}) },
    })
    const t = await r.text()
    let j = null
    try { j = t ? JSON.parse(t) : null } catch { /* 非 JSON */ }
    return { status: r.status, json: j }
  }
  const client = {
    external: true,
    health: async () => (await call('/health')).json,
    currentPairCode: async () => (await call('/paircode')).json,
    rpc: async (cmd, args, timeout) => {
      const r = await call('/rpc', {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ cmd, args, timeout }),
      })
      return r.json || { ok: false, error: `HTTP ${r.status}` }
    },
    close: async () => {},
  }
  client.rpcGated = (cmd, args, timeout) => client.rpc(cmd, args, timeout)
  /* 所有权：keeper.pid 指向活进程 = 我们 keeper 持有的桥（off 可关）；
   * 否则视为 dsh 插件持有的现成桥（只连不关）。 */
  const pid = readKeeperPid()
  if (pid) {
    try { process.kill(pid, 0); client.ownedByKeeper = true } catch { /* keeper 死了 */ }
  }
  return client
}

function wrapCore(coreApi) {
  return {
    external: false,
    health: () => coreApi.health(),
    currentPairCode: () => coreApi.currentPairCode(),
    rpc: (cmd, args, timeout) => coreApi.rpc(cmd, args, timeout),
    rpcGated: (cmd, args, timeout, opts) => coreApi.rpcGated(cmd, args, timeout, opts),
    close: () => coreApi.close(),
  }
}

/* ---------- 长驻桥（与 DSH 插件一致：开启后稳定，直到 off） ---------- *
 * 单命令自起自灭会让扩展「连一下断一下」（桥死 → 扩展退避 → 下一条命令冷启动）。
 * 修法：命令首次触达且无热桥时，起一个 detached keeper 子进程持有桥
 * （写 PID 文件），之后所有命令都秒达热桥；off 杀掉 keeper 释放端口。
 * 如此扩展的长轮询不断，行为对齐原插件。 */

const PID_FILE = path.join(DATA_DIR, 'keeper.pid')
const KEEPER_TTL_MS = 12 * 60 * 60 * 1000

function readKeeperPid() {
  try { return Number(fs.readFileSync(PID_FILE, 'utf8').trim()) || null } catch { return null }
}
function writeKeeperPid(pid) {
  try { fs.mkdirSync(DATA_DIR, { recursive: true }); fs.writeFileSync(PID_FILE, String(pid), { mode: 0o600 }) } catch { /* noop */ }
}
function clearKeeperPid() {
  try { fs.unlinkSync(PID_FILE) } catch { /* noop */ }
}

/** 杀掉 keeper（off 用），等端口真正释放。 */
async function stopKeeper() {
  const pid = readKeeperPid()
  if (pid) {
    try { process.kill(pid, 'SIGTERM') } catch { /* 进程已死 */ }
  }
  clearKeeperPid()
  for (let i = 0; i < 20; i++) {
    const h = await probeHealth()
    if (!h) return true
    await new Promise((r) => setTimeout(r, 250))
  }
  return false
}

async function probeHealth() {
  try {
    const r = await fetch(`http://127.0.0.1:${PORT}/health`, { signal: AbortSignal.timeout(1500) })
    return r.ok ? await r.json() : null
  } catch { return null }
}

let live = null
async function ensureBridge() {
  if (live) return live
  const h = await probeHealth()
  if (h) {
    live = makeRemote()
    return live
  }
  if (KEEPER) {
    /* 本进程就是 keeper：桥在自己进程内持有。 */
    const requireCjs = createRequire(import.meta.url)
    const coreModule = requireCjs(path.join(HERE, 'bridge', 'bridge.cjs'))
    const core = await coreModule.startBridge({
      port: PORT,
      host: '127.0.0.1',
      dataDir: DATA_DIR,
      unref: false,
      log: (line) => process.stderr.write(`[bridge] ${line}\n`),
    })
    live = wrapCore(core)
    return live
  }
  /* 无热桥：起 detached keeper 子进程常驻持有桥（对齐 DSH 插件形态——
   * 开启后扩展长轮询不断，直到 off/到期），本进程转为远程客户端秒达。 */
  const child = spawn(process.execPath, [path.join(HERE, 'cli.js'), 'keep', `--ttl=${KEEPER_TTL_MS}ms`], {
    detached: true,
    stdio: 'ignore',
    env: { ...process.env, BB_PORT: String(PORT) },
  })
  child.unref()
  writeKeeperPid(child.pid)
  /* 等桥起来（keeper 起来只要一两百毫秒） */
  for (let i = 0; i < 40; i++) {
    await new Promise((r) => setTimeout(r, 200))
    const hh = await probeHealth()
    if (hh) {
      /* makeRemote 会按 keeper.pid 自判所有权（off 可关这座桥） */
      live = makeRemote()
      return live
    }
  }
  return null
}

async function safeHealth(api) {
  if (!api?.health) return null
  try { return await api.health() } catch { return null }
}

function statusOf(h, ownBridge) {
  if (!ownBridge && live?.external && !live.ownedByKeeper) return { label: '桥由 dsh 插件管理', detail: `端口 ${PORT} 已被 dsh 插件侧监听` }
  if (!ownBridge && live?.ownedByKeeper) return { label: '桥常驻开启', detail: `端口 ${PORT} 由 keeper 持有（CLI 命令秒达，off 可关）` }
  if (!h) return { label: '桥没起来', detail: `服务没在监听 ${PORT}` }
  if (h.paired === 0) return { label: '等配对', detail: '装了扩展还没输配对码' }
  if (h.online) return { label: '已连接', detail: `轮询中 · 已服务 ${h.served} 条` }
  const ago = h.lastSeenAgoSec
  return { label: '扩展离线', detail: ago === null ? '从没连上来过' : `${ago}s 前有心跳，现在不轮询` }
}

/* ---------- browser 动作（与插件 lib/index.js 的 execute 同源） ---------- */

const CMD_MAP = {
  tabs: 'tabs.list', text: 'page.text', html: 'page.html', links: 'page.links',
  info: 'page.info', meta: 'page.meta', query: 'page.query', snapshot: 'page.snapshot',
  eval: 'page.eval',
  click: 'page.click', fill: 'page.fill', scroll: 'page.scroll', wait: 'page.wait',
  shot: 'screenshot', cookies: 'cookies.get', history: 'history.search',
  bookmarks: 'bookmarks.search',
  goto: 'nav.goto',
  mark: 'page.mark', unmark: 'page.unmark',
  press: 'page.press', select: 'page.select',
  scrollto: 'page.scrollTo', waitfor: 'page.waitFor',
  dialog: 'page.dialog', help: 'page.help', observe: 'page.observe',
  back: 'nav.back', forward: 'nav.forward',
  bar: 'page.bar', ring: 'page.ring', agent: 'tab.agent', group: 'tab.group',
  fetch: 'net.fetch',
}

const TAB_ACTIONS = new Set(['text', 'html', 'links', 'query', 'snapshot', 'observe', 'meta', 'eval',
  'click', 'fill', 'press', 'select', 'scroll', 'scrollto', 'wait', 'waitfor', 'dialog', 'shot', 'goto', 'back', 'forward',
  'fetch'])

async function checkLanded(api, action, a2) {
  try {
    const r = api.rpcGated
      ? await api.rpcGated('tabs.list', {}, 8000, { hostApproved: false })
      : await api.rpc('tabs.list', {}, 8000)
    const tabs = r?.ok ? (r.data?.tabs || []) : []
    if (!tabs.length) return null
    const want = String(a2?.url || '').trim()
    if (action === 'goto' && want) {
      const hit = tabs.find((t) => t.url === want)
      if (hit) {
        return `目标页已经打开了：${hit.title || '(无标题)'}\n${hit.url}\n（tab ${hit.id}）\n`
          + '扩展没回包，但导航已经生效 —— 不要再发一次 goto。'
      }
    }
    if (action !== 'goto') {
      const agent = tabs.find((t) => t.agent)
      if (agent) {
        return `导航可能已完成（agent 标签现在在 ${agent.url}），扩展没回包。不要重发。`
      }
    }
  } catch { /* 查不到就当不明 */ }
  return null
}

async function executeBrowser(args) {
  const a = String(args?.action || 'status')

  if (a === 'status') {
    const api = await ensureBridge()
    const h = await safeHealth(api)
    const s = statusOf(h, !api.external)
    const lines = [
      `${s.label} — ${s.detail}`,
      `端口 ${PORT} · 已配对 ${h?.paired ?? 0} 个实例 · 已服务 ${h?.served ?? 0} 条`,
    ]
    if (h?.lastCmd) lines.push(`上一条命令：${h.lastCmd.cmd} @ ${h.lastCmd.at}`)
    if (!h?.online) lines.push('要连上：打开浏览器 → 扩展会自动用已存令牌重连；令牌过期会自动重新配对，无需输配对码')
    return { ok: true, text: lines.join('\n') }
  }

  if (a === 'on') {
    const api = await ensureBridge()
    const h = await safeHealth(api)
    return { ok: true, text: `桥已就绪，端口 ${PORT}。${h?.online ? '扩展在线' : '等扩展连上来'}。` }
  }

  if (a === 'off') {
    /* 确认桥是谁的：全新进程里 live 为空，探测一次再判断 ——
     * 否则会把「dsh 插件管理的现成桥」误报成自己起的并误关。 */
    if (!live) await ensureBridge()
    if (live?.external && !live.ownedByKeeper) {
      return { ok: false, text: `端口 ${PORT} 上的桥由 dsh 插件管理，CLI 侧关不掉。要关去 dsh 的「浏览器桥接」面板。` }
    }
    /* 杀掉 keeper（桥由它持有），等端口真正释放后回执。 */
    const gone = await stopKeeper()
    const api = live
    live = null
    try { await api?.close?.() } catch { /* 已经关了 */ }
    return { ok: true, text: `桥已关闭，${PORT} 端口已释放。${gone ? '' : '（端口尚未完全释放，稍候即可）'}` }
  }

  const api = await ensureBridge()
  if (!api) {
    return { ok: false, text: `桥没起来：检查 ${PORT} 端口是否被占用。` }
  }

  if (a === 'paircode') {
    const pc = await api.currentPairCode()
    return { ok: true, text: `配对码 ${pc?.code ?? '?'}（${Math.round((pc?.expiresInSec ?? 0) / 60)} 分钟内有效，一次性）\n在浏览器扩展的设置页输入它。` }
  }

  const cmd = a === 'raw' ? String(args?.text || '').trim() : (CMD_MAP[a] || a)
  if (!cmd) return { ok: false, text: 'raw 需要在 text 里写命令名' }
  const a2 = {}
  if (args?.tab) a2.tabId = Number(args.tab)
  if (args?.selector) a2.selector = String(args.selector)
  else if (args?.text && (a === 'click' || a === 'fill' || a === 'query' || a === 'scrollto')) {
    a2.selector = 'text=' + String(args.text)
  }
  if (args?.value !== undefined) a2.value = String(args.value)
  if (args?.js) a2.code = String(args.js)
  if (args?.url) a2.url = String(args.url)
  if (args?.waitUntil) a2.waitUntil = String(args.waitUntil)
  if (args?.timeoutMs) a2.timeoutMs = Math.min(Number(args.timeoutMs) || 20000, 30000)
  if (args?.text) a2.text = String(args.text)
  if (args?.limit) a2.limit = Math.min(Number(args.limit) || 100, 500)
  if (args?.direction) a2.direction = String(args.direction)
  if (args?.raw === true) a2.raw = true
  if (args?.file === true) a2.forceFile = true
  if (args?.method) a2.method = String(args.method).toUpperCase()
  if (args?.body !== undefined) a2.body = String(args.body)
  if (args?.headers) {
    try { a2.headers = JSON.parse(String(args.headers)) } catch { /* 不是 JSON 就忽略 */ }
  }
  if (args?.key) a2.keys = String(args.key)
  if (args?.index !== undefined) a2.index = Number(args.index)
  if (args?.label) a2.label = String(args.label)
  if (args?.kind) a2.kind = String(args.kind)
  if (args?.ms) a2.ms = Math.min(Number(args.ms) || 15000, 25000)
  if (args?.op) a2.op = String(args.op)
  if (args?.message) a2.message = String(args.message)
  if (args?.wait === false) a2.wait = false
  if (args?.shot === true) a2.shot = true
  if (args?.on === false) a2.on = false
  if (args?.scope) a2.scope = String(args.scope)

  const call = (ms) => (api.rpcGated
    ? api.rpcGated(cmd, a2, ms, { hostApproved: true })
    : api.rpc(cmd, a2, ms))
  const isNav = a === 'goto' || a === 'back' || a === 'forward'
  let out = await call(isNav ? 45000 : 16000)
  /* 冷启动（扩展从没连上过那轮桥）：第一次失败后给后台闹钟唤醒留 12 秒再试一次。
   * 手机系统冻结扩展靠 alarm 拉起，唤醒有延迟 —— 一次失败就放弃会把
   * 「刚把手机从锁屏拿起来」的场景全打成失败（本会话实测踩过多次）。
   * 导航类不重试：重发 goto 会多开标签，宁可先探活。 */
  if (!out?.ok && /没连上来过/.test(String(out?.error || '')) && !isNav) {
    await new Promise((r) => setTimeout(r, 12000))
    out = await call(16000)
  }
  const suspended = (t) => /不在轮询|没在超时内返回|页面可能被挂起|没连上来过|not polling/i.test(String(t || ''))
  if (!out?.ok && suspended(out?.error)) {
    if (isNav) {
      const landed = await checkLanded(api, a, a2)
      if (landed) return { ok: true, text: landed }
      return {
        ok: false,
        text: `导航结果不明：${out?.error || '超时'}\n`
          + '目标页可能已经打开了（标签栏里能看见），但扩展没回包。\n'
          + '先看 tabs 列表确认，不要重发 goto —— 重发会多开一个标签。',
      }
    }
    const WAKE_WAIT_MS = 75000
    const t0 = Date.now()
    let woke = false
    while (Date.now() - t0 < WAKE_WAIT_MS) {
      await new Promise((r) => setTimeout(r, 3000))
      const h = await safeHealth(api)
      if (h?.polling) { woke = true; break }
    }
    if (!woke) {
      return {
        ok: false,
        text: `扩展还被系统冻着，等了 ${Math.round((Date.now() - t0) / 1000)}s 也没醒。\n`
          + '这一步没法靠这边加速 —— 把浏览器切到前台晃一下通常就能唤醒它。',
      }
    }
    out = await call(16000)
  }
  if (!out?.ok) {
    if (out?.needApproval === true || out?.code === 'APPROVAL_REQUIRED' || out?.code === 'APPROVAL_EXPIRED') {
      return {
        ok: false,
        text: `需要授权，没有执行。\n${out?.error || ''}\n`
          + (out?.hint ? out.hint + '\n' : '')
          + `授权方式：dsh 的「浏览器桥接」面板 → 「待批准的访问」→ 点允许（scope=${out?.scope || '?'}，site=${out?.site || '?'}）；批完重发同一条命令即可。`,
      }
    }
    const bits = [`失败：${out?.error || '未知错误'}`]
    if (out?.code) bits.push(`（${out.code}）`)
    if (out?.hint) bits.push(out.hint)
    if (out?.retryable) bits.push('可以重试一次：扩展被系统挂起时，等它醒来再发同一条。')
    if (out?.elapsedMs) bits.push(`（耗时 ${(out.elapsedMs / 1000).toFixed(1)}s）`)
    return { ok: false, text: bits.join('\n') }
  }
  const d = out.data
  let text = typeof d === 'string' ? d : JSON.stringify(d, null, 1)
  if (text.length > 60000) text = text.slice(0, 60000) + '\n…（截断）'

  if (TAB_ACTIONS.has(a)) {
    try {
      const info = await (api.rpcGated
        ? api.rpcGated('page.info', { tabId: a2.tabId }, 5000, { hostApproved: false })
        : api.rpc('page.info', { tabId: a2.tabId }, 5000))
      const dd = info?.ok ? info.data : null
      if (dd?.url) {
        const t = (dd.title || '').trim()
        const tag = a2.tabId ? `（tab ${a2.tabId}）` : ''
        text += `\n\n── 当前标签${tag}：${t || '(无标题)'} — ${dd.url}`
      }
    } catch { /* 拿不到就不加 */ }
  }
  return { ok: true, text }
}

/* ---------- 入口 ---------- */

/** keeper：持有桥至 TTL。写 PID 文件（off 用），stdout 保持干净，日志走 stderr。 */
async function runKeeper() {
  const api = await ensureBridge()
  if (api.external) {
    process.stderr.write(`[keeper] 桥已在端口 ${PORT} 运行且由外部持有（dsh 插件等），keeper 无需重复起。\n`)
    return
  }
  writeKeeperPid(process.pid)
  const ttl = parseTtl(KEEPER_TTL_MS)
  process.stderr.write(`[keeper] 持有桥 ${PORT}，TTL ${Math.round(ttl / 60000)} 分钟。\n`)
  await new Promise((r) => setTimeout(r, ttl))
  const held = live
  live = null
  clearKeeperPid()
  try { await held?.close?.() } catch { /* noop */ }
  process.stderr.write('[keeper] TTL 到期，桥已释放。\n')
}

const main = async () => {
  if (KEEPER) return runKeeper()
  let r
  try {
    r = await executeBrowser(args)
  } catch (e) {
    r = { ok: false, text: `调用异常：${e instanceof Error ? e.message : String(e)}` }
  }
  if (jsonOut) {
    process.stdout.write(JSON.stringify({ ok: r.ok, text: r.text }) + '\n')
  } else {
    process.stdout.write(r.text + '\n')
  }
  /* 桥由 keeper 常驻持有（跨调用稳定），命令执行完不动它 —— off 才关。 */
  process.exitCode = r.ok ? 0 : 1
}

main()
