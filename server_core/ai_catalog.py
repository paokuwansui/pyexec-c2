"""Structured AI help catalog for PyExec2 control-plane actions and tools.

The short canonical manual explains the core model, safety boundaries and how
to query this catalog.  Detailed per-action arguments and examples live here
and are served on demand through ai.help.categories / ai.help.tools /
ai.help.get, so model context stays small while every capability remains
discoverable.
"""
from __future__ import annotations


def A(name: str, desc: str, required: bool = False, type: str = "string", default=None) -> dict:
    item = {"name": name, "description": desc, "required": bool(required), "type": type}
    if default is not None:
        item["default"] = default
    return item


def S(category: str, summary: str, args=None, example=None, returns: str = "", notes: str = "") -> dict:
    return {
        "category": category,
        "summary": summary,
        "args": list(args or []),
        "example": dict(example or {}),
        "returns": returns,
        "notes": notes,
    }


AI_CATEGORIES = [
    {"id": "server", "title": "服务与系统", "description": "服务状态、能力清单、配置、审计和界面快照。"},
    {"id": "beacons", "title": "Beacon 与分组", "description": "Beacon 列表、备注、心跳设置、收纳排序、分组管理和默认上线分组。"},
    {"id": "tasks", "title": "任务与脚本", "description": "命令/插件任务、Python 脚本下发、任务查询、取消和全舰队自动命令。"},
    {"id": "plugins", "title": "插件管理", "description": "插件列表、源码编辑、热加载、删除和插件 Help 编辑。"},
    {"id": "payloads", "title": "载荷管理", "description": "注册/一次性载荷生成、回连覆盖、轮换、TTL、混淆和撤销。"},
    {"id": "templates", "title": "载荷 Python 模板", "description": "modern_py3 / legacy_py3 / python2 模板查看、编辑、保存、重置及自定义。"},
    {"id": "listeners", "title": "监听器与协议", "description": "传输监听器创建启停、协议列表、TLS 证书和协议升级。"},
    {"id": "proxy", "title": "代理管理", "description": "C2 反向隧道、SOCKS5 入口、目标端口转发、目标 SOCKS5 监听和连接管理。"},
    {"id": "files", "title": "文件与数据面", "description": "文件上传下载、产物、Ticket、数据面、目标文件读写和 memexec。"},
    {"id": "onboarding", "title": "上线校验", "description": "注册上线规则和注册实例查询。"},
    {"id": "approvals", "title": "审批", "description": "审批队列和决策；决策仅允许 Human Token 或 AI Approval Token。"},
    {"id": "maintenance", "title": "维护", "description": "临时文件清理和日志清理；写操作遵循审批策略。"},
    {"id": "features", "title": "功能与工作流指南", "description": "按产品页面和端到端功能组织的完整功能地图，关联对应 Action、插件及本地 Web 功能说明。"},
    {"id": "help", "title": "AI 自助帮助", "description": "分类、工具搜索和单个工具/插件/功能详情查询。"},
    {"id": "plugin_tools", "title": "目标侧插件工具", "description": "可按平台筛选的植入/服务端/传输插件目录；使用 ai.help.get 查询完整用法。", "virtual": True},
]

CATEGORY_IDS = [item["id"] for item in AI_CATEGORIES]

ACTION_SPECS = {
    # ---------------- server ----------------
    "server.status": S("server", "读取服务端状态、工作目录、审批模式和当前监听/插件摘要。", [], {}, "服务状态对象。"),
    "server.capabilities": S("server", "读取当前实例支持的全部 Action、只读 Action、角色权限和帮助查询入口。", [], {}, "能力清单。", "工具/参数不确定时先调用它和 ai.help.*。"),
    "server.config.get": S("server", "读取服务端配置（审批模式与详细审批策略）。", [], {}, "配置对象。"),
    "server.config.set": S("server", "切换审批模式，可同时保存只读开关、功能例外与插件例外。", [A("approval_mode", "all_allow / read_only / per_action / custom", True), A("approval_policy", "可选审批策略对象")], {"approval_mode": "per_action", "approval_policy": {"allow_read_only_actions": True, "allow_read_only_plugins": False, "allowed_actions": [], "allowed_plugins": []}}, "更新后的配置。", "高影响设置，AI 调用需审批。"),
    "server.report": S("server", "执行服务端报告插件并返回报告内容。", [A("args", "报告插件参数（可选）", False, "object", {})], {}, "报告结果。"),
    "audit.tail": S("server", "读取最近审计事件。", [A("limit", "返回条数，默认 200", False, "integer", 200)], {"limit": 100}, "事件列表。"),
    "ui.snapshot": S("server", "读取紧凑仪表盘快照（服务、Beacon、监听器、任务、审批、分组、自动命令等）。", [], {}, "仪表盘紧凑对象。", "适合一次获取全局状态；AI 读取时敏感字段自动脱敏。"),

    # ---------------- beacons & groups ----------------
    "beacon.list": S("beacons", "列出 Beacon 及其在线、平台、用户、权限等级、分组与备注状态。", [A("include_removed", "是否包含已移除记录", False, "boolean", False)], {"include_removed": False}, "Beacon 列表。"),
    "beacon.show": S("beacons", "读取单个 Beacon 的详细信息。", [A("beacon_id", "Beacon ID", True)], {"beacon_id": "beacon_xxx"}, "Beacon 详情。"),
    "beacon.note": S("beacons", "修改 Beacon 备注。", [A("beacon_id", "Beacon ID", True), A("note", "备注文本", True)], {"beacon_id": "beacon_xxx", "note": "财务区主机"}, "更新后的 Beacon。", "AI 可直接编辑，但写操作遵循审批策略。"),
    "beacon.settings": S("beacons", "修改 Beacon 心跳和并发设置。", [A("beacon_id", "Beacon ID", True), A("settings", "对象：fast_interval, slow_interval, finish_delay, jitter, max_concurrent_tasks, current_interval", True, "object")], {"beacon_id": "beacon_xxx", "settings": {"fast_interval": 4, "slow_interval": 120, "finish_delay": 3, "jitter": 0.15, "max_concurrent_tasks": 6}}, "更新后的 Beacon。"),
    "beacon.stash": S("beacons", "收纳或恢复 Beacon 显示。", [A("beacon_id", "Beacon ID", True), A("stashed", "true 收纳，false 恢复", True, "boolean")], {"beacon_id": "beacon_xxx", "stashed": True}, "更新后的收纳状态。"),
    "beacon.order.set": S("beacons", "设置 Beacon 列表显示顺序。", [A("beacon_ids", "按显示顺序排列的 Beacon ID 数组", True, "array")], {"beacon_ids": ["beacon_a", "beacon_b"]}, "顺序更新结果。"),
    "beacon.stop_queue": S("beacons", "清空某 Beacon 尚未下发的等待队列。", [A("beacon_id", "Beacon ID", True)], {"beacon_id": "beacon_xxx"}, "取消数量。"),
    "beacon.clear": S("beacons", "清理舰队列表记录（保留任务历史、审批、分组、队列、载荷和传输状态）。", [], {}, "清理数量。", "影响列表显示，AI 调用需审批。"),
    "beacon.clear_all": S("beacons", "清空舰队列表记录（与 beacon.clear 当前的保留范围一致，高风险）。", [], {}, "清理数量。", "高风险，必须明确授权。"),
    "group.list": S("beacons", "列出分组及其成员和批量命令。", [], {}, "分组列表。"),
    "group.create": S("beacons", "新建分组。", [A("name", "分组名称", True), A("beacon_ids", "初始成员 Beacon ID 数组", False, "array", []), A("batch_tasks", "手动批量命令数组", False, "array", [])], {"name": "生产区", "beacon_ids": ["beacon_xxx"]}, "新建的分组。"),
    "group.update": S("beacons", "更新分组名称、成员或批量命令。", [A("group_id", "分组 ID", True), A("name", "新名称"), A("beacon_ids", "完整成员数组", False, "array"), A("batch_tasks", "手动批量命令数组", False, "array")], {"group_id": "grp_xxx", "name": "生产区", "beacon_ids": ["beacon_xxx"]}, "更新后的分组。"),
    "group.delete": S("beacons", "删除分组；若它是默认上线分组会同时清空默认设置。", [A("group_id", "分组 ID", True)], {"group_id": "grp_xxx"}, "删除结果。"),
    "group.batch_dispatch": S("beacons", "向分组内在线 Beacon 手动批量创建任务，可携带每条任务的 filters。", [A("group_id", "分组 ID", True), A("tasks", "任务模板数组 {plugin,args,command,filters?}", False, "array")], {"group_id": "grp_xxx", "tasks": [{"plugin": "pwd", "args": {}, "command": "pwd"}]}, "created/skipped/filtered。"),
    "group.default.get": S("beacons", "读取新上线 Beacon 自动加入的默认分组。", [], {}, "默认分组记录。"),
    "group.default.set": S("beacons", "设置或关闭新上线 Beacon 自动分组；group_id 传空字符串关闭。", [A("group_id", "分组 ID；空字符串表示不自动分组", True)], {"group_id": "grp_xxx"}, "更新后的默认分组。", "仅首次出现的 Beacon 会自动加入，手动移出后重连不会重复加入。"),

    # ---------------- tasks & scripts ----------------
    "task.create": S("tasks", "创建普通目标侧任务并排队。", [A("beacon_id", "Beacon ID", True), A("plugin", "插件英文名或基础命令，如 pwd、exec、powershell、portfwd、socksd、memexec", True), A("args", "插件参数对象", False, "object", {}), A("display", "显示名（可选）")], {"beacon_id": "beacon_xxx", "plugin": "pwd", "args": {}}, "queued 任务记录。", "使用 task.show 轮询到 succeeded/failed/cancelled；不要编造结果。"),
    "task.list": S("tasks", "列出任务历史。", [A("beacon_id", "按 Beacon 过滤"), A("limit", "数量上限，默认 200", False, "integer", 200), A("compact", "是否紧凑输出", False, "boolean", False), A("output_limit", "output 截断长度；0 表示不截断", False, "integer", 1200)], {"beacon_id": "beacon_xxx", "limit": 50, "compact": True, "output_limit": 0}, "任务列表。"),
    "task.show": S("tasks", "读取单个任务状态、输出、错误和结构化结果。", [A("task_id", "任务 ID", True)], {"task_id": "task_xxx"}, "任务详情（包含 result）。"),
    "result.get": S("tasks", "读取已保存的任务结果记录。", [A("task_id", "任务 ID", True)], {"task_id": "task_xxx"}, "结果记录。"),
    "task.cancel": S("tasks", "请求取消任务。", [A("task_id", "任务 ID", True)], {"task_id": "task_xxx"}, "取消请求结果。"),
    "script.run": S("tasks", "向 Beacon 下发 Python 脚本；服务端按 Beacon 绑定模板自动改写语法并注入兼容层。", [A("beacon_id", "Beacon ID", True), A("source", "Python 源码字符串；用 __result__ 返回结构化结果", True), A("args", "脚本参数（可选）", False, "object", {})], {"beacon_id": "beacon_xxx", "source": "import sys\nprint(f'py={sys.version_info[0]}')\n__result__={'ok': True}"}, "queued 任务记录。", "同一份常规现代 Python 脚本可绑定 python2 / legacy_py3 / modern_py3 模板执行；不要用 Python3 专属标准库 API 期待 Python2 自动提供。"),
    "auto.global.get": S("tasks", "读取全舰队自动命令及筛选条件。", [], {}, "自动命令列表。"),
    "auto.global.set": S("tasks", "设置全舰队自动命令；每条命令可按平台、权限、用户名、主机名、协议过滤。", [A("tasks", "数组：{plugin,args,command,filters?}；filters 支持 platforms,privileges,usernames,hostnames,protocols；不含分组过滤", True, "array")], {"tasks": [{"plugin": "exec", "args": {"command": "printf AUDIT"}, "command": "exec AUDIT", "filters": {"platforms": ["linux"], "privileges": ["root"]}}]}, "保存后的自动命令列表。", "命令在 Beacon 重新上线时串行执行；自动命令筛选没有 groups 条件。"),

    # ---------------- plugins ----------------
    "plugin.list": S("plugins", "列出插件；可过滤 kind（implant/server/transport）和平台。", [A("kind", "implant/server/transport"), A("platform", "linux/windows/all"), A("include_source", "是否附带源码", False, "boolean", False), A("compact", "是否紧凑输出", False, "boolean", False)], {"kind": "implant", "compact": True}, "插件列表。"),
    "plugin.show": S("plugins", "读取插件详情和源码。", [A("kind", "插件类型，默认 implant", False, "string", "implant"), A("name", "插件名，如 linux/lls", True)], {"kind": "implant", "name": "linux/lls"}, "插件详情（含 source）。"),
    "plugin.help": S("plugins", "按关键词/平台查询插件中文帮助。", [A("query", "关键词或插件名"), A("kind", "插件类型"), A("platform", "linux/windows")], {"query": "socksd", "platform": "linux"}, "匹配项和帮助摘要。"),
    "plugin.help.get": S("plugins", "读取单个插件的完整中文帮助。", [A("kind", "插件类型", False, "string", "implant"), A("name", "插件名", True)], {"kind": "implant", "name": "linux/lsocksd"}, "帮助详情（usage/args/examples/notes）。"),
    "plugin.help.save": S("plugins", "保存插件同目录 Help JSON 并热重载。", [A("kind", "插件类型", False, "string", "implant"), A("name", "插件名", True), A("help", "Help JSON 对象或字符串", True, "object")], {"kind": "implant", "name": "linux/lls", "help": {}}, "保存结果。"),
    "plugin.help.reset": S("plugins", "删除插件自定义 Help 并恢复自动帮助。", [A("kind", "插件类型", False, "string", "implant"), A("name", "插件名", True)], {"kind": "implant", "name": "linux/lls"}, "重置结果。"),
    "plugin.create": S("plugins", "创建新插件源码；可同时指定命令和平台。", [A("kind", "implant/server/transport", True), A("name", "插件名/路径（可含 linux/ 等目录）", True), A("source", "完整 Python 源码；可省略使用模板", False, "string"), A("command", "命令名（省略按模板生成）"), A("platform", "linux/windows/all", False, "string", "all"), A("overwrite", "是否覆盖同名插件", False, "boolean", False)], {"kind": "implant", "name": "linux/my_probe", "command": "my_probe", "platform": "linux"}, "创建结果。", "插件源码必须含 PLUGIN 清单和 commands；AI 可直接创建，写操作遵循审批策略。"),
    "plugin.save": S("plugins", "保存插件源码并热加载。", [A("kind", "插件类型", True), A("name", "插件名/路径", True), A("source", "完整新源码", True)], {"kind": "implant", "name": "linux/my_probe", "source": "PLUGIN = {'name':'my_probe','commands':['my_probe'],'platform':'linux'}\ndef run(runtime, args):\n    return {'ok': True}"}, "保存与热加载结果。", "修改不兼容插件后保存+plugin.reload，再重新 task.create 即可生效。"),
    "plugin.delete": S("plugins", "删除插件源码及同目录 Help。", [A("kind", "插件类型", True), A("name", "插件名/路径", True)], {"kind": "implant", "name": "linux/my_probe"}, "删除结果。"),
    "plugin.reload": S("plugins", "重新校验并热加载插件。", [A("kind", "插件类型", True), A("name", "插件名/路径", True)], {"kind": "implant", "name": "linux/my_probe"}, "reloaded 状态。", "植入插件只做语法/清单校验；服务端/传输插件会重新载入模块。"),

    # ---------------- payloads ----------------
    "payload.generate_registration": S("payloads", "生成动态注册载荷；目标首次运行后经注册、探针校验、verify、online 下载阶段二载荷。", [A("listener_id", "阶段二监听器 ID", True), A("name", "载荷名称"), A("max_instances", "最大注册实例数 1..4294967295", False, "integer", 3), A("ttl_seconds", "有效期秒，0=无限", False, "integer", 0), A("template_id", "python2/legacy_py3/modern_py3 或自定义模板 ID"), A("public_host", "回连地址覆盖：IP、host:port、[IPv6]:port 或完整 URL"), A("public_port", "独立回连端口（public_host 无端口时使用）"), A("public_url", "载荷数据面下载 URL（可带端口/路径）"), A("fast_interval", "快速心跳秒", False, "number", 5), A("slow_interval", "慢速心跳秒", False, "number", 30), A("finish_delay", "结果聚合等待秒", False, "number", 5), A("jitter", "心跳抖动 0..0.9", False, "number", 0.2), A("max_concurrent_tasks", "最大并发任务", False, "integer", 8), A("fallback_after_seconds", "协议回退等待秒", False, "number", 300)], {"listener_id": "lst_xxx", "name": "生产注册", "template_id": "modern_py3", "max_instances": 10, "public_host": "192.168.1.10:8080"}, "载荷记录（含 id、token、download_url、methods 等）。", "先确认 data_plane.get 为 listening。完整 URL 会同时覆盖协议/主机/端口/路径。"),
    "payload.generate_onetime": S("payloads", "生成固定 beacon_id/token 的一次性载荷（bootstrap 单次 claim）。", [A("listener_id", "监听器 ID", True), A("name", "载荷名称"), A("template_id", "模板 ID"), A("public_host", "回连覆盖：IP、host:port、[IPv6]:port 或完整 URL"), A("public_port", "独立回连端口"), A("public_url", "数据面下载 URL"), A("ttl_seconds", "有效期秒，0=无限", False, "integer", 0), A("fast_interval", "快速心跳秒", False, "number", 5), A("slow_interval", "慢速心跳秒", False, "number", 30), A("finish_delay", "结果聚合等待秒", False, "number", 5), A("jitter", "心跳抖动", False, "number", 0.2), A("max_concurrent_tasks", "最大并发任务", False, "integer", 8)], {"listener_id": "lst_xxx", "name": "一次性测试", "template_id": "legacy_py3", "public_host": "http://192.168.1.10:8080/agent/poll"}, "载荷记录。", "生成前确认数据面 listening。"),
    "payload.list": S("payloads", "列出活动载荷。", [], {}, "载荷列表。", "AI 读取时隐藏 token、下载 URL、投递命令等敏感字段；可在生成响应中获取，或按 ID 操作。"),
    "payload.show": S("payloads", "读取单个活动载荷详情。", [A("payload_id", "载荷 ID", True)], {"payload_id": "pl_xxx"}, "载荷详情。", "AI 读取时敏感投递字段自动脱敏。"),
    "payload.rotate": S("payloads", "轮换载荷 DH 密钥与投递命令。", [A("payload_id", "载荷 ID", True), A("token", "可选新 token")], {"payload_id": "pl_xxx"}, "更新后的载荷。"),
    "payload.revoke": S("payloads", "撤销载荷并停止下载与 poll。", [A("payload_id", "载荷 ID", True)], {"payload_id": "pl_xxx"}, "撤销结果。", "不可恢复，必须确认影响范围。"),
    "payload.ttl": S("payloads", "修改载荷有效期。", [A("payload_id", "载荷 ID", True), A("ttl_seconds", "秒；0 表示无限", True, "integer")], {"payload_id": "pl_xxx", "ttl_seconds": 3600}, "更新后的载荷。"),
    "payload.obfuscate": S("payloads", "切换某种投递方式的 XOR+zlib+Base64 混淆。", [A("payload_id", "载荷 ID", True), A("method", "direct_echo / short_downloader / curl", True), A("enabled", "是否启用", False, "boolean", True)], {"payload_id": "pl_xxx", "method": "direct_echo", "enabled": True}, "更新后的载荷。"),

    # ---------------- payload templates ----------------
    "payload.template.list": S("templates", "列出 Python 载荷模板（内置与自定义）。", [], {}, "模板元数据列表。"),
    "payload.template.get": S("templates", "读取模板四个源码字段。", [A("template_id", "模板 ID，如 modern_py3 / legacy_py3 / python2", True)], {"template_id": "legacy_py3"}, "模板详情（含 runtime_template 等）。"),
    "payload.template.save": S("templates", "保存内置覆盖或自定义模板源码/元数据。", [A("template_id", "模板 ID", True), A("name", "名称（可选）"), A("description", "描述（可选）"), A("runtime_template", "阶段二运行模板；保留 CONFIG = __CONFIG_JSON__ 与 # __TRANSPORT_CODE__"), A("bootstrap_template", "注册引导模板；保留 CONFIG = __ONBOARD_CONFIG__ 与 # __ONBOARD_TRANSPORT_CODE__"), A("onetime_template", "一次性引导模板；保留 CONFIG = __ONETIME_CONFIG__ 与 # __ONBOARD_TRANSPORT_CODE__"), A("task_prelude", "任务下发兼容头")], {"template_id": "legacy_py3", "task_prelude": "# compatibility prelude\n"}, "保存后的模板。", "AI 可直接编辑模板，写操作遵循审批策略。"),
    "payload.template.reset": S("templates", "恢复内置模板默认内容。", [A("template_id", "模板 ID", True)], {"template_id": "legacy_py3"}, "恢复后的模板。"),
    "payload.template.create": S("templates", "基于预设或 profile 创建自定义模板。", [A("name", "模板名称", True), A("base_id", "基础模板 ID（可选）"), A("profile", "python2 / py3_legacy / py3_modern（可选）")], {"name": "我的旧版模板", "base_id": "python2"}, "新建模板。"),
    "payload.template.delete": S("templates", "删除自定义模板；内置模板只能 reset。", [A("template_id", "自定义模板 ID", True)], {"template_id": "tpl_xxx"}, "删除结果。"),

    # ---------------- listeners & protocol ----------------
    "listener.list": S("listeners", "列出传输监听器。", [], {}, "监听器列表。"),
    "listener.protocols": S("listeners", "列出可用传输协议及插件状态。", [], {}, "协议列表。"),
    "listener.show": S("listeners", "读取单个监听器详情。", [A("listener_id", "监听器 ID", True)], {"listener_id": "lst_xxx"}, "监听器详情。"),
    "listener.create": S("listeners", "创建传输监听器。", [A("protocol", "udp/tcp/http/https/dns 等", True), A("host", "绑定地址", False, "string", "0.0.0.0"), A("port", "绑定端口", True, "integer"), A("public_host", "对外回连地址"), A("options", "协议选项（如 dns_domain 等）", False, "object", {})], {"protocol": "tcp", "host": "0.0.0.0", "port": 19010, "public_host": "192.168.1.10"}, "监听器记录。"),
    "listener.start": S("listeners", "启动监听器。", [A("listener_id", "监听器 ID", True)], {"listener_id": "lst_xxx"}, "监听器状态。"),
    "listener.stop": S("listeners", "停止监听器。", [A("listener_id", "监听器 ID", True)], {"listener_id": "lst_xxx"}, "监听器状态。"),
    "listener.restart": S("listeners", "重启监听器。", [A("listener_id", "监听器 ID", True)], {"listener_id": "lst_xxx"}, "监听器状态。"),
    "listener.remove": S("listeners", "移除监听器。", [A("listener_id", "监听器 ID", True)], {"listener_id": "lst_xxx"}, "移除结果。"),
    "listener.delete": S("listeners", "移除监听器（listener.remove 的别名）。", [A("listener_id", "监听器 ID", True)], {"listener_id": "lst_xxx"}, "移除结果。"),
    "tls.self_signed": S("listeners", "生成自签名 HTTPS 证书与 CA。", [A("common_name", "证书 CN / 域名", False, "string", "localhost")], {"common_name": "c2.example.com"}, "证书路径与指纹。"),
    "protocol.upgrade": S("listeners", "通过目标 upgrade 插件在服务端握手后切换 Beacon 回连协议/地址。", [A("beacon_id", "Beacon ID", True), A("protocol", "目标协议", True), A("host", "目标 IP/域名（或使用 url）"), A("port", "目标端口", False, "integer"), A("url", "完整目标 URL"), A("token", "可选新 token"), A("key", "可选新密钥")], {"beacon_id": "beacon_xxx", "protocol": "tcp", "host": "192.168.1.10", "port": 19020}, "升级任务。", "transport_code 会按 Beacon 绑定模板自动转换。"),

    # ---------------- proxy ----------------
    "proxy.get": S("proxy", "读取代理运行状态、SOCKS/隧道配置、路由、Beacon、连接、指标和事件。", [A("include_stashed", "包含收纳区 Beacon", False, "boolean", False)], {"include_stashed": False}, "代理总览。", "端口、用户名/密码、socks.public_url、tunnel.public_url、socks.auth_required、tunnel.tls_enabled、pool_size_per_beacon、max_streams_per_tunnel 均以本接口实时返回为准；不要硬编码或猜测。"),
    "proxy.logs": S("proxy", "读取最近代理事件。", [A("limit", "返回条数，默认 200", False, "integer", 200)], {"limit": 200}, "事件列表。", "事件中可见 SOCKS/隧道状态与错误码，例如 socks_auth_failed、socks_route_failed、socks.auth_required、tunnel.tls_enabled、pool_size_per_beacon、max_streams_per_tunnel。"),
    "proxy.logs.clear": S("proxy", "清空内存代理事件；不影响连接、隧道或配置。", [], {}, "清理数量。"),
    "proxy.config.set": S("proxy", "更新代理配置；apply=true 时应用并启动。", [A("apply", "是否立即应用", False, "boolean", False), A("config", "配置对象：socks/tunnel/routing/limits/enabled；可部分深合并。limits.stream_window_bytes 默认 2097152（2 MiB），高 RTT 链路可调到 4194304（4 MiB）或更高；单个请求 args 上限 128 KiB", True, "object")], {"apply": True, "config": {"routing": {"mode": "auto"}, "limits": {"stream_window_bytes": 4194304}}}, "代理状态。", "socket.port 与 tunnel.port 必须不同；路由模式 auto/fixed；SOCKS 单连接路由提示为 <username>:<BeaconID>；已建立连接不会迁移。"),
    "proxy.start": S("proxy", "按已保存配置启动代理。", [], {}, "代理状态。"),
    "proxy.stop": S("proxy", "停止代理并断开所有连接/隧道，持久化 enabled=false。", [], {}, "代理状态。", "高影响操作，必须明确授权。"),
    "proxy.password.reset": S("proxy", "轮换 SOCKS5 密码；不传 password 则随机生成。", [A("password", "可选新密码")], {"password": "new-password"}, "更新后的代理状态。"),
    "proxy.beacon.list": S("proxy", "列出代理视角下的 Beacon 路由状态。", [A("include_stashed", "包含收纳区 Beacon", False, "boolean", False)], {}, "Beacon 路由列表。"),
    "proxy.beacon.status": S("proxy", "读取单个 Beacon 的隧道状态。", [A("beacon_id", "Beacon ID", True)], {"beacon_id": "beacon_xxx"}, "Beacon 隧道状态。"),
    "proxy.beacon.start": S("proxy", "为在线 Beacon 创建 socks 长任务，建立 C2 反向隧道池。", [A("beacon_id", "Beacon ID", True)], {"beacon_id": "beacon_xxx"}, "启动结果和长任务。", "不要手工构造 socks 插件参数；服务端自动注入 session/secret/隧道地址。"),
    "proxy.beacon.stop": S("proxy", "停止某 Beacon 的 C2 反向隧道（取消 socks 长任务）。", [A("beacon_id", "Beacon ID", True)], {"beacon_id": "beacon_xxx"}, "停止结果。"),
    "proxy.beacon.select": S("proxy", "切换代理路由模式 auto 或 fixed。", [A("mode", "auto 或 fixed", True), A("beacon_id", "fixed 时的默认 Beacon ID")], {"mode": "fixed", "beacon_id": "beacon_xxx"}, "路由配置。", "已建立的 TCP 连接不会迁移。"),
    "proxy.connection.list": S("proxy", "列出活跃代理连接。", [], {}, "连接列表。"),
    "proxy.connection.close": S("proxy", "关闭单条代理连接。", [A("connection_id", "连接 ID，如 pxs_xxx", True)], {"connection_id": "pxs_xxx"}, "关闭结果。"),
    "proxy.connection.close_all": S("proxy", "关闭某 Beacon 或全部活跃代理连接。", [A("beacon_id", "Beacon ID；空字符串表示全部", False, "string", "")], {"beacon_id": "beacon_xxx"}, "关闭数量。"),

    # ---------------- files & data plane ----------------
    "file.artifact.list": S("files", "列出服务端文件产物。", [], {}, "文件列表。"),
    "file.artifact.show": S("files", "读取单个服务端文件产物详情。", [A("artifact_id", "产物 ID", True)], {"artifact_id": "file_xxx"}, "文件详情。"),
    "file.artifact.delete": S("files", "删除服务端文件产物。", [A("artifact_id", "产物 ID", True)], {"artifact_id": "file_xxx"}, "删除结果。", "不可恢复。"),
    "file.ticket.list": S("files", "列出数据面传输 Ticket。", [], {}, "Ticket 列表。", "AI 读取时隐藏完整 URL 和敏感参数。"),
    "file.ticket.create": S("files", "创建上传或下载 Ticket。", [A("direction", "upload 或 download", True), A("beacon_id", "可选绑定 Beacon ID"), A("max_uses", "成功使用次数，0=无限", False, "integer", 1), A("ttl_seconds", "有效期秒，0=无限", False, "integer", 3600), A("max_bytes", "最大字节数", False, "integer"), A("allowed_ips", "允许 IP/CIDR 数组", False, "array", ["*"])], {"direction": "upload", "ttl_seconds": 3600, "max_uses": 1, "allowed_ips": ["192.168.1.0/24"]}, "Ticket 记录。"),
    "file.ticket.update": S("files", "更新 Ticket 设置和 IP 白名单。", [A("ticket_id", "Ticket ID", True), A("ttl_seconds", "有效期秒", False, "integer"), A("max_uses", "使用次数", False, "integer"), A("allowed_ips", "完整允许 IP/CIDR 数组", False, "array")], {"ticket_id": "tkt_xxx", "allowed_ips": ["192.168.1.10/32"]}, "更新后的 Ticket。"),
    "file.ticket.delete": S("files", "删除指定 Ticket。", [A("ticket_id", "Ticket ID", True)], {"ticket_id": "tkt_xxx"}, "删除结果。"),
    "file.ticket.delete_invalid": S("files", "清理过期或失效 Ticket。", [], {}, "清理结果。"),
    "file.settings.get": S("files", "读取文件管理设置。", [], {}, "设置对象。"),
    "file.settings.set": S("files", "更新文件管理设置。", [A("settings", "设置对象", True, "object")], {"settings": {}}, "更新后的设置。"),
    "file.collect": S("files", "让 Beacon 收集目标文件到服务端（需数据面 listening）。", [A("beacon_id", "Beacon ID", True), A("path", "目标文件路径", True)], {"beacon_id": "beacon_xxx", "path": "/etc/hosts"}, "task + ticket + artifact 信息。"),
    "file.push": S("files", "把服务端产物下发到目标路径（需数据面 listening）。", [A("beacon_id", "Beacon ID", True), A("artifact_id", "服务端产物 ID", True), A("path", "目标保存路径", True)], {"beacon_id": "beacon_xxx", "artifact_id": "file_xxx", "path": "/tmp/tool"}, "task + ticket。"),
    "file.memexec": S("files", "通过数据面把产物在目标内存中执行，不落目标磁盘（Linux memfd / Windows 反射 PE）。", [A("beacon_id", "Beacon ID", True), A("artifact_id", "服务端产物 ID", True), A("compress", "是否压缩传输", False, "boolean", True), A("timeout", "执行超时秒，0=不限制", False, "integer", 0), A("argv", "参数数组或字符串", False, "array"), A("argv0", "argv[0]"), A("max_bytes", "最大输入字节", False, "integer"), A("compression", "zlib 或 gzip")], {"beacon_id": "beacon_xxx", "artifact_id": "file_xxx", "timeout": 30, "argv": ["--version"]}, "memexec 任务。"),
    "file.list": S("files", "通过 Beacon 列出目标目录。", [A("beacon_id", "Beacon ID", True), A("path", "目录，默认 .")], {"beacon_id": "beacon_xxx", "path": "."}, "queued 任务。"),
    "file.read": S("files", "通过 Beacon 读取目标文件分片。", [A("beacon_id", "Beacon ID", True), A("path", "文件路径", True), A("offset", "字节偏移", False, "integer", 0), A("length", "读取长度，默认 4MiB", False, "integer")], {"beacon_id": "beacon_xxx", "path": "/etc/hosts", "offset": 0, "length": 4096}, "queued 任务。"),
    "file.write": S("files", "通过 Beacon 写入目标文件。", [A("beacon_id", "Beacon ID", True), A("path", "目标路径", True), A("content", "文本内容"), A("content_b64", "Base64 二进制内容"), A("mode", "overwrite 或 append", False, "string", "overwrite")], {"beacon_id": "beacon_xxx", "path": "/tmp/a.txt", "content": "hello", "mode": "overwrite"}, "queued 任务。"),
    "file.download": S("files", "通过 Beacon 下载目标文件分片（结果走任务/文件返回）。", [A("beacon_id", "Beacon ID", True), A("path", "目标路径", True), A("offset", "字节偏移", False, "integer", 0), A("length", "长度", False, "integer", 1048576)], {"beacon_id": "beacon_xxx", "path": "/etc/hosts"}, "queued 任务。"),
    "file.upload": S("files", "上传小文件为服务端产物。", [A("filename", "文件名", True), A("content_b64", "Base64 内容", True), A("artifact_id", "可选目标产物 ID")], {"filename": "a.txt", "content_b64": "aGVsbG8="}, "artifact 信息。", "大文件使用 file.upload_chunk 或数据面。"),
    "file.upload_chunk": S("files", "分片上传大文件到服务端产物。", [A("filename", "文件名", True), A("upload_id", "分片会话 ID（首片可省略）"), A("index", "分片序号", True, "integer"), A("total", "总分片数", True, "integer"), A("content_b64", "分片 Base64", True)], {"filename": "big.bin", "index": 0, "total": 10, "content_b64": "AA=="}, "产物或分片状态。"),
    "data_plane.get": S("files", "读取数据面监听状态与公共 URL。", [], {}, "数据面状态。", "载荷生成、file.collect/push/memexec 前先确认 status=listening。"),
    "data_plane.start": S("files", "启动数据面监听。", [A("host", "监听地址", False, "string", "0.0.0.0"), A("port", "监听端口", False, "integer", 61325), A("public_host", "对外地址"), A("tls_enabled", "是否启用 TLS", False, "boolean")], {"host": "0.0.0.0", "port": 61325, "public_host": "192.168.1.10", "tls_enabled": False}, "数据面状态。"),
    "data_plane.stop": S("files", "停止数据面监听。", [], {}, "数据面状态。"),
    "data_plane.apply": S("files", "应用数据面参数（enabled/host/port/public_host 等）并可选启动。", [A("enabled", "是否启用", False, "boolean", True), A("host", "监听地址", False, "string", "0.0.0.0"), A("port", "监听端口", False, "integer", 61325), A("public_host", "对外地址"), A("tls_enabled", "是否启用 TLS", False, "boolean")], {"enabled": True, "host": "0.0.0.0", "port": 61325, "public_host": "192.168.1.10", "tls_enabled": False}, "数据面状态。"),
    "data_plane.access_logs": S("files", "读取数据面访问日志。", [A("limit", "1..1000，默认 200", False, "integer", 200)], {"limit": 200}, "访问日志列表。", "AI 读取时敏感 URL/Token 自动脱敏。"),
    "data_plane.access_logs.clear": S("files", "清空数据面访问日志。", [], {}, "清理结果。", "不可恢复，需明确授权。"),

    # ---------------- onboarding ----------------
    "onboard.rules.list": S("onboarding", "列出注册上线校验规则。", [], {}, "规则列表。"),
    "onboard.rules.add": S("onboarding", "新增上线校验规则。", [A("name", "规则名", True), A("plugin", "探针插件英文 name", True), A("allow_pattern", "允许正则"), A("deny_pattern", "拒绝正则"), A("threshold_operator", ">, >=, <, <=, ==, !="), A("threshold_value", "阈值"), A("enabled", "是否启用", False, "boolean", True)], {"name": "CPU 至少 2 核", "plugin": "onboard_cpu", "threshold_operator": ">=", "threshold_value": 2, "enabled": True}, "新增规则。"),
    "onboard.rules.update": S("onboarding", "更新上线校验规则。", [A("rule_id", "规则 ID", True), A("name", "规则名"), A("plugin", "探针插件英文 name"), A("allow_pattern", "允许正则"), A("deny_pattern", "拒绝正则"), A("threshold_operator", "比较符"), A("threshold_value", "阈值"), A("enabled", "是否启用", False, "boolean")], {"rule_id": "rule_xxx", "enabled": False}, "更新后的规则。"),
    "onboard.rules.delete": S("onboarding", "删除上线校验规则。", [A("rule_id", "规则 ID", True)], {"rule_id": "rule_xxx"}, "删除结果。"),
    "onboard.registrations.list": S("onboarding", "列出已注册实例。", [], {}, "注册实例列表。", "AI 读取时隐藏实例密钥等敏感字段。"),

    # ---------------- approvals ----------------
    "approval.pending": S("approvals", "列出待审批操作。", [], {}, "待审批列表。", "AI Worker 只读查看；决策必须使用 Human Token 或 AI Approval Token。"),
    "approval.list": S("approvals", "列出审批记录（兼容旧接口，未分页）。", [A("status", "pending/approved/rejected/failed/all")], {"status": "all"}, "审批列表。"),
    "approval.history": S("approvals", "分页查询审批历史，保留审批身份、单条/批量处理方式与处理时间。", [A("status", "processed/approved/rejected/failed/pending/all，默认 processed"), A("page", "页码，从 1 开始", False, "integer", 1), A("page_size", "每页条数，默认 50，可选 10/20/50/100/150/200，最大 200", False, "integer", 50), A("approver", "按审批身份过滤，如 human / ai_approval"), A("q", "按动作、ID、备注、参数关键词过滤")], {"status": "processed", "page": 1, "page_size": 50}, "审批历史分页对象（items/total/page/page_size/total_pages/counts）。", "已放行/已拒绝/失败记录保留 approved_by/rejected_by、approved_via/rejected_via、resolved_at；AI 读取时敏感参数自动脱敏。"),
    "approval.show": S("approvals", "读取单个审批记录。", [A("approval_id", "审批 ID", True)], {"approval_id": "appr_xxx"}, "审批详情。"),
    "approval.policy.get": S("approvals", "读取详细审批策略：模式、只读开关、功能例外 Action 列表、插件例外列表及可勾选的功能/插件目录。", [], {}, "审批策略快照。"),
    "approval.policy.set": S("approvals", "保存详细审批策略：支持 all_allow / read_only / per_action / custom 模式、只读自动通过开关、按功能 Action 勾选免审批、按目标插件勾选免审批。", [A("approval_mode", "all_allow/read_only/per_action/custom", True), A("approval_policy", "对象：allow_read_only_actions、allow_read_only_plugins、allowed_actions、allowed_plugins", False, "object")], {"approval_mode": "per_action", "approval_policy": {"allow_read_only_actions": True, "allow_read_only_plugins": False, "allowed_actions": ["server.status"], "allowed_plugins": ["ls"]}}, "保存后的审批模式与策略。", "Human 直接保存；AI 调用属于写操作，按当前策略决定是否进入审批。"),
    "approval.approve": S("approvals", "批准待审批操作并执行原 Action。", [A("approval_id", "审批 ID", True)], {"approval_id": "appr_xxx"}, "已执行审批记录。", "仅 Human Token 或 AI Approval Token 可调用；AI Worker 无权调用。"),
    "approval.reject": S("approvals", "拒绝待审批操作并可返回建议（suggestion，reason 为兼容别名）。", [A("approval_id", "审批 ID", True), A("suggestion", "给 AI Worker 的修改建议"), A("reason", "suggestion 的兼容别名")], {"approval_id": "appr_xxx", "suggestion": "先确认 Beacon 在线"}, "拒绝记录。", "仅 Human Token 或 AI Approval Token 可调用。"),
    "approval.approve_all": S("approvals", "批准全部待审批操作。", [], {}, "批准汇总。", "仅 Human Token 或 AI Approval Token。"),
    "approval.reject_all": S("approvals", "拒绝全部待审批操作。", [], {}, "拒绝汇总。", "仅 Human Token 或 AI Approval Token。"),

    # ---------------- maintenance ----------------
    "maintenance.cleanup": S("maintenance", "清理过期 runtime 临时文件、分片、下载缓存、过期事件、载荷和注册记录。", [A("keep_days", "保留最近多少天的事件/载荷文件，默认 7", False, "integer", 7)], {"keep_days": 7}, "清理统计。", "不删除任务结果和审批历史；写操作遵循审批策略。"),
    "maintenance.logs.cleanup": S("maintenance", "清空服务端日志文件。", [A("confirm", "必须传 true", True, "boolean")], {"confirm": True}, "截断日志数量。", "不可恢复；AI Worker 调用会进入审批队列，需审批通过后执行。"),

    # ---------------- AI help ----------------
    "ai.help.categories": S("help", "列出所有能力分类、分类说明、Action 数量、功能指南数量和插件统计。", [], {}, "分类列表与查询方法。", "开始任何不熟悉的任务前先调用本接口。"),
    "ai.help.tools": S("help", "按分类或关键词列出 Action 摘要，或查询目标侧插件工具目录。", [A("category", "分类 ID（如 proxy/files/features/plugin_tools）"), A("query", "按名称/描述关键词搜索 Action 和插件"), A("platform", "插件平台过滤 linux/windows/all"), A("kind", "插件类型过滤 implant/server/transport"), A("limit", "最多返回条数，默认 200", False, "integer", 200)], {"category": "proxy"}, "分类/工具摘要列表。", "category=plugin_tools 返回可下发插件工具；category=features 返回功能指南；含 query 时同时搜索 Action、插件和功能指南。"),
    "ai.help.get": S("help", "查询某个 Action 的完整参数与请求示例，或某个插件的完整帮助。", [A("name", "Action 名称、功能 ID/标题或插件名/命令"), A("action", "明确指定 Action 名"), A("feature", "明确指定功能指南 ID/标题"), A("plugin", "明确指定插件名或命令"), A("platform", "插件平台 linux/windows"), A("kind", "插件类型 implant/server/transport")], {"name": "proxy.config.set"}, "完整 Action 规格或插件 Help。", "Action 返回 args/example/read_only/审批语义；功能返回步骤与关联 Action；插件返回 usage/args/examples/notes。"),
}

def F(feature_id: str, title: str, area: str, summary: str, actions, steps, *, access: str = "control_plane",
      plugins=None, local_features: str = "", notes: str = "") -> dict:
    return {
        "id": feature_id,
        "title": title,
        "area": area,
        "summary": summary,
        "access": access,
        "actions": list(actions or []),
        "plugins": list(plugins or []),
        "steps": list(steps or []),
        "local_features": local_features,
        "notes": notes,
    }


FEATURE_SPECS = {
    "beacon-fleet": F(
        "beacon-fleet", "Beacon 列表与筛选", "overview",
        "Beacon 总览、在线/平台/权限/颜色筛选、分页、复制 ID、收纳、排序、移除记录和状态查看。",
        ["beacon.list", "beacon.show", "beacon.stash", "beacon.order.set", "beacon.clear", "beacon.clear_all", "ui.snapshot"],
        ["ui.snapshot 或 beacon.list 获取舰队状态", "beacon.show 查看单台详情", "beacon.note / beacon.settings 编辑备注与心跳", "beacon.stash / beacon.order.set 管理显示与顺序"],
        access="control_plane+web_local",
        local_features="Beacon 标记颜色保存在浏览器 localStorage；每页条数、当前页和筛选输入保存在本机浏览器。",
        notes="权限徽标由服务端按平台和用户名派生：Windows 管理员/普通用户/SYSTEM，Linux root/普通用户。",
    ),
    "beacon-workspace": F(
        "beacon-workspace", "Beacon 命令终端与任务工作区", "overview",
        "单台 Beacon 的命令终端、任务历史、Python 脚本下发、文件浏览和全局自动命令入口。",
        ["beacon.show", "task.create", "task.list", "task.show", "result.get", "task.cancel", "script.run", "auto.global.get", "auto.global.set", "file.list", "file.read", "file.write", "file.download", "plugin.help"],
        ["beacon.list 选在线 Beacon", "task.create 下发插件或 exec/powershell 命令", "task.show 轮询结果", "script.run 下发 Python 脚本；file.* 浏览目标文件"],
        access="control_plane+web_local",
        local_features="命令历史、Tab 补全、本地 Python 脚本模板、清屏与当前会话状态保存在浏览器。",
        notes="任务历史默认加载最近 50 条；长驻代理任务保持 dispatched 属正常，使用 task.list / task.show 查看。",
    ),
    "beacon-groups": F(
        "beacon-groups", "分组管理、成员筛选与默认上线分组", "overview",
        "创建/编辑/删除分组，候选与成员双列表筛选分页、批量命令、设置新上线 Beacon 自动加入的默认分组。",
        ["group.list", "group.create", "group.update", "group.delete", "group.batch_dispatch", "group.default.get", "group.default.set", "beacon.list"],
        ["group.list 查看现有分组", "group.create 或 group.update 设置名称、成员、批量命令", "group.batch_dispatch 向分组成员下发任务", "group.default.set 设置自动上线分组（空字符串关闭）"],
        notes="默认分组只对首次出现的 Beacon 自动加入；手动移出后重连不会重复加入。",
    ),
    "auto-commands": F(
        "auto-commands", "全舰队自动命令", "overview",
        "配置 Beacon 保持在线或重新上线时自动串行执行的全舰队命令，支持平台、权限、用户名、主机名、协议筛选。",
        ["auto.global.get", "auto.global.set", "group.batch_dispatch", "task.create"],
        ["auto.global.get 读取当前命令", "auto.global.set 写入任务数组", "每条命令 filters 可设 platforms / privileges / usernames / hostnames / protocols"],
        notes="自动命令筛选没有分组条件；命令在 Beacon 重连时按顺序执行，避免互相阻塞。",
    ),
    "command-console-local": F(
        "command-console-local", "终端命令解析与本地模板", "overview",
        "命令终端输入、help 帮助、Tab 补全、并行任务、本地历史、命令模板和 Python 本地模板。",
        ["task.create", "task.list", "task.show", "script.run", "plugin.help"],
        ["输入 help <插件> 查看帮助", "输入 exec / powershell / 基础命令或插件命令", "task.list / task.show 查看执行结果"],
        access="control_plane+web_local",
        local_features="命令历史、补全候选、本地 Python 模板保存在浏览器；页面切换后终端与任务记录保持。",
    ),
    "config-session": F(
        "config-session", "Web 连接、会话与控制面地址配置", "overview",
        "Web 路径 Token 登录、控制面地址/Token 配置、会话检查和服务状态读取。",
        ["server.status"],
        ["通过 Web 启动日志中的路径 Token 打开页面", "输入控制面地址和 Human Token 建立会话", "使用 server.status 验证控制面连通性"],
        access="web_local",
        local_features="Web Token 输入、连接表单、sessionStorage 会话和页面保活为浏览器本地能力；Web 路径 Token 每次 Web 启动轮换。",
        notes="外部 AI 不应访问本地 Web 会话接口；AI 只使用 /api/action 控制面 API。",
    ),
    "listeners-workspace": F(
        "listeners-workspace", "监听器、传输协议、TLS 与协议升级", "deploy",
        "创建和管理回连监听器，查看协议插件，生成自签 TLS 证书，并通过目标 upgrade 插件切换回连协议。",
        ["listener.protocols", "listener.list", "listener.show", "listener.create", "listener.start", "listener.stop", "listener.restart", "listener.remove", "listener.delete", "tls.self_signed", "protocol.upgrade"],
        ["listener.protocols 查看可用协议（tcp/udp/http/https/dns/icmp）", "listener.create 绑定地址与端口", "启动/停止/重启监听器", "协议升级使用 protocol.upgrade 下发 upgrade 插件"],
        access="control_plane+web_local",
        notes="协议实现本身也列在 plugin_tools 的 transport 插件中；icmp 当前为禁用占位，不可实际监听。",
    ),
    "payload-generation": F(
        "payload-generation", "注册载荷与一次性载荷生成、回连覆盖和生命周期", "deploy",
        "生成注册载荷或一次性载荷，覆盖回连地址/端口/URL，管理下载投递方法、轮换、TTL、混淆和撤销。",
        ["data_plane.get", "listener.list", "payload.template.list", "payload.generate_registration", "payload.generate_onetime", "payload.list", "payload.show", "payload.rotate", "payload.ttl", "payload.obfuscate", "payload.revoke"],
        ["data_plane.get 确认 listening", "listener.list 选择监听器并 payload.template.list 选择模板", "调用 payload.generate_registration / payload.generate_onetime", "保存返回的载荷 ID/交付方法；后续用 rotate/ttl/obfuscate/revoke 管理"],
        notes="public_host 支持 IP、host:port、[IPv6]:port 或完整 URL；完整 URL 同时覆盖协议、主机、端口和路径。直接 Echo 与 /p/<token> 下载内容使用单行自解码包装：先解码并 compile，删除压缩/源码缓冲后 exec 到隔离命名空间；插件/脚本/阶段二/协议升级/引导验证执行后清理源码与临时编译对象，仅保留后台线程仍需要的函数作用域；AI 读取列表/详情时敏感字段脱敏。",
    ),
    "payload-python-templates": F(
        "payload-python-templates", "载荷 Python 模板编辑与自定义", "deploy",
        "查看、编辑、保存、重置内置 modern_py3 / legacy_py3 / python2 模板，或创建/删除自定义模板。",
        ["payload.template.list", "payload.template.get", "payload.template.save", "payload.template.reset", "payload.template.create", "payload.template.delete"],
        ["payload.template.list/get 查看模板四字段", "payload.template.save 修改并保存", "payload.template.reset 恢复预设", "payload.template.create 创建自定义模板，delete 删除"],
        access="control_plane+web_local",
        local_features="Web 模板编辑器使用 CodeMirror Python 高亮，支持 Ctrl+F 搜索替换和滚轮滚动。",
        notes="必须保留 CONFIG = __CONFIG_JSON__、# __TRANSPORT_CODE__、CONFIG = __ONBOARD_CONFIG__、# __ONBOARD_TRANSPORT_CODE__、CONFIG = __ONETIME_CONFIG__ 等占位符。",
    ),
    "onboarding-verification": F(
        "onboarding-verification", "上线校验规则与注册实例", "deploy",
        "管理注册载荷上线前的动态探针校验规则，识别目标环境并查看注册实例状态。",
        ["plugin.list", "onboard.rules.list", "onboard.rules.add", "onboard.rules.update", "onboard.rules.delete", "onboard.registrations.list"],
        ["plugin.list kind=server 查找 onboard_* 探针插件", "onboard.rules.add/update 设置 allow/deny 正则或数值阈值", "onboard.registrations.list 查看已注册实例"],
        notes="探针插件真实标识如 onboard_cpu、onboard_env、onboard_memory、onboard_path、onboard_uptime、onboard_ip，可在 plugin_tools 查询。",
    ),
    "plugin-editor": F(
        "plugin-editor", "插件源码编辑、创建与热加载", "plugins",
        "浏览 Linux/Windows/服务端/传输插件，查看和编辑源码，创建、保存、热加载、删除插件，并维护插件 Help。",
        ["plugin.list", "plugin.show", "plugin.create", "plugin.save", "plugin.reload", "plugin.delete", "plugin.help", "plugin.help.get", "plugin.help.save", "plugin.help.reset"],
        ["plugin.list/show 查看插件与源码", "plugin.create 新建或 plugin.save 修改源码", "plugin.reload 热加载", "重新 task.create 下发验证", "plugin.delete 清理临时插件"],
        notes="目标侧旧 Python 不兼容时可通过修改源码 + 保存/热加载 + 重新下发解决，无需重启服务端或 Beacon。",
    ),
    "plugin-tool-catalog": F(
        "plugin-tool-catalog", "目标侧插件工具目录与平台解析", "plugins",
        "查询全部植入、服务端上线探针和传输协议插件，包括命令名、平台、参数、示例和调用入口。",
        ["plugin.list", "plugin.show", "plugin.help", "plugin.help.get", "ai.help.tools", "task.create", "onboard.rules.add", "listener.create", "server.report"],
        ["ai.help.tools category=plugin_tools 列出全部插件工具", "指定 platform/kind/query 缩小范围", "ai.help.get plugin=<命令或名称> platform=<平台> 获取完整 Help", "植入插件用 task.create；onboard_* 用 onboard.rules.add；传输协议用 listener.create；server_report 用 server.report"],
        plugins=["implant 79 个", "server 7 个", "transport 6 个"],
        notes="插件基础命令可由服务端自动解析平台实现（如 socksd → linux/lsocksd 或 windows/wsocksd）；同名平台变体需传 platform 或精确插件名。",
    ),
    "proxy-c2-tunnel": F(
        "proxy-c2-tunnel", "C2 反向隧道与 SOCKS5 入口", "proxy",
        "通过在线 Beacon 建立反向隧道池，使用 SOCKS5 入口路由到目标网络，支持连接管理、日志、密码和路由模式。",
        ["proxy.get", "proxy.beacon.list", "proxy.beacon.status", "proxy.beacon.start", "proxy.beacon.stop", "proxy.connection.list", "proxy.connection.close", "proxy.connection.close_all", "proxy.logs"],
        ["proxy.get 读取端口、用户名/密码和路由", "proxy.beacon.start 为在线 Beacon 建立隧道池", "轮询 proxy.get / proxy.beacon.status 直到 connected=true 且 tunnels>=1", "使用 socks.public_url 与凭据连接；单连接路由使用 socks:<BeaconID>"],
        notes="长任务不等待 succeeded；停止单 Beacon 用 proxy.beacon.stop，停止全部代理用 proxy.stop。",
    ),
    "proxy-target-portfwd": F(
        "proxy-target-portfwd", "目标端口转发（portfwd）", "proxy",
        "通过植入插件在目标主机监听端口并转发到目标 IP:端口或 URL:端口，支持查看和停止。",
        ["task.create", "task.list", "task.show", "proxy.get", "proxy.beacon.status"],
        ["task.create plugin=portfwd args={op:start, listen_host, port, target, max_connections}", "task.show 取 forward_id / listen_port", "args.op=list 查看；args.op=stop + forward_id 停止"],
        plugins=["portfwd", "lportfwd", "wportfwd"],
        notes="端口开放在目标主机而非 C2 服务器；底层 Linux lportfwd / Windows wportfwd。",
    ),
    "proxy-target-socksd": F(
        "proxy-target-socksd", "目标 SOCKS5 代理（socksd）", "proxy",
        "通过植入插件在目标主机启动 SOCKS5 监听，可选无认证或用户名密码认证，支持查看和停止。",
        ["task.create", "task.list", "task.show", "proxy.get", "proxy.beacon.status"],
        ["task.create plugin=socksd args={op:start, listen_host, port, username, password, max_connections}", "task.show 取 server_id / listen_port / auth_required", "args.op=list 查看；args.op=stop + server_id 停止"],
        plugins=["socksd", "lsocksd", "wsocksd"],
        notes="端口开放在目标主机；底层 Linux lsocksd / Windows wsocksd；支持 RFC1929 用户名密码认证。",
    ),
    "proxy-routing-config": F(
        "proxy-routing-config", "代理配置、路由、连接与日志", "proxy",
        "配置 SOCKS/隧道端口、TLS、路由 auto/fixed、连接上限、流控窗口、密码轮换和日志清理。",
        ["proxy.get", "proxy.config.set", "proxy.start", "proxy.stop", "proxy.password.reset", "proxy.beacon.select", "proxy.connection.list", "proxy.connection.close", "proxy.connection.close_all", "proxy.logs", "proxy.logs.clear"],
        ["proxy.get 读取当前配置", "proxy.config.set apply=true 更新并应用", "proxy.beacon.select 切换 auto/fixed", "proxy.connection.* 管理连接；proxy.logs 查看事件"],
        notes="limits.stream_window_bytes 默认 2097152（2 MiB），高 RTT 可调至 4194304（4 MiB）或更高；已建立 TCP 连接不会因路由切换迁移。",
    ),
    "file-manager": F(
        "file-manager", "文件管理、数据面、产物与 Ticket", "files",
        "数据面启停与访问日志、服务端文件产物、上传/分片、下载传输 Ticket、文件设置和回传/下发。",
        ["data_plane.get", "data_plane.start", "data_plane.stop", "data_plane.apply", "data_plane.access_logs", "data_plane.access_logs.clear", "file.artifact.list", "file.artifact.show", "file.artifact.delete", "file.ticket.list", "file.ticket.create", "file.ticket.update", "file.ticket.delete", "file.ticket.delete_invalid", "file.upload", "file.upload_chunk", "file.settings.get", "file.settings.set", "file.collect", "file.push", "file.memexec"],
        ["data_plane.get 确认 listening", "file.upload / file.upload_chunk 上传产物或 file.collect 收集目标文件", "file.ticket.* 管理数据面传输 Ticket", "file.artifact.* 查看/删除产物，file.push 下发目标"],
        access="control_plane+web_local",
        local_features="Web 文件管理器支持浏览器上传、分片上传、产物下载、访问日志筛选与分页。",
    ),
    "target-file-operations": F(
        "target-file-operations", "目标文件读写与列目录", "files",
        "通过 Beacon 插件列目录、读取、写入、分片下载目标文件，以及通过数据面收集和下发。",
        ["file.list", "file.read", "file.write", "file.download", "file.collect", "file.push", "task.show"],
        ["beacon.list 选在线 Beacon", "file.list 浏览目录", "file.read/file.write/file.download 操作文件", "大文件用 file.collect / file.push 或分片"],
        notes="普通文件操作返回 queued 任务，需用 task.show 轮询结果；大文件不要塞进任务参数。",
    ),
    "memory-execution": F(
        "memory-execution", "内存执行（memexec）", "files",
        "通过数据面把服务端产物在目标内存中执行，不落目标磁盘；按平台解析为 lmemexec / wmemexec。",
        ["file.memexec", "file.artifact.list", "file.artifact.show", "task.show"],
        ["先上传或创建服务端产物并确认 data_plane.get listening", "file.memexec 指定 beacon_id、artifact_id、compress、timeout、argv", "task.show 轮询结果，注意 timed_out 状态"],
        plugins=["lmemexec", "wmemexec"],
        notes="Linux 使用 memfd，Windows 使用反射 PE；超时返回 timed_out，不返回伪造成功。",
    ),
    "approval-queue": F(
        "approval-queue", "审批队列与双 Token 决策", "approvals",
        "查看 AI Worker 写操作审批记录，由 Human 或独立 AI Approval Token 批准/拒绝并执行原操作。",
        ["approval.pending", "approval.list", "approval.history", "approval.policy.get", "approval.policy.set", "approval.show", "approval.approve", "approval.reject", "approval.approve_all", "approval.reject_all"],
        ["approval.pending 查看待审批队列", "approval.history 按页查看审批历史与放行身份", "approval.policy.get 查看当前审批模式与可勾选功能/插件", "approval.policy.set 设置全部放行/只读自动放行/逐条审批/自定义，并勾选免审批 Action 与插件", "approval.show 查看动作、参数与处理结果", "Human 或 AI Approval Token 调用 approval.approve/reject 或 approve_all/reject_all", "批准/拒绝后记录进入审批历史，保留审批身份、处理方式和处理时间供后续查看"],
        notes="AI Worker 不能调用审批决策；AI Approval Token 不能批准自己创建的审批。模式支持 all_allow（全部放行）、read_only（只读自动放行）、per_action（逐条审批）和 custom（自定义）；只读 API/只读插件开关、功能 Action 勾选和插件勾选共同决定自动放行范围。批量放行写入 approved_by、approved_via=approve_all 与 resolved_at；单条放行写入 approved_via=single。",
    ),
    "audit-and-maintenance": F(
        "audit-and-maintenance", "服务状态、审计与维护清理", "system",
        "读取服务状态/能力/配置/报告、审计日志、仪表盘快照，执行临时文件和日志清理。",
        ["server.status", "server.capabilities", "server.config.get", "server.config.set", "server.report", "audit.tail", "ui.snapshot", "maintenance.cleanup", "maintenance.logs.cleanup", "beacon.clear", "beacon.clear_all"],
        ["server.status / server.capabilities 读取状态与能力", "audit.tail 查看审计事件", "maintenance.cleanup 清理过期临时文件", "maintenance.logs.cleanup 需 confirm=true 并走审批"],
        notes="日志清理和舰队列表清理不可恢复；AI 调用同样受审批策略约束。",
    ),
    "ai-agent-mode": F(
        "ai-agent-mode", "内置 AI Agent 模式、记忆与技能", "ai-agent",
        "内置 AI Agent 对话、模型/API 配置、人/机审批模式、流式输出、停止、持久记忆和红队技能注入。",
        ["server.config.get", "server.capabilities", "ai.help.categories", "ai.help.tools", "ai.help.get"],
        ["内置 Agent 所有控制面操作通过 c2_action 工具执行", "不熟悉工具时先 c2_action 调用 ai.help.*", "写操作在 human 审批模式下暂停等待人工决定；ai 模式使用独立审批 Token 自动决策", "需要长期事实时调用 remember 工具"],
        access="builtin_agent+web_local",
        local_features="服务商/模型/API Key/角色提示配置、连接测试、审批模式选择、对话流式输出、停止、删除对话、持久记忆管理，以及把红队记事本作为 AI Skill 注入系统提示词。",
        notes="内置 Agent 只有 c2_action 和 remember 两个工具；配置、记忆和技能属于本地 Web 能力，外部 AI 不访问这些私有接口。",
    ),
    "notebooks-drawings": F(
        "notebooks-drawings", "记事本与绘图", "notebooks",
        "标准记事本、红队笔记（可注入 Agent 作为技能）以及流程图/网络拓扑绘图管理。",
        [],
        ["记事本页管理标准/红队笔记，支持 Markdown 编辑与预览、Ctrl/⌘+S 保存", "红队笔记可标记 ai_skill 注入内置 AI Agent 技能上下文", "绘图页管理多个画布，进行节点/连线编辑、缩放平移、撤销重做并自动保存", "双击文字/节点/连线进入富文本编辑后，可用鼠标拖动只选中其中一部分文字；工具栏 A− / 字号下拉框 / A＋、文字颜色、清除颜色、预设文字高亮下拉只作用于选中片段，未选中片段时作用于整个对象；高亮仅提供预设颜色块下拉选项（无高亮及黄/绿/青/蓝/粉/橙/紫/红高亮，菜单直接显示对应颜色色块），不支持任意全色域；点击工具栏按钮或画布缩放不会丢失文字选区", "勾选“后续新文字沿用此字号”后，之后新建的文字、图形文字和连线标签都使用该字号，不勾选则只修改当前选中对象"],
        access="web_local",
        local_features="记事本、红队技能标记、绘图画布、节点与连线富文本片段编辑（部分文字字号/颜色/背景高亮）、选区跨工具栏保持、后续新文字默认字号、每秒自动保存等均由本地 Web 后端和浏览器提供。",
        notes="这是本地 Web 专用功能，不通过控制面 Action 暴露；外部 AI 不应调用 /api/notebooks、/api/drawings 等私有接口。",
    ),
    "ai-guide-help": F(
        "ai-guide-help", "AI 教程与按需帮助目录", "ai-guide",
        "AI 教程页面、动态上下文、Markdown/原文切换、复制、自定义教程模板，以及 AI 自助帮助接口。",
        ["ai.help.categories", "ai.help.tools", "ai.help.get", "server.capabilities", "plugin.list", "plugin.help", "plugin.help.get"],
        ["先阅读初始 AI 教程", "ai.help.categories 查看分类", "ai.help.tools category=<分类> 查看工具", "ai.help.get name/feature/plugin 查询完整参数、示例和用法"],
        access="control_plane+web_local",
        local_features="AI 教程页面支持动态上下文注入、Markdown 渲染、显示原文、复制全文、编辑自定义模板并保存到浏览器 localStorage。",
        notes="初始手册保持精简；详细 Action 参数、功能指南与插件 Help 都在查询接口按需返回。",
    ),
}

FEATURE_IDS = tuple(FEATURE_SPECS)
FEATURE_NAMES = tuple(item["title"] for item in FEATURE_SPECS.values())


def get_feature_spec(feature_id: str) -> dict | None:
    raw = str(feature_id or "").strip()
    if not raw:
        return None
    if raw in FEATURE_SPECS:
        return dict(FEATURE_SPECS[raw])
    low = raw.lower()
    for fid, item in FEATURE_SPECS.items():
        if fid.lower() == low or item["title"].lower() == low:
            return dict(item)
    return None


def feature_matches_query(item: dict, query: str) -> bool:
    needle = str(query or "").strip().lower()
    if not needle:
        return True
    haystack = " ".join([
        str(item.get("id") or ""),
        str(item.get("title") or ""),
        str(item.get("area") or ""),
        str(item.get("summary") or ""),
        " ".join(str(x) for x in (item.get("actions") or [])),
        " ".join(str(x) for x in (item.get("plugins") or [])),
        " ".join(str(x) for x in (item.get("steps") or [])),
        str(item.get("local_features") or ""),
        str(item.get("notes") or ""),
    ]).lower()
    return needle in haystack


# Convenience lookups
ACTION_CATEGORY_MAP = {name: spec["category"] for name, spec in ACTION_SPECS.items()}
ACTION_NAMES = tuple(sorted(ACTION_SPECS))


def get_action_spec(name: str) -> dict | None:
    spec = ACTION_SPECS.get(str(name or ""))
    return dict(spec) if spec else None


def get_category(category_id: str) -> dict | None:
    for item in AI_CATEGORIES:
        if item.get("id") == category_id:
            return dict(item)
    return None


def related_actions(name: str, limit: int = 10) -> list[str]:
    spec = ACTION_SPECS.get(str(name or ""))
    if not spec:
        return []
    category = spec.get("category")
    items = [item for item in ACTION_NAMES if item != name and ACTION_SPECS[item].get("category") == category]
    return items[:max(0, int(limit))]
