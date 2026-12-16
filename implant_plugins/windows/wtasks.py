PLUGIN = {
    "name": "Windows Running Tasks",
    "commands": ["wtasks"],
    "platform": "windows",
    "risk": "R1",
    "description": "List tasks currently running on the Beacon",
    "write_disk": False,
}


def run(runtime, args):
    result = runtime.control("list_tasks", {})
    tasks = result if isinstance(result, list) else []
    lines = [f"{len(tasks)} running task(s)"]
    for item in tasks:
        lines.append(
            f"{item.get('task_id', '')}  "
            f"plugin={item.get('plugin') or item.get('display') or '-'}  "
            f"elapsed={item.get('elapsed', 0)}s  "
            f"mode={item.get('mode', 'plugin')}"
        )
    runtime.emit("\n".join(lines))
    return {"tasks": tasks}
