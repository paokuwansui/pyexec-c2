PLUGIN = {
    "name": "Linux Python Snippet",
    "commands": ["lpython"],
    "platform": "linux",
    "risk": "R3",
    "description": "Execute raw Python code sent by the server",
    "write_disk": False,
}


def run(runtime, args):
    code = str(args.get("code", ""))
    result = runtime.exec_snippet(code)
    runtime.emit(runtime.stringify(result))
    return result
