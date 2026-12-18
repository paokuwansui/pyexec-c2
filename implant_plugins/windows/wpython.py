PLUGIN = {
    "name": "Windows Python 代码片段",
    "commands": ["wpython"],
    "platform": "windows",
    "risk": "R3",
    "description": "Execute raw Python code sent by the server",
    "write_disk": False,
}


def run(runtime, args):
    code = str(args.get("code", ""))
    result = runtime.exec_snippet(code)
    runtime.emit(runtime.stringify(result))
    return result
