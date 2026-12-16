PLUGIN = {
    "name": "Windows Standalone Fork",
    "commands": ["wfork"],
    "platform": "windows",
    "risk": "R2",
    "description": "Fork an independent Beacon process with identical parameters; both processes are independent",
    "write_disk": False,
}


def run(runtime, args):
    result = runtime.fork_independent()
    runtime.emit(runtime.stringify(result))
    return result
