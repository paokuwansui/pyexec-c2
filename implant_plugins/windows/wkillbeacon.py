PLUGIN = {
    "name": "Windows Terminate Beacon",
    "commands": ["wkillbeacon"],
    "platform": "windows",
    "risk": "R3",
    "description": "Terminate the current Beacon process after task results are returned to the server",
    "write_disk": False,
}


def run(runtime, args):
    result = runtime.schedule_shutdown()
    runtime.emit(runtime.stringify(result))
    return result
