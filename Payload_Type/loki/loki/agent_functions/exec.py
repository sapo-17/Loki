from mythic_container.MythicCommandBase import *


DEFAULT_PROGRAM = "cmd.exe"
DEFAULT_TIMEOUT = 30
DEFAULT_MAX_OUTPUT = 4 * 1024 * 1024
MAX_TIMEOUT = 3600
MAX_OUTPUT = 16 * 1024 * 1024
PROGRAM_MAX = 512
FLAGS_MAX = 512
COMMAND_MAX = 4096


def _text(value: object, field: str, maximum: int, *, allow_empty: bool = False) -> str:
    if not isinstance(value, str):
        raise ValueError(f"exec {field} must be a string")
    if "\x00" in value:
        raise ValueError(f"exec {field} contains a NUL byte")
    if len(value.encode("utf-8")) > maximum:
        raise ValueError(f"exec {field} exceeds {maximum} UTF-8 bytes")
    if not value and not allow_empty:
        raise ValueError(f"exec {field} must not be empty")
    return value


def _integer(value: object, field: str, default: int, minimum: int, maximum: int) -> int:
    if value is None:
        value = default
    if isinstance(value, bool):
        raise ValueError(f"exec {field} must be an integer")
    try:
        parsed = int(value)
    except (TypeError, ValueError) as exc:
        raise ValueError(f"exec {field} must be an integer") from exc
    if not minimum <= parsed <= maximum:
        raise ValueError(f"exec {field} is out of range")
    return parsed


class ExecArguments(TaskArguments):
    def __init__(self, command_line, **kwargs):
        super().__init__(command_line, **kwargs)
        self.args = [
            CommandParameter(
                name="program",
                type=ParameterType.String,
                description=(
                    "Executable to launch: cmd.exe, powershell.exe, or an absolute path. "
                    "Bare names are resolved through the Windows search path."
                ),
                default_value=DEFAULT_PROGRAM,
            ),
            CommandParameter(
                name="flags",
                type=ParameterType.String,
                description=(
                    "Optional flags. Empty uses /d /s /c for cmd.exe and "
                    "-NoLogo -NoProfile -NonInteractive -ExecutionPolicy Bypass "
                    "-WindowStyle Hidden -Command for PowerShell."
                ),
                default_value="",
            ),
            CommandParameter(
                name="command",
                type=ParameterType.String,
                description="Command or arguments passed after the program and flags.",
            ),
            CommandParameter(
                name="timeout_seconds",
                type=ParameterType.Number,
                description="Maximum run time in seconds (1-3600).",
                default_value=DEFAULT_TIMEOUT,
            ),
            CommandParameter(
                name="max_output_bytes",
                type=ParameterType.Number,
                description="Maximum merged output bytes (1-16777216).",
                default_value=DEFAULT_MAX_OUTPUT,
            ),
        ]

    async def parse_arguments(self):
        stripped = self.command_line.strip()
        if not stripped:
            raise ValueError("exec requires a command")
        if stripped.startswith("{"):
            self.load_args_from_json_string(stripped)
        else:
            self.set_arg("program", DEFAULT_PROGRAM)
            self.set_arg("flags", "")
            self.set_arg("command", stripped)
            self.set_arg("timeout_seconds", DEFAULT_TIMEOUT)
            self.set_arg("max_output_bytes", DEFAULT_MAX_OUTPUT)
        program = _text(self.get_arg("program") or DEFAULT_PROGRAM,
                        "program", PROGRAM_MAX)
        flags = _text(self.get_arg("flags") or "", "flags", FLAGS_MAX,
                      allow_empty=True)
        command = _text(self.get_arg("command"), "command", COMMAND_MAX)
        timeout = _integer(self.get_arg("timeout_seconds"), "timeout_seconds",
                           DEFAULT_TIMEOUT, 1, MAX_TIMEOUT)
        maximum = _integer(self.get_arg("max_output_bytes"), "max_output_bytes",
                           DEFAULT_MAX_OUTPUT, 1, MAX_OUTPUT)
        self.set_arg("program", program)
        self.set_arg("flags", flags)
        self.set_arg("command", command)
        self.set_arg("timeout_seconds", timeout)
        self.set_arg("max_output_bytes", maximum)


class ExecCommand(CommandBase):
    cmd = "exec"
    needs_admin = False
    help_cmd = "exec -program cmd.exe -flags \"\" -command \"whoami\""
    description = (
        "Run a native program without a console window. stdout and stderr are "
        "merged, streamed to Mythic in bounded chunks, and the process exit code "
        "is returned. The default program is cmd.exe; powershell.exe and absolute "
        "paths are accepted."
    )
    version = 1
    author = "redteam-lab"
    attackmapping = ["T1059"]
    argument_class = ExecArguments
    attributes = CommandAttributes(
        supported_os=[SupportedOS.Windows],
        builtin=True,
        load_only=False,
        suggested_command=True,
    )

    async def create_go_tasking(
        self, taskData: PTTaskMessageAllData
    ) -> PTTaskCreateTaskingMessageResponse:
        program = taskData.args.get_arg("program")
        flags = taskData.args.get_arg("flags")
        command = taskData.args.get_arg("command")
        timeout = taskData.args.get_arg("timeout_seconds")
        maximum = taskData.args.get_arg("max_output_bytes")
        taskData.args.set_arg("program", program)
        taskData.args.set_arg("flags", flags)
        taskData.args.set_arg("command", command)
        taskData.args.set_arg("timeout_seconds", timeout)
        taskData.args.set_arg("max_output_bytes", maximum)
        display = f"{program} {flags} {command}".strip()
        if len(display) > 180:
            display = display[:177] + "..."
        return PTTaskCreateTaskingMessageResponse(
            TaskID=taskData.Task.ID,
            Success=True,
            DisplayParams=display,
        )

    async def process_response(
        self, task: PTTaskMessageAllData, response: any
    ) -> PTTaskProcessResponseMessageResponse:
        return PTTaskProcessResponseMessageResponse(
            TaskID=task.Task.ID,
            Success=True,
        )