from mythic_container.MythicCommandBase import *


class PersistArguments(TaskArguments):
    def __init__(self, command_line, **kwargs):
        super().__init__(command_line, **kwargs)
        self.args = [
            CommandParameter(
                name="action",
                type=ParameterType.String,
                description="install or remove the current-user Run value.",
            )
        ]

    async def parse_arguments(self):
        stripped = self.command_line.strip()
        if not stripped:
            raise ValueError("persist requires install or remove")
        if stripped.startswith("{"):
            self.load_args_from_json_string(stripped)
            action = self.get_arg("action")
        else:
            action = stripped
        if not isinstance(action, str):
            raise ValueError("persist action must be a string")
        action = action.strip().lower()
        if action not in ("install", "remove"):
            raise ValueError("persist action must be install or remove")
        self.set_arg("action", action)


class PersistCommand(CommandBase):
    cmd = "persist"
    needs_admin = False
    help_cmd = "persist install|remove"
    description = (
        "Install or remove a current-user HKCU Run value pointing to the agent "
        "executable. No service, scheduled task, or elevation is used."
    )
    version = 1
    author = "redteam-lab"
    attackmapping = ["T1547.001"]
    argument_class = PersistArguments
    attributes = CommandAttributes(
        supported_os=[SupportedOS.Windows],
        builtin=True,
        load_only=False,
        suggested_command=True,
    )

    async def create_go_tasking(
        self, taskData: PTTaskMessageAllData
    ) -> PTTaskCreateTaskingMessageResponse:
        action = taskData.args.get_arg("action")
        taskData.args.set_arg("action", action)
        return PTTaskCreateTaskingMessageResponse(
            TaskID=taskData.Task.ID,
            Success=True,
            DisplayParams=action,
        )

    async def process_response(
        self, task: PTTaskMessageAllData, response: any
    ) -> PTTaskProcessResponseMessageResponse:
        return PTTaskProcessResponseMessageResponse(TaskID=task.Task.ID, Success=True)