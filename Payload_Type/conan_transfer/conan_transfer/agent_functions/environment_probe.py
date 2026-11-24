from mythic_container.MythicCommandBase import *


class EnvironmentProbeArguments(TaskArguments):
    def __init__(self, command_line, **kwargs):
        super().__init__(command_line, **kwargs)
        self.args = []

    async def parse_arguments(self):
        if self.command_line.strip():
            raise ValueError("environment_probe accepts no arguments")


class EnvironmentProbeCommand(CommandBase):
    cmd = "environment_probe"
    needs_admin = False
    help_cmd = "environment_probe"
    description = "Report normalized, read-only T1497.001 laboratory environment indicators."
    version = 1
    author = "redteam-lab"
    attackmapping = ["T1497.001"]
    argument_class = EnvironmentProbeArguments
    attributes = CommandAttributes(
        supported_os=[SupportedOS.Windows],
        builtin=True,
        load_only=False,
        suggested_command=True,
    )

    async def create_go_tasking(self, taskData: PTTaskMessageAllData) -> PTTaskCreateTaskingMessageResponse:
        return PTTaskCreateTaskingMessageResponse(TaskID=taskData.Task.ID, Success=True)

    async def process_response(self, task: PTTaskMessageAllData, response: any) -> PTTaskProcessResponseMessageResponse:
        return PTTaskProcessResponseMessageResponse(TaskID=task.Task.ID, Success=True)
