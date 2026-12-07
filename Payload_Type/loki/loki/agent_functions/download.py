from mythic_container.MythicCommandBase import *

from loki.file_policy import validate_transfer_filename


class DownloadArguments(TaskArguments):
    def __init__(self, command_line, **kwargs):
        super().__init__(command_line, **kwargs)
        self.args = [
            CommandParameter(
                name="filename",
                type=ParameterType.String,
                description=(
                    "Basename in the payload's configured transfer root; "
                    "no path is accepted. See the payload build message."
                ),
            )
        ]

    async def parse_arguments(self):
        stripped = self.command_line.strip()
        if not stripped:
            raise ValueError("download requires a basename")
        if stripped.startswith("{"):
            self.load_args_from_json_string(stripped)
        else:
            self.set_arg("filename", stripped)
        self.set_arg("filename", validate_transfer_filename(self.get_arg("filename")))


class DownloadCommand(CommandBase):
    cmd = "download"
    needs_admin = False
    help_cmd = "download <basename>"
    description = "Download one file from the payload's configured transfer root. Any file type and size is accepted; only a basename is allowed."
    version = 1
    author = "redteam-lab"
    argument_class = DownloadArguments
    attributes = CommandAttributes(
        supported_os=[SupportedOS.Windows],
        builtin=True,
        load_only=False,
        suggested_command=True,
    )

    async def create_go_tasking(
        self, taskData: PTTaskMessageAllData
    ) -> PTTaskCreateTaskingMessageResponse:
        filename = validate_transfer_filename(taskData.args.get_arg("filename"))
        taskData.args.set_arg("filename", filename)
        return PTTaskCreateTaskingMessageResponse(
            TaskID=taskData.Task.ID,
            Success=True,
            DisplayParams=filename,
        )

    async def process_response(
        self, task: PTTaskMessageAllData, response: any
    ) -> PTTaskProcessResponseMessageResponse:
        return PTTaskProcessResponseMessageResponse(TaskID=task.Task.ID, Success=True)
