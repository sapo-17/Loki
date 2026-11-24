from mythic_container.MythicCommandBase import *

from conan_transfer.file_policy import validate_synthetic_filename


class LabDownloadArguments(TaskArguments):
    def __init__(self, command_line, **kwargs):
        super().__init__(command_line, **kwargs)
        self.args = [
            CommandParameter(
                name="filename",
                type=ParameterType.String,
                description=(
                    "Synthetic basename in C:\\ProgramData\\RedTeamLab\\Transfer; "
                    "no path is accepted."
                ),
            )
        ]

    async def parse_arguments(self):
        stripped = self.command_line.strip()
        if not stripped:
            raise ValueError("lab_download requires a synthetic filename")
        if stripped.startswith("{"):
            self.load_args_from_json_string(stripped)
        else:
            self.set_arg("filename", stripped)
        self.set_arg("filename", validate_synthetic_filename(self.get_arg("filename")))


class LabDownloadCommand(CommandBase):
    cmd = "lab_download"
    needs_admin = False
    help_cmd = "lab_download synthetic-<name>.txt|bin"
    description = "Download one bounded synthetic file from the fixed laboratory transfer directory."
    version = 1
    author = "redteam-lab"
    argument_class = LabDownloadArguments
    attributes = CommandAttributes(
        supported_os=[SupportedOS.Windows],
        builtin=True,
        load_only=False,
        suggested_command=True,
    )

    async def create_go_tasking(
        self, taskData: PTTaskMessageAllData
    ) -> PTTaskCreateTaskingMessageResponse:
        filename = validate_synthetic_filename(taskData.args.get_arg("filename"))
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
