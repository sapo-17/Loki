import hashlib

from mythic_container.MythicCommandBase import *
from mythic_container.MythicRPC import *

from conan_transfer.file_policy import validate_synthetic_filename
from conan_transfer.protocol import MAX_FILE_SIZE


class LabUploadArguments(TaskArguments):
    def __init__(self, command_line, **kwargs):
        super().__init__(command_line, **kwargs)
        self.args = [
            CommandParameter(
                name="file",
                type=ParameterType.File,
                description="Synthetic file already uploaded to Mythic.",
            ),
            CommandParameter(
                name="filename",
                type=ParameterType.String,
                description=(
                    "Synthetic destination basename in "
                    "C:\\ProgramData\\RedTeamLab\\Transfer; no path is accepted."
                ),
            ),
        ]

    async def parse_arguments(self):
        stripped = self.command_line.strip()
        if not stripped.startswith("{"):
            raise ValueError("lab_upload requires the Mythic file picker and a destination filename")
        self.load_args_from_json_string(stripped)
        if not self.get_arg("file"):
            raise ValueError("lab_upload requires a Mythic file")
        self.set_arg("filename", validate_synthetic_filename(self.get_arg("filename")))


class LabUploadCommand(CommandBase):
    cmd = "lab_upload"
    needs_admin = False
    help_cmd = "lab_upload -file <Mythic file> -filename synthetic-<name>.txt|bin"
    description = "Upload one bounded synthetic file to the fixed laboratory transfer directory."
    version = 1
    author = "redteam-lab"
    argument_class = LabUploadArguments
    attributes = CommandAttributes(
        supported_os=[SupportedOS.Windows],
        builtin=True,
        load_only=False,
        suggested_command=True,
    )

    async def create_go_tasking(
        self, taskData: PTTaskMessageAllData
    ) -> PTTaskCreateTaskingMessageResponse:
        file_id = taskData.args.get_arg("file")
        filename = validate_synthetic_filename(taskData.args.get_arg("filename"))
        file_response = await SendMythicRPCFileGetContent(
            MythicRPCFileGetContentMessage(AgentFileId=file_id)
        )
        if not file_response.Success or file_response.Content is None:
            return PTTaskCreateTaskingMessageResponse(
                TaskID=taskData.Task.ID,
                Success=False,
                Error=file_response.Error or "Mythic did not return file content",
            )
        contents = file_response.Content
        if not 1 <= len(contents) <= MAX_FILE_SIZE:
            return PTTaskCreateTaskingMessageResponse(
                TaskID=taskData.Task.ID,
                Success=False,
                Error=f"file must be between 1 and {MAX_FILE_SIZE} bytes",
            )
        digest = hashlib.sha256(contents).hexdigest()
        taskData.args.set_arg("filename", filename)
        taskData.args.add_arg("size", len(contents), type=ParameterType.Number)
        taskData.args.add_arg("sha256", digest, type=ParameterType.String)
        return PTTaskCreateTaskingMessageResponse(
            TaskID=taskData.Task.ID,
            Success=True,
            DisplayParams=f"{filename} ({len(contents)} bytes, SHA-256 {digest})",
        )

    async def process_response(
        self, task: PTTaskMessageAllData, response: any
    ) -> PTTaskProcessResponseMessageResponse:
        return PTTaskProcessResponseMessageResponse(TaskID=task.Task.ID, Success=True)
