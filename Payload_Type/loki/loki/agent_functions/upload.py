import hashlib

from mythic_container.MythicCommandBase import *
from mythic_container.MythicRPC import *

from loki.file_policy import validate_transfer_filename


class UploadArguments(TaskArguments):
    def __init__(self, command_line, **kwargs):
        super().__init__(command_line, **kwargs)
        self.args = [
            CommandParameter(
                name="file",
                type=ParameterType.File,
                description="File already uploaded to Mythic.",
            ),
            CommandParameter(
                name="filename",
                type=ParameterType.String,
                description=(
                    "Destination basename in the payload's configured transfer "
                    "root; no path is accepted. See the payload build message."
                ),
            ),
        ]

    async def parse_arguments(self):
        stripped = self.command_line.strip()
        if not stripped.startswith("{"):
            raise ValueError("upload requires the Mythic file picker and a destination filename")
        self.load_args_from_json_string(stripped)
        if not self.get_arg("file"):
            raise ValueError("upload requires a Mythic file")
        self.set_arg("filename", validate_transfer_filename(self.get_arg("filename")))


class UploadCommand(CommandBase):
    cmd = "upload"
    needs_admin = False
    help_cmd = "upload -file <Mythic file> -filename <basename>"
    description = "Upload one file to the payload's configured transfer root. Any file type and size is accepted; only a basename is allowed."
    version = 1
    author = "redteam-lab"
    argument_class = UploadArguments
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
        filename = validate_transfer_filename(taskData.args.get_arg("filename"))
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
        if len(contents) == 0:
            return PTTaskCreateTaskingMessageResponse(
                TaskID=taskData.Task.ID,
                Success=False,
                Error="file must not be empty",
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
