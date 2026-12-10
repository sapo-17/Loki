import mythic_container

from functions.builder import Agent
from functions.download import DownloadCommand
from functions.environment_probe import EnvironmentProbeCommand
from functions.exec import ExecCommand
from functions.persist import PersistCommand
from functions.shellcode_execute import ShellcodeExecuteCommand
from functions.upload import UploadCommand
from translator.translator import Translator

mythic_container.mythic_service.start_and_run_forever()