import asyncio
from datetime import datetime, timezone
import pathlib
import shutil
import tempfile
import uuid

from mythic_container.PayloadBuilder import *
from mythic_container.MythicCommandBase import *
from mythic_container.MythicRPC import *

from conan_transfer.build_config import BuildConfigError, from_mythic, render_header


class ConanTransferAgent(PayloadType):
    name = "conan_transfer"
    file_extension = "exe"
    agent_type = AgentType.Agent
    author = "redteam-lab"
    supported_os = [SupportedOS.Windows]
    wrapper = False
    wrapped_payloads = []
    note = "One-shot, bounded synthetic file transfer agent for an authorized lab."
    supports_dynamic_loading = False
    supports_multiple_c2_in_build = False
    supports_multiple_c2_instances_in_build = False
    c2_profiles = ["http"]
    mythic_encrypts = True
    translation_container = "conan_transfer_translator"
    message_uuid_length = 16
    semver = "0.1.0"
    build_parameters = []

    c2_parameter_deviations = {
        "http": {
            "AESPSK": C2ParameterDeviation(
                supported=True,
                choices=["aes256_hmac"],
                default_value="aes256_hmac",
            ),
            "headers": C2ParameterDeviation(
                supported=True,
                dictionary_choices=[
                    DictionaryChoice(
                        name="User-Agent",
                        default_value="Conan-Transfer-Lab/0.1",
                        default_show=True,
                    )
                ],
            ),
            "get_uri": C2ParameterDeviation(supported=False),
            "query_path_name": C2ParameterDeviation(supported=False),
            "killdate": C2ParameterDeviation(supported=False),
            "encrypted_exchange_check": C2ParameterDeviation(supported=False),
            "callback_jitter": C2ParameterDeviation(supported=False),
            "callback_interval": C2ParameterDeviation(supported=False),
            "proxy_host": C2ParameterDeviation(supported=False),
            "proxy_port": C2ParameterDeviation(supported=False),
            "proxy_user": C2ParameterDeviation(supported=False),
            "proxy_pass": C2ParameterDeviation(supported=False),
        }
    }

    agent_path = pathlib.Path(".") / "conan_transfer"
    agent_code_path = agent_path / "agent_code"
    build_steps = [
        BuildStep(
            step_name="Validating",
            step_description="Validating bounded C2 and safety configuration",
        ),
        BuildStep(
            step_name="Compiling",
            step_description="Cross-compiling the x64 console executable with MinGW",
        ),
    ]

    async def _step(self, name: str, success: bool, stdout: str = "", stderr: str = ""):
        await SendMythicRPCPayloadUpdatebuildStep(
            MythicRPCPayloadUpdateBuildStepMessage(
                PayloadUUID=self.uuid,
                StepName=name,
                StepStdout=stdout,
                StepStderr=stderr,
                StepSuccess=success,
            )
        )

    async def build(self) -> BuildResponse:
        response = BuildResponse(status=BuildStatus.Error)
        try:
            if len(self.c2info) != 1:
                raise BuildConfigError("Conan Transfer requires exactly one HTTP C2 profile")
            c2 = self.c2info[0]
            profile = c2.get_c2profile()
            if profile.get("name") != "http":
                raise BuildConfigError("Conan Transfer supports only the official http C2 profile")

            build_id = str(uuid.uuid4())
            built_unix = int(datetime.now(timezone.utc).timestamp())
            config = from_mythic(
                payload_uuid=self.uuid,
                c2_parameters=c2.get_parameters_dict(),
                build_id=build_id,
                built_unix=built_unix,
            )
            await self._step(
                "Validating",
                True,
                stdout=(
                    f"Build ID: {build_id}\n"
                    f"Expires UTC: {datetime.fromtimestamp(config.expires_unix, timezone.utc).isoformat()}\n"
                    "C2: one HTTP profile, AES256-HMAC, no proxy\n"
                ),
            )

            with tempfile.TemporaryDirectory(prefix="conan-transfer-build-") as temporary:
                temporary_path = pathlib.Path(temporary)
                source_path = temporary_path / "agent"
                build_path = temporary_path / "build"
                generated_path = build_path / "generated"
                shutil.copytree(self.agent_code_path, source_path)
                generated_path.mkdir(parents=True)
                (generated_path / "conan_config.h").write_text(
                    render_header(config), encoding="utf-8", newline="\n"
                )

                process = await asyncio.create_subprocess_exec(
                    "make",
                    "-C",
                    str(source_path),
                    f"BUILD_DIR={build_path}",
                    f"CONFIG_DIR={generated_path}",
                    "all",
                    stdout=asyncio.subprocess.PIPE,
                    stderr=asyncio.subprocess.PIPE,
                )
                stdout_data, stderr_data = await process.communicate()
                stdout = stdout_data.decode("utf-8", errors="replace")
                stderr = stderr_data.decode("utf-8", errors="replace")
                if process.returncode != 0:
                    await self._step("Compiling", False, stdout=stdout, stderr=stderr)
                    response.build_stdout = stdout
                    response.build_stderr = stderr
                    return response

                artifact = build_path / "conan-transfer.exe"
                response.payload = artifact.read_bytes()
                response.updated_filename = "conan-transfer.exe"
                response.build_stdout = stdout
                response.build_stderr = stderr
                response.build_message = (
                    "Conan Transfer 0.1.0 built for Windows x64.\n"
                    f"Build ID: {build_id}\n"
                    f"Marker path: {config.marker_path}\n"
                    f"Marker content: {config.marker_token.rstrip()}\n"
                    f"Transfer root: {config.transfer_root}\n"
                    f"Maximum file size: {config.max_file_size} bytes\n"
                    f"Expires UTC: {datetime.fromtimestamp(config.expires_unix, timezone.utc).isoformat()}\n"
                    "Create the marker and transfer directory only on the authorized test VM."
                )
                response.set_status(BuildStatus.Success)
                await self._step("Compiling", True, stdout=stdout, stderr=stderr)
                return response
        except (BuildConfigError, OSError, ValueError) as exc:
            response.build_stderr = str(exc)
            await self._step("Validating", False, stderr=str(exc))
            return response
