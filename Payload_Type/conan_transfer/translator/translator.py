import secrets

from mythic_container.TranslationBase import *

from conan_transfer.protocol import ProtocolError
from conan_transfer.translator_codec import agent_to_mythic, mythic_to_agent


class ConanTransferTranslator(TranslationContainer):
    name = "conan_transfer_translator"
    description = "Bounded Conan Transfer protocol v2 translator"
    author = "redteam-lab"
    semver = "0.1.0"

    async def generate_keys(self, inputMsg: TrGenerateEncryptionKeysMessage) -> TrGenerateEncryptionKeysMessageResponse:
        if (inputMsg.C2Name != "http" or inputMsg.CryptoParamName != "AESPSK" or
                inputMsg.CryptoParamValue != "aes256_hmac"):
            return TrGenerateEncryptionKeysMessageResponse(
                Success=False,
                Error="Conan Transfer supports only http AESPSK=aes256_hmac",
            )
        key = secrets.token_bytes(32)
        return TrGenerateEncryptionKeysMessageResponse(
            Success=True,
            EncryptionKey=key,
            DecryptionKey=key,
        )

    async def translate_to_c2_format(self, inputMsg: TrMythicC2ToCustomMessageFormatMessage) -> TrMythicC2ToCustomMessageFormatMessageResponse:
        response = TrMythicC2ToCustomMessageFormatMessageResponse(Success=True)
        try:
            response.Message = mythic_to_agent(inputMsg.Message)
        except (KeyError, TypeError, ProtocolError, ValueError) as exc:
            response.Success = False
            response.Error = str(exc)
        return response

    async def translate_from_c2_format(self, inputMsg: TrCustomMessageToMythicC2FormatMessage) -> TrCustomMessageToMythicC2FormatMessageResponse:
        response = TrCustomMessageToMythicC2FormatMessageResponse(Success=True)
        try:
            response.Message = agent_to_mythic(inputMsg.Message)
        except (KeyError, TypeError, ProtocolError, ValueError) as exc:
            response.Success = False
            response.Error = str(exc)
        return response
