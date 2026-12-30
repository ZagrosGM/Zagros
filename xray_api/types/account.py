from abc import ABC, abstractmethod 
import base64
import binascii
from enum import Enum
from uuid import UUID

from pydantic import BaseModel, field_validator, model_validator

from ..proto.common.serial.typed_message_pb2 import TypedMessage
from ..proto.proxy.shadowsocks.config_pb2 import \
    Account as ShadowsocksAccountPb2
from ..proto.proxy.shadowsocks.config_pb2 import \
    CipherType as ShadowsocksCiphers
from ..proto.proxy.shadowsocks_2022.config_pb2 import \
    Account as Shadowsocks2022AccountPb2
from ..proto.proxy.trojan.config_pb2 import Account as TrojanAccountPb2
from ..proto.proxy.vless.account_pb2 import Account as VLESSAccountPb2
from ..proto.proxy.vmess.account_pb2 import Account as VMessAccountPb2
from .message import Message


class Account(BaseModel, ABC):
    email: str
    level: int = 0

    @property
    @abstractmethod
    def message(self):
        pass

    def __repr__(self) -> str:
        return f"<{self.__class__.__name__} {self.email}>"


class VMessAccount(Account):
    id: UUID

    @property
    def message(self):
        return Message(VMessAccountPb2(id=str(self.id)))


class XTLSFlows(Enum):
    NONE = ''
    VISION = 'xtls-rprx-vision'


class VLESSAccount(Account):
    id: UUID
    flow: XTLSFlows = XTLSFlows.NONE

    @property
    def message(self):
        return Message(VLESSAccountPb2(id=str(self.id), flow=self.flow.value))


class TrojanAccount(Account):
    password: str
    flow: XTLSFlows = XTLSFlows.NONE

    @property
    def message(self):
        return Message(TrojanAccountPb2(password=self.password))


class ShadowsocksMethods(Enum):
    AES_128_GCM = 'aes-128-gcm'
    AES_256_GCM = 'aes-256-gcm'
    CHACHA20_POLY1305 = 'chacha20-ietf-poly1305'
    # Xray's protobuf CipherType has a distinct XCHACHA20 value.  Without
    # this enum member the wizard could offer a valid cipher which the user
    # model then rejected during response validation.
    XCHACHA20_POLY1305 = 'xchacha20-ietf-poly1305'
    # These values belong to the SS-2022 key model, not the classic
    # CipherType protobuf.  They remain in the settings enum so stored user
    # rows and response serialization can represent them; the classic account
    # wrapper below explicitly rejects them.
    AES_192_GCM = 'aes-192-gcm'
    BLAKE3_AES_128_GCM_2022 = '2022-blake3-aes-128-gcm'
    BLAKE3_AES_256_GCM_2022 = '2022-blake3-aes-256-gcm'
    BLAKE3_CHACHA20_POLY1305_2022 = '2022-blake3-chacha20-poly1305'


class ShadowsocksAccount(Account):
    password: str
    method: ShadowsocksMethods = ShadowsocksMethods.CHACHA20_POLY1305

    @field_validator("method", mode="before")
    @classmethod
    def classic_account_only(cls, value):
        raw = str(getattr(value, "value", value) or "")
        if raw.startswith("2022-"):
            raise ValueError(
                "Shadowsocks-2022 uses Shadowsocks2022Account key material"
            )
        if raw not in {
            "aes-128-gcm", "aes-256-gcm", "chacha20-ietf-poly1305",
            "xchacha20-ietf-poly1305",
        }:
            raise ValueError(
                f"Shadowsocks classic Xray account does not support '{raw}'"
            )
        return value

    @property
    def cipher_type(self):
        return self.method.name

    @property
    def message(self):
        return Message(ShadowsocksAccountPb2(password=self.password, cipher_type=self.cipher_type))


class Shadowsocks2022Account(Account):
    """Per-user SS-2022 account sent as a TypedMessage over gRPC.

    The listener owns the method and server iPSK.  A user contributes only a
    correctly sized uPSK in ``key``; putting the 2022 method in this message
    would be the classic-account encoding and Xray would reject it.
    """

    key: str
    method: ShadowsocksMethods = ShadowsocksMethods.BLAKE3_AES_128_GCM_2022

    @field_validator("method")
    @classmethod
    def multi_user_aes_only(cls, value):
        if value.value not in {
            "2022-blake3-aes-128-gcm", "2022-blake3-aes-256-gcm"
        }:
            raise ValueError("SS-2022 multi-user accounts support AES methods only")
        return value

    @model_validator(mode="after")
    def key_matches_method(self):
        # Xray accepts base64 or raw strings here but checks the decoded/raw
        # length when the user is added.  Zagros normalizes legacy secrets to
        # canonical base64 before this boundary; reject malformed gRPC updates
        # instead of letting the daemon report a late, opaque key error.
        size = {
            "2022-blake3-aes-128-gcm": 16,
            "2022-blake3-aes-256-gcm": 32,
        }[self.method.value]
        error = "SS-2022 account key must be base64 with the method's exact byte length"
        try:
            decoded = base64.b64decode(self.key, validate=True)
        except (ValueError, TypeError, binascii.Error) as exc:
            raise ValueError(error) from exc
        if (len(decoded) != size
                or base64.b64encode(decoded).decode("ascii") != self.key):
            raise ValueError(error)
        return self

    @property
    def message(self):
        return Message(Shadowsocks2022AccountPb2(key=self.key))


# Keep both spellings available to older integrations while using one
# implementation for the wire contract.
ShadowsocksAccount2022 = Shadowsocks2022Account
