"""不依赖 AstrBot 运行环境的测试支撑：最小 API Mock 与插件加载器。"""

import importlib.util
import logging
import sys
import tempfile
import types
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


class Plain:
    def __init__(self, text):
        self.text = text


class At:
    def __init__(self, qq=None, name=None):
        self.qq = qq
        self.name = name


class AstrBotConfig(dict):
    """最小配置对象：记录保存次数并可注入保存失败。"""

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.schema = None
        self.save_calls = 0
        self.save_error = None

    def save_config(self):
        self.save_calls += 1
        if self.save_error:
            raise self.save_error


def load_plugin():
    for name in [
        "astrbot",
        "astrbot.api",
        "astrbot.api.event",
        "astrbot.api.star",
        "astrbot.core",
        "astrbot.core.message",
        "astrbot.core.message.components",
        "astrbot.core.platform",
        "astrbot.core.star",
        "astrbot.core.star.filter",
        "astrbot.core.star.filter.event_message_type",
    ]:
        sys.modules.setdefault(name, types.ModuleType(name))

    for name in [
        "astrbot",
        "astrbot.api",
        "astrbot.core",
        "astrbot.core.message",
        "astrbot.core.star",
        "astrbot.core.star.filter",
    ]:
        sys.modules[name].__path__ = []

    api = sys.modules["astrbot.api"]
    api.logger = logging.getLogger("access-control-tests")
    api.AstrBotConfig = AstrBotConfig

    event = sys.modules["astrbot.api.event"]

    class Filter:
        @staticmethod
        def event_message_type(*args, **kwargs):
            return lambda function: function

    event.filter = Filter()
    event.AstrMessageEvent = object

    star = sys.modules["astrbot.api.star"]

    class Star:
        def __init__(self, context):
            self.context = context

    class StarTools:
        @staticmethod
        def get_data_dir(name):
            path = Path(tempfile.mkdtemp(prefix="access-control-"))
            return path / name

    star.Star = Star
    star.Context = object
    star.StarTools = StarTools
    star.register = lambda *args: lambda cls: cls

    core = sys.modules["astrbot.core"]
    core.AstrBotConfig = AstrBotConfig

    components = sys.modules["astrbot.core.message.components"]
    components.Plain = Plain
    components.At = At

    platform = sys.modules["astrbot.core.platform"]
    platform.AstrMessageEvent = object

    event_types = sys.modules["astrbot.core.star.filter.event_message_type"]
    event_types.EventMessageType = types.SimpleNamespace(ALL="all")

    name = "access_control_under_test"
    if name not in sys.modules:
        spec = importlib.util.spec_from_file_location(name, ROOT / "main.py")
        module = importlib.util.module_from_spec(spec)
        sys.modules[name] = module
        spec.loader.exec_module(module)
    return sys.modules[name]


class FakeEvent:
    """覆盖插件用到的 AstrMessageEvent 接口。"""

    def __init__(
        self,
        text="",
        at=None,
        sender="123456",
        group="",
        admin=False,
        platform="Snowluma",
        self_id="999999",
    ):
        self.text = text
        self.at = at
        self.sender = sender
        self.group = group
        self.admin = admin
        self.platform = platform
        self.self_id = self_id
        self.stopped = False
        kind = "GroupMessage" if group else "UserMessage"
        session = group or sender
        self.unified_msg_origin = f"{platform}:{kind}:{session}"

    def get_messages(self):
        messages = []
        if self.text:
            messages.append(Plain(self.text))
        ats = self.at if isinstance(self.at, (list, tuple)) else [self.at]
        for target in ats:
            if target is not None:
                messages.append(At(qq=str(target)))
        return messages

    def get_sender_id(self):
        return self.sender

    def get_self_id(self):
        return self.self_id

    def get_group_id(self):
        return self.group

    def get_platform_id(self):
        return self.platform

    def is_admin(self):
        return self.admin

    def stop_event(self):
        self.stopped = True

    def plain_result(self, text):
        return {"type": "plain", "text": text}

    def chain_result(self, chain):
        return {"type": "chain", "chain": chain}
