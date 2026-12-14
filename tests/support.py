import importlib.util
import logging
import sys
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

    class AstrBotConfig(dict):
        def __init__(self, *args, **kwargs):
            super().__init__(*args, **kwargs)
            self.save_calls = 0
            self.save_error = None

        def save_config(self):
            self.save_calls += 1
            if self.save_error:
                raise self.save_error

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

    star.Star = Star
    star.Context = object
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
