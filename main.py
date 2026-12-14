from copy import deepcopy
from sys import maxsize
import re

import astrbot.core.message.components as Comp
from astrbot.api import logger
from astrbot.api.event import filter
from astrbot.api.star import Context, Star, register
from astrbot.core import AstrBotConfig
from astrbot.core.platform import AstrMessageEvent
from astrbot.core.star.filter.event_message_type import EventMessageType


@register(
    "astrbot_plugin_access_control",
    "Sconance",
    "限制机器人响应范围，并允许管理员通过群命令维护用户权限",
    "1.2.0",
)
class AccessControlPlugin(Star):
    def __init__(self, context: Context, config: AstrBotConfig):
        super().__init__(context)
        self.config = config
        self._sanitize_config()

    def _sanitize_config(self):
        """统一旧配置格式，移除空项、重复项和明显无效的 QQ/群号。"""
        changed = False
        snapshot = deepcopy(dict(self.config))

        if "enabled" not in self.config or not isinstance(self.config.get("enabled"), bool):
            self.config["enabled"] = False
            changed = True

        for key, default in (
            ("allow_private", True),
            ("blocked_sender_enabled", False),
            ("blocked_at_enabled", False),
        ):
            value = self.config.get(key, default)
            if not isinstance(value, bool):
                self.config[key] = default
                changed = True

        blocked = self._normalize_ids(
            self.config.get("blocked_sender_qqs", []),
            kind="sender",
        )
        if self.config.get("blocked_sender_qqs", []) != blocked:
            self.config["blocked_sender_qqs"] = blocked
            changed = True

        allowed = self._normalize_ids(
            self.config.get("allowed_groups", []),
            kind="group",
        )
        if self.config.get("allowed_groups", []) != allowed:
            self.config["allowed_groups"] = allowed
            changed = True

        blocked_at = str(self.config.get("blocked_at_qq", "")).strip()
        if blocked_at and not self._valid_id(blocked_at, kind="at"):
            blocked_at = ""
        if self.config.get("blocked_at_qq", "") != blocked_at:
            self.config["blocked_at_qq"] = blocked_at
            changed = True

        if changed:
            self._save_config("初始化或迁移配置", snapshot=snapshot)

    def _save_config(self, operation, snapshot=None):
        """保存配置；失败时恢复内存快照并记录日志。"""
        if snapshot is None:
            snapshot = deepcopy(dict(self.config))
        try:
            self.config.save_config()
            return True
        except Exception:
            try:
                self.config.clear()
                self.config.update(snapshot)
            except Exception:
                logger.exception("访问控制配置回滚失败")
            logger.exception("访问控制配置保存失败：%s", operation)
            return False

    @filter.event_message_type(EventMessageType.ALL, priority=maxsize - 5)
    async def permission_commands(self, event: AstrMessageEvent):
        """Bot管理员通过@或QQ号禁用、启用用户的机器人触发权限。"""
        plain_text = " ".join(
            segment.text.strip()
            for segment in event.get_messages()
            if isinstance(segment, Comp.Plain) and segment.text.strip()
        ).strip().removeprefix("/").strip()
        if plain_text in {"访问控制帮助", "查看禁用名单"}:
            event.stop_event()
            if not event.is_admin():
                yield event.plain_result("只有Bot管理员可以查看访问控制帮助和禁用名单")
                return
            if plain_text == "访问控制帮助":
                yield event.plain_result(
                    "访问控制帮助\n"
                    "访问控制帮助：查看功能及管理命令。\n"
                    "查看禁用名单：查看禁用用户及相关开关状态。\n"
                    "权限禁用 @成员 / 禁用 QQ号：加入禁用名单并开启用户黑名单。\n"
                    "权限启用 @成员 / 启用 QQ号：移出禁用名单。\n"
                    "命令支持 / 前缀。\n\n"
                    "访问控制开启后，按用户黑名单、私聊开关、群白名单和群聊 @ 对象过滤设置处理消息。\n"
                    "启用用户后，仍需符合其他访问规则；关闭总开关时，禁用名单暂不生效。\n"
                    "以上命令仅限 AstrBot 管理员使用。"
                )
            else:
                blocked = self._normalize_ids(
                    self.config.get("blocked_sender_qqs", []),
                    kind="sender",
                )
                enabled = self.config.get("enabled", True)
                sender_enabled = self.config.get("blocked_sender_enabled", False)
                status = (
                    f"访问控制：{'开启' if enabled else '关闭'}\n"
                    f"用户黑名单：{'开启' if sender_enabled else '关闭'}"
                )
                listing = (
                    "禁用用户（共 " + str(len(blocked)) + " 人）：\n"
                    + "\n".join(blocked)
                    if blocked else "当前没有禁用用户"
                )
                note = (
                    "\n当前禁用名单暂不生效：访问控制或用户黑名单未开启。"
                    if blocked and not (enabled and sender_enabled) else ""
                )
                yield event.plain_result(status + "\n\n" + listing + note)
            return

        at_targets = [
            str(segment.qq)
            for segment in event.get_messages()
            if isinstance(segment, Comp.At)
            and str(segment.qq) not in {"all", str(event.get_self_id())}
        ]

        action, target_qq = self._parse_permission_command(
            plain_text,
            at_targets[0] if at_targets else None,
        )

        if not action or not target_qq:
            return
        if not self._valid_id(target_qq, kind="sender"):
            return

        event.stop_event()
        if not event.is_admin():
            yield event.plain_result("只有Bot管理员可以修改用户权限")
            return

        if target_qq == str(event.get_self_id()):
            yield event.plain_result("不能修改机器人自身的触发权限")
            return
        if action == "disable" and target_qq == str(event.get_sender_id()):
            yield event.plain_result("不能禁用当前操作者；可以使用权限启用恢复自己的权限")
            return

        previous_config = deepcopy(dict(self.config))
        blocked = self._normalize_ids(
            self.config.get("blocked_sender_qqs", []),
            kind="sender",
        )
        was_blocked = target_qq in blocked
        changed = False
        if action == "disable":
            if not was_blocked:
                blocked.append(target_qq)
            if not self.config.get("blocked_sender_enabled", False):
                self.config["blocked_sender_enabled"] = True
                changed = True
        else:
            blocked = [qq for qq in blocked if qq != target_qq]
        if self.config.get("blocked_sender_qqs", []) != blocked:
            self.config["blocked_sender_qqs"] = blocked
            changed = True
        if changed:
            if not self._save_config("修改用户权限"):
                try:
                    self.config.clear()
                    self.config.update(previous_config)
                except Exception:
                    logger.exception("访问控制用户权限回滚失败")
                yield event.plain_result("权限修改保存失败，请查看日志或稍后重试")
                return

        if action == "disable":
            if not self.config.get("enabled", True):
                response = " 已加入禁用名单；启用访问控制后生效"
            else:
                response = " 已被禁用" if not was_blocked else " 已在禁用名单中"
        else:
            response = " 已从禁用名单移除" if was_blocked else " 未被禁用"
        yield event.chain_result([
            Comp.At(qq=target_qq, name=target_qq),
            Comp.Plain(text=response),
        ])

    @staticmethod
    def _valid_id(value, kind="qq"):
        text = str(value).strip()
        if kind == "group":
            return (
                re.fullmatch(r"[1-9][0-9]{4,19}", text) is not None
                or re.fullmatch(r"[A-Za-z0-9_-]{1,128}", text) is not None
            )
        if kind in {"sender", "at"}:
            return (
                re.fullmatch(r"[1-9][0-9]{4,10}", text) is not None
                or re.fullmatch(r"[A-Za-z0-9_-]{1,128}", text) is not None
            )
        return re.fullmatch(r"[1-9][0-9]{4,10}", text) is not None

    @classmethod
    def _normalize_ids(cls, values, kind="qq"):
        """统一编号格式，去掉空值、重复项和明显无效的编号。"""
        if not isinstance(values, (list, tuple, set)):
            return []
        return list(dict.fromkeys(
            text
            for value in values
            if (text := str(value).strip()) and cls._valid_id(text, kind=kind)
        ))

    @staticmethod
    def _parse_permission_command(plain_text, at_target=None):
        """解析管理员权限指令，支持 @ 成员和多种 QQ 号写法。"""
        at_action_names = {
            "权限禁用": "disable",
            "禁用权限": "disable",
            "禁用": "disable",
            "权限启用": "enable",
            "启用权限": "enable",
            "启用": "enable",
        }
        if plain_text in at_action_names and at_target:
            return at_action_names[plain_text], at_target

        for pattern in (
            r"(?:权限)?(禁用|启用)(?:权限)?\s*([1-9][0-9]{4,10})",
            r"([1-9][0-9]{4,10})\s*(?:权限)?(禁用|启用)(?:权限)?",
        ):
            match = re.fullmatch(pattern, plain_text)
            if not match:
                continue
            if len(match.groups()) == 2:
                first, second = match.groups()
                if first in {"禁用", "启用"}:
                    action = "disable" if first == "禁用" else "enable"
                    return action, second
                action = "disable" if second == "禁用" else "enable"
                return action, first
        return None, None

    @filter.event_message_type(EventMessageType.ALL, priority=maxsize - 10)
    async def guard_messages(self, event: AstrMessageEvent):
        """检查发送者忽略名单、允许的群聊、私聊开关及屏蔽的 @ 对象；不符合规则时停止后续消息处理。"""
        if not self.config.get("enabled", True):
            return

        group_id = str(event.get_group_id() or "")

        if self.config.get("blocked_sender_enabled", False):
            blocked_senders = set(self._normalize_ids(
                self.config.get("blocked_sender_qqs", []),
                kind="sender",
            ))
            sender_id = str(event.get_sender_id() or "").strip()
            if sender_id and sender_id in blocked_senders:
                logger.info("发送者 QQ %s 位于忽略名单，停止处理", sender_id)
                event.stop_event()
                return

        # 私聊没有群号；此开关默认允许私聊继续交给其他功能插件处理。
        if not group_id:
            if not self.config.get("allow_private", True):
                event.stop_event()
            return

        allowed_groups = set(self._normalize_ids(
            self.config.get("allowed_groups", []),
            kind="group",
        ))
        if group_id not in allowed_groups:
            event.stop_event()
            return

        if not self.config.get("blocked_at_enabled", True):
            return

        blocked_qq = str(self.config.get("blocked_at_qq", "")).strip()
        if blocked_qq and any(
            isinstance(segment, Comp.At) and str(segment.qq) == blocked_qq
            for segment in event.get_messages()
        ):
            logger.info("消息实际 @ 到已屏蔽 QQ %s，停止处理", blocked_qq)
            event.stop_event()
