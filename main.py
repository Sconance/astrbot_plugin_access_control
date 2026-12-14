import asyncio
import json
import re
import time
from copy import deepcopy
from sys import maxsize

import astrbot.core.message.components as Comp
from astrbot.api import logger
from astrbot.api.event import filter
from astrbot.api.star import Context, Star, StarTools, register
from astrbot.core import AstrBotConfig
from astrbot.core.platform import AstrMessageEvent
from astrbot.core.star.filter.event_message_type import EventMessageType


@register(
    "astrbot_plugin_access_control",
    "Sconance",
    "限制机器人响应范围，并允许管理员维护用户权限、查看拦截状态和导入导出配置",
    "1.4.0",
)
class AccessControlPlugin(Star):
    _IMPORTABLE_KEYS = (
        "enabled",
        "platform_scope",
        "group_policy",
        "blocked_groups",
        "user_policy",
        "allowed_users",
        "admin_always_allowed",
        "allow_private",
        "allowed_groups",
        "blocked_sender_enabled",
        "blocked_sender_qqs",
        "blocked_at_enabled",
        "blocked_at_qq",
        "allowed_private_senders_enabled",
        "allowed_private_senders",
        "group_rules",
    )

    def __init__(self, context: Context, config: AstrBotConfig):
        super().__init__(context)
        self.config = config
        self._lock = asyncio.Lock()
        self.platform_choices = {}
        self.group_choices = {}
        self.group_task = None
        self._last_stat_save = 0.0
        self._stats_dirty = False
        self.group_path = StarTools.get_data_dir(
            "astrbot_plugin_access_control"
        ) / "groups.json"
        try:
            if self.group_path.exists():
                cached = json.loads(self.group_path.read_text("utf-8"))
                if isinstance(cached, dict):
                    self.group_choices = cached
        except (ValueError, OSError):
            logger.warning("[访问控制] 群列表缓存读取失败，将重新获取")
        self._sanitize_config()

    async def initialize(self):
        platforms = getattr(
            getattr(self.context, "platform_manager", None),
            "platform_insts",
            [],
        )
        self.platform_choices = {
            f"{platform.meta().id}（{platform.meta().name}）": platform.meta().id
            for platform in platforms
        }
        schema = getattr(self.config, "schema", None)
        if schema and "platform_scope" in schema:
            selected = str(self.config.get("platform_scope", "全部"))
            schema["platform_scope"]["options"] = list(dict.fromkeys(
                ["全部", *self.platform_choices, selected]
            ))
        await self._refresh_groups()
        self.group_task = asyncio.create_task(self._watch_groups())

    async def _refresh_groups(self):
        platforms = getattr(
            getattr(self.context, "platform_manager", None),
            "platform_insts",
            [],
        )
        before = dict(self.group_choices)
        for platform in platforms:
            if platform.meta().name != "aiocqhttp":
                continue
            try:
                groups = await asyncio.wait_for(
                    platform.get_client().api.call_action("get_group_list"),
                    12,
                )
                if isinstance(groups, dict):
                    groups = groups.get("data")
                if not isinstance(groups, list):
                    raise ValueError("群列表响应格式错误")
                for group in groups:
                    gid = str(group["group_id"])
                    label = (
                        f"{group.get('group_name', gid)}（{gid}） "
                        f"· {platform.meta().id}"
                    )
                    self.group_choices[label] = f"{platform.meta().id}:{gid}"
            except Exception as exc:
                logger.warning("[访问控制] 获取群列表失败，保留已有选项：%s", exc)
        self._save_group_options(persist=self.group_choices != before)

    def _save_group_options(self, persist=True):
        if persist:
            try:
                self.group_path.parent.mkdir(parents=True, exist_ok=True)
                temporary = self.group_path.with_suffix(".tmp")
                temporary.write_text(
                    json.dumps(self.group_choices, ensure_ascii=False, indent=2),
                    "utf-8",
                )
                temporary.replace(self.group_path)
            except OSError:
                logger.exception("[访问控制] 保存群列表缓存失败")
        schema = getattr(self.config, "schema", None)
        if schema and "allowed_groups" in schema:
            schema["allowed_groups"]["options"] = sorted(self.group_choices)
        if schema and "blocked_groups" in schema:
            schema["blocked_groups"]["options"] = sorted(self.group_choices)

    async def _watch_groups(self):
        while True:
            await asyncio.sleep(180)
            try:
                await self._refresh_groups()
            except Exception:
                logger.exception("[访问控制] 群列表刷新失败")
            try:
                self._flush_stats_if_dirty()
            except Exception:
                logger.exception("[访问控制] 保存拦截统计失败")

    async def terminate(self):
        if self.group_task:
            self.group_task.cancel()
            try:
                await self.group_task
            except asyncio.CancelledError:
                pass
        try:
            self._flush_stats_if_dirty()
        except Exception:
            logger.exception("[访问控制] 卸载前保存拦截统计失败")

    def _sanitize_config(self):
        changed = False
        if str(self.config.get("platform_scope", "全部")).strip() == "":
            self.config["platform_scope"] = "全部"
            changed = True
        group_policy = self._normalize_group_policy(
            self.config.get("group_policy", "只允许指定群")
        )
        group_policy_label = self.GROUP_POLICY_LABELS[group_policy]
        if self.config.get("group_policy") != group_policy_label:
            self.config["group_policy"] = group_policy_label
            changed = True
        user_policy = str(self.config.get("user_policy", "allowlist")).strip()
        user_policy = self._normalize_user_policy(
            user_policy,
            allowed_users=self.config.get("allowed_users"),
            blocked_sender_enabled=self.config.get("blocked_sender_enabled"),
        )
        user_policy_label = {
            "all": "不限制用户",
            "allowlist": "只允许指定用户",
            "blocklist": "只禁止指定用户",
        }[user_policy]
        if self.config.get("user_policy") != user_policy_label:
            self.config["user_policy"] = user_policy_label
            changed = True
        for key, default in (
            ("admin_always_allowed", True),
        ):
            if not isinstance(self.config.get(key), bool):
                self.config[key] = default
                changed = True

        blocked_groups = self._normalize_allowed_groups(
            self.config.get("blocked_groups", [])
        )
        if self.config.get("blocked_groups", []) != blocked_groups:
            self.config["blocked_groups"] = blocked_groups
            changed = True
        allowed_users = self._normalize_ids(
            self.config.get("allowed_users", []), kind="sender"
        )
        if self.config.get("allowed_users", []) != allowed_users:
            self.config["allowed_users"] = allowed_users
            changed = True
        if not isinstance(self.config.get("enabled"), bool):
            self.config["enabled"] = False
            changed = True
        for key, default in (
            ("allow_private", True),
            ("blocked_sender_enabled", False),
            ("blocked_at_enabled", False),
            ("allowed_private_senders_enabled", False),
        ):
            if not isinstance(self.config.get(key), bool):
                self.config[key] = default
                changed = True

        blocked = self._normalize_ids(
            self.config.get("blocked_sender_qqs", []), kind="sender"
        )
        if self.config.get("blocked_sender_qqs", []) != blocked:
            self.config["blocked_sender_qqs"] = blocked
            changed = True

        allowed = self._normalize_allowed_groups(
            self.config.get("allowed_groups", [])
        )
        if self.config.get("allowed_groups", []) != allowed:
            self.config["allowed_groups"] = allowed
            changed = True

        private_allowed = self._normalize_ids(
            self.config.get("allowed_private_senders", []), kind="sender"
        )
        if self.config.get("allowed_private_senders", []) != private_allowed:
            self.config["allowed_private_senders"] = private_allowed
            changed = True
        # 私聊白名单填了用户才生效，省掉一个容易忘开的开关
        if self.config.get("allowed_private_senders_enabled") != bool(private_allowed):
            self.config["allowed_private_senders_enabled"] = bool(private_allowed)
            changed = True

        blocked_at = self._normalize_at_targets(
            self.config.get("blocked_at_qq", "")
        )
        if self.config.get("blocked_at_qq", []) != blocked_at:
            self.config["blocked_at_qq"] = blocked_at
            changed = True
        # 「屏蔽的 @ 对象」非空即启用，避免开关与名单互相矛盾
        if self.config.get("blocked_at_enabled") != bool(blocked_at):
            self.config["blocked_at_enabled"] = bool(blocked_at)
            changed = True

        # 拦截提示功能已移除，清掉旧配置里的残留键
        for legacy_key in ("blocked_response_mode", "blocked_hint_senders"):
            if legacy_key in self.config:
                self.config.pop(legacy_key, None)
                changed = True

        rules = self._sanitize_group_rules(self.config.get("group_rules", []))
        if self.config.get("group_rules", []) != rules:
            self.config["group_rules"] = rules
            changed = True

        log = self.config.get("operation_log", [])
        if not isinstance(log, list):
            log = []
        stats = self.config.get("interception_stats", {})
        if not isinstance(stats, dict):
            stats = {}
        else:
            stats = dict(stats)
            legacy = int(stats.pop("group_not_allowlisted", 0) or 0)
            if legacy:
                stats["group_policy_denied"] = (
                    int(stats.get("group_policy_denied", 0)) + legacy
                )
        interception_log = self.config.get("interception_log", [])
        if not isinstance(interception_log, list):
            interception_log = []
        if self.config.get("operation_log") != log:
            self.config["operation_log"] = log
            changed = True
        if self.config.get("interception_stats") != stats:
            self.config["interception_stats"] = stats
            changed = True
        if self.config.get("interception_log") != interception_log:
            self.config["interception_log"] = interception_log
            changed = True

        core_before = deepcopy(dict(self.config))
        self._sync_core_policy_state()
        if any(
            core_before.get(key) != self.config.get(key)
            for key in (
                "group_policy",
                "user_policy",
                "blocked_sender_enabled",
                "blocked_sender_qqs",
            )
        ):
            changed = True

        if changed:
            self._save_config("初始化或迁移配置")

        self._warn_empty_allowlists()

    def _warn_empty_allowlists(self):
        """空白名单按未配置处理，启动时提示，避免静默锁死。"""
        if self._normalize_user_policy(
            self.config.get("user_policy", "不限制用户"),
            allowed_users=self.config.get("allowed_users"),
            blocked_sender_enabled=self.config.get("blocked_sender_enabled"),
        ) == "allowlist" and not self._normalize_ids(
            self.config.get("allowed_users", []), kind="sender"
        ):
            logger.warning(
                "[访问控制] 用户策略为只允许指定用户但白名单为空，当前不限制用户；"
                "如需限制请添加用户标识"
            )

    def _sanitize_group_rules(self, values):
        if not isinstance(values, list):
            return []
        rules = []
        for value in values:
            if not isinstance(value, dict):
                continue
            group = str(value.get("group", "")).strip()
            if not group or not self._valid_id(group, kind="group"):
                continue
            rule = {
                "name": str(value.get("name", "")).strip(),
                "group": group,
                "enabled": value.get("enabled") is True,
                "allow_group": (
                    "allow"
                    if value.get("allow_group") is True
                    or value.get("allow_group") == "allow"
                    else "deny"
                    if value.get("allow_group") is False
                    or value.get("allow_group") == "deny"
                    else "inherit"
                ),
                "blocked_sender_enabled": value.get("blocked_sender_enabled") is True,
                "blocked_sender_qqs": self._normalize_ids(
                    value.get("blocked_sender_qqs", []), kind="sender"
                ),
                "blocked_at_enabled": value.get("blocked_at_enabled") is True,
                "blocked_at_qq": ",".join(
                    self._normalize_at_targets(value.get("blocked_at_qq", ""))
                ),
            }
            rules.append(rule)
        unique = []
        seen = set()
        for rule in rules:
            key = rule["group"]
            if key not in seen:
                seen.add(key)
                unique.append(rule)
        return unique

    def _save_config(self, operation, snapshot=None):
        if snapshot is None:
            snapshot = deepcopy(dict(self.config))
        try:
            self.config.save_config()
            self._stats_dirty = False
            self._last_stat_save = time.monotonic()
            return True
        except Exception:
            try:
                self.config.clear()
                self.config.update(snapshot)
            except Exception:
                logger.exception("访问控制配置回滚失败")
            logger.exception("访问控制配置保存失败：%s", operation)
            return False

    def _save_config_throttled(self, operation):
        """拦截统计、提示状态等高频变更合并落盘，避免每条消息都写文件。"""
        self._stats_dirty = True
        if time.monotonic() - self._last_stat_save < 30:
            return True
        return self._save_config(operation)

    def _flush_stats_if_dirty(self):
        if not self._stats_dirty:
            return
        self._save_config("保存拦截统计")

    GROUP_POLICY_LABELS = {
        "none": "不限制群",
        "allowlist": "只允许指定群",
        "blocklist": "只禁止指定群",
    }

    @staticmethod
    def _normalize_group_policy(value):
        value = str(value or "").strip()
        if value in {"none", "all", "不限制群", "不限制"}:
            return "none"
        if value in {"blocklist", "只禁止指定群"}:
            return "blocklist"
        return "allowlist"

    @staticmethod
    def _normalize_user_policy(value, allowed_users=None,
                               blocked_sender_enabled=False):
        value = str(value or "").strip()
        if value in {"allowlist", "只允许指定用户"}:
            return "allowlist"
        if value in {"blocklist", "只禁止指定用户"}:
            return "blocklist"
        if value in {"all", "不限制用户"}:
            return "all"
        if allowed_users:
            return "allowlist"
        if blocked_sender_enabled:
            return "blocklist"
        return "all"

    def _sync_core_policy_state(self):
        """让设置页字段与实际生效字段保持一致，避免开关与名单互相矛盾。"""
        group_policy = self._normalize_group_policy(
            self.config.get("group_policy", "只允许指定群")
        )
        self.config["group_policy"] = self.GROUP_POLICY_LABELS[group_policy]

        user_policy = self._normalize_user_policy(
            self.config.get("user_policy", "不限制用户"),
            allowed_users=self.config.get("allowed_users"),
            blocked_sender_enabled=self.config.get("blocked_sender_enabled"),
        )
        self.config["user_policy"] = {
            "all": "不限制用户",
            "allowlist": "只允许指定用户",
            "blocklist": "只禁止指定用户",
        }[user_policy]

        # 黑名单独立生效：名单非空即拦截，不再依赖单独的开关。
        blocked = self._normalize_ids(
            self.config.get("blocked_sender_qqs", []), kind="sender"
        )
        self.config["blocked_sender_enabled"] = bool(blocked)

    def _apply_user_ban_action(self, action, targets):
        policy = self._normalize_user_policy(
            self.config.get("user_policy", "不限制用户"),
            allowed_users=self.config.get("allowed_users"),
            blocked_sender_enabled=self.config.get("blocked_sender_enabled"),
        )
        blocked = self._normalize_ids(
            self.config.get("blocked_sender_qqs", []), kind="sender"
        )
        blocked_set = set(blocked)

        if action == "disable":
            for target in targets:
                if target not in blocked_set:
                    blocked.append(target)
                    blocked_set.add(target)
            if policy == "all":
                policy = "blocklist"
        else:
            for target in targets:
                if target in blocked_set:
                    blocked.remove(target)
                    blocked_set.remove(target)
            if policy == "blocklist" and not blocked:
                policy = "all"

        self.config["blocked_sender_qqs"] = blocked
        self.config["user_policy"] = {
            "all": "不限制用户",
            "allowlist": "只允许指定用户",
            "blocklist": "只禁止指定用户",
        }[policy]
        self._sync_core_policy_state()

    @staticmethod
    def _valid_id(value, kind="qq"):
        text = str(value or "").strip()
        # 纯数字必须是合法的 QQ号/群号；带字母下划线连字符的才按 OpenID 处理，
        # 避免把 3 位数字当成用户标识写进名单。
        if kind == "group":
            return (
                re.fullmatch(r"[1-9][0-9]{4,19}", text) is not None
                or (
                    re.fullmatch(r"[A-Za-z0-9_-]{1,128}", text) is not None
                    and not text.isdigit()
                )
                or re.fullmatch(r"[A-Za-z0-9_-]+:[A-Za-z]+:[A-Za-z0-9_-]{1,128}", text) is not None
            )
        if kind in {"sender", "at"}:
            return (
                re.fullmatch(r"[1-9][0-9]{4,10}", text) is not None
                or (
                    re.fullmatch(r"[A-Za-z0-9_-]{1,128}", text) is not None
                    and not text.isdigit()
                )
                or re.fullmatch(r"[A-Za-z0-9_-]+:[A-Za-z]+:[A-Za-z0-9_-]{1,128}", text) is not None
            )
        return re.fullmatch(r"[1-9][0-9]{4,10}", text) is not None

    @classmethod
    def _normalize_ids(cls, values, kind="qq"):
        if not isinstance(values, (list, tuple, set)):
            return []
        result = []
        seen = set()
        for value in values:
            text = str(value).strip() if value is not None else ""
            if text and cls._valid_id(text, kind=kind) and text not in seen:
                seen.add(text)
                result.append(text)
        return result

    @classmethod
    def _normalize_at_targets(cls, value):
        """`@` 屏蔽对象支持多个标识，兼容旧的单值字符串和列表写法。"""
        if isinstance(value, (list, tuple, set)):
            values = value
        else:
            values = re.split(r"[,\s，、]+", str(value or "").strip())
        return cls._normalize_ids(values, kind="at")

    def _normalize_allowed_groups(self, values):
        if not isinstance(values, (list, tuple, set)):
            return []
        result = []
        seen = set()
        for value in values:
            text = str(value).strip() if value is not None else ""
            if not text:
                continue
            # 群名标签即使缓存对不上也保留，交给群号兜底匹配，
            # 避免群改名或缓存丢失时把白名单条目静默删掉。
            if not (
                text in self.group_choices
                or self._valid_id(text, kind="group")
                or self._group_id_from_label(text)
            ):
                continue
            key = self._group_key(text)
            if key in seen:
                continue
            seen.add(key)
            result.append(text)
        return result

    @staticmethod
    def _group_id_from_label(value):
        """从「群名（群号） · 平台」形式的标签中提取群号。"""
        match = re.search(r"[（(]\s*([0-9]{5,20})\s*[）)]", str(value or ""))
        return match.group(1) if match else ""

    def _group_key(self, value):
        """把群标签、裸群号、平台限定键统一成可比较的群号键。"""
        text = str(value or "").strip()
        gid = self._group_id_from_label(text)
        if gid:
            return gid
        resolved = self.group_choices.get(text, text)
        if ":" in resolved:
            return resolved.rsplit(":", 1)[-1]
        return resolved

    def _group_identity_matches(self, configured, candidates):
        """匹配群标识：平台键/裸群号精确匹配，群名标签退化为群号匹配。"""
        text = str(configured or "").strip()
        if not text:
            return False
        if self._identity_matches(self.group_choices.get(text, text), candidates):
            return True
        gid = self._group_id_from_label(text)
        if gid:
            return any(
                candidate == gid or candidate.endswith(f":{gid}")
                for candidate in candidates
            )
        return False

    @staticmethod
    def _origin_parts(event):
        origin = str(getattr(event, "unified_msg_origin", "") or "").strip()
        if len(origin.split(":", 2)) == 3:
            platform, kind, session = origin.split(":", 2)
            return platform, kind, session
        return "", "", ""

    def _applies_to(self, event):
        selected = str(self.config.get("platform_scope", "全部"))
        if selected in ("", "全部"):
            return True
        return self.platform_choices.get(selected, selected) == getattr(
            event, "get_platform_id", lambda: ""
        )()

    def _collect_group(self, event):
        gid = str(event.get_group_id() or "")
        if not gid:
            return
        get_platform_id = getattr(event, "get_platform_id", None)
        pid = str(get_platform_id() or "") if get_platform_id else ""
        if not pid:
            return
        key = f"{pid}:{gid}"
        if key not in self.group_choices.values():
            self.group_choices[f"群聊（{gid}） · {pid}"] = key
            self._save_group_options()

    @classmethod
    def _bare_identity(cls, value):
        text = str(value or "").strip()
        parts = text.split(":", 2)
        return parts[2] if len(parts) == 3 else text

    @classmethod
    def _identity_matches(cls, configured, candidates):
        configured = str(configured).strip()
        if ":" in configured:
            return configured in candidates
        return cls._bare_identity(configured) in candidates

    @classmethod
    def _event_user_candidates(cls, event):
        sender = str(event.get_sender_id() or "").strip()
        candidates = {sender}
        platform, kind, session = cls._origin_parts(event)
        if platform:
            candidates.update({
                f"{platform}:UserMessage:{sender}",
                f"{platform}:FriendMessage:{sender}",
                f"{platform}:GroupMessage:{sender}",
            })
        return {item for item in candidates if item}

    @classmethod
    def _event_group_candidates(cls, event):
        group = str(event.get_group_id() or "").strip()
        candidates = {group}
        platform, kind, session = cls._origin_parts(event)
        if platform and group:
            candidates.add(f"{platform}:GroupMessage:{group}")
            candidates.add(f"{platform}:{group}")
        return {item for item in candidates if item}

    @classmethod
    def _event_at_candidates(cls, event, target):
        target = str(target or "").strip()
        candidates = {target}
        platform, kind, session = cls._origin_parts(event)
        if platform and target:
            candidates.update({
                f"{platform}:UserMessage:{target}",
                f"{platform}:GroupMessage:{target}",
            })
        return {item for item in candidates if item}

    def _find_group_rule(self, event):
        candidates = self._event_group_candidates(event)
        for rule in self.config.get("group_rules", []):
            if rule.get("enabled") is True and self._group_identity_matches(
                rule.get("group", ""), candidates
            ):
                return rule
        return None

    def _group_effective_action(self, event):
        candidates = self._event_group_candidates(event)
        rule = self._find_group_rule(event)
        if rule:
            action = str(rule.get("allow_group", "inherit"))
            if action in {"allow", "deny"}:
                return action, rule
        policy = self._normalize_group_policy(
            self.config.get("group_policy", "只允许指定群")
        )
        if policy == "none":
            return "allow", rule
        if policy == "blocklist":
            blocked = self._normalize_allowed_groups(
                self.config.get("blocked_groups", [])
            )
            blocked_hit = any(
                self._group_identity_matches(value, candidates)
                for value in blocked
            )
            return ("deny" if blocked_hit else "allow"), rule

        allowed = self._normalize_allowed_groups(
            self.config.get("allowed_groups", [])
        )
        allowed_hit = any(
            self._group_identity_matches(value, candidates)
            for value in allowed
        )
        return ("allow" if allowed_hit else "deny"), rule

    def _user_effective_action(self, event, rule=None):
        candidates = self._event_user_candidates(event)
        policy = self._normalize_user_policy(
            self.config.get("user_policy", "不限制用户"),
            allowed_users=self.config.get("allowed_users"),
            blocked_sender_enabled=self.config.get("blocked_sender_enabled"),
        )

        blocked = list(self.config.get("blocked_sender_qqs", []) or [])
        if rule and rule.get("blocked_sender_enabled") is True:
            blocked.extend(rule.get("blocked_sender_qqs", []))
        blocked = self._normalize_ids(blocked, kind="sender")
        if blocked and any(
            self._identity_matches(value, candidates) for value in blocked
        ):
            return "deny", blocked

        if policy == "allowlist":
            allowed = self._normalize_ids(
                self.config.get("allowed_users", []), kind="sender"
            )
            if not allowed:
                # 白名单为空视为尚未配置，避免静默拦截全部用户
                return "allow", blocked
            allowed_hit = any(
                self._identity_matches(value, candidates)
                for value in allowed
            )
            return ("allow" if allowed_hit else "deny"), allowed
        return "allow", blocked

    def _conflicts(self):
        conflicts = []
        allowed = {
            self._group_key(value)
            for value in self._normalize_allowed_groups(
                self.config.get("allowed_groups", [])
            )
        }
        blocked = {
            self._group_key(value)
            for value in self._normalize_allowed_groups(
                self.config.get("blocked_groups", [])
            )
        }
        for group in sorted(allowed & blocked):
            conflicts.append(f"群 {group} 同时在允许名单和禁止名单中")

        allowed_users = set(self._normalize_ids(
            self.config.get("allowed_users", []), kind="sender"
        ))
        blocked_users = set(self._normalize_ids(
            self.config.get("blocked_sender_qqs", []), kind="sender"
        ))
        for user in sorted(allowed_users & blocked_users):
            conflicts.append(f"用户 {user} 同时在允许名单和禁止名单中（禁止优先）")
        for rule in self.config.get("group_rules", []):
            rule_blocked = set(rule.get("blocked_sender_qqs", []))
            if rule.get("allow_group") == "allow":
                for user in sorted(rule_blocked):
                    if not rule.get("blocked_sender_enabled"):
                        conflicts.append(
                            f"群 {rule.get('group')} 的用户黑名单未开启：{user}"
                        )
        return conflicts

    def _effective_rule_summary(self, event=None, include_globals=True):
        lines = []
        if include_globals:
            group_policy = self._normalize_group_policy(
                self.config.get("group_policy", "只允许指定群")
            )
            lines = [
                f"总开关：{'开启' if self.config.get('enabled') is True else '关闭'}",
                f"平台范围：{self.config.get('platform_scope', '全部')}",
                f"群聊限制：{self.GROUP_POLICY_LABELS[group_policy]}",
                f"用户限制：{self.config.get('user_policy', '不限制用户')}",
            ]
        if event is not None:
            if str(getattr(event, "get_group_id", lambda: "")() or ""):
                group_action, rule = self._group_effective_action(event)
                lines.append(
                    f"本群：{'允许' if group_action == 'allow' else '禁止'}"
                    + (f"（规则：{rule.get('name') or rule.get('group')}）" if rule else "（全局策略）")
                )
            user_action, _ = self._user_effective_action(event, self._find_group_rule(event))
            lines.append(f"本用户：{'允许' if user_action == 'allow' else '禁止'}")
        if self._normalize_user_policy(
            self.config.get("user_policy", "不限制用户"),
            allowed_users=self.config.get("allowed_users"),
            blocked_sender_enabled=self.config.get("blocked_sender_enabled"),
        ) == "allowlist" and not self._normalize_ids(
            self.config.get("allowed_users", []), kind="sender"
        ):
            lines.append("用户白名单：已选择只允许指定用户但名单为空，当前不限制用户")
        conflicts = self._conflicts()
        if conflicts:
            lines.append("冲突：")
            lines.extend(conflicts)
        else:
            lines.append("冲突：无")
        return "\n".join(lines)

    def _append_operation_log(self, event, action, target, result):
        operator = str(event.get_sender_id() or "").strip()
        platform, kind, session = self._origin_parts(event)
        item = {
            "time": time.strftime("%Y-%m-%dT%H:%M:%S"),
            "operator": operator,
            "platform": platform,
            "action": action,
            "target": target,
            "result": result,
        }
        log = self.config.get("operation_log", [])
        if not isinstance(log, list):
            log = []
        log.append(item)
        self.config["operation_log"] = log[-100:]

    def _append_interception(self, event, reason):
        stats = self.config.get("interception_stats", {})
        if not isinstance(stats, dict):
            stats = {}
        stats[reason] = int(stats.get(reason, 0)) + 1
        stats["total"] = int(stats.get("total", 0)) + 1
        stats["last_reason"] = reason
        stats["last_time"] = time.strftime("%Y-%m-%dT%H:%M:%S")
        self.config["interception_stats"] = stats

        platform, kind, session = self._origin_parts(event)
        log = self.config.get("interception_log", [])
        if not isinstance(log, list):
            log = []
        log.append({
            "time": time.strftime("%Y-%m-%dT%H:%M:%S"),
            "platform": platform,
            "group": str(event.get_group_id() or ""),
            "sender": str(event.get_sender_id() or ""),
            "reason": reason,
        })
        self.config["interception_log"] = log[-200:]

    def _export_config(self):
        snapshot = {key: deepcopy(self.config.get(key)) for key in self._IMPORTABLE_KEYS}
        return json.dumps(snapshot, ensure_ascii=False, indent=2)

    def _import_config(self, text):
        try:
            payload = json.loads(text)
        except json.JSONDecodeError as exc:
            return False, f"配置不是有效 JSON：{exc.msg}"
        if not isinstance(payload, dict):
            return False, "配置必须是 JSON 对象"

        previous = deepcopy(dict(self.config))
        imported = {}
        for key in self._IMPORTABLE_KEYS:
            if key in payload:
                imported[key] = payload[key]
        self.config.update(imported)
        self._sanitize_config()
        if not self._save_config("导入访问控制配置", snapshot=previous):
            self.config.clear()
            self.config.update(previous)
            return False, "配置导入保存失败，原配置已保留"
        self._append_operation_log_text("import", "config", "导入成功")
        self._save_config("记录配置导入")
        return True, "访问控制配置导入成功"

    def _append_operation_log_text(self, action, target, result):
        log = self.config.get("operation_log", [])
        if not isinstance(log, list):
            log = []
        log.append({
            "time": time.strftime("%Y-%m-%dT%H:%M:%S"),
            "operator": "system",
            "platform": "",
            "action": action,
            "target": target,
            "result": result,
        })
        self.config["operation_log"] = log[-100:]

    @filter.event_message_type(EventMessageType.ALL, priority=maxsize - 5)
    async def permission_commands(self, event: AstrMessageEvent):
        self._collect_group(event)
        if not self._applies_to(event):
            return
        plain_text = " ".join(
            segment.text.strip()
            for segment in event.get_messages()
            if isinstance(segment, Comp.Plain) and segment.text.strip()
        ).strip().removeprefix("/").strip()

        if plain_text == "允许本群":
            event.stop_event()
            if not event.is_admin():
                yield event.plain_result("只有Bot管理员可以允许本群使用机器人")
                return
            gid = str(event.get_group_id() or "")
            if not gid:
                yield event.plain_result("请在需要放行的群聊中发送 允许本群")
                return
            groups = self._normalize_allowed_groups(
                self.config.get("allowed_groups", [])
            )
            candidates = self._event_group_candidates(event)
            if any(
                self._group_identity_matches(value, candidates)
                for value in groups
            ):
                yield event.plain_result("本群已在允许名单中")
                return
            pid = str(
                getattr(event, "get_platform_id", lambda: "")()
                or ""
            )
            key = f"{pid}:{gid}" if pid else gid
            label = next(
                (
                    name
                    for name, value in self.group_choices.items()
                    if value == key
                ),
                key,
            )
            if label not in groups:
                groups.append(label)
            previous = deepcopy(dict(self.config))
            self.config["allowed_groups"] = groups
            blocked = self._normalize_allowed_groups(
                self.config.get("blocked_groups", [])
            )
            self.config["blocked_groups"] = [
                value for value in blocked
                if not self._group_identity_matches(value, candidates)
            ]
            if self._normalize_group_policy(
                self.config.get("group_policy", "只允许指定群")
            ) == "blocklist":
                self.config["group_policy"] = "只禁止指定群"
            else:
                self.config["group_policy"] = "只允许指定群"
            self.config["group_rules"] = [
                rule for rule in self.config.get("group_rules", [])
                if not self._group_identity_matches(rule["group"], candidates)
            ]
            async with self._lock:
                if not self._save_config("允许本群", snapshot=previous):
                    self.config.clear()
                    self.config.update(previous)
                    yield event.plain_result("允许本群保存失败，原配置已保留")
                    return
                self._append_operation_log(
                    event, "allow_group", label, "success"
                )
                self._save_config("记录允许本群")
            yield event.plain_result(
                "已允许本群使用机器人"
                if self.config.get("enabled") is True
                else "本群已加入允许名单；访问控制当前关闭"
            )
            return

        if plain_text in {"禁止本群", "取消本群限制", "查询本群状态", "访问控制预览"}:
            event.stop_event()
            if not event.is_admin():
                yield event.plain_result("只有Bot管理员可以管理或预览本群访问控制")
                return
            gid = str(event.get_group_id() or "")
            if plain_text in {"禁止本群", "取消本群限制"} and not gid:
                yield event.plain_result("请在目标群中发送本群管理指令")
                return

            pid = str(getattr(event, "get_platform_id", lambda: "")() or "")
            key = f"{pid}:{gid}" if pid and gid else gid
            label = next(
                (
                    name
                    for name, value in self.group_choices.items()
                    if value in {key, gid}
                ),
                key,
            )
            candidates = self._event_group_candidates(event)

            if plain_text == "查询本群状态":
                if not gid:
                    yield event.plain_result("请在目标群中发送 查询本群状态")
                    return
                yield event.plain_result(self._effective_rule_summary(event))
                return

            if plain_text == "访问控制预览":
                yield event.plain_result(self._effective_rule_summary(event))
                return

            async with self._lock:
                previous = deepcopy(dict(self.config))
                rules = self._sanitize_group_rules(
                    self.config.get("group_rules", [])
                )
                if plain_text == "禁止本群":
                    blocked = self._normalize_allowed_groups(
                        self.config.get("blocked_groups", [])
                    )
                    if label not in blocked:
                        blocked.append(label)
                    self.config["blocked_groups"] = blocked
                    self.config["group_policy"] = "只禁止指定群"
                    self.config["allowed_groups"] = [
                        value for value in self._normalize_allowed_groups(
                            self.config.get("allowed_groups", [])
                        )
                        if not self._group_identity_matches(value, candidates)
                    ]
                    self.config["group_rules"] = [
                        rule for rule in rules
                        if not self._group_identity_matches(
                            rule["group"], candidates
                        )
                    ]
                    action = "deny_group"
                    result = "禁止本群"
                else:
                    rules = [
                        rule for rule in rules
                        if not self._group_identity_matches(
                            rule["group"], candidates
                        )
                    ]
                    self.config["group_rules"] = rules

                    allowed = self._normalize_allowed_groups(
                        self.config.get("allowed_groups", [])
                    )
                    self.config["allowed_groups"] = [
                        value for value in allowed
                        if not self._group_identity_matches(value, candidates)
                    ]
                    blocked = self._normalize_allowed_groups(
                        self.config.get("blocked_groups", [])
                    )
                    self.config["blocked_groups"] = [
                        value for value in blocked
                        if not self._group_identity_matches(value, candidates)
                    ]
                    action = "clear_group_restriction"
                    result = "已取消本群限制"

                if not self._save_config(action, snapshot=previous):
                    self.config.clear()
                    self.config.update(previous)
                    yield event.plain_result("本群规则保存失败，原配置已保留")
                    return
                self._append_operation_log(event, action, label, "success")
                self._save_config("记录本群规则")

            yield event.plain_result(result)
            return

        if plain_text == "导出访问控制配置":
            event.stop_event()
            if not event.is_admin():
                yield event.plain_result("只有Bot管理员可以导出访问控制配置")
                return
            yield event.plain_result(self._export_config())
            return

        if plain_text.startswith("导入访问控制配置"):
            event.stop_event()
            if not event.is_admin():
                yield event.plain_result("只有Bot管理员可以导入访问控制配置")
                return
            payload = plain_text[len("导入访问控制配置"):].strip()
            if not payload:
                yield event.plain_result("请在命令后附上待导入的 JSON 配置")
                return
            async with self._lock:
                success, message = self._import_config(payload)
            yield event.plain_result(message)
            return

        if plain_text in {"清空拦截记录", "重置拦截统计"}:
            event.stop_event()
            if not event.is_admin():
                yield event.plain_result("只有Bot管理员可以清空拦截记录")
                return
            async with self._lock:
                previous = deepcopy(dict(self.config))
                stats = self.config.get("interception_stats", {})
                total = int(stats.get("total", 0)) if isinstance(stats, dict) else 0
                self.config["interception_stats"] = {}
                self.config["interception_log"] = []
                if not self._save_config("清空拦截记录", snapshot=previous):
                    self.config.clear()
                    self.config.update(previous)
                    yield event.plain_result("清空拦截记录保存失败，原统计已保留")
                    return
                self._append_operation_log(
                    event, "clear_interception", "*", f"共 {total} 次"
                )
                self._save_config("记录清空拦截记录")
            yield event.plain_result(
                f"已清空拦截统计（原 {total} 次）和最近拦截记录"
            )
            return

        if plain_text in {"访问控制帮助", "查看禁用名单", "访问控制状态"}:
            event.stop_event()
            if not event.is_admin():
                yield event.plain_result("只有Bot管理员可以查看访问控制状态")
                return
            if plain_text == "访问控制帮助":
                yield event.plain_result(
                    "访问控制帮助（仅 AstrBot 管理员）\n"
                    "\n"
                    "【查看】\n"
                    "访问控制状态：总开关、群聊/用户限制方式、私聊、@ 过滤和拦截统计。\n"
                    "查看禁用名单：只看当前「禁止使用的用户」名单。\n"
                    "访问控制预览：全局策略、冲突项和匹配到的按群规则。\n"
                    "查询本群状态：当前群的最终策略及冲突。\n"
                    "权限状态 @成员 / 权限状态 QQ号：查询单个用户是否被禁用。\n"
                    "\n"
                    "【本群】\n"
                    "允许本群：把当前群加入允许名单。\n"
                    "禁止本群：为当前群增加强制禁止规则。\n"
                    "取消本群限制：移除当前群的允许/禁止名单和独立规则。\n"
                    "\n"
                    "【用户】\n"
                    "权限禁用 @成员 / 禁用 QQ号：加入「禁止使用的用户」名单，名单非空即生效。\n"
                    "权限启用 @成员 / 启用 QQ号：移出禁用名单。\n"
                    "批量禁用 1234567,2345678：批量加入禁用名单。\n"
                    "批量启用 1234567,2345678：批量移出禁用名单。\n"
                    "清空禁用名单：清空用户黑名单。\n"
                    "\n"
                    "【维护】\n"
                    "清空拦截记录：清空拦截统计和最近拦截记录。\n"
                    "导出访问控制配置：导出可保存的配置快照。\n"
                    "导入访问控制配置 <JSON>：导入配置快照。"
                )
            else:
                blocked = self._normalize_ids(
                    self.config.get("blocked_sender_qqs", []), kind="sender"
                )
                stats = self.config.get("interception_stats", {})
                if not isinstance(stats, dict):
                    stats = {}
                allowed_groups = self._normalize_allowed_groups(
                    self.config.get("allowed_groups", [])
                )
                blocked_groups = self._normalize_allowed_groups(
                    self.config.get("blocked_groups", [])
                )
                group_policy = self._normalize_group_policy(
                    self.config.get("group_policy", "只允许指定群")
                )
                private_allowed = self._normalize_ids(
                    self.config.get("allowed_private_senders", []), kind="sender"
                )
                at_blocked = self._normalize_at_targets(
                    self.config.get("blocked_at_qq", "")
                )
                last_time = str(stats.get("last_time", "") or "") or "无"
                status = (
                    f"访问控制：{'开启' if self.config.get('enabled') is True else '关闭'}\n"
                    f"平台范围：{self.config.get('platform_scope', '全部')}\n"
                    f"群聊限制：{self.GROUP_POLICY_LABELS[group_policy]}"
                    f"（允许 {len(allowed_groups)} 个 / 禁止 {len(blocked_groups)} 个）\n"
                    f"用户限制：{self.config.get('user_policy', '不限制用户')}"
                    f"（黑名单 {len(blocked)} 人）\n"
                    f"私聊：{'允许' if self.config.get('allow_private') is True else '禁止'}"
                    f"（白名单 {len(private_allowed)} 人"
                    + ("）\n" if private_allowed else "，未限制）\n")
                    + f"@ 过滤：{'开启' if at_blocked else '关闭'}"
                    + (f"（{len(at_blocked)} 个对象）" if at_blocked else "")
                    + "\n"
                    f"拦截次数：{int(stats.get('total', 0))}｜最近一次：{last_time}"
                )
                listing = (
                    "禁用用户（共 " + str(len(blocked)) + " 人）：\n"
                    + "\n".join(blocked)
                    if blocked else "当前没有禁用用户"
                )
                if plain_text == "查看禁用名单":
                    yield event.plain_result(listing)
                    return
                yield event.plain_result(
                    status
                    + "\n\n"
                    + listing
                    + "\n\n"
                    + self._effective_rule_summary(event, include_globals=False)
                )
            return

        at_targets = [
            str(segment.qq)
            for segment in event.get_messages()
            if isinstance(segment, Comp.At)
            and str(segment.qq) not in {"all", str(event.get_self_id())}
        ]

        if re.fullmatch(r"(?:清空禁用名单|清空权限名单)", plain_text):
            event.stop_event()
            if not event.is_admin():
                yield event.plain_result("只有Bot管理员可以清空禁用名单")
                return
            async with self._lock:
                previous = deepcopy(dict(self.config))
                blocked = self._normalize_ids(
                    self.config.get("blocked_sender_qqs", []), kind="sender"
                )
                if not blocked:
                    yield event.plain_result("禁用名单已经为空")
                    return
                self.config["blocked_sender_qqs"] = []
                self.config["user_policy"] = "不限制用户"
                self.config["blocked_sender_enabled"] = False
                self._sync_core_policy_state()
                if not self._save_config("清空禁用名单", snapshot=previous):
                    self.config.clear()
                    self.config.update(previous)
                    yield event.plain_result("清空禁用名单保存失败，原名单已保留")
                    return
                self._append_operation_log(event, "clear", "*", "success")
                self._save_config("记录清空禁用名单")
            yield event.plain_result("已清空禁用名单")
            return

        batch = re.fullmatch(r"批量(禁用|启用)\s+(.+)", plain_text)
        if batch:
            event.stop_event()
            if not event.is_admin():
                yield event.plain_result("只有Bot管理员可以批量修改用户权限")
                return
            action = "disable" if batch[1] == "禁用" else "enable"
            targets = self._normalize_ids(
                re.split(r"[,\s，]+", batch[2].strip()), kind="sender"
            )
            if not targets:
                yield event.plain_result("没有有效的 QQ号或用户 OpenID")
                return
            protected = {str(event.get_self_id()), str(event.get_sender_id())}
            eligible_targets = [target for target in targets if target not in protected]
            if not eligible_targets:
                yield event.plain_result("批量目标均为机器人自身或当前操作者，未修改权限")
                return
            async with self._lock:
                previous = deepcopy(dict(self.config))
                self._apply_user_ban_action(action, eligible_targets)
                if not self._save_config("批量修改用户权限", snapshot=previous):
                    self.config.clear()
                    self.config.update(previous)
                    yield event.plain_result("批量权限修改保存失败，原配置已保留")
                    return
                for target in eligible_targets:
                    self._append_operation_log(
                        event, "batch_disable" if action == "disable" else "batch_enable",
                        target, "success"
                    )
                self._save_config("记录批量权限修改")
            yield event.plain_result(
                ("已批量禁用：" if action == "disable" else "已批量启用：")
                + "、".join(eligible_targets)
            )
            return

        status_match = re.fullmatch(r"权限状态\s*([1-9][0-9]{4,10}|[A-Za-z0-9_-]{1,128})", plain_text)
        if status_match or (plain_text == "权限状态" and at_targets):
            event.stop_event()
            if not event.is_admin():
                yield event.plain_result("只有Bot管理员可以查询用户权限")
                return
            target = at_targets[0] if at_targets else status_match[1]
            blocked = self._normalize_ids(
                self.config.get("blocked_sender_qqs", []), kind="sender"
            )
            candidates = self._event_user_candidates(event)
            candidates.add(target)
            candidates.update(self._event_at_candidates(event, target))
            blocked_hit = any(
                self._identity_matches(value, candidates)
                for value in blocked
            )
            yield event.plain_result(
                f"{target}：{'已禁用' if blocked_hit else '未禁用'}"
            )
            return

        action, target = self._parse_permission_command(
            plain_text, at_targets[0] if at_targets else None
        )
        if not action or not target:
            return
        if not self._valid_id(target, kind="sender"):
            return

        event.stop_event()
        if not event.is_admin():
            yield event.plain_result("只有Bot管理员可以修改用户权限")
            return
        if target == str(event.get_self_id()):
            yield event.plain_result("不能修改机器人自身的触发权限")
            return
        if action == "disable" and target == str(event.get_sender_id()):
            yield event.plain_result("不能禁用当前操作者；可以使用权限启用恢复自己的权限")
            return

        async with self._lock:
            previous = deepcopy(dict(self.config))
            blocked = self._normalize_ids(
                self.config.get("blocked_sender_qqs", []), kind="sender"
            )
            was_blocked = target in blocked
            self._apply_user_ban_action(action, [target])
            if not self._save_config("修改用户权限", snapshot=previous):
                self.config.clear()
                self.config.update(previous)
                yield event.plain_result("权限修改保存失败，请查看日志或稍后重试")
                return
            self._append_operation_log(
                event, "disable" if action == "disable" else "enable",
                target, "success"
            )
            self._save_config("记录用户权限修改")

        if action == "disable":
            response = (
                " 已加入禁用名单；启用访问控制后生效"
                if self.config.get("enabled") is not True
                else (" 已被禁用" if not was_blocked else " 已在禁用名单中")
            )
        else:
            response = " 已从禁用名单移除" if was_blocked else " 未被禁用"
        yield event.chain_result([
            Comp.At(qq=target, name=target),
            Comp.Plain(text=response),
        ])

    @staticmethod
    def _parse_permission_command(plain_text, at_target=None):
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
            r"(?:权限)?(禁用|启用)(?:权限)?\s*([1-9][0-9]{4,10}|[A-Za-z0-9_-]{1,128})",
            r"([1-9][0-9]{4,10}|[A-Za-z0-9_-]{1,128})\s*(?:权限)?(禁用|启用)(?:权限)?",
        ):
            match = re.fullmatch(pattern, plain_text)
            if not match:
                continue
            first, second = match.groups()
            if first in {"禁用", "启用"}:
                return ("disable" if first == "禁用" else "enable"), second
            return ("disable" if second == "禁用" else "enable"), first
        return None, None

    @filter.event_message_type(EventMessageType.ALL, priority=maxsize - 10)
    async def guard_messages(self, event: AstrMessageEvent):
        if self.config.get("enabled") is not True:
            return
        if not self._applies_to(event):
            return
        if (
            self.config.get("admin_always_allowed") is True
            and getattr(event, "is_admin", lambda: False)()
        ):
            return

        group_id = str(event.get_group_id() or "")
        sender_candidates = self._event_user_candidates(event)
        sender_id = str(event.get_sender_id() or "").strip()
        rule = self._find_group_rule(event) if group_id else None

        user_action, _ = self._user_effective_action(event, rule)
        if user_action == "deny":
            logger.info("发送者 %s 不符合用户策略，停止处理", sender_id)
            self._append_interception(event, "blocked_sender")
            self._save_config_throttled("记录发送者拦截")
            event.stop_event()
            return

        if not group_id:
            if self.config.get("allow_private") is not True:
                self._append_interception(event, "private_disabled")
                self._save_config_throttled("记录私聊拦截")
                event.stop_event()
            else:
                allowed = self._normalize_ids(
                    self.config.get("allowed_private_senders", []), kind="sender"
                )
                # 名单为空视为未配置，避免白名单为空时静默拦截全部私聊
                if allowed and sender_id and not any(
                    self._identity_matches(value, sender_candidates)
                    for value in allowed
                ):
                    logger.info("私聊发送者 %s 不在白名单，停止处理", sender_id)
                    self._append_interception(event, "private_not_allowlisted")
                    self._save_config_throttled("记录私聊白名单拦截")
                    event.stop_event()
            return

        group_action, effective_rule = self._group_effective_action(event)
        if group_action == "deny":
            reason = "group_rule_denied" if effective_rule else "group_policy_denied"
            self._append_interception(event, reason)
            self._save_config_throttled("记录群策略拦截")
            event.stop_event()
            return

        # 全局 @ 过滤与按群规则各自贡献屏蔽对象，规则只能增加不能关闭；
        # 名单非空即生效，不依赖单独的开关字段。
        blocked_at_targets = self._normalize_at_targets(
            self.config.get("blocked_at_qq", "")
        )
        if rule and rule.get("blocked_at_enabled") is True:
            blocked_at_targets.extend(
                self._normalize_at_targets(rule.get("blocked_at_qq", ""))
            )
        blocked_at_targets = list(dict.fromkeys(blocked_at_targets))
        if blocked_at_targets:
            at_candidates = [
                self._event_at_candidates(event, str(segment.qq))
                for segment in event.get_messages()
                if isinstance(segment, Comp.At)
            ]
            hit = next(
                (
                    target
                    for target in blocked_at_targets
                    if any(
                        self._identity_matches(target, candidates)
                        for candidates in at_candidates
                    )
                ),
                "",
            )
            if hit:
                logger.info("消息实际 @ 到已屏蔽对象 %s，停止处理", hit)
                self._append_interception(event, "blocked_at")
                self._save_config_throttled("记录@拦截")
                event.stop_event()
