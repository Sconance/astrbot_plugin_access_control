"""访问控制插件的回归测试：不连接 QQ、不读取远程网页、不发送真实消息。"""

import asyncio
import json
import pathlib
import sys
import unittest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1]))

from tests.support import AstrBotConfig, FakeEvent, load_plugin

m = load_plugin()
Plugin = m.AccessControlPlugin

BASE = {
    "enabled": True,
    "group_policy": "只允许指定群",
    "allowed_groups": ["598876047"],
    "blocked_groups": [],
    "user_policy": "不限制用户",
    "allowed_users": [],
    "blocked_sender_qqs": [],
    "admin_always_allowed": True,
    "allow_private": True,
    "allowed_private_senders_enabled": False,
    "allowed_private_senders": [],
    "blocked_sender_enabled": False,
    "blocked_at_enabled": False,
    "blocked_at_qq": [],
    "group_rules": [],
}


def make_plugin(config=None, groups=None):
    plugin = Plugin(context=None, config=AstrBotConfig(dict(BASE, **(config or {}))))
    plugin.group_choices = dict(groups or {})
    return plugin


def run_guard(plugin, event):
    asyncio.run(plugin.guard_messages(event))
    return event.stopped


def run_command(plugin, event):
    async def collect():
        return [item async for item in plugin.permission_commands(event)]

    return asyncio.run(collect())


class NormalizeTests(unittest.TestCase):
    def test_normalize_ids_filters_invalid_and_duplicate(self):
        self.assertEqual(
            Plugin._normalize_ids(["123456", " 123456 ", "", "abc", "123", None], kind="sender"),
            ["123456", "abc"],
        )
        self.assertEqual(
            Plugin._normalize_ids(["12345", "12345", "bad!"], kind="group"),
            ["12345"],
        )

    def test_normalize_at_targets_accepts_multiple_formats(self):
        self.assertEqual(
            Plugin._normalize_at_targets("111111,222222 333333，444444"),
            ["111111", "222222", "333333", "444444"],
        )
        self.assertEqual(
            Plugin._normalize_at_targets(["111111", " 111111 ", ""]),
            ["111111"],
        )
        self.assertEqual(Plugin._normalize_at_targets(""), [])

    def test_parse_permission_command_variants(self):
        cases = {
            "禁用 123456": ("disable", "123456"),
            "启用 123456": ("enable", "123456"),
            "123456 禁用": ("disable", "123456"),
            "123456 启用": ("enable", "123456"),
            "权限禁用 123456": ("disable", "123456"),
            "123456 启用权限": ("enable", "123456"),
            "权限禁用于 123456": (None, None),
        }
        for text, expected in cases.items():
            with self.subTest(text=text):
                self.assertEqual(Plugin._parse_permission_command(text), expected)
        self.assertEqual(
            Plugin._parse_permission_command("权限禁用", "654321"),
            ("disable", "654321"),
        )


class GroupIdentityTests(unittest.TestCase):
    def test_group_label_matches_after_group_rename(self):
        plugin = make_plugin(
            {"allowed_groups": ["全员鄂霸（598876047） · Snowluma"]},
            {"全员鄂霸2.0（598876047） · Snowluma": "Snowluma:598876047"},
        )
        plugin._sanitize_config()
        self.assertEqual(plugin.config["allowed_groups"], ["全员鄂霸（598876047） · Snowluma"])
        event = FakeEvent(group="598876047")
        self.assertEqual(plugin._group_effective_action(event)[0], "allow")
        self.assertFalse(run_guard(plugin, event))

    def test_group_label_survives_missing_cache(self):
        plugin = make_plugin({"allowed_groups": ["全员鄂霸（598876047） · Snowluma"]}, {})
        plugin._sanitize_config()
        self.assertEqual(plugin.config["allowed_groups"], ["全员鄂霸（598876047） · Snowluma"])
        self.assertFalse(run_guard(plugin, FakeEvent(group="598876047")))

    def test_group_not_in_whitelist_is_blocked(self):
        plugin = make_plugin({"allowed_groups": ["598876047"]}, {})
        event = FakeEvent(group="715696682")
        run_guard(plugin, event)
        self.assertTrue(event.stopped)
        self.assertEqual(plugin.config["interception_stats"]["group_policy_denied"], 1)

    def test_blocklist_policy_allows_unlisted_group(self):
        plugin = make_plugin(
            {"group_policy": "只禁止指定群", "blocked_groups": ["715696682"]}, {}
        )
        self.assertTrue(run_guard(plugin, FakeEvent(group="715696682")))
        self.assertFalse(run_guard(plugin, FakeEvent(group="598876047")))


class UserPolicyTests(unittest.TestCase):
    def test_empty_allowlists_do_not_block_everyone(self):
        plugin = make_plugin(
            {
                "user_policy": "只允许指定用户",
                "allowed_users": [],
                "allowed_private_senders_enabled": True,
                "allowed_private_senders": [],
            },
            {},
        )
        self.assertFalse(run_guard(plugin, FakeEvent(sender="123456")))
        self.assertFalse(run_guard(plugin, FakeEvent(sender="123456", group="598876047")))

    def test_private_whitelist_blocks_outsider(self):
        plugin = make_plugin(
            {
                "allowed_private_senders_enabled": True,
                "allowed_private_senders": ["111111"],
            },
            {},
        )
        self.assertTrue(run_guard(plugin, FakeEvent(sender="123456")))
        self.assertFalse(run_guard(plugin, FakeEvent(sender="111111")))

    def test_user_allowlist_blocks_outsider(self):
        plugin = make_plugin(
            {"user_policy": "只允许指定用户", "allowed_users": ["111111"]}, {}
        )
        self.assertTrue(run_guard(plugin, FakeEvent(sender="123456", group="598876047")))
        self.assertFalse(run_guard(plugin, FakeEvent(sender="111111", group="598876047")))

    def test_user_blacklist_blocks_listed_sender(self):
        plugin = make_plugin(
            {"user_policy": "只禁止指定用户", "blocked_sender_qqs": ["123456"]}, {}
        )
        self.assertTrue(run_guard(plugin, FakeEvent(sender="123456", group="598876047")))
        self.assertFalse(run_guard(plugin, FakeEvent(sender="654321", group="598876047")))

    def test_admin_is_always_allowed(self):
        plugin = make_plugin({"user_policy": "只禁止指定用户", "blocked_sender_qqs": ["123456"]}, {})
        event = FakeEvent(sender="123456", group="598876047", admin=True)
        self.assertFalse(run_guard(plugin, event))

    def test_blacklist_applies_whenever_list_has_entries(self):
        plugin = make_plugin(
            {"blocked_sender_enabled": True, "blocked_sender_qqs": ["123456"]}, {}
        )
        plugin.config["user_policy"] = "不限制用户"
        plugin._sanitize_config()
        # 名单非空即生效，不再依赖单独开关，也不偷偷改动用户策略
        self.assertTrue(plugin.config["blocked_sender_enabled"])
        self.assertEqual(plugin.config["user_policy"], "不限制用户")
        self.assertTrue(run_guard(plugin, FakeEvent(sender="123456", group="598876047")))
        self.assertFalse(run_guard(plugin, FakeEvent(sender="654321", group="598876047")))

    def test_blacklist_switch_without_entries_is_reset(self):
        plugin = make_plugin({"blocked_sender_enabled": True, "blocked_sender_qqs": []}, {})
        plugin.config["user_policy"] = "不限制用户"
        plugin._sanitize_config()
        self.assertEqual(plugin.config["user_policy"], "不限制用户")
        self.assertFalse(plugin.config["blocked_sender_enabled"])

    def test_private_whitelist_switch_is_derived_from_list(self):
        plugin = make_plugin({"allowed_private_senders": ["111111"]}, {})
        plugin._sanitize_config()
        self.assertTrue(plugin.config["allowed_private_senders_enabled"])
        plugin.config["allowed_private_senders"] = []
        plugin._sanitize_config()
        self.assertFalse(plugin.config["allowed_private_senders_enabled"])
        self.assertFalse(run_guard(plugin, FakeEvent(sender="123456")))

    def test_group_policy_none_allows_every_group(self):
        plugin = make_plugin({"group_policy": "不限制群", "allowed_groups": []}, {})
        self.assertFalse(run_guard(plugin, FakeEvent(group="999999999")))
        self.assertEqual(plugin.config["group_policy"], "不限制群")

    def test_legacy_hint_keys_are_purged(self):
        plugin = make_plugin(
            {"blocked_response_mode": "每次提示", "blocked_hint_senders": ["123456"]}, {}
        )
        plugin._sanitize_config()
        self.assertNotIn("blocked_response_mode", plugin.config)
        self.assertNotIn("blocked_hint_senders", plugin.config)


class AtFilterTests(unittest.TestCase):
    def test_group_rule_cannot_disable_global_at_filter(self):
        plugin = make_plugin(
            {
                "blocked_at_enabled": True,
                "blocked_at_qq": "3560176896",
                "group_rules": [
                    {
                        "group": "598876047",
                        "enabled": True,
                        "allow_group": "allow",
                        "blocked_at_enabled": False,
                        "blocked_at_qq": "",
                    }
                ],
            },
            {},
        )
        event = FakeEvent(group="598876047", at="3560176896")
        run_guard(plugin, event)
        self.assertTrue(event.stopped)
        self.assertEqual(plugin.config["interception_stats"]["last_reason"], "blocked_at")

    def test_multiple_blocked_at_targets(self):
        plugin = make_plugin(
            {"blocked_at_enabled": True, "blocked_at_qq": "111111,222222"}, {}
        )
        plugin._sanitize_config()
        self.assertEqual(plugin.config["blocked_at_qq"], ["111111", "222222"])
        self.assertTrue(run_guard(plugin, FakeEvent(group="598876047", at="222222")))
        self.assertFalse(run_guard(plugin, FakeEvent(group="598876047", at="333333")))

    def test_group_rule_can_add_at_targets(self):
        plugin = make_plugin(
            {
                "group_rules": [
                    {
                        "group": "598876047",
                        "enabled": True,
                        "allow_group": "allow",
                        "blocked_at_enabled": True,
                        "blocked_at_qq": "444444",
                    }
                ]
            },
            {},
        )
        self.assertTrue(run_guard(plugin, FakeEvent(group="598876047", at="444444")))

    def test_rule_blocked_sender_applies_when_policy_unrestricted(self):
        plugin = make_plugin(
            {
                "group_rules": [
                    {
                        "group": "598876047",
                        "enabled": True,
                        "allow_group": "allow",
                        "blocked_sender_enabled": True,
                        "blocked_sender_qqs": ["123456"],
                    }
                ]
            },
            {},
        )
        self.assertTrue(run_guard(plugin, FakeEvent(group="598876047", sender="123456")))


class SaveAndStatsTests(unittest.TestCase):
    def test_interception_saves_are_throttled(self):
        plugin = make_plugin({"allowed_groups": []}, {})
        for index in range(3):
            run_guard(plugin, FakeEvent(group="715696682", sender=str(100000 + index)))
        self.assertEqual(plugin.config.save_calls, 1)
        self.assertTrue(plugin._stats_dirty)
        plugin._flush_stats_if_dirty()
        self.assertEqual(plugin.config.save_calls, 2)
        self.assertFalse(plugin._stats_dirty)

    def test_legacy_stats_key_is_merged(self):
        plugin = make_plugin(
            {},
            {},
        )
        plugin.config["interception_stats"] = {
            "group_not_allowlisted": 2,
            "group_policy_denied": 1,
            "total": 3,
        }
        plugin._sanitize_config()
        stats = plugin.config["interception_stats"]
        self.assertNotIn("group_not_allowlisted", stats)
        self.assertEqual(stats["group_policy_denied"], 3)

    def test_clear_interception_records(self):
        plugin = make_plugin({}, {})
        plugin.config["interception_stats"] = {"total": 9, "group_policy_denied": 9}
        plugin.config["interception_log"] = [{"reason": "group_policy_denied"}]
        event = FakeEvent(text="清空拦截记录", admin=True)
        results = run_command(plugin, event)
        self.assertTrue(event.stopped)
        self.assertEqual(plugin.config["interception_stats"], {})
        self.assertEqual(plugin.config["interception_log"], [])
        self.assertIn("已清空拦截统计", results[0]["text"])


class CommandTests(unittest.TestCase):
    def test_status_reports_group_and_platform_context(self):
        plugin = make_plugin({"allowed_groups": ["598876047", "715696682"]}, {})
        plugin.config["interception_stats"] = {
            "total": 4,
            "last_time": "2026-12-14T14:14:53",
        }
        results = run_command(plugin, FakeEvent(text="访问控制状态", admin=True))
        text = results[0]["text"]
        self.assertIn("群聊限制：只允许指定群（允许 2 个 / 禁止 0 个）", text)
        self.assertIn("用户限制：不限制用户（黑名单 0 人）", text)
        self.assertIn("平台范围：全部", text)
        self.assertIn("最近一次：2026-12-14T14:14:53", text)

    def test_allow_group_command_updates_whitelist(self):
        plugin = make_plugin({"allowed_groups": []}, {})
        event = FakeEvent(text="允许本群", group="598876047", admin=True)
        results = run_command(plugin, event)
        self.assertIn("已允许本群", results[0]["text"])
        self.assertEqual(len(plugin.config["allowed_groups"]), 1)
        self.assertIn("598876047", plugin.config["allowed_groups"][0])
        self.assertFalse(run_guard(plugin, FakeEvent(group="598876047")))

    def test_batch_disable_skips_self_and_operator(self):
        plugin = make_plugin({}, {})
        event = FakeEvent(
            text="批量禁用 123456,654321,999999", sender="654321", group="598876047", admin=True
        )
        run_command(plugin, event)
        self.assertEqual(plugin.config["blocked_sender_qqs"], ["123456"])

    def test_export_import_roundtrip(self):
        plugin = make_plugin({"blocked_at_enabled": True, "blocked_at_qq": "111111"}, {})
        exported = json.loads(plugin._export_config())
        self.assertEqual(exported["blocked_at_qq"], ["111111"])

        other = make_plugin({}, {})
        success, message = other._import_config(json.dumps(exported))
        self.assertTrue(success, message)
        self.assertEqual(other.config["blocked_at_qq"], ["111111"])
        self.assertTrue(other.config["blocked_at_enabled"])

    def test_import_keeps_previous_config_on_save_failure(self):
        plugin = make_plugin({"blocked_at_qq": "111111"}, {})
        plugin.config.save_error = OSError("disk full")
        success, message = plugin._import_config(json.dumps({"blocked_at_qq": "222222"}))
        self.assertFalse(success)
        self.assertIn("原配置已保留", message)
        self.assertEqual(plugin.config["blocked_at_qq"], ["111111"])


if __name__ == "__main__":
    unittest.main()
