import unittest

from tests.support import load_plugin

m = load_plugin()
Plain = m.Comp.Plain
At = m.Comp.At


class FakeEvent:
    def __init__(self, text="", at=None, sender="123456", group="", admin=False):
        self.text = text
        self.at = at
        self.sender = sender
        self.group = group
        self.admin = admin
        self.stopped = False

    def get_messages(self):
        messages = []
        if self.text:
            messages.append(Plain(self.text))
        if self.at is not None:
            messages.append(At(qq=self.at))
        return messages

    def get_sender_id(self):
        return self.sender

    def get_self_id(self):
        return "999999"

    def get_group_id(self):
        return self.group

    def is_admin(self):
        return self.admin

    def stop_event(self):
        self.stopped = True

    def plain_result(self, text):
        return {"type": "plain", "text": text}

    def chain_result(self, chain):
        return {"type": "chain", "chain": chain}


class ConfigTests(unittest.TestCase):
    def test_normalization_filters_invalid_and_duplicate_ids(self):
        values = ["123456", " 123456 ", "", "abc", "123", None, "654321"]
        self.assertEqual(
            m.AccessControlPlugin._normalize_ids(values, kind="qq"),
            ["123456", "654321"],
        )
        self.assertEqual(
            m.AccessControlPlugin._normalize_ids(["12345", "12345", "bad!"], kind="group"),
            ["12345"],
        )

    def test_permission_command_variants(self):
        cases = {
            "权限禁用": ("disable", "123456"),
            "禁用权限": ("disable", "123456"),
            "权限启用": ("enable", "123456"),
            "启用权限": ("enable", "123456"),
            "禁用": ("disable", "123456"),
            "启用": ("enable", "123456"),
            "权限禁用 123456": ("disable", "123456"),
            "禁用权限 123456": ("disable", "123456"),
            "权限启用 123456": ("enable", "123456"),
            "启用 123456": ("enable", "123456"),
            "123456 禁用": ("disable", "123456"),
            "123456 启用": ("enable", "123456"),
            "123456 权限禁用": ("disable", "123456"),
            "123456 启用权限": ("enable", "123456"),
        }
        for text, expected in cases.items():
            with self.subTest(text=text):
                if text in {"权限禁用", "禁用权限", "权限启用", "启用权限", "禁用", "启用"}:
                    actual = m.AccessControlPlugin._parse_permission_command(text, "123456")
                else:
                    actual = m.AccessControlPlugin._parse_permission_command(text)
                self.assertEqual(actual, expected)

    def test_sanitizes_missing_and_invalid_config(self):
        config = m.AstrBotConfig({
            "enabled": "yes",
            "allowed_groups": ["12345", "bad!", "12345"],
            "blocked_sender_qqs": ["123456", "bad!", "123456"],
            "blocked_at_qq": "bad!",
        })
        m.AccessControlPlugin(object(), config)
        self.assertFalse(config["enabled"])
        self.assertEqual(config["allowed_groups"], ["12345"])
        self.assertEqual(config["blocked_sender_qqs"], ["123456"])
        self.assertEqual(config["blocked_at_qq"], "")
        self.assertTrue(config.save_calls >= 1)

    def test_migration_save_failure_keeps_sanitized_values(self):
        config = m.AstrBotConfig({
            "enabled": "yes",
            "allowed_groups": ["12345", "bad!"],
            "blocked_sender_qqs": ["123456", "bad!"],
        })
        config.save_error = RuntimeError("disk full")
        m.AccessControlPlugin(object(), config)
        self.assertFalse(config["enabled"])
        self.assertEqual(config["allowed_groups"], ["12345"])
        self.assertEqual(config["blocked_sender_qqs"], ["123456"])


class AsyncBehaviorTests(unittest.TestCase):
    def plugin(self, **values):
        config = m.AstrBotConfig(values)
        return m.AccessControlPlugin(object(), config), config

    def collect(self, generator):
        async def run():
            import inspect
            if inspect.isasyncgen(generator):
                return [item async for item in generator]
            await generator
            return []

        import asyncio
        return asyncio.run(run())

    def test_admin_can_disable_user_with_at(self):
        plugin, config = self.plugin(
            enabled=True,
            blocked_sender_enabled=False,
            blocked_sender_qqs=[],
        )
        event = FakeEvent("权限禁用", at="123456", sender="654321", admin=True)
        results = self.collect(plugin.permission_commands(event))
        self.assertTrue(config["blocked_sender_enabled"])
        self.assertIn("123456", config["blocked_sender_qqs"])
        self.assertTrue(event.stopped)
        self.assertTrue(results)

    def test_admin_can_enable_user_by_qq(self):
        plugin, config = self.plugin(
            enabled=True,
            blocked_sender_enabled=True,
            blocked_sender_qqs=["123456"],
        )
        event = FakeEvent("启用 123456", admin=True)
        results = self.collect(plugin.permission_commands(event))
        self.assertEqual(config["blocked_sender_qqs"], [])
        self.assertTrue(results)

    def test_non_admin_permission_command_is_blocked(self):
        plugin, config = self.plugin(enabled=True)
        event = FakeEvent("权限禁用", at="123456", admin=False)
        results = self.collect(plugin.permission_commands(event))
        self.assertTrue(event.stopped)
        self.assertIn("只有Bot管理员", results[0]["text"])
        self.assertEqual(config.get("blocked_sender_qqs", []), [])

    def test_save_failure_rolls_back_permission_change(self):
        plugin, config = self.plugin(
            enabled=True,
            blocked_sender_enabled=False,
            blocked_sender_qqs=[],
        )
        config.save_error = RuntimeError("disk full")
        event = FakeEvent("禁用 123456", sender="654321", admin=True)
        results = self.collect(plugin.permission_commands(event))
        self.assertFalse(config["blocked_sender_enabled"])
        self.assertEqual(config["blocked_sender_qqs"], [])
        self.assertIn("保存失败", results[0]["text"])

    def test_blocked_sender_stops_private_message(self):
        plugin, _ = self.plugin(
            enabled=True,
            blocked_sender_enabled=True,
            blocked_sender_qqs=["123456"],
            allow_private=True,
            allowed_groups=["12345"],
        )
        event = FakeEvent(sender="123456")
        self.collect(plugin.guard_messages(event))
        self.assertTrue(event.stopped)

    def test_private_message_is_blocked_by_setting(self):
        plugin, _ = self.plugin(
            enabled=True,
            blocked_sender_enabled=False,
            blocked_sender_qqs=[],
            allow_private=False,
        )
        event = FakeEvent(sender="123456")
        self.collect(plugin.guard_messages(event))
        self.assertTrue(event.stopped)

    def test_group_not_in_whitelist_is_blocked(self):
        plugin, _ = self.plugin(
            enabled=True,
            allowed_groups=["12345"],
            allow_private=True,
            blocked_sender_enabled=False,
        )
        event = FakeEvent(sender="123456", group="99999")
        self.collect(plugin.guard_messages(event))
        self.assertTrue(event.stopped)

    def test_blocked_at_member_is_blocked_in_allowed_group(self):
        plugin, _ = self.plugin(
            enabled=True,
            allowed_groups=["12345"],
            allow_private=True,
            blocked_sender_enabled=False,
            blocked_at_enabled=True,
            blocked_at_qq="888888",
        )
        event = FakeEvent(sender="123456", group="12345")
        event.at_targets = ["888888"]
        event.get_messages = lambda: [Plain("你好"), At(qq="888888")]
        self.collect(plugin.guard_messages(event))
        self.assertTrue(event.stopped)

    def test_official_group_openid_is_allowed(self):
        plugin, _ = self.plugin(
            enabled=True,
            allowed_groups=["GROUP_A", "12345"],
            allow_private=True,
            blocked_sender_enabled=False,
        )
        event = FakeEvent(sender="USER_A", group="GROUP_A")
        self.collect(plugin.guard_messages(event))
        self.assertFalse(event.stopped)

    def test_official_user_and_at_openid_are_blocked(self):
        plugin, _ = self.plugin(
            enabled=True,
            allowed_groups=["GROUP_A"],
            allow_private=True,
            blocked_sender_enabled=True,
            blocked_sender_qqs=["USER_A"],
        )
        blocked_user = FakeEvent(sender="USER_A", group="GROUP_A")
        self.collect(plugin.guard_messages(blocked_user))
        self.assertTrue(blocked_user.stopped)

        plugin, _ = self.plugin(
            enabled=True,
            allowed_groups=["GROUP_A"],
            allow_private=True,
            blocked_sender_enabled=False,
            blocked_at_enabled=True,
            blocked_at_qq="USER_TARGET",
        )
        blocked_at = FakeEvent(sender="USER_A", group="GROUP_A")
        blocked_at.get_messages = lambda: [Plain("你好"), At(qq="USER_TARGET")]
        self.collect(plugin.guard_messages(blocked_at))
        self.assertTrue(blocked_at.stopped)


if __name__ == "__main__":
    unittest.main(verbosity=2)
