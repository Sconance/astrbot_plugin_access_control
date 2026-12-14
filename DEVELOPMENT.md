# 开发与测试说明

## 模块

| 文件 | 职责 |
| --- | --- |
| `main.py` | 配置迁移、管理员指令、用户过滤和群聊过滤 |
| `_conf_schema.json` | AstrBot 插件设置页结构与默认值 |
| `metadata.yaml` | 插件元数据、版本和支持平台 |
| `tests/support.py` | 无 AstrBot 环境时的最小 API Mock 与插件加载器 |
| `tests/test_access_control.py` | 标识校验、群/用户策略、`@` 过滤、指令和配置回归测试 |

## 设置页约定

设置页只放「会改变行为」的选项，顺序为总开关 → 群 → 用户 → 私聊 → `@`。三条规则：

- **名单是唯一事实来源**：`blocked_sender_qqs`、`allowed_private_senders`、`blocked_at_qq` 非空即生效，对应的 `*_enabled` 开关由配置清洗自动推导并隐藏，避免开关与名单互相矛盾。
- **条件字段**：群名单只随 `group_policy` 出现，用户名单只随 `user_policy` 出现，用 `_conf_schema.json` 的 `condition` 控制。
- **判定不依赖清洗时机**：`guard_messages` 直接读名单，面板保存后立即生效；`_sanitize_config` 只在启动、导入和配置变更后同步展示字段。

新增设置项时，同时确认：`_conf_schema.json` 的 `invisible`、`_sanitize_config` 的归一化、`_IMPORTABLE_KEYS` 的导入兼容，以及 README 设置说明表。

## 平台标识

OneBot 使用数字 QQ号和群号。QQ 官方平台使用用户 OpenID 和群 OpenID；OpenID 只允许字母、数字、下划线和连字符，长度不超过128字符。

在单一配置列表中：

- 群标识同时接受数字群号和官方群 OpenID。
- 用户和 `@` 标识同时接受数字 QQ号和官方用户 OpenID。
- 未提供有效平台上下文时，用户通过群内 `@` 操作是最可靠的官方平台写法。

平台限定身份格式为 `<platform_id>:<kind>:<session>`，例如
`aiocqhttp:UserMessage:123456` 和 `official_bot:GroupMessage:GROUP_A`。
裸 QQ号、群号仍可用于兼容旧配置；命令和过滤会同时匹配裸值和平台限定值。

不要把官方 OpenID 与 OneBot QQ号混合为同一平台实例中的同一标识。

## 运行测试

测试不连接 QQ、不读取远程网页、不发送真实消息。

```sh
python -m unittest discover -s tests -v
```

Windows PowerShell 与 Linux shell 使用相同命令。

## 修改约束

- 保持 `main.py` 中的配置清洗和权限指令兼容。
- 修改配置结构时同步 `_conf_schema.json`、README 和 CHANGELOG。
- 修改指令解析时增加正反序、`@` 和 `/` 前缀回归用例。
- 修改保存逻辑时确认失败回滚不会破坏原配置快照。
- 发布前运行全部测试并使用真标签进行 Release。
