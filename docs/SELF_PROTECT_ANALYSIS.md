# 自保（SelfProtection）问题分析

记录时间：2026-11-30
范围：driver 模式 / eBPF 模式下的自保规则下发与防 kill。

## 一、现象

1. driver 模式：打开自保开关后，`/opt/osec` 下的文件不能自保；内核自保开关是开的，
   但 DPI 里看不到自保/目录规则（偶发，重启或开关来回切换后更明显）。
2. driver 模式：自保开启时 `killall -HUP MagicArmor_0` 能把 agent 杀掉；
   同一套规则在 eBPF 模式下正常。

## 二、根因一：自保开关会整表重建 DPI，且只重放内存

旧实现 `PatternRulesMgr::add_file_pattern(enable)`：

- `enable=false` 时清空 `const_file_patterns/rules`，然后仍然调用 `set_pattern_rules()`；
- `set_pattern_rules()` 会先 `clear_file_pattern()/clear_dpi_rules()/clear_true_process()`，
  把内核里的 **patterns + rules + true_process 整表清空**，再按内存里的字符串重建；
- 重建只从内存重放，不读 DB。目录策略内存被 `clear_protect_dir()`（`file_switch` 关闭时调用）
  清掉后，重新打开自保/文件开关都不会从 DB 重新加载（`policy_store` 按 version 去重，
  `ConfigChanged` 通知也不会触发 `reload_changed_domains`），于是目录策略一直缺失，
  直到服务器重新下发一次目录策略；
- gRPC 路径 `apply_config_diff` 在 `GLOBAL_PATTERN_MGR` 未注册时只发 `0x103`，不下发任何规则；
- `DpiWriter` 适配层的 `clear_all/write_pair/build` 全部 `let _ =` 吞错，
  驱动侧 build 失败（会清空整张 pattern 表）时 agent 日志无任何提示。

修复（本次提交）：

- 内置自保规则改为固定集合，新增 `ensure_self_file_rules()`，每个后端加载周期只安装一次；
- 自保开/关只切内核开关（driver 走 netlink `0x103`，eBPF 走 `write_self_protection`），
  不再触发 DPI 全表重建；
- eBPF 侧 `dpi_parser` 跳过 `type=3` 规则，自保只由 `self_protect_dirs` + `protected_pids` 承载，
  避免 `/opt/osec` 落到 `dir_policies` 后无法随开关关闭。

## 三、根因二：driver 的 kill 保护有两个入口，但互斥且依赖握手

两个入口最后都走 `may_defense_kill()`（`defense_lsm.c:827`），且都是**不看信号类型、一律拦截**：

| 入口 | 位置 | 生效条件 | 覆盖范围 |
|---|---|---|---|
| syscall prehook | `defense_hook.c:798`，注册于 `:1501` | 仅 `_hook_lsm_on == 0` 时 `kvd_hook_syscalls()` 才装桩 | 只有 `sys_kill` |
| LSM task_kill | `defense_lsm.c:894/971` | `defense_hook_lsm_ops()` 注册 `defense_options` | 所有发信号路径 |

因此 `killall -HUP` 能生效，说明 **两个入口一个都没跑到**，不是驱动放行了 HUP。

可确认的缺陷：

1. `defense_hook_lsm_ops()` 先 `test_and_set_bit(0, &defense_lsm_on)` 再注册，
   **注册失败（如 LSM 未 enable）不回滚**；该 bit 只在模块卸载时清，
   `defense_cleanup_lsm_ops()` 是空实现，不 unregister 也不清 bit。
   一次注册失败 → 整个模块生命周期内不会再注册，而 LSM 模式下 syscall 桩又是关的
   → kill 保护完全消失。
2. LSM 注册依赖用户态握手：
   `ECHO "set portid"`（注册 portid + enable hook）→ `NL_POLICY_CMD_REGISTER(4)` + `NL_PRODUCTION_SELF(1)`
   → `handle_cmd_reg_production()` → `defense_hook_lsm_ops()`。
   `dispath_msg` 对非 ECHO 消息会做 `check_snd_portid`，握手失败时 `0x103`、注册消息都会被 `-EPERM` 丢弃，
   而发送方只看 socket 写入是否成功，感知不到。
3. Rust 侧握手实现（`crates/kernel_event/src/event_handler/mod.rs:530-552`）：
   `set portid` + 两条调试残留消息（IP 字节、`[1,2,3,4,5]`）+ `register(4)`，
   **不校验回执、不重试**，失败无日志。
4. syscall 入口只 hook `sys_kill`，不覆盖 `tgkill/tkill/rt_sigqueueinfo/pidfd_send_signal`。

对照：eBPF 用 `lsm/task_kill` + `protected_pids` + 信号白名单（`proc_agent.bpf.c:279-342`），
不依赖以上握手，所以没有该问题。

## 四、待修（未包含在本次提交）

驱动侧：

1. `defense_hook_lsm_ops()` 注册失败回滚 bit 并重试；`defense_cleanup_lsm_ops()` 真正 unregister + clear；
2. LSM enable 失败时自动回退安装 syscall 桩，避免"两条路都没有"；
3. syscall 入口补齐 `tgkill/tkill/rt_sigqueueinfo/pidfd_send_signal`；
4. kill 判定统一到一处，信号策略与 eBPF 白名单对齐。

Rust 侧：

1. 删除 `send_data_to_kernel` 的调试残留消息；
2. `set portid` / `REGISTER` 校验回执并重试，失败 `log_error`；
3. 发送 `0x103` 前确认注册成功（或回读 `/proc/osec/self` 校验）；
4. 驱动重载/升级后重新安装自保规则。

## 五、现场排查清单

- dmesg：`self-hold product register`、`commlsm register: defense_security`、
  `osec hook enable list`、`bad echo set cmd from`、`bad msg ... from port_id`；
- `/proc/osec/dpi/file_patterns` / `rules` 是否含 `target:self`、`ProtectDir_*`；
- 自保状态：写 `veda <YYYYMMDD+1> 1` 打开 show 开关后 `cat /proc/osec/self`；
- `rmmod osec_base` 提示 in use 时：
  `lsmod | grep osec`、`cat /sys/module/osec_base/refcnt`、
  `ls -l /proc/*/fd 2>/dev/null | grep osec`、`lsof | grep /proc/osec`；
  先 `systemctl stop osec` 再卸载。driver 的 refcount 主要来自 hook 里的
  `kvd_try_self_module_get()` 与客户端 hold（echo/LSM enable），客户端异常退出未 clear 会残留。
