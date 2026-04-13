# logxray 🔍

> 结构化日志分析与异常检测工具

[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](https://opensource.org/licenses/MIT)
[![Shell](https://img.shields.io/badge/Shell-Bash-green.svg)](https://www.gnu.org/software/bash/)
[![Platform](https://img.shields.io/badge/Platform-macOS|Linux-orange.svg)](https://www.apple.com/macos/)

**logxray** 是一款轻量级的日志分析工具,通过预定义和自定义模式检测日志中的异常,支持实时监控、阈值告警和多种输出格式。

## ✨ 特性

- 🎯 **智能模式匹配** — 支持 50+ 预定义异常模式,覆盖系统、应用、网络、安全等场景
- 🔄 **实时监控** — 支持文件变化监控,即时检测新增异常
- 📊 **异常评分** — 基于频率和严重级别计算异常分数,快速定位关键问题
- 🚨 **阈值告警** — 异常频率超阈值时自动触发 Webhook 通知
- 📁 **批量分析** — 支持 glob 模式批量扫描多个日志文件
- ⏰ **时间过滤** — 可按时间范围过滤日志,适合分析历史记录
- 📝 **多种输出** — 支持 text / json / summary 三种输出格式
- 🎨 **色彩输出** — 终端高亮显示,便于快速阅读
- 🔧 **高度可扩展** — 自定义模式配置文件,轻松添加新检测规则

## 🏃 快速开始

### 安装

```bash
# 克隆项目
git clone https://github.com/chensu1234/logxray.git
cd logxray

# 添加执行权限
chmod +x bin/logxray.sh

# (可选) 链接到系统路径
ln -s "$(pwd)/bin/logxray.sh" /usr/local/bin/logxray
```

### 基本使用

```bash
# 分析单个日志文件
./bin/logxray.sh -f /var/log/app.log

# 分析并输出 JSON 格式
./bin/logxray.sh -f /var/log/app.log -F json

# 只显示错误和严重级别
./bin/logxray.sh -f /var/log/app.log -l error

# 每个类别显示 20 条样例
./bin/logxray.sh -f /var/log/app.log -n 20
```

### 实时监控

```bash
# 监控日志文件变化 (每 5 秒检测一次)
./bin/logxray.sh -f /var/log/app.log --watch

# 每 10 秒检测一次
./bin/logxray.sh -f /var/log/app.log --watch --interval 10

# 实时监控 + Slack 告警
./bin/logxray.sh -f /var/log/app.log --watch -w "https://hooks.slack.com/services/xxx"
```

### 批量分析

```bash
# 分析目录下所有日志
./bin/logxray.sh -f /var/log/*.log

# 分析多个指定文件
./bin/logxray.sh -f "/var/log/app*.log"
```

### 历史报告

```bash
# 生成 24 小时报告
./bin/logxray.sh --report

# 生成 7 天报告
./bin/logxray.sh --report 7d

# 生成 1 小时报告
./bin/logxray.sh --report 1h
```

## ⚙️ 配置

### 模式文件 (`config/patterns.conf`)

预定义 50+ 异常检测模式,覆盖以下场景:

| 类别 | 模式数量 | 示例 |
|------|---------|------|
| 系统错误 | 6 | Kernel panic, OOM, 磁盘满 |
| 应用错误 | 8 | NullPointerException, Python Traceback |
| 网络相关 | 8 | Connection refused, SSL 错误 |
| 认证安全 | 7 | 登录失败, 暴力破解 |
| 性能问题 | 6 | 负载过高, 慢查询, 死锁 |
| 容器编排 | 4 | Docker/K8s 错误 |
| 数据库 | 5 | 连接错误, 死锁, 复制延迟 |
| Web 服务器 | 4 | Nginx 502/504 |

自定义模式格式:
```
pattern_id|severity|regex|description
```

示例:
```
myapp_error|error|custom_error_code|自定义应用错误
```

### 配置文件 (`config/config.conf`)

| 配置项 | 默认值 | 说明 |
|--------|--------|------|
| `THRESHOLD_COUNT` | 10 | 告警触发阈值 |
| `THRESHOLD_WINDOW` | 60 | 时间窗口(秒) |
| `SHOW_LINES` | 10 | 样例行数量 |
| `INTERVAL` | 5 | 检测间隔(秒) |

### 环境变量

| 变量 | 说明 |
|------|------|
| `LOGXRAY_CONFIG` | 配置文件路径 |
| `LOGXRAY_PATTERNS` | 模式文件路径 |
| `LOGXRAY_WEBHOOK` | 告警 Webhook URL |
| `LOGXRAY_LOGFILE` | 工具自身日志 |

## 📋 命令行选项

| 选项 | 说明 | 默认值 |
|------|------|--------|
| `-f, --file` | 日志文件路径 (支持 glob) | — |
| `-o, --once` | 单次扫描模式 | ✓ |
| `-w, --watch` | 实时监控模式 | — |
| `-i, --interval` | 检测间隔(秒) | 5 |
| `-p, --patterns` | 自定义模式文件 | config/patterns.conf |
| `-s, --since` | 只分析指定时间后的日志 | — |
| `-l, --level` | 按级别过滤 (debug/info/warning/error/critical) | — |
| `-n, --lines` | 每个类别显示的样例行数 | 10 |
| `-t, --threshold` | 异常检测阈值 | 10 |
| `-F, --format` | 输出格式 (text/json/summary) | text |
| `--output` | 输出到文件 | stdout |
| `--report` | 生成历史统计报告 | — |
| `-W, --webhook` | 告警 Webhook URL | — |
| `-d, --dry-run` | 测试模式,不发送告警 | — |
| `--no-color` | 禁用颜色输出 | — |
| `-h, --help` | 显示帮助 | — |
| `-v, --version` | 显示版本 | — |

## 📁 项目结构

```
logxray/
├── bin/
│   └── logxray.sh           # 主脚本
├── config/
│   ├── patterns.conf        # 异常模式定义
│   └── config.conf          # 配置文件
├── lib/
│   └── common.sh            # 公共函数库 (可选)
├── log/                     # 报告输出目录
│   └── .gitkeep
├── README.md
├── CHANGELOG.md
└── LICENSE
```

## 🔔 告警集成

### Slack

```bash
./bin/logxray.sh -f /var/log/app.log --watch \
  -w "https://hooks.slack.com/services/T00/B00/xxxx"
```

### 企业微信 / 自定义 Webhook

logxray 发送的 Webhook 格式:

```json
{
  "text": "🚨 logxray 告警: null_pointer 出现 15 次 - 空指针异常"
}
```

兼容任何接受 JSON POST 请求的 Webhook 服务。

## 🔧 扩展指南

### 添加自定义模式

编辑 `config/patterns.conf`:

```
# 格式: pattern_id|severity|regex|description
myapp_db_error|error|db_write_failed|数据库写入失败
myapp_api_timeout|warning|api.*timeout|API 超时
```

### 集成到监控系统

```bash
# 输出 JSON 格式供 Prometheus 解析
./bin/logxray.sh -f /var/log/app.log -F json -o /tmp/logxray.json

# 结合 AlertManager
./bin/logxray.sh -f /var/log/app.log --watch -W "http://alertmanager:9093/webhook"
```

## 📊 异常评分系统

logxray 使用多维度评分:

| 严重级别 | 权重 |
|----------|------|
| critical | 10 |
| error | 5 |
| warning | 2 |
| info | 1 |

异常分数 = 匹配次数 × 权重,分数越高问题越严重。

## 🐛 故障排除

**问题**: 提示 "无效的正则表达式"
```
解决: 检查 patterns.conf 中的正则语法,避免使用未转义的特殊字符
```

**问题**: 实时监控检测不到日志轮转
```
解决: logxray 会自动检测文件大小变化并重置指针
```

**问题**: Webhook 告警发送失败
```
解决: 使用 -d (dry-run) 测试,检查网络连通性
```

## 📝 CHANGELOG

详见 [CHANGELOG.md](CHANGELOG.md)

## 🤝 贡献

欢迎提交 Issue 和 Pull Request!

## 📄 许可证

MIT License - 详见 [LICENSE](LICENSE) 文件

## 👤 作者

Chen Su
