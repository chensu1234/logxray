# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [1.0.0] - 2026-04-13

### Added
- Initial release
- 50+ pre-defined anomaly detection patterns covering:
  - System errors (kernel panic, OOM, disk full)
  - Application errors (NullPointerException, Python/Go/Node.js exceptions)
  - Network issues (connection refused, SSL errors, DNS failures)
  - Authentication & security (login failures, brute force detection)
  - Performance issues (high load, slow queries, deadlocks)
  - Container orchestration (Docker, Kubernetes errors)
  - Database issues (connection errors, replication lag)
  - Web server errors (Nginx 502/504)
- Real-time file monitoring with automatic rotation detection
- Anomaly scoring system based on frequency and severity
- Threshold-based alerting with Webhook support
- Multiple output formats: text, JSON, summary
- Batch file analysis with glob pattern support
- Time-based filtering for historical log analysis
- Color-coded terminal output
- Comprehensive CLI with 15+ command-line options
- Highly extensible pattern configuration system
- Self-contained tool with no external dependencies (pure Bash)
