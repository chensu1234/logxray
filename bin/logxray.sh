#!/usr/bin/env bash
#
# logxray - 结构化日志分析与异常检测工具
# 作者: Chen Su
# 许可证: MIT
#
# 用法:
#   logxray.sh -f /var/log/app.log
#   logxray.sh -f /var/log/app.log -p custom -o json
#   logxray.sh -f /var/log/app.log --watch --interval 5
#   logxray.sh --report 30d
#

set -euo pipefail

# ============================================================
# 路径配置
# ============================================================
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROJECT_DIR="$(cd "$SCRIPT_DIR/.." && pwd)"
CONFIG_DIR="${PROJECT_DIR}/config"
LIB_DIR="${PROJECT_DIR}/lib"
LOG_DIR="${PROJECT_DIR}/log"

# ============================================================
# 默认配置
# ============================================================
CONFIG_FILE="${CONFIG_DIR}/config.conf"
PATTERNS_FILE="${CONFIG_DIR}/patterns.conf"
REPORT_FILE=""
LOG_FILE=""

# 命令行参数默认值
TARGET_FILE=""
OUTPUT_FORMAT="text"       # text | json | summary
SCAN_MODE="once"           # once | watch
INTERVAL=5                 # 实时模式检测间隔(秒)
SINCE=""
THRESHOLD_COUNT=10         # 异常次数阈值
THRESHOLD_WINDOW=60       # 时间窗口(秒)
NOTIFY_WEBHOOK=""
SEVERITY_FILTER=""
SHOW_LINES=10              # 每个类别显示的样例行数
NO_COLOR=false
DRY_RUN=false

# ============================================================
# 颜色输出
# ============================================================
if [[ -t 1 ]] && [[ "$NO_COLOR" == "false" ]]; then
    RED='\033[0;31m'
    GREEN='\033[0;32m'
    YELLOW='\033[1;33m'
    BLUE='\033[0;34m'
    MAGENTA='\033[0;35m'
    CYAN='\033[0;36m'
    BOLD='\033[1m'
    DIM='\033[2m'
    NC='\033[0m'
else
    RED='' GREEN='' YELLOW='' BLUE='' MAGENTA='' CYAN='' BOLD='' DIM='' NC=''
fi

# ============================================================
# 全局状态
# ============================================================
declare -A PATTERN_COUNT      # pattern_id -> count
declare -A PATTERN_LINES       # pattern_id -> last N matching lines
declare -A PATTERN_FIRST_SEEN  # pattern_id -> first occurrence time
declare -A PATTERN_LAST_SEEN   # pattern_id -> last occurrence time
declare -A PATTERN_LEVEL       # pattern_id -> severity level
declare -A ANOMALY_SCORE       # pattern_id -> anomaly score
declare -A THRESHOLD_HIT      # pattern_id -> 1 if currently in alert state

TOTAL_LINES=0
TOTAL_ERRORS=0
TOTAL_WARNINGS=0
TOTAL_INFO=0
SCAN_START_TIME=""
LAST_REPORT_TIME=""
REPORT_GENERATION_TIME=""

# ============================================================
# 库文件加载
# ============================================================
load_libs() {
    if [[ -f "${LIB_DIR}/common.sh" ]]; then
        source "${LIB_DIR}/common.sh"
    fi
}

# ============================================================
# 帮助信息
# ============================================================
show_help() {
    cat << EOF
${BOLD}logxray${NC} - 结构化日志分析与异常检测工具

${BOLD}用法:${NC}
    $(basename "$0") -f <日志文件> [选项]
    $(basename "$0") --report [时间段]

${BOLD}必需参数:${NC}
    -f, --file <路径>           日志文件路径 (支持 glob: /var/log/*.log)

${BOLD}扫描模式:${NC}
    -o, --once                  单次扫描 (默认)
    -w, --watch                 实时监控模式
    -i, --interval <秒>        检测间隔 (默认: 5)

${BOLD}分析选项:${NC}
    -p, --patterns <文件>       自定义模式文件 (默认: config/patterns.conf)
    -s, --since <时间>          只分析指定时间之后的日志
                               格式: 2024-01-01, "2 hours ago", "30 minutes ago"
    -l, --level <级别>          按严重级别过滤 (debug|info|warning|error|critical)
    -n, --lines <数量>          每个类别显示的样例行数 (默认: 10)
    -t, --threshold <次数>      异常检测阈值 (默认: 10)

${BOLD}输出选项:${NC}
    -F, --format <格式>         输出格式: text|json|summary (默认: text)
    -o, --output <文件>         输出到文件 (默认: stdout)
    --report [时间段]            生成统计报告 (30d/7d/24h, 默认: 24h)

${BOLD}告警选项:${NC}
    -w, --webhook <URL>         异常告警 Webhook URL
    -d, --dry-run               测试模式，不发送告警

${BOLD}其他:${NC}
    -h, --help                  显示帮助
    -v, --version               显示版本
    --no-color                  禁用颜色输出

${BOLD}示例:${NC}
    $(basename "$0") -f /var/log/app.log
    $(basename "$0") -f /var/log/app.log --level error -n 20
    $(basename "$0") -f /var/log/app.log -w "https://hooks.slack.com/xxx"
    $(basename "$0") -f /var/log/app.log --watch -i 10
    $(basename "$0") --report 7d
    $(basename "$0") -f /var/log/*.log --format json -o report.json

${BOLD}环境变量:${NC}
    LOGXRAY_CONFIG              配置文件路径
    LOGXRAY_PATTERNS            模式文件路径
    LOGXRAY_WEBHOOK             告警 Webhook URL
    LOGXRAY_LOGFILE             本工具自身日志文件

EOF
}

show_version() {
    echo "logxray v1.0.0"
}

# ============================================================
# 日志函数 (工具自身日志)
# ============================================================
tool_log() {
    local level="$1"
    shift
    local msg="[$(date '+%Y-%m-%d %H:%M:%S')] [$level] $*"
    if [[ -n "$LOG_FILE" ]]; then
        echo -e "$msg" >> "$LOG_FILE"
    fi
}

# ============================================================
# 解析配置文件
# ============================================================
load_config() {
    if [[ -f "$CONFIG_FILE" ]]; then
        # shellcheck source=/dev/null
        source "$CONFIG_FILE"
        tool_log "INFO" "加载配置文件: $CONFIG_FILE"
    fi
}

# ============================================================
# 解析模式文件
# 格式: pattern_id|level|regex_pattern|description
# ============================================================
declare -a PATTERN_IDS=()
declare -a PATTERN_REGEXES=()
declare -a PATTERN_DESCRIPTIONS=()

load_patterns() {
    local patterns_file="${PATTERNS_FILE:-${CONFIG_DIR}/patterns.conf}"
    
    if [[ ! -f "$patterns_file" ]]; then
        echo -e "${RED}错误: 模式文件不存在: $patterns_file${NC}" >&2
        exit 1
    fi
    
    tool_log "INFO" "加载模式文件: $patterns_file"
    
    while IFS= read -r line || [[ -n "$line" ]]; do
        # 跳过注释和空行 (检查行首是否是 #)
        local first_char
        first_char=$(echo "$line" | cut -c1)
        [[ "$first_char" == "#" ]] && continue
        [[ -z "$(echo "$line" | tr -d ' \t')" ]] && continue
        
        # 解析格式: id::level::regex::description
        # 使用 awk 正确分割 :: 分隔符
        pat_id=$(echo "$line" | awk -F'::' '{print $1}' | sed 's/^[[:space:]]*//;s/[[:space:]]*$//')
        level=$(echo "$line" | awk -F'::' '{print $2}' | sed 's/^[[:space:]]*//;s/[[:space:]]*$//')
        regex=$(echo "$line" | awk -F'::' '{print $3}' | sed 's/^[[:space:]]*//;s/[[:space:]]*$//')
        desc=$(echo "$line" | awk -F'::' '{print $4}' | sed 's/^[[:space:]]*//;s/[[:space:]]*$//')
        
        # 简单语法检查: grep -E 对无效正则会报语法错误(exit 2)
        # exit 0=匹配, exit 1=不匹配, exit 2=语法错误
        local rc=0
        echo "test" | grep -E "$regex" >/dev/null 2>&1 || rc=$?
        if [[ $rc -eq 2 ]]; then
            echo -e "${YELLOW}警告: 无效正则已跳过: $pat_id ($regex)${NC}" >&2
            continue
        fi
        
        PATTERN_IDS+=("$pat_id")
        PATTERN_REGEXES+=("$regex")
        PATTERN_DESCRIPTIONS+=("$desc")
        PATTERN_LEVEL["$pat_id"]="$level"
        
        # 初始化计数器和样例行缓存
        PATTERN_COUNT["$pat_id"]=0
        PATTERN_LINES["$pat_id"]=""
        ANOMALY_SCORE["$pat_id"]=0
        
    done < "$patterns_file"
    
    tool_log "INFO" "加载了 ${#PATTERN_IDS[@]} 个模式"
}

# ============================================================
# 时间解析
# ============================================================
parse_time() {
    local input="$1"
    
    # ISO 格式: 2024-01-01 或 2024-01-01T10:00:00
    if [[ "$input" =~ ^[0-9]{4}-[0-9]{2}-[0-9]{2}(T[0-9]{2}:[0-9]{2}:[0-9]{2})?$ ]]; then
        date -j -f "%Y-%m-%dT%H:%M:%S" "${input}:00" +%s 2>/dev/null || \
        date -j -f "%Y-%m-%d" "$input" +%s 2>/dev/null
        return
    fi
    
    # 自然语言: "2 hours ago", "30 minutes ago", "1 day ago"
    if [[ "$input" =~ ([0-9]+)\ *(hour|hr|s|second|minute|min|day|week|month) ]]; then
        date -j -v-"${BASH_REMATCH[1]}${BASH_REMATCH[2]}" +%s 2>/dev/null || \
        date -d "$input" +%s 2>/dev/null
        return
    fi
    
    # 尝试验证其他格式
    date -j -f "%Y-%m-%d %H:%M:%S" "$input" +%s 2>/dev/null || \
    date -j -f "%Y-%m-%d" "$input" +%s 2>/dev/null
}

# ============================================================
# 从日志行提取时间戳
# ============================================================
extract_timestamp() {
    local line="$1"
    
    # 常见日志时间格式
    # 2024-01-01 10:00:00
    # 01/Jan/2024:10:00:00 +0000
    # 2024-01-01T10:00:00.000Z
    # [2024-01-01 10:00:00]
    
    if [[ "$line" =~ ^\[?([0-9]{4}[-/][0-9]{2}[-/][0-9]{2}[T\ ]?[0-9]{2}:[0-9]{2}:[0-9]{2}) ]]; then
        local ts="${BASH_REMATCH[1]}"
        ts="${ts/T/ }"
        date -j -f "%Y-%m-%d %H:%M:%S" "$ts" +%s 2>/dev/null && return
    fi
    
    if [[ "$line" =~ \[?([0-9]{2}/[A-Za-z]{3}/[0-9]{4}:[0-9]{2}:[0-9]{2}:[0-9]{2}) ]]; then
        date -j -f "%d/%b/%Y:%H:%M:%S" "${BASH_REMATCH[1]}" +%s 2>/dev/null && return
    fi
    
    # 无法提取，返回当前时间
    echo "0"
}

# ============================================================
# 严重级别排序
# ============================================================
level_priority() {
    case "$1" in
        critical) echo "5" ;;
        error)    echo "4" ;;
        warning)  echo "3" ;;
        info)    echo "2" ;;
        debug)   echo "1" ;;
        *)       echo "0" ;;
    esac
}

level_color() {
    case "$1" in
        critical) echo -e "${RED}${BOLD}" ;;
        error)    echo -e "${RED}" ;;
        warning)  echo -e "${YELLOW}" ;;
        info)    echo -e "${GREEN}" ;;
        debug)   echo -e "${DIM}" ;;
        *)       echo -e "${NC}" ;;
    esac
}

# ============================================================
# 分析单行日志
# ============================================================
analyze_line() {
    local line="$1"
    local line_num="${2:-0}"
    
    ((TOTAL_LINES++)) || true
    
    # 检测异常级别
    local detected_level="info"
    if [[ "$line" =~ (error|ERROR|Error|exception|EXCEPTION|Exception|fatal|FATAL|Failed|FAILED) ]]; then
        detected_level="error"
        ((TOTAL_ERRORS++)) || true
    elif [[ "$line" =~ (warn|WARN|Warning|warning) ]]; then
        detected_level="warning"
        ((TOTAL_WARNINGS++)) || true
    elif [[ "$line" =~ (info|INFO|INFO:) ]]; then
        detected_level="info"
        ((TOTAL_INFO++)) || true
    fi
    
    # 按模式匹配
    for i in "${!PATTERN_IDS[@]}"; do
        local pat_id="${PATTERN_IDS[$i]}"
        local regex="${PATTERN_REGEXES[$i]}"
        
        if echo "$line" | grep -qE "$regex"; then
            # 更新计数
            local count=${PATTERN_COUNT["$pat_id"]}
            ((count++)) || true
            PATTERN_COUNT["$pat_id"]=$count
            
            # 更新时间戳
            local ts
            ts=$(extract_timestamp "$line")
            if [[ "$ts" != "0" ]]; then
                if [[ -z "${PATTERN_FIRST_SEEN[$pat_id]:-}" ]] || [[ "$ts" -lt "${PATTERN_FIRST_SEEN[$pat_id]}" ]]; then
                    PATTERN_FIRST_SEEN["$pat_id"]=$ts
                fi
                PATTERN_LAST_SEEN["$pat_id"]=$ts
            fi
            
            # 缓存样例行 (保留最后 N 条)
            local existing="${PATTERN_LINES[$pat_id]}"
            PATTERN_LINES["$pat_id"]="${line}
${existing}"
            
            # 计算异常分数 (关键错误权重更高)
            local level="${PATTERN_LEVEL[$pat_id]:-error}"
            local weight
            case "$level" in
                critical) weight=10 ;;
                error)    weight=5 ;;
                warning)  weight=2 ;;
                *)        weight=1 ;;
            esac
            local score=${ANOMALY_SCORE[$pat_id]:-0}
            ((score+=weight)) || true
            ANOMALY_SCORE["$pat_id"]=$score
            
            # 级别覆盖
            if [[ "$(level_priority "$level")" -gt "$(level_priority "$detected_level")" ]]; then
                detected_level="$level"
            fi
            
            # 检查阈值告警
            check_threshold_alert "$pat_id" "$count"
        fi
    done
    
    # 按级别过滤
    if [[ -n "$SEVERITY_FILTER" ]]; then
        if [[ "$(level_priority "$detected_level")" -lt "$(level_priority "$SEVERITY_FILTER")" ]]; then
            return 0
        fi
    fi
}

# ============================================================
# 阈值告警检测
# ============================================================
check_threshold_alert() {
    local pat_id="$1"
    local count="$2"
    
    if [[ "$count" -ge "$THRESHOLD_COUNT" ]] && [[ "${THRESHOLD_HIT[$pat_id]:-0}" == "0" ]]; then
        THRESHOLD_HIT["$pat_id"]=1
        trigger_alert "$pat_id" "$count"
    fi
}

# ============================================================
# 触发告警
# ============================================================
trigger_alert() {
    local pat_id="$1"
    local count="$2"
    
    tool_log "WARN" "阈值告警: $pat_id 出现 $count 次"
    
    if [[ "$DRY_RUN" == "true" ]]; then
        echo -e "${YELLOW}[DRY-RUN] 告警已触发 (未发送): $pat_id${NC}"
        return
    fi
    
    if [[ -n "$NOTIFY_WEBHOOK" ]]; then
        send_webhook_alert "$pat_id" "$count"
    fi
}

# ============================================================
# 发送 Webhook 告警
# ============================================================
send_webhook_alert() {
    local pat_id="$1"
    local count="$2"
    local desc="${PATTERN_DESCRIPTIONS[${pat_id}]:-N/A}"
    
    local payload
    if [[ "$OUTPUT_FORMAT" == "json" ]]; then
        payload=$(cat <<EOF
{
  "text": "🚨 logxray 告警",
  "attachments": [{
    "color": "danger",
    "fields": [
      {"title": "告警类型", "value": "$pat_id", "short": true},
      {"title": "匹配次数", "value": "$count", "short": true},
      {"title": "描述", "value": "$desc"}
    ]
  }]
}
EOF
)
    else
        payload="{\"text\":\"🚨 logxray 告警: $pat_id 出现 $count 次 - $desc\"}"
    fi
    
    curl -s -X POST "$NOTIFY_WEBHOOK" \
        -H 'Content-Type: application/json' \
        -d "$payload" > /dev/null 2>&1 || true
}

# ============================================================
# 扫描日志文件
# ============================================================
scan_file() {
    local file="$1"
    
    if [[ ! -f "$file" ]]; then
        echo -e "${RED}错误: 文件不存在: $file${NC}" >&2
        return 1
    fi
    
    if [[ ! -r "$file" ]]; then
        echo -e "${RED}错误: 文件不可读: $file${NC}" >&2
        return 1
    fi
    
    tool_log "INFO" "扫描文件: $file"
    echo -e "${DIM}扫描: $file${NC}"
    
    # 根据时间过滤
    local since_ts=""
    if [[ -n "$SINCE" ]]; then
        since_ts=$(parse_time "$SINCE")
        if [[ -n "$since_ts" ]]; then
            tool_log "INFO" "时间过滤: 只分析 $SINCE 之后的日志"
        fi
    fi
    
    local line_num=0
    while IFS= read -r line || [[ -n "$line" ]]; do
        ((line_num++)) || true
        
        # 时间过滤
        if [[ -n "$since_ts" ]]; then
            local ts
            ts=$(extract_timestamp "$line")
            if [[ "$ts" != "0" ]] && [[ "$ts" -lt "$since_ts" ]]; then
                continue
            fi
        fi
        
        analyze_line "$line" "$line_num"
    done < "$file"
    
    tool_log "INFO" "扫描完成: $line_num 行"
}

# ============================================================
# 扫描多个文件 (支持 glob)
# ============================================================
scan_files() {
    local target="$1"
    
    # 处理 glob 模式
    if [[ "$target" == *'*'* ]]; then
        for f in $target; do
            [[ -f "$f" ]] && scan_file "$f"
        done
    else
        scan_file "$target"
    fi
}

# ============================================================
# 生成文本报告
# ============================================================
generate_text_report() {
    echo ""
    echo -e "${BOLD}${BLUE}═══════════════════════════════════════════════════════${NC}"
    echo -e "${BOLD}${BLUE}  logxray 分析报告${NC}"
    echo -e "${BOLD}${BLUE}═══════════════════════════════════════════════════════${NC}"
    echo ""
    echo -e "  ${DIM}扫描时间:${NC} $(date '+%Y-%m-%d %H:%M:%S')"
    [[ -n "$TARGET_FILE" ]] && echo -e "  ${DIM}日志文件:${NC} $TARGET_FILE"
    echo ""
    
    echo -e "${BOLD}📊 统计摘要${NC}"
    echo -e "  ─────────────────────────────────────"
    printf "  %-12s  %s\n" "总行数" "$TOTAL_LINES"
    printf "  %-12s  ${RED}%s${NC}\n" "错误" "$TOTAL_ERRORS"
    printf "  %-12s  ${YELLOW}%s${NC}\n" "警告" "$TOTAL_WARNINGS"
    printf "  %-12s  ${GREEN}%s${NC}\n" "信息" "$TOTAL_INFO"
    echo ""
    
    # 检测到异常的模式
    local detected_any=false
    for pat_id in "${!PATTERN_COUNT[@]}"; do
        if [[ "${PATTERN_COUNT[$pat_id]}" -gt 0 ]]; then
            detected_any=true
            break
        fi
    done
    
    if [[ "$detected_any" == "true" ]]; then
        echo -e "${BOLD}🚨 异常模式检测${NC}"
        echo -e "  ─────────────────────────────────────"
        
        # 按异常分数排序
        local sorted_ids=($(for k in "${!ANOMALY_SCORE[@]}"; do echo "$k:${ANOMALY_SCORE[$k]}"; done | sort -t: -k2 -rn | cut -d: -f1))
        
        for pat_id in "${sorted_ids[@]}"; do
            local count=${PATTERN_COUNT[$pat_id]:-0}
            [[ "$count" -eq 0 ]] && continue
            
            local level="${PATTERN_LEVEL[$pat_id]:-error}"
            local desc=""
            for i in "${!PATTERN_IDS[@]}"; do
                [[ "${PATTERN_IDS[$i]}" == "$pat_id" ]] && desc="${PATTERN_DESCRIPTIONS[$i]}" && break
            done
            
            local color
            color=$(level_color "$level")
            
            echo -e "  ${color}▸${NC} ${BOLD}$pat_id${NC}"
            echo -e "    ${DIM}级别:${NC} $color$level${NC}"
            echo -e "    ${DIM}次数:${NC} ${RED}${count}${NC}"
            echo -e "    ${DIM}异常分数:${NC} ${YELLOW}${ANOMALY_SCORE[$pat_id]}${NC}"
            [[ -n "$desc" ]] && echo -e "    ${DIM}描述:${NC} $desc"
            
            # 显示样例行
            local examples="${PATTERN_LINES[$pat_id]}"
            if [[ -n "$examples" ]]; then
                echo -e "    ${DIM}样例:${NC}"
                local example_count=0
                while IFS= read -r ex_line && [[ $example_count -lt $SHOW_LINES ]]; do
                    [[ -z "$ex_line" ]] && continue
                    ((example_count++)) || true
                    local truncated="${ex_line:0:120}"
                    [[ ${#ex_line} -gt 120 ]] && truncated="${truncated}..."
                    echo -e "      ${DIM}${example_count}.${NC} $truncated"
                done <<< "$examples"
            fi
            
            # 阈值告警状态
            if [[ "${THRESHOLD_HIT[$pat_id]:-0}" == "1" ]]; then
                echo -e "    ${RED}⚠️  阈值告警已触发${NC}"
            fi
            
            echo ""
        done
    else
        echo -e "${GREEN}✓ 未检测到已知异常模式${NC}"
        echo ""
    fi
    
    # 建议
    echo -e "${BOLD}💡 建议${NC}"
    echo -e "  ─────────────────────────────────────"
    if [[ "$TOTAL_ERRORS" -gt 100 ]]; then
        echo -e "  ${RED}⚠️  错误数量较多 (${TOTAL_ERRORS}), 建议立即检查${NC}"
    elif [[ "$TOTAL_ERRORS" -gt 0 ]]; then
        echo -e "  ${YELLOW}⚠  发现 ${TOTAL_ERRORS} 个错误，建议查看日志详情${NC}"
    else
        echo -e "  ${GREEN}✓ 系统运行正常${NC}"
    fi
    echo ""
}

# ============================================================
# 生成 JSON 报告
# ============================================================
generate_json_report() {
    local report_time
    report_time=$(date -u +"%Y-%m-%dT%H:%M:%SZ")
    
    # 构建 patterns JSON
    local patterns_json=""
    local first=true
    for pat_id in "${!PATTERN_COUNT[@]}"; do
        local count=${PATTERN_COUNT[$pat_id]:-0}
        [[ "$count" -eq 0 ]] && continue
        
        local level="${PATTERN_LEVEL[$pat_id]:-error}"
        local score=${ANOMALY_SCORE[$pat_id]:-0}
        local first_seen="${PATTERN_FIRST_SEEN[$pat_id]:-null}"
        local last_seen="${PATTERN_LAST_SEEN[$pat_id]:-null}"
        local threshold_hit="${THRESHOLD_HIT[$pat_id]:-0}"
        
        # 获取描述
        local desc=""
        for i in "${!PATTERN_IDS[@]}"; do
            [[ "${PATTERN_IDS[$i]}" == "$pat_id" ]] && desc="${PATTERN_DESCRIPTIONS[$i]}" && break
        done
        
        # 转义描述中的特殊字符
        desc="${desc//\\/\\\\}"
        desc="${desc//\"/\\\"}"
        
        if [[ "$first" == "true" ]]; then
            first=false
        else
            patterns_json+=","
        fi
        
        patterns_json+=$(cat <<EOF
{
          "id": "$pat_id",
          "level": "$level",
          "count": $count,
          "anomalyScore": $score,
          "firstSeen": $first_seen,
          "lastSeen": $last_seen,
          "thresholdAlert": $threshold_hit,
          "description": "$desc"
        }
EOF
)
    done
    
    cat <<EOF
{
  "report": {
    "tool": "logxray",
    "version": "1.0.0",
    "generatedAt": "$report_time",
    "targetFile": "${TARGET_FILE:-null}",
    "since": "${SINCE:-null}",
    "threshold": $THRESHOLD_COUNT,
    "stats": {
      "totalLines": $TOTAL_LINES,
      "totalErrors": $TOTAL_ERRORS,
      "totalWarnings": $TOTAL_WARNINGS,
      "totalInfo": $TOTAL_INFO
    },
    "patterns": [
$patterns_json
    ]
  }
}
EOF
}

# ============================================================
# 生成摘要报告
# ============================================================
generate_summary() {
    echo -e "${BOLD}logxray 摘要${NC}"
    echo "─────────────────────────────────────"
    echo -e "  总行数:     $TOTAL_LINES"
    echo -e "  错误:       ${RED}${TOTAL_ERRORS}${NC}"
    echo -e "  警告:       ${YELLOW}${TOTAL_WARNINGS}${NC}"
    echo -e "  信息:       ${GREEN}${TOTAL_INFO}${NC}"
    
    # 异常模式计数
    local pattern_count=0
    for pat_id in "${!PATTERN_COUNT[@]}"; do
        [[ "${PATTERN_COUNT[$pat_id]}" -gt 0 ]] && ((pattern_count++)) || true
    done
    echo -e "  检测到异常: ${pattern_count} 种模式"
    echo ""
}

# ============================================================
# 历史报告生成
# ============================================================
generate_historical_report() {
    local period="$1"
    
    # 解析时间段
    local days=1
    case "$period" in
        *d) days="${period%d}" ;;
        *h) days="0.$((100/"${period%h}"/24))" ;;
        *)  days=1 ;;
    esac
    
    echo -e "${BOLD}${MAGENTA}📜 历史报告 (${period})${NC}"
    echo -e "${DIM}从 ${LOG_DIR} 目录读取历史分析记录...${NC}"
    echo ""
    
    # 查找历史报告
    local reports=()
    while IFS= read -r f; do
        reports+=("$f")
    done < <(find "$LOG_DIR" -name "*.json" -type f 2>/dev/null | sort -r | head -10)
    
    if [[ ${#reports[@]} -eq 0 ]]; then
        echo -e "${YELLOW}暂无历史报告${NC}"
        echo -e "${DIM}提示: 使用 --watch 模式运行以持续记录分析结果${NC}"
        return
    fi
    
    echo -e "${BOLD}最近的分析记录:${NC}"
    for report in "${reports[@]}"; do
        local fname
        fname=$(basename "$report")
        local fdate="${fname%.json}"
        echo -e "  ${DIM}▸${NC} $fdate ($(wc -c < "$report") bytes)"
    done
    echo ""
}

# ============================================================
# 保存报告到文件
# ============================================================
save_report() {
    local format="$1"
    local output_file="${2:-}"
    
    mkdir -p "$LOG_DIR"
    
    if [[ -z "$output_file" ]]; then
        # 默认文件名
        local timestamp
        timestamp=$(date '+%Y%m%d_%H%M%S')
        case "$format" in
            json)  output_file="${LOG_DIR}/report_${timestamp}.json" ;;
            text)  output_file="${LOG_DIR}/report_${timestamp}.txt" ;;
            *)     output_file="${LOG_DIR}/report_${timestamp}.txt" ;;
        esac
    fi
    
    if [[ "$format" == "json" ]]; then
        generate_json_report > "$output_file"
    else
        generate_text_report > "$output_file"
    fi
    
    tool_log "INFO" "报告已保存: $output_file"
    echo -e "${GREEN}✓ 报告已保存: $output_file${NC}"
}

# ============================================================
# 实时监控模式
# ============================================================
run_watch_mode() {
    echo -e "${BOLD}${CYAN}🔍 实时监控模式${NC} - 监控: $TARGET_FILE"
    echo -e "${DIM}每 ${INTERVAL} 秒检测一次, 按 Ctrl+C 退出${NC}"
    echo ""
    
    # 获取文件初始大小
    local last_size=0
    if [[ -f "$TARGET_FILE" ]]; then
        last_size=$(stat -f%z "$TARGET_FILE" 2>/dev/null || stat -c%s "$TARGET_FILE" 2>/dev/null || echo 0)
    fi
    
    local iteration=0
    while true; do
        ((iteration++)) || true
        local current_size=0
        
        if [[ -f "$TARGET_FILE" ]]; then
            current_size=$(stat -f%z "$TARGET_FILE" 2>/dev/null || stat -c%s "$TARGET_FILE" 2>/dev/null || echo 0)
        fi
        
        # 检查文件是否被轮转 (大小变小)
        if [[ "$current_size" -lt "$last_size" ]]; then
            echo -e "${YELLOW}[$(date '+%H:%M:%S')] 检测到日志文件轮转${NC}"
            last_size=0
        fi
        
        # 读取新增内容
        if [[ "$current_size" -gt "$last_size" ]]; then
            local new_lines
            new_lines=$(dd if="$TARGET_FILE" bs=1 skip="$last_size" count=$((current_size - last_size)) 2>/dev/null | wc -l)
            
            # 只分析新增的行
            dd if="$TARGET_FILE" bs=1 skip="$last_size" count=$((current_size - last_size)) 2>/dev/null | \
                while IFS= read -r line || [[ -n "$line" ]]; do
                    analyze_line "$line"
                done
            
            # 如果有新的异常,立即输出报告
            local new_errors=$((TOTAL_ERRORS - last_error_count))
            if [[ "$new_errors" -gt 0 ]]; then
                echo -e "${RED}[$(date '+%H:%M:%S')] 检测到 $new_errors 个新错误${NC}"
            fi
            
            last_size=$current_size
        fi
        
        # 定期输出摘要
        if [[ $((iteration % 60)) -eq 0 ]] && [[ $iteration -gt 0 ]]; then
            echo -e "${DIM}[$(date '+%H:%M:%S')] 累计: $TOTAL_LINES 行, $TOTAL_ERRORS 错误, $TOTAL_WARNINGS 警告${NC}"
        fi
        
        sleep "$INTERVAL"
    done
}

# 实时监控中追踪错误数
last_error_count=0

# ============================================================
# 主函数
# ============================================================
main() {
    # 解析命令行参数
    while [[ $# -gt 0 ]]; do
        case "$1" in
            -f|--file)
                TARGET_FILE="$2"
                shift 2
                ;;
            -o|--once)
                SCAN_MODE="once"
                shift
                ;;
            -w|--watch)
                SCAN_MODE="watch"
                shift
                ;;
            -i|--interval)
                INTERVAL="$2"
                shift 2
                ;;
            -p|--patterns)
                PATTERNS_FILE="$2"
                shift 2
                ;;
            -s|--since)
                SINCE="$2"
                shift 2
                ;;
            -l|--level)
                SEVERITY_FILTER="$2"
                shift 2
                ;;
            -n|--lines)
                SHOW_LINES="$2"
                shift 2
                ;;
            -t|--threshold)
                THRESHOLD_COUNT="$2"
                shift 2
                ;;
            -F|--format)
                OUTPUT_FORMAT="$2"
                shift 2
                ;;
            --output)
                REPORT_FILE="$2"
                shift 2
                ;;
            --report)
                SCAN_MODE="report"
                if [[ "$2" =~ ^[0-9]+[dhm]$ ]]; then
                    REPORT_GENERATION_TIME="$2"
                    shift 2
                else
                    REPORT_GENERATION_TIME="24h"
                    shift
                fi
                ;;
            --webhook|-W)
                NOTIFY_WEBHOOK="$2"
                shift 2
                ;;
            -d|--dry-run)
                DRY_RUN=true
                shift
                ;;
            -h|--help)
                show_help
                exit 0
                ;;
            -v|--version)
                show_version
                exit 0
                ;;
            --no-color)
                NO_COLOR=true
                shift
                ;;
            --logfile)
                LOG_FILE="$2"
                shift 2
                ;;
            -c|--config)
                CONFIG_FILE="$2"
                shift 2
                ;;
            *)
                echo -e "${RED}未知选项: $1${NC}" >&2
                show_help
                exit 1
                ;;
        esac
    done
    
    # 验证必需参数
    if [[ "$SCAN_MODE" != "report" ]] && [[ -z "$TARGET_FILE" ]]; then
        echo -e "${RED}错误: 必须指定日志文件 (-f)${NC}" >&2
        show_help
        exit 1
    fi
    
    # 设置默认值
    : "${LOG_FILE:=${LOG_DIR}/logxray.log}"
    
    # 加载配置
    load_config
    
    # 初始化
    SCAN_START_TIME=$(date '+%Y-%m-%d %H:%M:%S')
    
    # 根据模式执行
    case "$SCAN_MODE" in
        once)
            load_patterns
            scan_files "$TARGET_FILE"
            
            case "$OUTPUT_FORMAT" in
                json)    generate_json_report ;;
                summary) generate_summary ;;
                *)       generate_text_report ;;
            esac
            
            # 保存报告
            if [[ -n "$REPORT_FILE" ]] || [[ "$DRY_RUN" != "true" ]]; then
                save_report "$OUTPUT_FORMAT" "$REPORT_FILE"
            fi
            ;;
        
        watch)
            load_patterns
            run_watch_mode
            ;;
        
        report)
            generate_historical_report "${REPORT_GENERATION_TIME:-24h}"
            ;;
    esac
    
    tool_log "INFO" "分析完成"
}

main "$@"
