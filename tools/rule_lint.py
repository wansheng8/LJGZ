#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""规则静态语法与语义完备性检查 (rule_lint)。

一、静态语法验证 (带文件:行号):
  · 容错解析 (复用 ljgz.parser.parse_line), 单行失败不中断整体流程
  · 不可解析行 / 未知修饰符 / 空修饰符 / 重复修饰符
  · hosts 行格式违规 (协议头、路径、通配符、非法域名)
  · 元素隐藏选择器为空或括号不配对

二、语义完备性:
  · 死规则: 空模式、纯锚点/纯通配模式、空正则
  · 重复与近似重复: 完全相同的行、模式相同仅修饰符顺序不同
  · 冗余通配符: 非正则模式中的连续 `**`
  · 版本 diff (--baseline): 新增/移除规则统计, 新增例外覆盖既有拦截时告警

用法:
    python tools/rule_lint.py output/all.txt
    python tools/rule_lint.py new.txt --baseline old.txt --json lint.json
退出码: 0 通过; 1 超过门限; 2 输入/IO 错误。
"""
from __future__ import annotations

import argparse
import json
import os
import re
import sys
from collections import Counter
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Set

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

import merge_filters as mf  # noqa: E402
from ljgz.parser import _find_cosmetic  # noqa: E402

# 每个类别最多保留的问题样本 (计数仍然是全量的)
MAX_ISSUES = 200

CATEGORIES = ("invalid", "unknown", "dead", "duplicate", "wildcard", "regression")

_IPV4_PREFIX = re.compile(r"^(?:\d{1,3}\.){3}\d{1,3}(?:\s|$)")
_ERROR_HINT = re.compile(r"^(?:https?|ftp)://", re.IGNORECASE)
# 纯锚点/纯通配模式: 不含任何可匹配的字面字符
_EMPTY_PATTERN = re.compile(r"^[|^*]*$")


@dataclass
class Issue:
    cat: str
    path: str
    lineno: int
    text: str
    message: str


@dataclass
class Report:
    path: str
    lines: int = 0
    rules: int = 0
    comments: int = 0
    counts: Counter = field(default_factory=Counter)
    issues: List[Issue] = field(default_factory=list)
    raws: Set[str] = field(default_factory=set)
    # raw -> (kind, domain, modifiers)。modifiers 参与例外覆盖回归判定:
    # 带收窄性修饰符的例外只放行部分流量, 不构成对整域拦截的覆盖。
    exceptions: Dict[str, tuple] = field(default_factory=dict)
    blocked_domains: Set[str] = field(default_factory=set)


def _add_issue(rep: Report, cat: str, lineno: int, text: str, message: str) -> None:
    rep.counts[cat] += 1
    if rep.counts[cat] <= MAX_ISSUES:
        rep.issues.append(Issue(cat, rep.path, lineno, text, message))


def _balanced(selector: str) -> bool:
    """选择器/参数里的 ()[] 是否配对; 跳过转义与引号字符串。"""
    pairs = {"(": ")", "[": "]"}
    stack: List[str] = []
    quote = ""
    i = 0
    while i < len(selector):
        c = selector[i]
        if c == "\\":
            i += 2
            continue
        if quote:
            if c == quote:
                quote = ""
        elif c in ("'", '"'):
            quote = c
        elif c in pairs:
            stack.append(pairs[c])
        elif c in (")", "]"):
            if not stack or stack.pop() != c:
                return False
        i += 1
    return not stack and not quote


def _invalid_reason(line: str) -> str:
    """给不可解析行一个人能看懂的原因。"""
    if line.startswith("@") and not line.startswith("@@"):
        return "例外规则必须以 @@ 开头"
    if _ERROR_HINT.match(line):
        return "规则不得以协议头开头"
    if _IPV4_PREFIX.match(line):
        return "hosts 行未提取到合法纯域名 (可能含协议/路径/通配符)"
    if _find_cosmetic(line) is not None:
        idx = _find_cosmetic(line)
        sep = next((x for x in mf.COSMETIC_SEPS if line.startswith(x, idx)), "")
        if sep and not line[idx + len(sep):].strip():
            return "元素隐藏规则缺少选择器"
        return "scriptlet/HTML 过滤参数括号不配对"
    return "无法解析的规则行"


def _mod_key(token: str) -> str:
    return token.strip().split("=", 1)[0].strip().lstrip("~").lower()


def _norm_mod_token(token: str) -> str:
    """修饰符键名大小写不敏感, 取值保持原样 (cookie 名/removeparam 值可能区分大小写)。"""
    key, sep, value = token.strip().partition("=")
    return key.strip().lower() + sep + value


def _sem_key(rule) -> str:
    mods = ",".join(sorted(
        _norm_mod_token(t) for t in mf._split_mods_raw(rule.modifiers) if t.strip()))
    return "%s|%s|%s|%s" % (rule.kind, rule.pattern, mods, ",".join(rule.domains))


# 例外修饰符中, 哪些是"收窄性"的 —— 即例外只放行整域拦截流量中的一部分,
# 因此不构成对既有整域拦截的语义覆盖 (回归)。
#
# 语义依据:
#   · ~third-party / ~3p / first-party / 1p: 例外只放行 first-party 请求,
#     第三方请求仍被拦 (AdGuard KB create-own-filters.md `$third-party`,
#     "this rule applies only to domain.com and its subdomains");
#     uBO 将 first-party ≡ ~third-party。
#   · strict1p / strict3p: 更严格的同源/跨源界定 (uBO Static-filter-syntax.md
#     `strict-first-party` / `strict-third-party`)。
#   · domain= / from= / sitekey= / ctag= / client= / denyallow=: 白名单限定到
#     特定上下文, 属收窄。
#   · 内容类型 (script/image/document/…)、$important、$csp 等不在此列:
#     @@||d^$document 确实放行该域整站文档, 仍视为对整域拦截的覆盖。
#
# 注意: 不能复用 _mod_key —— 它会剥掉前置 '~', 而 `third-party` (只拦第三方)
# 与 `~third-party` (放行 first-party) 语义相反, 必须区分。
_NARROWING_EXCEPTION_MODS = {
    "third-party", "3p", "first-party", "1p",
    "strict1p", "strict-first-party", "strict3p", "strict-third-party",
    "domain", "from", "sitekey", "ctag", "client", "denyallow",
}
# 否定型 party 修饰符: 只有带 '~' 时才是收窄 (仅放行 first-party);
# 不带 '~' 的 third-party/3p 限定的是第三方流量, 仍是部分覆盖, 不收窄。
_NEGATED_PARTY_MODS = {"third-party", "3p", "first-party", "1p"}


def _mod_key_kept_negation(token: str) -> str:
    """修饰符键名归一, 但保留前置 '~' (区别 third-party 与 ~third-party)。"""
    key = token.strip().split("=", 1)[0].strip().lower()
    if key.startswith("~"):
        return "~" + key[1:]
    return key


def _is_narrowing_exception(mods: str) -> bool:
    """例外带收窄性修饰符时为 True —— 只放行部分流量, 不算覆盖整域拦截。"""
    for token in mf._split_mods_raw(mods):
        if not token.strip():
            continue
        key = _mod_key_kept_negation(token)
        negated = key.startswith("~")
        base = key[1:] if negated else key
        if base in _NEGATED_PARTY_MODS:
            # 仅否定型 (~third-party / ~3p) 才收窄
            if negated:
                return True
            continue
        if base in _NARROWING_EXCEPTION_MODS:
            return True
    return False


def _check_kept(rep: Report, lineno: int, raw: str, rule) -> None:
    """语法合法的规则: 未知/空/重复修饰符、死规则、冗余通配符、选择器。"""
    if rule.modifiers:
        raw_parts = mf._split_mods_raw(rule.modifiers)
        keys = []
        for part in raw_parts:
            if not part.strip():
                _add_issue(rep, "invalid", lineno, raw, "修饰符中存在空 token (连续逗号)")
                continue
            key = _mod_key(part)
            if key and key not in mf._OFFICIAL_MODS:
                _add_issue(rep, "unknown", lineno, raw,
                           "未知修饰符 $%s (客户端会丢弃整行)" % key)
            keys.append(key)
        dup = [k for k, n in Counter(keys).items() if k and n > 1]
        if dup:
            _add_issue(rep, "invalid", lineno, raw,
                       "修饰符重复: " + ", ".join(sorted(set(dup))))

    if rule.kind in (mf.K_NETWORK, mf.K_EXCEPTION):
        pattern = rule.pattern.strip()
        # 无模式但有修饰符是合法的 uBO/ABP 全局规则 (如 $cookie=/^_ga/),
        # 只有"既无模式又无修饰符"或纯锚点/纯通配才是不可能命中的死规则。
        if not rule.modifiers and (not pattern or _EMPTY_PATTERN.match(pattern)):
            _add_issue(rep, "dead", lineno, raw, "空模式或纯锚点/纯通配模式, 不会命中有效 URL")
        elif pattern.startswith("/") and pattern.endswith("/") and len(pattern) <= 2:
            _add_issue(rep, "dead", lineno, raw, "空正则模式")
        elif not (pattern.startswith("/") and pattern.endswith("/")) and "**" in pattern:
            _add_issue(rep, "wildcard", lineno, raw, "模式包含连续通配符 **, 属冗余写法")

    if rule.kind == mf.K_COSMETIC:
        idx = _find_cosmetic(raw)
        if idx is not None:
            sep = next((x for x in mf.COSMETIC_SEPS if raw.startswith(x, idx)), "")
            selector = raw[idx + len(sep):]
            if sep in ("##", "#@#") and not selector.startswith(("+js", "^")):
                if not _balanced(selector):
                    _add_issue(rep, "invalid", lineno, raw,
                               "元素隐藏选择器 ()[] 不配对")


def scan(path: str) -> Report:
    rep = Report(path=path)
    first_raw: Dict[str, int] = {}
    first_sem: Dict[str, int] = {}
    try:
        with open(path, "r", encoding="utf-8-sig") as fh:
            lines = fh.readlines()
    except UnicodeDecodeError:
        with open(path, "r", encoding="latin-1") as fh:
            lines = fh.readlines()
    except OSError as exc:
        raise SystemExit("无法读取 %s: %s" % (path, exc))

    for lineno, line in enumerate(lines, 1):
        rep.lines += 1
        s = line.strip().lstrip("\ufeff")
        if not s:
            continue
        # 例外规则的唯一合法前缀是 @@; 单个 @ 会被客户端当成普通子串模式,
        # 但 URL 不以 @ 开头, 实际永远不会命中。
        if s.startswith("@") and not s.startswith("@@"):
            _add_issue(rep, "invalid", lineno, s, "例外规则必须以 @@ 开头")
            continue
        rule = mf.parse_line(s)
        if rule.kind in (mf.K_COMMENT, mf.K_HEADER, mf.K_PREPROC):
            rep.comments += 1
            continue
        if rule.kind == mf.K_INVALID or rule.dropped:
            _add_issue(rep, "invalid", lineno, s, _invalid_reason(s))
            continue

        rep.rules += 1
        _check_kept(rep, lineno, s, rule)

        if s in rep.raws:
            _add_issue(rep, "duplicate", lineno, s,
                       "与第 %d 行完全相同" % first_raw[s])
        else:
            rep.raws.add(s)
            first_raw[s] = lineno
            # 元素隐藏规则的 Rule.pattern 为空, 语义键会把所有选择器折叠成
            # 同一条, 只能依赖上面的完全重复检测。
            if rule.kind != mf.K_COSMETIC:
                key = _sem_key(rule)
                if key in first_sem:
                    _add_issue(rep, "duplicate", lineno, s,
                               "与第 %d 行语义重复 (修饰符顺序不同)" % first_sem[key])
                else:
                    first_sem[key] = lineno

        if rule.kind == mf.K_EXCEPTION:
            rep.exceptions[s] = (rule.kind, rule.domain, rule.modifiers)
        elif rule.kind == mf.K_DOMAIN:
            # 只用"整域拦截"判定例外覆盖回归: 窄规则 (||d^$script、路径规则)
            # 与 $document 例外并不冲突, 计入会把正常新增例外误报成回退。
            rep.blocked_domains.update(rule.domains)
    return rep


def _diff(new: Report, old: Report) -> dict:
    added = new.raws - old.raws
    removed = old.raws - new.raws
    regressions = []
    for raw in sorted(added):
        kind, domain, mods = new.exceptions.get(raw, ("", "", ""))
        if kind != mf.K_EXCEPTION or not domain:
            continue
        # 带收窄性修饰符的例外只放行部分流量 (如 ~third-party 只放行 first-party),
        # 第三方请求仍被既有整域拦截命中 → 不构成语义回退。
        if _is_narrowing_exception(mods):
            continue
        # `@@||sub.ads.com^` 同样会放行被 `||ads.com^` 拦截的子域, 因此要沿
        # 祖先链判断, 不能只比对完全相同的域名 (否则漏掉最常见的一类回退)。
        parts = domain.split(".")
        if any(".".join(parts[k:]) in old.blocked_domains
               for k in range(len(parts))):
            regressions.append(raw)
    return {"added": len(added), "removed": len(removed),
            "regressions": regressions}


def _render(rep: Report) -> None:
    print("%s: %d 行 | 规则 %d | 注释/头部 %d"
          % (rep.path, rep.lines, rep.rules, rep.comments))
    if not any(rep.counts.values()):
        print("  OK: 未发现语法或语义问题")
        return
    print("  " + " | ".join("%s %d" % (c, rep.counts[c]) for c in CATEGORIES))
    for issue in rep.issues:
        print("  [%s] %s:%d: %s — %s"
              % (issue.cat, issue.path, issue.lineno, issue.message, issue.text[:120]))


def _json_payload(rep: Report, diff: Optional[dict]) -> dict:
    payload = {
        "source": rep.path,
        "lines": rep.lines,
        "rules": rep.rules,
        "comments": rep.comments,
        "counts": {c: rep.counts[c] for c in CATEGORIES},
        "issues": [
            {"category": i.cat, "line": i.lineno, "text": i.text, "message": i.message}
            for i in rep.issues
        ],
    }
    if diff is not None:
        payload["diff"] = diff
    return payload


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description="规则静态语法与语义完备性检查")
    ap.add_argument("files", nargs="+", help="待检查的规则文件")
    ap.add_argument("--baseline", help="基线版本文件, 启用 diff 与例外覆盖回归检测")
    ap.add_argument("--json", dest="json_path", help="把结果写入 JSON 文件")
    ap.add_argument("--max-invalid", type=int, default=0)
    ap.add_argument("--max-unknown", type=int, default=0)
    ap.add_argument("--max-dead", type=int, default=0)
    ap.add_argument("--max-duplicate", type=int, default=0)
    ap.add_argument("--max-wildcard", type=int, default=0)
    ap.add_argument("--max-regression", type=int, default=-1,
                    help="新增例外覆盖既有拦截的告警上限 (默认 -1 = 只报告不阻断)")
    ap.add_argument("--max-removed", type=int, default=-1,
                    help="相对基线的移除规则数上限 (默认 -1 = 不限)")
    ap.add_argument("--max-removed-ratio", type=float, default=None,
                    help="移除规则占基线规则数的比例上限, 如 0.2 (默认不限)")
    args = ap.parse_args(argv)

    limits = {
        "invalid": args.max_invalid,
        "unknown": args.max_unknown,
        "dead": args.max_dead,
        "duplicate": args.max_duplicate,
        "wildcard": args.max_wildcard,
    }
    old = scan(args.baseline) if args.baseline else None

    failed = False
    payloads = []
    for path in args.files:
        rep = scan(path)
        diff = _diff(rep, old) if old else None
        _render(rep)
        if diff is not None:
            print("  diff: 新增 %d / 移除 %d / 例外覆盖回归 %d"
                  % (diff["added"], diff["removed"], len(diff["regressions"])))
            for raw in diff["regressions"][:MAX_ISSUES]:
                print("  [regression] 新增例外可能覆盖既有拦截: " + raw[:160])
            if args.max_regression >= 0 and len(diff["regressions"]) > args.max_regression:
                failed = True
            base_rules = old.rules if old and old.rules else 0
            ratio = (diff["removed"] / base_rules) if base_rules else 0.0
            diff["removed_ratio"] = round(ratio, 6)
            if args.max_removed >= 0 and diff["removed"] > args.max_removed:
                failed = True
                print("::error title=rule_lint::移除规则数 %d 超过门限 %d"
                      % (diff["removed"], args.max_removed))
            if args.max_removed_ratio is not None and ratio > args.max_removed_ratio:
                failed = True
                print("::error title=rule_lint::移除规则占比 %.2f%% (%d/%d) "
                      "超过门限 %.2f%%"
                      % (ratio * 100, diff["removed"], base_rules,
                         args.max_removed_ratio * 100))
        payloads.append(_json_payload(rep, diff))
        for cat, limit in limits.items():
            if rep.counts[cat] > limit:
                failed = True
                print("::error title=rule_lint::%s 的 %s 数量 %d 超过门限 %d"
                      % (path, cat, rep.counts[cat], limit))

    if args.json_path:
        out = payloads[0] if len(payloads) == 1 else {"files": payloads}
        with open(args.json_path, "w", encoding="utf-8") as fh:
            json.dump(out, fh, ensure_ascii=False, indent=2)
        print("JSON 已写入 " + args.json_path)

    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
