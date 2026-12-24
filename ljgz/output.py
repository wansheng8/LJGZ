from __future__ import annotations

import os
import re
from datetime import datetime, timedelta, timezone
from glob import glob
from typing import Dict, Iterable, List, Optional

from . import dialects
from .merger import MergeResult

# ---------------------------------------------------------------------------
# 5. 输出层: write_outputs
# ---------------------------------------------------------------------------

# 北京时间 (开发文案: "时间对接北京时间")
BJT = timezone(timedelta(hours=8))

# ABP 兼容客户端 (Adblock Plus 等) 严格要求的首行语法声明
ABP_HEADER = "[Adblock Plus 2.0]"


def now_bjt() -> str:
    return datetime.now(BJT).strftime("%Y-%m-%d %H:%M:%S +0800")


def _header_lines(title: str, now: str, count: int, kind: str,
                  abp: bool = False) -> List[str]:
    title = title or "AdFilter Merge Base"   # 空 → 默认; 非空不作二次包装
    # 标题里的换行/制表符会把下一行变成未注释的规则 (config 可控), 清掉。
    title = re.sub(r"[\x00-\x1f\x7f]+", " ", title).strip()
    head = [ABP_HEADER] if abp else []       # ABP/uBO/AdGuard 认首行语法声明
    return head + [
        f"! Title: {title} · {kind}",
        f"! Description: 多上游广告过滤规则自动合并 (去重/归并/例外保护) — {kind}",
        "! Homepage: https://github.com/wansheng8/LJGZ",
        "! Licence: 各上游列表许可证的并集, 见 README 致谢部分",
        f"! Version: {now}",
        f"! Last Modified: {now} (北京时间 UTC+8)",
        "! Expires: 12 hours",
        f"! Rules: {count}",
        "",
    ]


def _write(path: str, lines: Iterable[str]) -> None:
    with open(path, "w", encoding="utf-8", newline="\n") as f:
        f.write("\n".join(lines).rstrip("\n") + "\n")


def _chunk_by_bytes(lines: List[str], *, max_bytes: int) -> List[List[str]]:
    """把行列表切成若干卷, 每卷字节数 (含换行) ≤ max_bytes; 保持行序。"""
    chunks, cur, cur_bytes = [], [], 0
    for ln in lines:
        cost = len(ln.encode("utf-8")) + 1
        if cur and cur_bytes + cost > max_bytes:
            chunks.append(cur)
            cur, cur_bytes = [], 0
        cur.append(ln)
        cur_bytes += cost
    if cur:
        chunks.append(cur)
    return chunks


def _write_variant(outdir: str, title: str, now: str, name: str, kind: str,
                   body: List[str], max_part_bytes: int,
                   paths: Dict[str, str]) -> List[str]:
    """写 <name>.txt; 超过 max_part_bytes 时切 <name>-part-NN.txt。

    返回分卷文件名列表 (不分卷则为空)。body 已按目标客户端方言归一。
    """
    for old in glob(os.path.join(outdir, f"{name}-part-*.txt")):
        os.remove(old)                      # 卷数可能变少, 先清上一轮遗留
    p = os.path.join(outdir, name + ".txt")
    paths[name] = p
    _write(p, _header_lines(title, now, len(body), kind, abp=True) + body)
    parts: List[str] = []
    if os.path.getsize(p) > max_part_bytes:
        chunks = _chunk_by_bytes(body, max_bytes=max_part_bytes - 4096)
        for ix, chunk in enumerate(chunks, 1):
            key = f"{name}-part-{ix:02d}"
            paths[key] = os.path.join(outdir, key + ".txt")
            parts.append(key + ".txt")
            _write(paths[key],
                   _header_lines(title, now, len(chunk),
                                 f"{kind} 分卷 {ix}/{len(chunks)}", abp=True)
                   + chunk)
    return parts


# ---------------------------------------------------------------------------
# 5.1 徽章文件: shields.io endpoint JSON + 本地静态 SVG (墙内可见, 不依赖外站)
# ---------------------------------------------------------------------------

def _fmt_wan(n: int) -> str:
    """449997 → '45.0万'; 123 → '123' (不足一万显示原数)。"""
    if n < 10000:
        return str(n)
    return f"{n / 10000:.1f}万"


def _strip_tz_bjt(now: str) -> str:
    """"2026-09-27 02:41:00 +0800" → "2026-09-27 02:41"。"""
    return now.split("+")[0].strip()[:16]


def _text_w(s: str, fs: int = 11) -> int:
    """估算文本像素宽 (CJK 全宽, 其余按比例)。"""
    import unicodedata
    w = 0.0
    for ch in s:
        if unicodedata.east_asian_width(ch) in ("W", "F"):
            w += fs
        elif ch == " ":
            w += fs * 0.36
        elif ch in "·|-–/:.":
            w += fs * 0.40
        elif ch.isdigit() or ch.isupper():
            w += fs * 0.66
        else:
            w += fs * 0.55
    return int(round(w))


def _svg_badge(label: str, message: str, color: str) -> str:
    """生成 shields 风格的静态 SVG 徽章 (双段圆角矩形)。color 为无 # 的 hex。"""
    fs, pad, H = 11, 11, 20
    lw = _text_w(label, fs) + pad * 2
    mw = _text_w(message, fs) + pad * 2
    W = lw + mw
    AMP, LT, GT, QUOT = chr(38), chr(60), chr(62), chr(34)

    def esc(s: str) -> str:
        return (s.replace(AMP, AMP + "amp;").replace(LT, AMP + "lt;")
                .replace(GT, AMP + "gt;").replace(QUOT, AMP + "quot;"))
    font = ("Segoe UI, PingFang SC, Hiragino Sans GB, Microsoft YaHei, "
            "Helvetica, Arial, sans-serif")
    return (
        f'<svg xmlns="http://www.w3.org/2000/svg" width="{W}" height="{H}" '
        f'role="img" aria-label="{esc(label)}: {esc(message)}">'
        f'<title>{esc(label)}: {esc(message)}</title>'
        f'<clipPath id="c"><rect width="{W}" height="{H}" rx="6"/></clipPath>'
        f'<g clip-path="url(#c)">'
        f'<rect width="{lw}" height="{H}" fill="#24292f"/>'
        f'<rect x="{lw}" width="{mw}" height="{H}" fill="#{color}"/>'
        f'<text x="{pad}" y="14.5" font-family="{font}" font-size="{fs}" '
        f'font-weight="600" fill="#ffffff">{esc(label)}</text>'
        f'<text x="{lw + pad}" y="14.5" font-family="{font}" font-size="{fs}" '
        f'font-weight="700" fill="#ffffff">{esc(message)}</text>'
        f'</g></svg>'
    )


def write_badge_files(outdir: str, stats: dict, now: str,
                      domains_lines: Optional[int] = None) -> Dict[str, str]:
    """生成 output/badge-*.json (shields endpoint) 与 badge-*.svg (README 直用)。

    domains_lines: hosts/domains 的实际行数 (去重后的主机名数)。徽章取自它,
    而不是折叠后的 all.txt 域名规则数 —— 用户订阅的是 domains.txt, 拿徽章
    数字去数文件行数必须对得上。
    """
    import json as _json

    os.makedirs(outdir, exist_ok=True)
    domains = domains_lines if domains_lines is not None \
        else stats.get("domains_unique", 0)
    rules = sum(stats.get(k, 0) for k in
                ("domains_unique", "network_unique",
                 "cosmetic_unique", "exceptions_unique"))
    updated = _strip_tz_bjt(now)
    specs = [
        ("rules",   "规则总数",     _fmt_wan(rules),   "10b981"),
        ("domains", "拦截域名",     _fmt_wan(domains), "3b82f6"),
        ("updated", "北京时间更新", updated,           "f59e0b"),
    ]
    paths: Dict[str, str] = {}
    for key, label, message, color in specs:
        endpoint = {"schemaVersion": 1, "label": label, "message": message,
                    "color": color, "cacheSeconds": 3600}
        jpath = os.path.join(outdir, f"badge-{key}.json")
        with open(jpath, "w", encoding="utf-8", newline="\n") as f:
            _json.dump(endpoint, f, ensure_ascii=False)
        paths[f"badge-{key}"] = jpath
        spath = os.path.join(outdir, f"badge-{key}.svg")
        with open(spath, "w", encoding="utf-8", newline="\n") as f:
            f.write(_svg_badge(label, message, color))
    # 固定信息徽章 (无数据依赖)
    for key, label, message, color in [
        ("cadence", "更新节奏", "每日 08:00 / 20:00", "8b5cf6"),
        ("compat",  "兼容",     "ABP · uBO · AdGuard · AGH · Pi-hole", "0891b2"),
    ]:
        with open(os.path.join(outdir, f"badge-{key}.svg"), "w",
                  encoding="utf-8", newline="\n") as f:
            f.write(_svg_badge(label, message, color))
    return paths


def _ubol_extra(ubo_body: List[str], exclude: Optional[set] = None) -> List[str]:
    """从 ubo_body 挑出 uBOL 能兑现、且不占/少占 DNR 预算的规则。

    依据 uBOL 2026.1103.1743 的编译管线 (js/offscreen/compile-filters.js)：
      · 网络规则 → declarativeNetRequest 规则 (整域块被合并; 1 条 urlFilter = 1 条 DNR)
      · 域名级元素隐藏 (## / #@#) 与域名级 scriptlet (##+js) → content script / userscript, 不占 DNR
      · 通用(无域名)元素隐藏、##^、#$#、#%#、#?# → uBOL 不支持或对非信任列表丢弃
    网络例外 (@@) 与上游 $important 各 1 条 = 1 条 DNR，实测合计 ~1 万条，仍在 30,000 预算内。
    exclude 里的行(即 adguard_blocks 整域块)已由调用方提供，不再重复。
    """
    out = []
    for ln in ubo_body:
        if not ln or ln[0] in "![":
            continue
        if exclude and ln in exclude:
            continue
        if ln.startswith("/"):
            # /regex/ 形式：uBOL 会把它编译成 DNR 的 regexFilter。Chrome 的 RE2 不支持
            # lookaround/反向引用，且编译后 >2KB 的 regex 规则也会被拒——实测 214 条
            # regex 里 41 条非法，导致整批 updateDynamicRules 被拒、用户规则 0 条生效。
            # 故 ubol 层一律不收 regex 规则（uBO 本身的 regex 语义也以 RE2 为准）。
            continue
        if ln.startswith("@@"):
            out.append(ln)                          # 网络例外: 整域块别误杀站点
            continue
        if "#" not in ln and "$important" in ln:
            if ln.startswith("||") and ln.endswith("$important"):
                host = ln[2:-len("$important")]
                if exclude and ("||%s^$important" % host) in exclude:
                    continue    # 与整域块 ||host^$important 语义重复 (rule_lint: 修饰符顺序不同)
            out.append(ln)                          # 上游 $important 强拦
            continue
        if "#" not in ln and "domain=" in ln:
            # v3: 带 $domain= 的站点限定拦截 —— uBOL 能把它编译成 DNR 的
            # requestDomains/initiatorDomains 条件 (1 条 = 1 条 DNR, 实测 6,125 条
            # → DNR 9,744 → 13,700, 仍远低于 30,000 预算)。缺了这一层, uBOL 对
            # "只在某些站点上拦" 的规则 (基准站探针 / 站点特化规则) 全部失守。
            out.append(ln)
            continue
        if "##+js(" in ln:
            if not ln.startswith("##+js("):
                out.append(ln)                      # 域名级 scriptlet
            continue
        if "##^" in ln or "#$#" in ln or "#$?#" in ln:
            continue
        if "##" in ln or "#@#" in ln:
            if not ln.startswith(("##", "#@#")):
                out.append(ln)                      # 域名级元素隐藏 / 例外
    return out


def write_outputs(res: MergeResult, outdir: str, *, title: str,
                  now: Optional[str] = None,
                  max_part_bytes: int = 18_000_000) -> Dict[str, str]:
    """把 MergeResult 写出为各类订阅文件, 返回 {用途: 路径} 映射。

    · all.txt: 全格式 (域名拦截 + 网络规则 + 元素隐藏 + 例外), AdGuard 超集
    · ubo.txt / abp.txt: 由 all.txt 派生, 只保留该客户端认得的语法
    · ubol.txt: uBlock Origin Lite (MV3) 专用 —— 只有整域块 + 白名单例外。
      uBOL 把导入列表编译成 declarativeNetRequest 动态规则, Chromium 上限
      MAX_NUMBER_OF_DYNAMIC_RULES=30000 (Chrome 扩展文档); 整域块会被合并
      (1.3M 条 ||d^ → 实测 22 条 DNR), 非整域网络规则 1 条 = 1 条 DNR,
      所以这个产物只放整域层, 路径层交给 uBOL 内置的 EasyList/uBO filters。
    · adguard.txt: AdGuard Home DNS 订阅
    · hosts.txt / domains.txt / whitelist.txt: DNS 层与纯域名
    *-part-*.txt: 正文按 max_part_bytes 切卷, 每卷自带完整头部 (含
    [Adblock Plus 2.0] 首行), 多卷全部订阅 == 完整文件; 用于绕过
    jsDelivr 20MB 单文件上限。
    """
    os.makedirs(outdir, exist_ok=True)
    now = now or now_bjt()

    n_all = (len(res.all_blocks) + len(res.all_network)
             + len(res.all_cosmetic) + len(res.all_exceptions))
    n_dns = len(res.adguard_dns)
    n_hosts = len(res.hosts)
    n_dom = len(res.domains)

    paths = {}

    all_body = res.all_blocks + res.all_network + res.all_cosmetic + res.all_exceptions
    # 清理上一轮遗留的分卷文件 (本轮可能不再产生, 或卷数减少)
    for old in glob(os.path.join(outdir, "all-part-*.txt")):
        os.remove(old)
    paths["all"] = os.path.join(outdir, "all.txt")
    _write(paths["all"],
           _header_lines(title, now, n_all, "全格式", abp=True) + all_body)

    # CDN 分卷 (jsDelivr 单文件 <20MB)
    all_parts: List[str] = []
    all_path_size = os.path.getsize(paths["all"])
    if all_path_size > max_part_bytes:
        chunks = _chunk_by_bytes(all_body, max_bytes=max_part_bytes - 4096)
        for ix, chunk in enumerate(chunks, 1):
            key = f"all-part-{ix:02d}"
            paths[key] = os.path.join(outdir, key + ".txt")
            all_parts.append(key + ".txt")
            _write(paths[key],
                   _header_lines(title, now, len(chunk),
                                 f"全格式 分卷 {ix}/{len(chunks)}", abp=True)
                   + chunk)

    paths["adguard"] = os.path.join(outdir, "adguard.txt")
    _write(paths["adguard"],
           _header_lines(title, now, n_dns, "AdGuard Home DNS", abp=True)
           + res.adguard_dns)

    paths["hosts"] = os.path.join(outdir, "hosts.txt")
    hosts_lines = []
    for ln in _header_lines(title, now, n_hosts, "hosts"):
        hosts_lines.append("# " + ln[2:] if ln.startswith("! ") else ln)
    _write(paths["hosts"], hosts_lines + res.hosts)

    paths["domains"] = os.path.join(outdir, "domains.txt")
    dom_head = [("# " + ln[2:]) if ln.startswith("! ") else ln
                for ln in _header_lines(title, now, n_dom, "纯域名")]
    _write(paths["domains"], dom_head + res.domains)

    paths["whitelist"] = os.path.join(outdir, "whitelist.txt")
    # 内容是 ABP 例外规则 (@@...), 按订阅格式写: ABP 头 + ! 注释
    _write(paths["whitelist"],
           _header_lines(title, now, len(res.whitelist), "DNS 白名单", abp=True)
           + res.whitelist)

    # 分客户端方言: all.txt 是 AdGuard 超集, uBO/ABP 各自丢掉不认的语法
    # (依据见 ljgz/dialects.py 头部三份官方文档)
    ubo_body, ubo_stats = dialects.to_ubo(all_body)
    abp_body, abp_stats = dialects.to_abp(all_body)
    # 方言归一后可能出现重复 (同一个 scriptlet 的 `##+js` 与 `#%#//scriptlet`
    # 两种写法都转成 `##+js(...)`) → 按首次出现顺序去重
    ubo_body = list(dict.fromkeys(ubo_body))
    abp_body = list(dict.fromkeys(abp_body))
    ubo_parts = _write_variant(outdir, title, now, "ubo", "uBlock Origin",
                               ubo_body, max_part_bytes, paths)
    abp_parts = _write_variant(outdir, title, now, "abp", "Adblock Plus",
                               abp_body, max_part_bytes, paths)
    # uBO Lite (MV3) 专用订阅: 整域块 + 网络例外 + 域名级元素隐藏/scriptlet。
    # uBOL 2026.1103.1743 自带编译器实测: 整域块被合并成 22 条 DNR; 例外/路径规则
    # 1 条 = 1 条 DNR; 元素隐藏与 scriptlet 走 content script/userscript 不占 DNR。
    # 合计 ~1.49M 条 → ~10.3k 条 DNR ≤ 30,000; 对照 ubo-part-01..04 合计 53,835 条 DNR 会整批被拒。
    ubol_body = res.adguard_blocks + _ubol_extra(ubo_body, exclude=set(res.adguard_blocks))
    ubol_parts = _write_variant(outdir, title, now, "ubol",
                                "uBlock Origin Lite (MV3)",
                                ubol_body, max_part_bytes, paths)

    paths["stats"] = os.path.join(outdir, "stats.json")
    import json as _json
    # 分卷文件名随体积动态变化; 订阅页据此渲染分卷条目, 避免把卷数写死。
    res.stats["all_parts"] = all_parts
    res.stats["ubo_parts"] = ubo_parts
    res.stats["abp_parts"] = abp_parts
    res.stats["ubol_parts"] = ubol_parts
    res.stats["ubol_rules"] = sum(1 for ln in ubol_body
                                  if ln and not ln.startswith("!"))
    res.stats["ubo_rules"] = sum(1 for ln in ubo_body
                                 if ln and not ln.startswith("!"))
    res.stats["abp_rules"] = sum(1 for ln in abp_body
                                 if ln and not ln.startswith("!"))
    res.stats["ubo_dialect"] = ubo_stats.as_dict()
    res.stats["abp_dialect"] = abp_stats.as_dict()
    with open(paths["stats"], "w", encoding="utf-8", newline="\n") as f:
        _json.dump(res.stats, f, ensure_ascii=False, indent=2, sort_keys=True)

    paths.update(write_badge_files(outdir, res.stats, now,
                                   domains_lines=len(res.domains)))

    return paths
