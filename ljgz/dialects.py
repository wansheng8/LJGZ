"""分客户端方言构建: 从 AdGuard 超集 (all.txt) 派生 uBO / ABP 可用的子集。

依据的三份官方文档 (语法归属以它们为准, 不凭经验):

· uBO  https://github.com/gorhill/uBlock/wiki/Static-filter-syntax
       - "Supported options" 一表即选项白名单; 无 `$stealth` / `$cookie` /
         `$dnstype` / `$dnsrewrite` / `$app` / `$network` / `$hls` 等 AdGuard 或
         DNS 层专有项 (全表见 UBO_OPTIONS)
       - `#%#` / `#$#` / `#?#` 三种分隔符在 wiki 全文出现 0 次; 脚本注入的
         官方写法是 `##+js(...)`, 例外是 `#@#+js(...)`; 实测 uBO 的解析器
         (src/js/static-filtering-parser.js `extFlagsFromAnchor()`:
         `#%#` → AST_FLAG_EXT_SCRIPTLET_ADG) 也认 `#%#//scriptlet(...)`,
         但产物统一输出 `##+js(...)` 一种形态, 便于客户端日志与 CI 自检
       - **`#$#selector{decl}` 与 `{remove: true;}` uBO 会内部转换**:
         "uBO can transparently convert and use the AG CSS injection rules" /
         "`{ remove: true; }` will be converted to uBO's `:remove()` operator
         internally" → 这类规则原样保留, 不改写
       - `#?#` 未见于 wiki → 转成 `##` (纯 CSS / uBO procedural 均可解析),
         含 `:contains(` / `:-abp-*` 的 ABP 专有伪类则整条丢弃
       - 支持 `##^` HTML 过滤 与 `:style()` / `:remove()` 动作算子
· AdGuard https://adguard.com/kb/general/ad-filtering/create-own-filters/
       - `#%#//scriptlet(...)` / `#$#` / `#?#` / `##^` / `$stealth` / `$cookie`
       - 明确 "also support syntax of uBO and ABP" → all.txt 以 AdGuard 为超集
· ABP  https://adblockplus.org/filter-cheatsheet
       - 元素隐藏只有 `##` / `#@#`; 扩展 CSS 为 `#?#` (+ `:-abp-has()` /
         `:-abp-contains()` / `:-abp-properties()`)
       - `#$#` 是 **snippet** 分隔符 (不是 CSS 注入), 与本库语义冲突 → 丢弃
       - 无 `#%#` / `##^` / `:style()`; 选项表只有 document/elemhide/
         generichide/genericblock/third-party/first-party/domain/sitekey/
         资源类型, 无 removeparam/redirect/csp/all/stealth/cookie/to/header

转换策略一律"只删不改语义": 丢弃永远不会制造误拦, 只有等价改写才动手。
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Tuple

from .parser import (
    COSMETIC_SEPS,
    _find_cosmetic,
    _split_modifiers,
    _valid_cosmetic_prefix,
    parse_line,
    split_mod_tokens,
)

# ---------------------------------------------------------------------------
# 选项白名单 (逐项对照上面两份官方文档的选项表)
# ---------------------------------------------------------------------------

# uBO wiki 选项表 (Static-filter-syntax, 逐条 `#### \`name\`` 小节)
# 注: `_` 是 wiki 第 175 行 `- [_](#_-aka-noop) _(aka "noop")_` 的占位选项,
#     用于消除 `$removeparam=/.../ ` 与正则规则之间的歧义, 必须算官方选项;
#     `webrtc` 在 wiki 第 212 行已是删除线 (`~~$webrtc~~`), 故不列入。
UBO_OPTIONS = frozenset({
    "_",
    "1p", "first-party", "3p", "third-party",
    "all", "badfilter", "cname", "css", "stylesheet", "denyallow",
    "document", "doc", "domain", "from", "elemhide", "ehide", "font", "frame",
    "subdocument", "generichide", "ghide", "header", "image", "important",
    "inline-script", "inline-font", "ipaddress", "match-case", "media",
    "method", "object", "other", "permissions", "ping", "popunder", "popup",
    "script", "specifichide", "shide", "strict1p", "strict3p", "to", "top",
    "websocket", "xhr", "xmlhttprequest", "csp", "empty", "mp4", "redirect",
    "redirect-rule", "removeparam", "replace", "uritransform", "urlskip",
})

# ABP 选项表: 以 ABP 自己的解析器为准 (adblockpluscore lib/contentTypes.js 的键
#   + lib/filters/index.js:204-239 的 switch: match-case / domain / third-party /
#   sitekey / rewrite)。ABP 不认任何缩写: 没有 3p / 1p / first-party, 没有
#   object-subrequest (已在 ABP 4.x 移除, contentTypes 只剩 OBJECT) —— 这些由
#   ABP_RENAME 归一到 ABP 的写法。
#   `$csp=`  — ABP 3.1+, "Injects a Content Security Policy header into the response
#              for a page or frame the filter matches"; 例外规则带同一选项可覆盖
#   `$rewrite=` — ABP 3.5+, 写作 `abp-resource:name` (空占位资源)
#   `$header=`/`$responseheader=` — ABP 4.32+ 有 HEADER 类型, 语料里 0 条。
ABP_OPTIONS = frozenset({
    "document", "elemhide", "generichide",
    "genericblock", "third-party", "match-case", "domain", "sitekey",
    "image", "media", "object", "script", "stylesheet", "subdocument",
    "xmlhttprequest", "font", "websocket", "webrtc", "ping", "other",
    "popup", "csp", "rewrite", "header",
})

# 同一语义的别名改写: uBO / AdGuard 专有写法 → ABP 解析器认的写法。
# ABP 只有 `third-party` 与取反写法 `~third-party` 两种 (lib/filters/index.js:214);
# 条件词不认 `3p` / `1p` / `first-party`, 旧类型 `object-subrequest` 也没有。
# 改写时带 `~` 的取反要跟着翻 (见 _abp_rename_token)。
ABP_RENAME = {
    "from": "domain",
    "css": "stylesheet",
    "doc": "document",
    "ehide": "elemhide",
    "ghide": "generichide",
    "xhr": "xmlhttprequest",
    "frame": "subdocument",
    "3p": "third-party",
    "thirdparty": "third-party",
    "1p": "~third-party",
    "first-party": "~third-party",
    "firstparty": "~third-party",
    "object-subrequest": "object",
}


# ---------------------------------------------------------------------------
# ABP snippet 镜像: uBO/AdGuard scriptlet → ABP `#$#snippet` (反广告拦截反制由此进 abp.txt)
# ---------------------------------------------------------------------------
# ABP snippet 库 45 个 — 官方文档 help.adblockplus.org「Snippet filters tutorial」
# (adblock-plus-help-center/snippet-filters-tutorial, 2026-12-29 抓取: 每个小节
#  "Since: Adblock Plus x.y" 的 snippet 名)。
ABP_SNIPPETS = frozenset({
    "abort-current-inline-script", "abort-on-iframe-property-read",
    "abort-on-iframe-property-write", "abort-on-property-read",
    "abort-on-property-write", "array-override", "blob-override",
    "cookie-remover", "debug", "elements", "evaluator", "event-override",
    "freeze-element", "hide-if-canvas-contains", "hide-if-contains",
    "hide-if-contains-and-matches-style", "hide-if-contains-image",
    "hide-if-contains-similar-text", "hide-if-contains-visible-text",
    "hide-if-has-and-matches-style", "hide-if-labelled-by",
    "hide-if-matches-computed-xpath", "hide-if-matches-xpath",
    "hide-if-matches-xpath3", "hide-if-shadow-contains", "hide-if-svg-contains",
    "json-override", "json-prune", "map-override", "override-property-read",
    "prevent-element-src-loading", "prevent-listener", "prevent-window-open",
    "profile", "replace-argument", "replace-fetch-request",
    "replace-fetch-response", "replace-outbound-value", "replace-xhr-request",
    "replace-xhr-response", "simulate-mouse-event", "skip-video",
    "strip-fetch-query-parameter", "timer-override", "trace",
})

# uBO scriptlet 别名 → 规范名 (uBlock src/js/resources/*.js builtinScriptlets 的
# name / aliases 字段, master 2026-12-29 抓取; 只录与 ABP snippet 名有交集的)。
UBO_SCRIPTLET_ALIASES = {
    "aopr": "abort-on-property-read",
    "aopw": "abort-on-property-write",
    "acs": "abort-current-script",
    "acis": "abort-current-script",
    "abort-current-inline-script": "abort-current-script",
    "nowoif": "prevent-window-open",
    "no-window-open-if": "prevent-window-open",
    "window.open-defuser": "prevent-window-open",
}
# uBO 规范名 → ABP snippet 名 (两者改名的一对)
UBO_TO_ABP_SNIPPET = {"abort-current-script": "abort-current-inline-script"}


def _abp_quote(a: str) -> str:
    """ABP snippet 参数: 纯标识符原样, 其余(空白/$/引号/逗号等)包单引号。"""
    if a == "":
        return "''"
    if re.fullmatch(r"[A-Za-z0-9_.*-]+", a):
        return a
    return "'" + a + "'"


def _abp_snippet_from_js(dom: str, sep: str, body: str) -> Optional[str]:
    """uBO `dom##+js(name, args)` → ABP `dom#$#abp-name args`。

    仅当脚本名 (uBO 别名→规范名→ABP 名) 在 ABP snippet 库里才转换;
    `#@#+js(...)` ABP 没有 snippet 例外语法 → 不转。参数含单引号时不转 (ABP
    snippet 参数用单引号包裹, 内嵌单引号无法安全表达)。
    """
    if sep != "##" or dom in ("", "*") or not body.endswith(")"):
        return None
    parts = _split_args_quoted(body[4:-1])
    if not parts:
        return None
    name = parts[0].strip()
    canon = UBO_SCRIPTLET_ALIASES.get(name, name)
    abp_name = UBO_TO_ABP_SNIPPET.get(canon, canon)
    if abp_name not in ABP_SNIPPETS:
        return None
    args = []
    for a in parts[1:]:
        a = a.strip()
        if len(a) >= 2 and a[0] == a[-1] and a[0] in "'\"":
            a = a[1:-1]
        if "'" in a:
            return None
        args.append(_abp_quote(a))
    tail = (" " + " ".join(args)) if args else ""
    return f"{dom}#$#{abp_name}{tail}"


def _abp_snippet_from_scriptlet(dom: str, sep: str, body: str) -> Optional[str]:
    """AdGuard `dom#%#//scriptlet('name', 'a1', ...)` → ABP `dom#$#name a1 ...`。"""
    if sep != "#%#" or dom in ("", "*"):
        return None
    if not body.startswith("//scriptlet(") or not body.endswith(")"):
        return None
    parts = _split_args_quoted(body[len("//scriptlet("):-1])
    if not parts:
        return None
    n0 = parts[0].strip()
    if len(n0) >= 2 and n0[0] == n0[-1] and n0[0] in "'\"":
        n0 = n0[1:-1]
    canon = UBO_SCRIPTLET_ALIASES.get(n0, n0)
    abp_name = UBO_TO_ABP_SNIPPET.get(canon, canon)
    if abp_name not in ABP_SNIPPETS:
        return None
    args = []
    for a in parts[1:]:
        a = a.strip()
        if len(a) >= 2 and a[0] == a[-1] and a[0] in "'\"":
            a = a[1:-1]
        if "'" in a:
            return None
        args.append(_abp_quote(a))
    tail = (" " + " ".join(args)) if args else ""
    return f"{dom}#$#{abp_name}{tail}"


def _abp_rename_token(tok: str) -> Tuple[str, bool]:
    """把单个修饰符 token 改写成 ABP 解析器认的写法, 处理 `~` 取反与 `=value`。

    `~3p` → `~third-party`; `~1p` → `third-party` (双重取反抵消)。
    """
    neg = tok.startswith("~")
    body = tok[1:] if neg else tok
    val = None
    if "=" in body:
        body, val = body.split("=", 1)
    name = body.strip().lower()
    new = ABP_RENAME.get(name, name)
    if new == name:
        return tok, False
    if new.startswith("~"):
        new = new[1:] if neg else new
    elif neg:
        new = "~" + new
    return (new if val is None else f"{new}={val}"), True


def _idna_domain_value(val: str) -> Optional[str]:
    """`$domain=` 的值: 非 ASCII 域名转 punycode (ABP 只认 punycode,
    lib/filters/index.js:268-269 `filter_invalid_domain`)。失败返回 None。"""
    parts = []
    for p in val.split("|"):
        neg = p.startswith("~")
        host = p[1:] if neg else p
        if any(ord(ch) > 127 for ch in host):
            try:
                host = host.encode("idna").decode("ascii")
            except Exception:
                return None
        parts.append(("~" if neg else "") + host)
    return "|".join(parts)


def _abp_generic_too_short(pattern: str) -> bool:
    """ABP 对「无域上下文」URL 规则有最短长度限制 (adblockpluscore
    lib/filters/index.js:39/254-264: 4, 以 `|` 开头 +1, `||` 再 +1, 含 `*` 豁免)。"""
    if "*" in pattern:
        return False
    min_len = (4 + (1 if pattern.startswith("|") else 0)
                 + (1 if pattern.startswith("||") else 0))
    return 0 < len(pattern) < min_len

# ABP 无优先级概念, 但去掉 `$important` 语义不变 (仍拦, 例外仍优先) → 剥离而非丢弃
_ABP_STRIPPABLE = frozenset({"important"})

# ABP `#?#` 允许的扩展伪类 (cheatsheet 的 "Extended CSS" 一节)
_ABP_EXT_OK = re.compile(r":(-abp-has|-abp-contains|-abp-properties|has|contains|not)\(", re.I)
_ABP_EXT_BAD = re.compile(r":(style|remove|remove-attr|remove-class|xpath|matches-css|"
                          r"matches-attr|matches-prop|matches-path|has-text|upward|"
                          r"nth-ancestor|min-text-length|watch-attr|if|others)\(", re.I)

# 真不支持的 ABP 扩展伪类（:-abp-properties() 等）。`-abp-contains` / `contains` 经
# uBO 官方解析器 normalizedOperators 归一化为 has-text（static-filtering-parser.js:3330-3336），
# 在 _cosmetic_to_ubo() 里显式改写后放行。
_UBO_EXT_BAD = re.compile(r":-abp-", re.I)


def _paren_span(s: str, start: int) -> str:
    """返回 s[start]（`(` 之后）到与之配对的 `)` 之间的内容。"""
    depth, i = 1, start
    while i < len(s) and depth:
        if s[i] == "(":
            depth += 1
        elif s[i] == ")":
            depth -= 1
        i += 1
    return s[start:i - 1]


def _ubo_procedural_bad(s: str) -> bool:
    """uBO 解析器实测 flags=4 的两类 procedural 形态（写进 ubo.txt 会是死规则）：
      - `:has-text(...)` 的文本参数里带单/双引号（如 `We're`）；
      - `:is(...)` 内部嵌 procedural `:has()` / `:has-text()`。
    证据：tools/ubo_parse_probe.mjs 跑
      `a.com##p:has-text(We're)`、`a.com##p:is(span:has(b))` 均 flags=4。
    """
    for m in re.finditer(r":has-text\(", s, flags=re.I):
        if any(q in _paren_span(s, m.end()) for q in ("'", '"')):
            return True
    for m in re.finditer(r":is\(", s, flags=re.I):
        if re.search(r":has(?:-text)?\(", _paren_span(s, m.end()), flags=re.I):
            return True
    return False


@dataclass
class DialectStats:
    total: int = 0
    kept: int = 0
    converted: int = 0
    dropped: int = 0
    reasons: Dict[str, int] = field(default_factory=dict)

    def drop(self, why: str) -> None:
        self.dropped += 1
        self.reasons[why] = self.reasons.get(why, 0) + 1

    def as_dict(self) -> Dict[str, object]:
        return {"total": self.total, "kept": self.kept,
                "converted": self.converted, "dropped": self.dropped,
                "reasons": dict(sorted(self.reasons.items()))}


# ---------------------------------------------------------------------------
# 通用小工具
# ---------------------------------------------------------------------------

def _split_cosmetic(line: str) -> Optional[Tuple[str, str, str]]:
    """`domains##body` → (domains, sep, body); 非元素隐藏行返回 None。"""
    idx = _find_cosmetic(line)
    if idx is None:
        return None
    sep = next((s for s in COSMETIC_SEPS if line.startswith(s, idx)), "")
    if not sep:
        return None
    return line[:idx], sep, line[idx + len(sep):]


def _token_name(tok: str) -> str:
    return tok.lstrip("~").split("=", 1)[0].strip().lower()


def is_css_injection(body: str) -> bool:
    """`#$#` 之后的 body 是 CSS 注入 (`sel{decl}`) 还是 ABP snippet (`name args`)。

    AdGuard 的 CSS 注入形如 `.ad{display:none}` / `body{remove:true;}`;
    ABP 的 snippet 是脚本名 + 空格分隔参数 (`log Hello world!`)。
    判据取"含 `{` 且以 `}` 收尾", 两个方言的写法都不会越过这条线。
    """
    b = body.strip()
    return b.endswith("}") and "{" in b


def _split_args_quoted(s: str) -> List[str]:
    """按顶层逗号切分参数, 引号内的逗号不切。"""
    out, cur, quote, esc = [], [], "", False
    for ch in s:
        if esc:
            cur.append(ch)
            esc = False
            continue
        if ch == "\\":
            cur.append(ch)
            esc = True
            continue
        if quote:
            cur.append(ch)
            if ch == quote:
                quote = ""
            continue
        if ch in "'\"":
            quote = ch
            cur.append(ch)
            continue
        if ch == ",":
            out.append("".join(cur))
            cur = []
            continue
        cur.append(ch)
    out.append("".join(cur))
    # 不丢弃空 token: `a#%#//scriptlet('adjust-setTimeout', '', '1000')` 这类
    # 空参数在 uBO 里是**位置相关**的 (实测中段空位会被解析成空字符串占位),
    # 过滤掉会让后续参数整体左移、语义静默改变。
    return [a.strip() for a in out]


def _scriptlet_args_to_js(args: str) -> str:
    """AdGuard `//scriptlet('a', 'b')` 的参数 → uBO `+js(a, b)` 的参数。

    uBO 文档 (Static-filter-syntax "Scriptlet injection"): 参数用逗号分隔,
    参数**内部**的逗号必须用反斜杠转义; 引号只是"解析器难以解析时的兜底",
    故这里剥掉包裹引号, 并把剩余逗号转义成 `\\,`。

    AdGuard 的空字符串参数 `''` (全量实测 624 条) 剥引号后成为空 token, 转换
    结果是 `##+js(name, v, )` —— 用 uBO 自己的解析器 (AstFilterParser, master)
    实测该写法解析为 `['name', 'v', '']`, 与 AdGuard 的"空字符串"语义一致,
    因此不需要特殊处理, 也不能把它改写成别的形态。
    """
    parts = []
    for a in _split_args_quoted(args):
        if len(a) >= 2 and a[0] == a[-1] and a[0] in "'\"":
            a = a[1:-1].replace("\\" + a[0], a[0]).replace("\\\\", "\\")
        parts.append(a.replace(",", "\\,"))
    return ", ".join(parts)


def _looks_like_mods(mods: str) -> bool:
    """`$` 后不全是合法选项名时, 说明 `$` 属于正则/URL 正文, 不是修饰符。

    `_` (uBO 的 noop 占位符) 以下划线开头, 需单独放行, 否则整行会绕过选项校验
    原样进产物 (对不认识 `$_` 的客户端等于静默失效)。
    """
    names = [_token_name(t) for t in split_mod_tokens(mods)]
    return bool(names) and all(n == "_" or re.fullmatch(r"[a-z0-9][a-z0-9_-]*", n)
                               for n in names)


# ---------------------------------------------------------------------------
# AdGuard HTML 过滤 (`$$` / `$@$`) → uBO `##^`
# ---------------------------------------------------------------------------
# 官方依据:
#   AdGuard KB "HTML filtering rules":
#     `example.org$$script[tag-content="banner"]` / `$$div:contains(banner)`
#     / `example.com$@$script[tag-content="banner"]` (例外)
#     tag-content 定义: "limits selection with those elements whose innerHTML
#     code contains the specified substring"
#   uBO wiki Static-filter-syntax:1371-1372 (HTML filters):
#     `example.com##^.badstuff` / `example.com##^script:has-text(...)`
#     :1388 `script:contains(...)` "now deprecated and internally converted
#     into an equivalent `##^script:has-text(...)` HTML filter"
# 只做等价改写; uBO 没有对应语法的 (wildcard / min-length / max-length /
# `$@$` 例外) 一律丢弃 —— 丢弃不制造误拦, 改写错才会。
_ADG_HTML_TAGCONTENT = re.compile(r'^([^\[\]()]+)\[tag-content="((?:[^"]|"")*)"\]$')
_ADG_HTML_CONTAINS = re.compile(r"^([^\[\]()]+):contains\((.+)\)$")
_ADG_HTML_UNSUPPORTED = re.compile(r"\[(?:wildcard|min-length|max-length)\b")


def _split_adg_html(line: str) -> Optional[Tuple[str, str, str]]:
    """`domains$$selector` / `domains$@$selector` → (domains, sep, body)。"""
    if "#" in line or "(" in line.split("$$", 1)[0]:
        return None
    for sep in ("$@$", "$$"):
        idx = line.find(sep)
        if idx < 0:
            continue
        dom, body = line[:idx], line[idx + len(sep):]
        if not body.strip():
            return None
        if dom.startswith("@@") or sep == "$@$":
            return dom, sep, body          # 例外行, 由调用方丢弃
        if _valid_cosmetic_prefix(dom):
            return dom, sep, body
        return None
    return None


def _adg_html_to_ubo(dom: str, sep: str, body: str) -> Tuple[Optional[str], str]:
    if dom.startswith("@@") or sep == "$@$":
        return None, "adguard-html-filter-exception"
    if dom.strip() in ("", "*"):
        return None, "generic-html-filter-ignored"
    b = body.strip()
    m = _ADG_HTML_TAGCONTENT.match(b)
    if m:
        sel, text = m.group(1), m.group(2).replace('""', '"')
        return f"{dom}##^{sel}:has-text({text})", "html-filter-to-##^"
    m = _ADG_HTML_CONTAINS.match(b)
    if m:
        return f"{dom}##^{m.group(1)}:has-text({m.group(2)})", "html-filter-to-##^"
    if _ADG_HTML_UNSUPPORTED.search(b) or "tag-content" in b or "(" in b:
        return None, "adguard-html-filter-unsupported"
    return f"{dom}##^{b}", "html-filter-to-##^"


# ---------------------------------------------------------------------------
# uBO
# ---------------------------------------------------------------------------

def _cosmetic_to_ubo(dom: str, sep: str, body: str) -> Tuple[Optional[str], str]:
    """返回 (新行 | None, 原因)。"""
    # uBO 官方解析器 (src/js/static-filtering-parser.js, 2026-12-26 实测) 判 error 的形态:
    #   - `#$#@media (...) {...}`: uBO wiki 无 @media CSS 注入语法 (2,840 条 `#$#sel{}` 通过)
    #   - `:matches-property(...)`: uBO wiki Static extended filtering 无此操作符
    #   - `##...:abp-contains(...)` / `:-abp-properties(...)` 等 ABP 伪类: uBO 不认识
    if sep in ("#$#", "#@$#", "#$?#", "#@$?#") and body.lstrip().startswith("@media"):
        return None, "ubo-css-media"
    if ":matches-property(" in body:
        return None, "ubo-matches-property"
    if sep not in ("#?#", "#@?#") and re.search(
            r":-?abp-(?:contains|properties|has|nth-ancestor|xpath)\b", body, re.I):
        return None, "ubo-abp-pseudo"
    if sep in ("#%#", "#@%#"):
        if not body.startswith("//scriptlet("):
            return None, "adguard-js-injection"     # uBO 无裸 JS 注入
        if not body.endswith(")"):
            return None, "unbalanced-scriptlet-args"   # 整行被截断 (无闭合 `)`)
        if dom in ("", "*"):
            # wiki: "Generic +js filters are ignored: those filters must be
            # specific" → 无域名的脚本注入在 uBO 里是空操作
            return None, "generic-scriptlet-ignored"
        args = body[len("//scriptlet("):-1]
        target = "#@#" if sep == "#@%#" else "##"
        js_args = _scriptlet_args_to_js(args)
        new = f"{dom}{target}+js({js_args})"
        if parse_line(new).kind == "invalid":
            # 整行不以 `)` 收尾 (被截断) → 丢弃。uBO 的 scriptlet 口径是贪婪正则
            # `/^\+js\(.*\)$/` (src/js/static-filtering-parser.js:2393), 参数
            # 内部的括号不参与配对; 276 条上游规则 (形如
            # `##+js(prevent-addEventListener, mousedown, )]){return)`) 经 uBO
            # 解析器实测 0 error, 因此不再因参数内括号不配对丢弃。
            return None, "unbalanced-scriptlet-args"
        return new, "scriptlet-to-+js"

    if sep in ("#$#", "#@$#", "#$?#", "#@$?#"):
        # `#$#` 有两种语义, 必须分开处理:
        #  1) `#$#sel{decl}` / `#$?#sel{remove:true;}` —— AdGuard 的 CSS 注入。
        #     uBO 源码注释: "uBO can transparently convert and use the AG CSS
        #     injection rules" → 原样保留即可。
        #  2) `#$#snippetName arg1 arg2` —— ABP 的 snippet 过滤器
        #     (cheatsheet "Snippet filters": *"For a snipet filter, the
        #     separator is `#$#`"*, 例 `example.com,example.net#$#log Hello world!`)。
        #     uBO 没有 snippet 机制, 旧代码把它当 CSS 注入原样塞进 ubo.txt →
        #     全量实测 2,874 条死规则 (uBO 解析器判 error)。
        #     ABP snippet 名基本就是 uBO scriptlet 名, 参数以空格分隔, 故改写
        #     成 `##+js(name, a1, a2)`; 若名字 uBO 不认识, 客户端按未知脚本忽略,
        #     与直接丢弃等价, 没有下行风险。
        if is_css_injection(body) is False and dom:
            tokens = body.split()
            if tokens:
                js = ", ".join(t.replace(",", "\\,") for t in tokens)
                target = "#@#" if sep.startswith("#@") else "##"
                new = f"{dom}{target}+js({js})"
                if parse_line(new).kind != "invalid":
                    return new, "snippet-to-+js"
        return f"{dom}{sep}{body}", "kept"

    if sep in ("#?#", "#@?#"):
        # ABP 的 :-abp-has(x) 与 uBO 的 :has(x) 同义 → 先改写再校验
        fixed = re.sub(r":-abp-has\(", ":has(", body, flags=re.I)
        # uBO 官方解析器 src/js/static-filtering-parser.js:3330-3336 的
        # normalizedOperators 把 `-abp-contains` / `contains` 归一化为 `has-text`；
        # 但实测 `##…:-abp-contains(…)` 在 uBO 解析器里仍报 error (flags=4)
        # （`##…:has-text(…)` / `##…:contains(…)` 均通过），故统一显式改写为
        # `:has-text(` 再输出，实战 2,600+ 条上游规则由此从丢弃转为有效规则。
        fixed = re.sub(r":-?abp-contains\(", ":has-text(", fixed, flags=re.I)
        fixed = re.sub(r":contains\(", ":has-text(", fixed, flags=re.I)
        if _UBO_EXT_BAD.search(fixed) or _ubo_procedural_bad(fixed):
            return None, "abp-extended-pseudo"
        target = "#@#" if sep == "#@?#" else "##"
        if fixed != body:
            return f"{dom}{target}{fixed}", "abp-extended-rewrite"
        return f"{dom}{target}{body}", "extended-css-to-##"

    if body.startswith("+js(") and body.endswith(")"):
        # 上游自带的 `##+js(...)` 只有被截断 (不以 `)` 收尾) 才算无效;
        # 参数内括号不配对按 uBO `^\+js\(.*\)$` (static-filtering-parser.js:2393)
        # 仍属合法 scriptlet, 实测 276 条 (原 137 + 36 口径) 已被回收。
        if parse_line(f"{dom}{sep}{body}").kind == "invalid":
            return None, "unbalanced-scriptlet-args"
        if dom in ("", "*"):
            # wiki (Static-filter-syntax, "Procedural cosmetic filters" 末段):
            # "Generic `+js` filters are ignored: those filters must be specific"
            return None, "generic-scriptlet-ignored"

    return f"{dom}{sep}{body}", "kept"


def to_ubo(lines: List[str]) -> Tuple[List[str], DialectStats]:
    st = DialectStats()
    out: List[str] = []
    for raw in lines:
        line = raw.rstrip("\r\n")
        if not line or line.startswith("!"):
            out.append(line)          # 注释/头部原样保留, 不计入规则数
            continue
        st.total += 1

        if "! url:" in line:
            st.drop("upstream-junk")          # 上游行尾混入 `! url: ...` 注释
            continue

        html = _split_adg_html(line)
        if html is not None:
            dom, sep, body = html
            new, why = _adg_html_to_ubo(dom, sep, body)
            if new is None:
                st.drop(why)
                continue
            out.append(new)
            st.converted += 1
            continue

        cos = _split_cosmetic(line)
        if cos is not None:
            dom, sep, body = cos
            new, why = _cosmetic_to_ubo(dom, sep, body)
            if new is None:
                st.drop(why)
                continue
            out.append(new)
            if why == "kept":
                st.kept += 1
            else:
                st.converted += 1
            continue

        pattern, mods = _split_modifiers(line)
        if not mods or not _looks_like_mods(mods):
            out.append(line)
            st.kept += 1
            continue
        bad = next((n for n in map(_token_name, split_mod_tokens(mods))
                    if n not in UBO_OPTIONS), None)
        if bad:
            st.drop("option:" + bad)
            continue
        # uBO 官方解析器 (src/js/static-filtering-parser.js:1363,1310) 判 error 的组合:
        #   - `@@...$important`: important 只能用于 block 规则 (wiki Static filter syntax
        #     "The filter option important means to ignore all exception filters")
        #   - `@@...$document=x`: document 不带值 (parser: realBad = hasValue)
        #   - `$denyallow` 必须同时有 `$domain=`/`$from=` (parser: DENYALLOW 检查 FROM 分支)
        #   - `$match-case` 只对 regex 模式有效 (parser: realBad = isRegexPattern() === false)
        names = set(map(_token_name, split_mod_tokens(mods)))
        if line.startswith("@@") and "important" in names:
            st.drop("ubo-important-exception")
            continue
        if line.startswith("@@") and re.search(r"(?:^|[$,])document=", mods):
            st.drop("ubo-document-value")
            continue
        if "denyallow" in names and not ({"domain", "from"} & names):
            st.drop("ubo-denyallow-without-domain")
            continue
        if "match-case" in names and not pattern.lstrip("@").startswith("/"):
            st.drop("ubo-nonregex-matchcase")
            continue
        out.append(line)
        st.kept += 1
    return out, st


# ---------------------------------------------------------------------------
# ABP
# ---------------------------------------------------------------------------

def _cosmetic_to_abp(dom: str, sep: str, body: str) -> Tuple[Optional[str], str]:
    if sep in ("##", "#@#"):
        if body.startswith("+js("):
            conv = _abp_snippet_from_js(dom, sep, body)
            if conv is not None:
                return conv, "ubo-js-to-abp-snippet"
            return None, "not-abp-syntax"
        if body.startswith("^"):
            # `##^` 是 uBO/AdGuard 的 HTML 过滤, ABP 没有
            return None, "not-abp-syntax"
        if _ABP_EXT_BAD.search(body):
            # `:style(...)` / `:remove()` 等 uBO/AdGuard 动作算子, ABP 不认
            return None, "not-abp-extended-css"
        return f"{dom}{sep}{body}", "kept"
    if sep in ("#?#", "#@?#"):
        if dom in ("", "*"):
            # ABP 的扩展 CSS 必须绑域名 (adblockpluscore: filter_elemhideemulation_nodomain)
            return None, "abp-elemhideemulation-nodomain"
        if _ABP_EXT_BAD.search(body):
            return None, "not-abp-extended-css"
        if sep == "#@?#":
            # cheatsheet 给出的扩展 CSS 例外写法就是 `#@#`:
            #   exception.example.com#@#div:-abp-has(> div > img.advert)
            # `#@?#` 在 ABP 文档出现 0 次 → 归一成文档写法, 语义不变
            return f"{dom}#@#{body}", "ext-css-exception-to-#@#"
        return f"{dom}{sep}{body}", "kept"    # ABP 的扩展 CSS
    if sep in ("#%#", "#@%#"):
        conv = _abp_snippet_from_scriptlet(dom, sep, body)
        if conv is not None:
            return conv, "ag-scriptlet-to-abp-snippet"
        return None, "not-abp-syntax"
    if sep in ("#$?#", "#@$?#"):
        # AdGuard 的"扩展 CSS + CSS 注入", ABP 只有 `#?#` 扩展 CSS, 无 CSS 注入
        return None, "abp-css-injection-unsupported"
    if sep in ("#$#", "#@$#"):
        # `#$#` 在 ABP 是 **snippet** 分隔符 (cheatsheet "Snippet filters":
        # "For a snipet filter, the separator is `#$#`",
        # `example.com,example.net#$#log Hello world!`) → snippet 形态必须保留;
        # 只有 `sel{decl}` 这种 AdGuard CSS 注入才丢弃 (ABP 没有该机制)。
        if is_css_injection(body):
            return None, "abp-css-injection-unsupported"
        return f"{dom}{sep}{body}", "abp-snippet-kept"
    return None, "not-abp-syntax"


def _abp_sem_key(pattern: str, tokens: List[str]) -> str:
    """语义去重键: 规则模式 + 排序后的修饰符 (与 tools/rule_lint.py `_sem_key` 同口径)。
    选项顺序不同但语义相同的两条规则, 在 ABP 引擎里就是同一条 —— 归一后只留先到的那条。
    """
    norm = []
    for t in tokens:
        key, sep, val = t.strip().partition("=")
        norm.append(key.strip().lower() + sep + val)
    return pattern + "|" + ",".join(sorted(norm))


def to_abp(lines: List[str]) -> Tuple[List[str], DialectStats]:
    st = DialectStats()
    out: List[str] = []
    seen = set()
    for raw in lines:
        line = raw.rstrip("\r\n")
        if not line or line.startswith("!"):
            out.append(line)
            continue
        st.total += 1

        if _split_adg_html(line) is not None:
            # ABP 没有 HTML 过滤语法 (`$$` 是 AdGuard 专有)
            st.drop("not-abp-html-filter")
            continue

        cos = _split_cosmetic(line)
        if cos is not None:
            dom, sep, body = cos
            new, why = _cosmetic_to_abp(dom, sep, body)
            if new is None:
                st.drop(why)
                continue
            out.append(new)
            if why == "kept":
                st.kept += 1
            else:
                st.converted += 1
            continue

        pattern, mods = _split_modifiers(line)
        if not mods or not _looks_like_mods(mods):
            # 无选项的「通用 URL 规则」也要过 ABP 的最短长度检查 (`||ad.` 这类)
            if _abp_generic_too_short(line):
                st.drop("abp-generic-too-short")
                continue
            key = _abp_sem_key(line, [])
            if key in seen:
                st.drop("abp-semantic-duplicate")
                continue
            seen.add(key)
            out.append(line)
            st.kept += 1
            continue
        tokens = split_mod_tokens(mods)
        names = [_token_name(t) for t in tokens]
        bad = next((n for n in names
                    if n not in ABP_OPTIONS and n not in ABP_RENAME
                    and n not in _ABP_STRIPPABLE), None)
        if bad:
            st.drop("option:" + bad)
            continue
        kept, renamed = [], 0
        drop_why = None
        for tok in tokens:
            name = _token_name(tok)
            if name in _ABP_STRIPPABLE:
                renamed += 1                     # `$important` 直接剥离
                continue
            new_tok, changed = _abp_rename_token(tok)
            if _token_name(new_tok) == "domain" and "=" in new_tok:
                nm, val = new_tok.split("=", 1)
                fixed = _idna_domain_value(val)
                if fixed is None:
                    drop_why = "abp-idn-domain"
                    break
                new_tok = f"{nm}={fixed}"
            kept.append(new_tok)
            if changed:
                renamed += 1
        if drop_why:
            st.drop(drop_why)
            continue
        # ABP 对「通用 URL 规则」的长度下限 (adblockpluscore lib/filters/index.js:254-264)
        if not any(_token_name(t) == "domain" for t in kept) and _abp_generic_too_short(pattern):
            st.drop("abp-generic-too-short")
            continue
        key = _abp_sem_key(pattern, kept)
        if key in seen:
            st.drop("abp-semantic-duplicate")
            continue
        seen.add(key)
        out.append(f"{pattern}${','.join(kept)}" if kept else pattern)
        if renamed:
            st.converted += 1
        else:
            st.kept += 1
    return out, st
