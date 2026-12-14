#!/usr/bin/env node
/**
 * 用 uBlock Origin 自己的静态过滤器解析器校验脚本注入 (scriptlet) 规则。
 *
 * 为什么需要它：`AdGuard '...' 空字符串参数 → uBO ##+js(..., )` 这类
 * "转换后语义是否变了"的问题，靠读文档和推理都不可靠，只有让 uBO 的解析器
 * 亲口说出 `getScriptletArgs()` 才算证据（结论见 docs/syntax-matrix.md §4 第 9 项：
 * 空位与空串都被解析成 ''，与 AdGuard 语义一致）。
 *
 * 一次性准备（任意目录，示例用 /tmp/ubop）：
 *   mkdir -p /tmp/ubop/src/js /tmp/ubop/src/lib/csstree
 *   base=https://cdn.jsdelivr.net/gh/gorhill/uBlock@master
 *   for p in src/js/static-filtering-parser.js src/js/arglist-parser.js \
 *            src/js/jsonpath.js src/lib/csstree/css-tree.js; do
 *     curl -sSL "$base/$p" -o "/tmp/ubop/$p"
 *   done
 *   cp tools/ubo_parse_probe.mjs /tmp/ubop/
 *
 * 用法：
 *   cd /tmp/ubop && node ubo_parse_probe.mjs /path/to/ubo.txt
 *   cd /tmp/ubop && node ubo_parse_probe.mjs --sample 20 /path/to/ubo.txt
 *
 * 退出码：0 = 无解析失败；1 = 有解析失败（或脚本注入参数为空）行。
 */
import fs from 'node:fs';
import {
    AstFilterParser,
    AST_FLAG_HAS_ERROR,
} from './src/js/static-filtering-parser.js';

const args = process.argv.slice(2);
let sampleLimit = 10;
const files = [];
for (let i = 0; i < args.length; i++) {
    if (args[i] === '--sample') { sampleLimit = parseInt(args[++i], 10) || 10; }
    else { files.push(args[i]); }
}
if (files.length === 0) {
    console.error('用法: node ubo_parse_probe.mjs [--sample N] <过滤规则文件>');
    process.exit(2);
}

// canFilterResponseBody: uBO 的 HTML 过滤 (`##^`) 只在支持改写响应体的平台
// (Firefox 57+ 等) 启用; 解析器默认 options 里没这个开关时会对每条 `##^`
// 记 AST_ERROR_CAPABILITY (static-filtering-parser.js:2415-2418), 让探针
// 把合法的 `##^` 规则误报成 error (曾误判 114 条)。这里按"平台支持"打开。
const parser = new AstFilterParser({ canFilterResponseBody: true });
const reScriptlet = /(?:##\+js\(|#@#\+js\(|#%#\/\/scriptlet\(|#@%#\/\/scriptlet\()/;

let total = 0, scriptlets = 0, errors = 0, emptyArgs = 0;
const errorSamples = [];

for (const file of files) {
    const text = fs.readFileSync(file, 'utf8');
    for (const rawLine of text.split(/\r?\n/)) {
        const line = rawLine.trim();
        if (line === '' || line.startsWith('!') || line.startsWith('[')) { continue; }
        total++;
        parser.parse(line);
        if (parser.hasError()) {
            errors++;
            if (errorSamples.length < sampleLimit) {
                errorSamples.push({ line, flags: parser.getFlags(AST_FLAG_HAS_ERROR) });
            }
            continue;
        }
        if (reScriptlet.test(line) === false) { continue; }
        scriptlets++;
        const sargs = parser.getScriptletArgs();
        if (Array.isArray(sargs) === false || sargs.length === 0) {
            emptyArgs++;
            if (errorSamples.length < sampleLimit) {
                errorSamples.push({ line, flags: -1 });
            }
        }
    }
}

console.log(JSON.stringify({
    files, total, scriptlets, errors, emptyArgs,
    verdict: errors === 0 && emptyArgs === 0 ? 'OK' : 'PROBLEM',
}, null, 2));
if (errorSamples.length !== 0) {
    console.log('样本:');
    for (const s of errorSamples) { console.log(' ', JSON.stringify(s)); }
}
process.exit(errors === 0 && emptyArgs === 0 ? 0 : 1);
