'use strict';

/**
 * Laugh Mall 防护 v1.0 —— 核心判断逻辑（纯函数，不碰文件系统）
 *
 * 规则：只盯 `127.0.0.1    mall` 这一行。
 *   - 该行恰好只有 IP + mall 两个字段 → 合规，什么都不做
 *   - mall 前面或后面多出任何域名/文字 → 异常，交给界面弹窗拦截
 *   - 找不到该行 → 不处理（v1.0 不自动补写）
 *   - 文件里其他行一律不动
 */

const STANDARD_IP = '127.0.0.1';
const STANDARD_DOMAIN = 'mall';
const STANDARD_LINE = STANDARD_IP + '    ' + STANDARD_DOMAIN;

function splitLines(text) {
  return String(text).split(/\r?\n/);
}

function findTargetLineIndex(lines) {
  for (let i = 0; i < lines.length; i += 1) {
    const trimmed = lines[i].trim();
    if (!trimmed) continue;
    if (trimmed.startsWith('#')) continue;
    const tokens = trimmed.split(/\s+/);
    if (tokens[0] === STANDARD_IP && tokens.indexOf(STANDARD_DOMAIN) !== -1) {
      return i;
    }
  }
  return -1;
}

function inspect(text) {
  const lines = splitLines(text);
  const index = findTargetLineIndex(lines);
  if (index === -1) {
    return { status: 'missing', index: -1, line: null, tokens: [], allLines: lines };
  }
  const line = lines[index];
  const tokens = line.trim().split(/\s+/);
  const isClean = tokens.length === 2 && tokens[0] === STANDARD_IP && tokens[1] === STANDARD_DOMAIN;
  return {
    status: isClean ? 'ok' : 'abnormal',
    index,
    line,
    tokens,
    allLines: lines,
  };
}

function repair(text) {
  const result = inspect(text);
  if (result.status !== 'abnormal') {
    return { changed: false, text: String(text) };
  }
  const lines = result.allLines.slice();
  lines[result.index] = STANDARD_LINE;
  return { changed: true, text: lines.join('\r\n') };
}

module.exports = {
  STANDARD_IP,
  STANDARD_DOMAIN,
  STANDARD_LINE,
  inspect,
  repair,
  findTargetLineIndex,
  splitLines,
};
