'use strict';

const { app, BrowserWindow, ipcMain, dialog } = require('electron');
const fs = require('fs');
const path = require('path');
const matcher = require('./matcher');

const DEFAULT_TARGET = 'C:\\Windows\\System32\\drivers\\etc\\hosts';
const SCAN_INTERVAL_MS = 3000;
const ALERT_TIMEOUT_SEC = 10;

const state = {
  targetPath: DEFAULT_TARGET,
  baselineText: null, // 基准内容只保存在内存，不写任何备份文件
  timer: null,
  scanning: false,
  alerting: false,
  pendingLine: null,
  suppressedLine: null,
  lastStatus: { state: 'idle', message: '未开始监控', time: Date.now() },
};

let controlWin = null;
let alertWin = null;
let countdownTimer = null;
let remainingSec = ALERT_TIMEOUT_SEC;

function snapshot() {
  return {
    targetPath: state.targetPath,
    scanning: state.scanning,
    hasBaseline: Boolean(state.baselineText),
    lastStatus: state.lastStatus,
    scanIntervalMs: SCAN_INTERVAL_MS,
    alertTimeoutSec: ALERT_TIMEOUT_SEC,
  };
}

function pushStatus(next) {
  state.lastStatus = Object.assign({ time: Date.now() }, next);
  if (controlWin && !controlWin.isDestroyed()) {
    controlWin.webContents.send('app:status', state.lastStatus);
  }
}

function readTarget() {
  return fs.readFileSync(state.targetPath, 'utf8');
}

function performRepair() {
  let text = null;
  try {
    text = readTarget();
  } catch (err) {
    // 读不出来（被加密/被删）时，用内存里的基准内容恢复
    if (state.baselineText) {
      try {
        fs.writeFileSync(state.targetPath, state.baselineText, 'utf8');
        return { ok: true, mode: 'baseline' };
      } catch (err2) {
        return { ok: false, message: '写入失败，请以管理员身份运行：' + err2.message };
      }
    }
    return { ok: false, message: '文件无法读取，且没有可用基准：' + err.message };
  }

  const result = matcher.repair(text);
  if (!result.changed) {
    return { ok: true, mode: 'noop' };
  }
  try {
    fs.writeFileSync(state.targetPath, result.text, 'utf8');
    return { ok: true, mode: 'line' };
  } catch (err) {
    return { ok: false, message: '写入失败，请以管理员身份运行：' + err.message };
  }
}

function finishAlert(decision, source) {
  if (countdownTimer) {
    clearInterval(countdownTimer);
    countdownTimer = null;
  }
  state.alerting = false;

  const win = alertWin;
  alertWin = null;
  if (win && !win.isDestroyed()) {
    win.destroy();
  }

  if (decision === 'yes') {
    const fixed = performRepair();
    pushStatus({
      state: fixed.ok ? 'intercepted' : 'error',
      message: fixed.ok
        ? (source === 'timeout' ? '倒计时结束，已自动拦截并还原为 127.0.0.1    mall' : '已拦截并还原为 127.0.0.1    mall')
        : fixed.message,
    });
  } else {
    state.suppressedLine = state.pendingLine;
    pushStatus({ state: 'skipped', message: '本次已放过，继续监控' });
  }
  state.pendingLine = null;
}

function startCountdown() {
  remainingSec = ALERT_TIMEOUT_SEC;
  if (countdownTimer) {
    clearInterval(countdownTimer);
  }
  countdownTimer = setInterval(() => {
    remainingSec -= 1;
    if (alertWin && !alertWin.isDestroyed()) {
      alertWin.webContents.send('alert:tick', { remainingSec });
    }
    if (remainingSec <= 0) {
      finishAlert('yes', 'timeout');
    }
  }, 1000);
}

function openAlert(info) {
  state.alerting = true;
  state.pendingLine = info.line;

  alertWin = new BrowserWindow({
    width: 520,
    height: 280,
    resizable: false,
    minimizable: false,
    maximizable: false,
    alwaysOnTop: true,
    title: 'Laugh Mall 防护告警',
    backgroundColor: '#2a1520',
    webPreferences: {
      preload: path.join(__dirname, 'preload.js'),
      contextIsolation: true,
      nodeIntegration: false,
    },
  });
  alertWin.setMenuBarVisibility(false);
  alertWin.loadFile(path.join(__dirname, 'ui', 'alert.html'));

  alertWin.webContents.on('did-finish-load', () => {
    if (alertWin && !alertWin.isDestroyed()) {
      alertWin.webContents.send('alert:show', {
        remainingSec: ALERT_TIMEOUT_SEC,
        offendingLine: info.line,
      });
    }
    startCountdown();
  });

  // 用户直接关窗 = 没作答 = 按超时处理，自动拦截
  alertWin.on('closed', () => {
    alertWin = null;
    if (state.alerting) {
      finishAlert('yes', 'timeout');
    }
  });
}

function tick() {
  if (!state.scanning || !state.targetPath || state.alerting) return;

  let text;
  try {
    text = readTarget();
  } catch (err) {
    pushStatus({ state: 'error', message: '无法读取目标文件：' + err.message });
    return;
  }

  const result = matcher.inspect(text);

  if (result.status === 'abnormal') {
    if (state.suppressedLine && state.suppressedLine === result.line) {
      pushStatus({ state: 'skipped', message: '该行已放过，内容未变，继续监控' });
      return;
    }
    state.suppressedLine = null;
    pushStatus({ state: 'alert', message: '检测到异常行，等待确认' });
    openAlert({ line: result.line });
    return;
  }

  state.suppressedLine = null;

  if (result.status === 'ok') {
    pushStatus({ state: 'safe', message: '监控中：mall 行合规' });
  } else {
    pushStatus({ state: 'missing', message: '监控中：未找到 127.0.0.1    mall 这一行（不处理）' });
  }
}

function stopScan() {
  if (state.timer) {
    clearInterval(state.timer);
    state.timer = null;
  }
  state.scanning = false;
}

function createControlWindow() {
  controlWin = new BrowserWindow({
    width: 760,
    height: 560,
    minWidth: 640,
    minHeight: 480,
    title: 'Laugh Mall 防护 v1.0',
    backgroundColor: '#0f1420',
    webPreferences: {
      preload: path.join(__dirname, 'preload.js'),
      contextIsolation: true,
      nodeIntegration: false,
    },
  });
  controlWin.setMenuBarVisibility(false);
  controlWin.loadFile(path.join(__dirname, 'ui', 'control.html'));
  controlWin.on('closed', () => {
    controlWin = null;
  });
}

ipcMain.handle('app:get-state', () => snapshot());

ipcMain.handle('app:select-file', async () => {
  const res = await dialog.showOpenDialog(controlWin || undefined, {
    title: '选择要监控的文件',
    defaultPath: state.targetPath || DEFAULT_TARGET,
    properties: ['openFile'],
  });
  if (res.canceled || !res.filePaths || res.filePaths.length === 0) {
    return snapshot();
  }

  stopScan();
  state.targetPath = res.filePaths[0];
  state.suppressedLine = null;

  try {
    state.baselineText = readTarget();
  } catch (err) {
    state.baselineText = null;
  }

  const check = state.baselineText ? matcher.inspect(state.baselineText) : { status: 'unreadable' };
  let message = '已选择文件：' + state.targetPath;
  if (check.status === 'missing') {
    message += '（文件里暂时没有 127.0.0.1    mall，v1.0 不会自动补写）';
  } else if (check.status === 'unreadable') {
    message += '（文件读取失败，可能没有权限）';
  }

  pushStatus({ state: 'ready', message });
  return snapshot();
});

ipcMain.handle('app:start', () => {
  if (!state.targetPath) {
    pushStatus({ state: 'error', message: '还没有选择要监控的文件' });
    return snapshot();
  }
  if (!state.baselineText) {
    try {
      state.baselineText = readTarget();
    } catch (err) {
      state.baselineText = null;
    }
  }
  if (!state.scanning) {
    state.scanning = true;
    state.timer = setInterval(tick, SCAN_INTERVAL_MS);
    pushStatus({ state: 'running', message: '已开始监控：' + state.targetPath });
    tick();
  }
  return snapshot();
});

ipcMain.handle('app:stop', () => {
  stopScan();
  pushStatus({ state: 'stopped', message: '已停止监控' });
  return snapshot();
});

ipcMain.on('alert:decide', (_event, decision) => {
  if (!state.alerting) return;
  finishAlert(decision === 'yes' ? 'yes' : 'no', 'user');
});

app.whenReady().then(() => {
  createControlWindow();
  app.on('activate', () => {
    if (BrowserWindow.getAllWindows().length === 0) createControlWindow();
  });
});

app.on('window-all-closed', () => {
  stopScan();
  app.quit();
});
