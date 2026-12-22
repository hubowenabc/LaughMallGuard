'use strict';

const { contextBridge, ipcRenderer } = require('electron');

contextBridge.exposeInMainWorld('laughMall', {
  selectFile: () => ipcRenderer.invoke('app:select-file'),
  start: () => ipcRenderer.invoke('app:start'),
  stop: () => ipcRenderer.invoke('app:stop'),
  getState: () => ipcRenderer.invoke('app:get-state'),
  onStatus: (handler) => ipcRenderer.on('app:status', (_event, payload) => handler(payload)),
  onAlertShow: (handler) => ipcRenderer.on('alert:show', (_event, payload) => handler(payload)),
  onAlertTick: (handler) => ipcRenderer.on('alert:tick', (_event, payload) => handler(payload)),
  decide: (decision) => ipcRenderer.send('alert:decide', decision),
});
