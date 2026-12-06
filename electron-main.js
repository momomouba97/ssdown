// Electron shell for SunoDown: runs the Express server (server.js, uses system curl) on loopback
// and shows the web UI in a native window.
process.env.NODE_ENV = 'production';

const { app, BrowserWindow, Menu, session, shell, dialog } = require('electron');
const path = require('path');
const fs = require('fs');

const SITE = 'https://suno-down.com'; // content pages (guides, FAQ…) are not bundled: open them in the browser
const PREFERRED_PORT = 47831; // fixed so localStorage (language, Pro session) survives restarts

let win = null;
let server = null;
let port = 0;
let revealTimer = null;
let lastFile = null;

if (!app.requestSingleInstanceLock()) {
  app.quit();
}
app.on('second-instance', () => {
  if (win) {
    if (win.isMinimized()) win.restore();
    win.focus();
  }
});

async function startServer() {
  const { start } = require('./server');
  try {
    server = await start(PREFERRED_PORT);
  } catch (e) {
    server = await start(0); // port busy → any free port
  }
  port = server.address().port;
}

const downloadsDir = () => path.join(app.getPath('downloads'), 'SunoDown');

function isLocal(u) {
  try {
    const x = new URL(u);
    return x.hostname === '127.0.0.1' && String(x.port) === String(port);
  } catch (_) {
    return false;
  }
}

function openOnSite(u) {
  try {
    const x = new URL(u);
    shell.openExternal(SITE + x.pathname + x.search);
  } catch (_) {}
}

function handleExternal(u) {
  if (isLocal(u)) {
    const p = new URL(u).pathname;
    if (p !== '/' && !p.startsWith('/api/')) openOnSite(u);
  } else if (/^https?:\/\//i.test(u)) {
    shell.openExternal(u);
  }
}

function setupDownloads() {
  session.defaultSession.on('will-download', (_e, item) => {
    const dir = downloadsDir();
    try {
      fs.mkdirSync(dir, { recursive: true });
    } catch (_) {}
    const name = (item.getFilename() || 'download').replace(/[\\/:*?"<>|\u0000-\u001f]/g, '_');
    const ext = path.extname(name);
    const base = path.basename(name, ext);
    let p = path.join(dir, name);
    let n = 2;
    while (fs.existsSync(p)) {
      p = path.join(dir, `${base} (${n})${ext}`);
      n++;
    }
    item.setSavePath(p);
    item.once('done', (_ev, state) => {
      if (state !== 'completed') return;
      lastFile = p;
      clearTimeout(revealTimer); // reveal once after a burst of downloads
      revealTimer = setTimeout(() => {
        if (lastFile) shell.showItemInFolder(lastFile);
      }, 2500);
    });
  });
}

function buildMenu() {
  const isMac = process.platform === 'darwin';
  const template = [
    ...(isMac ? [{ role: 'appMenu' }] : []),
    {
      label: 'File',
      submenu: [
        {
          label: 'Open Downloads Folder',
          accelerator: 'CmdOrCtrl+Shift+D',
          click: () => {
            try {
              fs.mkdirSync(downloadsDir(), { recursive: true });
            } catch (_) {}
            shell.openPath(downloadsDir());
          },
        },
        { type: 'separator' },
        { role: 'close' },
      ],
    },
    { role: 'editMenu' },
    { role: 'viewMenu' },
    { role: 'windowMenu' },
  ];
  Menu.setApplicationMenu(Menu.buildFromTemplate(template));
}

function createWindow() {
  win = new BrowserWindow({
    width: 1200,
    height: 860,
    minWidth: 820,
    minHeight: 600,
    backgroundColor: '#08080f',
    title: 'SunoDown',
    webPreferences: { contextIsolation: true, nodeIntegration: false, sandbox: true },
  });
  win.loadURL(`http://127.0.0.1:${port}/`);

  win.webContents.setWindowOpenHandler(({ url }) => {
    handleExternal(url);
    return { action: 'deny' };
  });
  win.webContents.on('will-navigate', (e, url) => {
    if (url.startsWith('blob:') || url.startsWith('data:')) return;
    if (isLocal(url)) {
      const p = new URL(url).pathname;
      if (p === '/' || p.startsWith('/api/')) return;
    }
    e.preventDefault();
    handleExternal(url);
  });
  win.on('closed', () => (win = null));
}

app.whenReady().then(async () => {
  try {
    await startServer();
  } catch (e) {
    dialog.showErrorBox('SunoDown', 'Could not start the local server:\n' + (e && e.message));
    app.quit();
    return;
  }
  setupDownloads();
  buildMenu();
  createWindow();
  app.on('activate', () => {
    if (BrowserWindow.getAllWindows().length === 0) createWindow();
  });
});

app.on('before-quit', () => {
  try {
    if (server) server.close();
  } catch (_) {}
});
app.on('window-all-closed', () => {
  if (process.platform !== 'darwin') app.quit();
});
