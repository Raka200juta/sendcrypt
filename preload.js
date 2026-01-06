const { contextBridge, ipcRenderer } = require('electron');

contextBridge.exposeInMainWorld('electronAPI', {
    // --- INVOKE (React ke Main) ---
    startSenderServer: () => ipcRenderer.invoke('start-sender-server'),
    connectToSender: (ip) => ipcRenderer.invoke('connect-to-sender', ip),
    decryptAndView: (sdpPath, keyHex) => ipcRenderer.invoke('decrypt-and-view', sdpPath, keyHex),
    selectFileAndSend: () => ipcRenderer.invoke('select-file-and-send'),
    getLocalIP: () => ipcRenderer.invoke('get-local-ip'),
    selectPrivateKeyFile: () => ipcRenderer.invoke('select-private-key-file'),

    // --- ON (Main ke React) ---
    // Gunakan ipcRenderer.once atau tambahkan mekanisme pembersihan
    onFileReceived: (callback) => {
        // Hapus listener lama sebelum pasang yang baru agar tidak double
        ipcRenderer.removeAllListeners('file-received');
        ipcRenderer.on('file-received', (_event, path) => callback(path));
    },

    onTransferStatus: (callback) => {
        ipcRenderer.removeAllListeners('transfer-status');
        ipcRenderer.on('transfer-status', (_event, value) => callback(value));
    }
});