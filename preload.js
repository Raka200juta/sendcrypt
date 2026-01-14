const { contextBridge, ipcRenderer } = require('electron');

contextBridge.exposeInMainWorld('electronAPI', {
    // --- KOMUNIKASI DARI REACT KE MAIN (INVOKE) ---
    
    // Memulai server untuk pengirim
    startSenderServer: () => ipcRenderer.invoke('start-sender-server'),
    
    // Menghubungkan penerima ke IP pengirim
    connectToSender: (ip) => ipcRenderer.invoke('connect-to-sender', ip),
    
    // Mengambil IP lokal untuk ditampilkan di UI
    getLocalIP: () => ipcRenderer.invoke('get-local-ip'),
    
    // Memilih file secara manual untuk dikirim (Sender)
    selectFileAndSend: () => ipcRenderer.invoke('select-file-and-send'),
    
    // Memilih file Private Key secara manual (.pem) - Opsional jika auto-key gagal
    selectPrivateKeyFile: () => ipcRenderer.invoke('select-private-key-file'),
    
    // Proses dekripsi utama menggunakan Python backend
    decryptAndView: (sdpPath, keyHex) => ipcRenderer.invoke('decrypt-and-view', sdpPath, keyHex),
    
    // Menghapus file temporer hasil render (Zero-History)
    clearPreviewSession: () => ipcRenderer.invoke('clear-preview-session'),


    // --- KOMUNIKASI DARI MAIN KE REACT (LISTENER) ---

    // Dipanggil saat file .sdp selesai diunduh oleh socket
    onFileReceived: (callback) => {
        const subscription = (_event, path) => callback(path);
        ipcRenderer.on('file-received', subscription);
        return () => {
            ipcRenderer.removeListener('file-received', subscription);
        };
    },

    // Dipanggil untuk update status teks di header aplikasi
    onTransferStatus: (callback) => {
        const subscription = (_event, value) => callback(value);
        ipcRenderer.on('transfer-status', subscription);
        return () => {
            ipcRenderer.removeListener('transfer-status', subscription);
        };
    },

    // BARU: Menangkap kunci otomatis yang dikirim lewat jalur terenkripsi (Diffie-Hellman)
    onAutoKeyReceived: (callback) => {
        const subscription = (_event, key) => callback(key);
        ipcRenderer.on('auto-key-received', subscription);
        return () => {
            ipcRenderer.removeListener('auto-key-received', subscription);
        };
    }
});