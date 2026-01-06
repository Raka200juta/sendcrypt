const { app, BrowserWindow, ipcMain, dialog } = require('electron');
const path = require('path');
const fs = require('fs');
const os = require('os');
const { spawn } = require('child_process');
const net = require('net');

let mainWindow;
let senderServer;
let receiverSocket;

function createWindow() {
    mainWindow = new BrowserWindow({
        width: 1200,
        height: 850,
        webPreferences: {
            preload: path.join(__dirname, 'preload.js'),
            nodeIntegration: false,
            contextIsolation: true,
            webSecurity: false, // Penting agar iframe bisa muat file PDF lokal
        },
    });

    // Fitur Keamanan: Mencegah screenshot & screen recording
    mainWindow.setContentProtection(true);

    // Sesuaikan dengan port dev server Vite kamu
    mainWindow.loadURL('http://localhost:5173');
}

// --- UTILS ---
ipcMain.handle('get-local-ip', () => {
    const interfaces = os.networkInterfaces();
    for (const name of Object.keys(interfaces)) {
        for (const iface of interfaces[name]) {
            if (iface.family === 'IPv4' && !iface.internal) {
                return iface.address;
            }
        }
    }
    return '127.0.0.1';
});

// --- LOGIKA PENGIRIM (SENDER) ---
ipcMain.handle('start-sender-server', () => {
    if (senderServer) senderServer.close();
    
    senderServer = net.createServer((socket) => {
        receiverSocket = socket;
        mainWindow.webContents.send('transfer-status', "Penerima terhubung!");
    });

    senderServer.listen(8080, '0.0.0.0', () => {
        console.log("Server pengirim aktif di port 8080");
    });
});

ipcMain.handle('select-file-and-send', async () => {
    const { canceled, filePaths } = await dialog.showOpenDialog({
        properties: ['openFile'],
        filters: [{ name: 'Dokumen', extensions: ['pdf', 'docx', 'txt'] }]
    });

    if (canceled || filePaths.length === 0) return "Batal memilih file.";

    const inputPath = filePaths[0];
    const sdpPath = inputPath + ".sdp";
    // Sesuaikan path python venv kamu
    const pythonPath = path.join(__dirname, 'venv', 'bin', 'python');
    const scriptPath = path.join(__dirname, 'backend', 'encrypt_file.py');

    return new Promise((resolve) => {
        mainWindow.webContents.send('transfer-status', "Mengenkripsi file...");
        
        const pyProcess = spawn(pythonPath, [scriptPath, inputPath, sdpPath]);

        let output = '';
        pyProcess.stdout.on('data', (data) => { output += data.toString(); });
        pyProcess.stderr.on('data', (data) => { console.error("Py Error:", data.toString()); });

        pyProcess.on('close', (code) => {
            if (code === 0 && output.includes('ENCRYPT_SUCCESS')) {
                const privKeyPath = output.split('|')[1].trim();
                
                if (receiverSocket) {
                    const fileData = fs.readFileSync(sdpPath);
                    // Kirim data dan tutup socket agar receiver dapat event 'end'
                    receiverSocket.write(fileData, () => {
                        receiverSocket.end();
                        resolve(`Berhasil! Kunci tersimpan di: ${privKeyPath}`);
                    });
                } else {
                    resolve("Error: Penerima belum terhubung ke server kamu.");
                }
            } else {
                resolve("Gagal enkripsi. Cek terminal.");
            }
        });
    });
});

// --- LOGIKA PENERIMA (RECEIVER) ---
ipcMain.handle('connect-to-sender', (event, ip) => {
    const client = new net.Socket();
    const tempSdpPath = path.join(os.tmpdir(), 'received_file.sdp');
    const fileStream = fs.createWriteStream(tempSdpPath);

    client.connect(8080, ip, () => {
        mainWindow.webContents.send('transfer-status', "Tersambung! Mengunduh data...");
    });

    client.on('data', (data) => {
        fileStream.write(data);
    });

    client.on('end', () => {
        fileStream.end();
        console.log("Transfer selesai.");
    });

    fileStream.on('finish', () => {
        mainWindow.webContents.send('file-received', tempSdpPath);
        mainWindow.webContents.send('transfer-status', "File Diterima! Gunakan Private Key untuk buka.");
    });

    client.on('error', (err) => {
        mainWindow.webContents.send('transfer-status', "Koneksi Error: " + err.message);
    });
});

// --- DEKRIPSI & VIEW ---
ipcMain.handle('select-private-key-file', async () => {
    const { canceled, filePaths } = await dialog.showOpenDialog({
        properties: ['openFile'],
        filters: [{ name: 'Private Key', extensions: ['pem', 'txt'] }]
    });

    if (canceled || filePaths.length === 0) return null;

    // Baca kunci, hapus spasi/newline agar bersih (Base64 aman)
    const content = fs.readFileSync(filePaths[0], 'utf-8').trim();
    return content;
});

ipcMain.handle('decrypt-and-view', async (event, sdpPath, privKeyB64) => {
    return new Promise((resolve) => {
        const pythonPath = path.join(__dirname, 'venv', 'bin', 'python');
        const scriptPath = path.join(__dirname, 'backend', 'decrypt_and_render.py');
        const workDir = path.join(os.tmpdir(), 'sendcript_previews');
        
        if (!fs.existsSync(workDir)) fs.mkdirSync(workDir, { recursive: true });

        // Simpan kunci ke file sementara untuk dibaca python
        const tempKeyPath = path.join(workDir, 'temp_key.txt');
        fs.writeFileSync(tempKeyPath, privKeyB64);

        const pyProcess = spawn(pythonPath, [scriptPath, sdpPath, tempKeyPath, workDir]);

        let output = '';
        let errorOutput = '';

        pyProcess.stdout.on('data', (data) => { output += data.toString(); });
        pyProcess.stderr.on('data', (data) => { errorOutput += data.toString(); });

        pyProcess.on('close', (code) => {
            // Hapus file kunci sementara segera demi keamanan
            if (fs.existsSync(tempKeyPath)) fs.unlinkSync(tempKeyPath);

            if (code === 0 && output.includes('RENDER_SUCCESS')) {
                const pdfPath = output.split('|')[1].trim();
                resolve({ success: true, path: pdfPath });
            } else {
                console.error("Python Error Log:", errorOutput);
                resolve({ success: false, error: errorOutput });
            }
        });
    });
});

// Lifecycle
app.whenReady().then(createWindow);

app.on('window-all-closed', () => {
    // Bersihkan semua file preview saat aplikasi ditutup
    const workDir = path.join(os.tmpdir(), 'sendcript_previews');
    if (fs.existsSync(workDir)) {
        fs.rmSync(workDir, { recursive: true, force: true });
    }
    if (process.platform !== 'darwin') app.quit();
});