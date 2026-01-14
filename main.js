const { app, BrowserWindow, ipcMain, dialog } = require('electron');
const path = require('path');
const fs = require('fs');
const os = require('os');
const { spawn } = require('child_process');
const net = require('net');
const crypto = require('crypto');

let mainWindow;
let senderServer;
let receiverSocket;

// Penyimpanan sementara untuk Handshake
let ephemeralKeyPair;
let sharedSecret;

const getPythonPath = () => {
    const venvPath = path.join(__dirname, 'venv');
    if (process.platform === 'win32') return path.join(venvPath, 'Scripts', 'python.exe');
    return path.join(venvPath, 'bin', 'python');
};

function createWindow() {
    mainWindow = new BrowserWindow({
        width: 1200, height: 850,
        webPreferences: {
            preload: path.join(__dirname, 'preload.js'),
            nodeIntegration: false,
            contextIsolation: true,
            webSecurity: false, 
        },
    });
    mainWindow.setContentProtection(true);
    mainWindow.loadURL('http://localhost:5173');
}

// --- UTILS ---
ipcMain.handle('get-local-ip', () => {
    const interfaces = os.networkInterfaces();
    for (const name of Object.keys(interfaces)) {
        for (const iface of interfaces[name]) {
            if (iface.family === 'IPv4' && !iface.internal) return iface.address;
        }
    }
    return '127.0.0.1';
});

ipcMain.handle('clear-preview-session', () => {
    const workDir = path.join(os.tmpdir(), 'sendcript_previews');
    const receivedSdp = path.join(os.tmpdir(), 'received_file.sdp');
    if (fs.existsSync(workDir)) fs.rmSync(workDir, { recursive: true, force: true });
    if (fs.existsSync(receivedSdp)) fs.unlinkSync(receivedSdp);
    sharedSecret = null;
    return true;
});

// --- LOGIKA PENGIRIM (SENDER) ---
ipcMain.handle('start-sender-server', () => {
    if (senderServer) senderServer.close();
    
    senderServer = net.createServer((socket) => {
        receiverSocket = socket;
        // Optimalisasi untuk Kaspersky: Matikan algoritma Nagle
        socket.setNoDelay(true);
        console.log("Penerima terhubung.");

        socket.on('data', (data) => {
            const msg = data.toString();
            if (msg.startsWith("HANDSHAKE_PUBKEY:")) {
                const receiverPubKeyBase64 = msg.replace("HANDSHAKE_PUBKEY:", "").trim();
                const receiverPubKey = crypto.createPublicKey({
                    key: Buffer.from(receiverPubKeyBase64, 'base64'),
                    format: 'der', type: 'spki'
                });

                const senderKey = crypto.generateKeyPairSync('x25519');
                sharedSecret = crypto.diffieHellman({
                    privateKey: senderKey.privateKey,
                    publicKey: receiverPubKey
                });

                const senderPubKeyBase64 = senderKey.publicKey.export({ type: 'spki', format: 'der' }).toString('base64');
                socket.write(`SENDER_PUBKEY:${senderPubKeyBase64}\n`);
                
                mainWindow.webContents.send('transfer-status', "Jalur Aman Terbentuk!");
            }
        });
    });

    senderServer.listen(8080, '0.0.0.0');
});

ipcMain.handle('select-file-and-send', async () => {
    const { canceled, filePaths } = await dialog.showOpenDialog({
        properties: ['openFile'],
        filters: [{ name: 'Semua File', extensions: ['*'] }]
    });

    if (canceled || filePaths.length === 0) return "Batal.";

    const inputPath = filePaths[0];
    const sdpPath = path.join(os.tmpdir(), path.basename(inputPath) + ".sdp"); 
    const pythonPath = getPythonPath();
    const scriptPath = path.join(__dirname, 'backend', 'encrypt_file.py');

    return new Promise((resolve) => {
        mainWindow.webContents.send('transfer-status', "Memproses (DPI 144)...");
        const pyProcess = spawn(pythonPath, [scriptPath, inputPath, sdpPath]);

        let output = '';
        pyProcess.stdout.on('data', (data) => { output += data.toString(); });

        pyProcess.on('close', (code) => {
            if (code === 0 && output.includes('ENCRYPT_SUCCESS')) {
                const privKeyPath = output.split('|')[1].trim().replace(/\r?\n|\r/g, "");
                const realKey = fs.readFileSync(privKeyPath, 'utf-8');

                if (receiverSocket && sharedSecret) {
                    // OPTIMASI: Menggunakan Stream untuk file besar agar Kaspersky tidak mencegat paket
                    const readStream = fs.createReadStream(sdpPath);
                    readStream.on('data', (chunk) => {
                        receiverSocket.write(chunk);
                    });

                    readStream.on('end', () => {
                        // Gunakan nextTick untuk mengirim kunci segera setelah stream selesai
                        process.nextTick(() => {
                            const iv = crypto.randomBytes(12);
                            const cipher = crypto.createCipheriv('aes-256-gcm', sharedSecret.slice(0, 32), iv);
                            let encryptedKey = cipher.update(realKey, 'utf8', 'base64');
                            encryptedKey += cipher.final('base64');
                            const authTag = cipher.getAuthTag().toString('base64');

                            receiverSocket.write(`SECURE_KEY_PUSH:${encryptedKey}|${iv.toString('base64')}|${authTag}\n`);
                            receiverSocket.end();
                            if (fs.existsSync(sdpPath)) fs.unlinkSync(sdpPath);
                            resolve("Terkirim!");
                        });
                    });
                }
            } else {
                resolve("Gagal.");
            }
        });
    });
});

// --- LOGIKA PENERIMA (RECEIVER) ---
ipcMain.handle('connect-to-sender', (event, ip) => {
    const client = new net.Socket();
    client.setNoDelay(true); // Optimalisasi Latency

    const tempSdpPath = path.join(os.tmpdir(), 'received_file.sdp');
    const fileStream = fs.createWriteStream(tempSdpPath);

    client.connect(8080, ip, () => {
        ephemeralKeyPair = crypto.generateKeyPairSync('x25519');
        const pubKeyBase64 = ephemeralKeyPair.publicKey.export({ type: 'spki', format: 'der' }).toString('base64');
        client.write(`HANDSHAKE_PUBKEY:${pubKeyBase64}\n`);
        mainWindow.webContents.send('transfer-status', "Koneksi Aman...");
    });

    client.on('data', (data) => {
        const msg = data.toString();
        
        if (msg.startsWith("SENDER_PUBKEY:")) {
            const senderPubKeyBase64 = msg.replace("SENDER_PUBKEY:", "").trim();
            const senderPubKey = crypto.createPublicKey({
                key: Buffer.from(senderPubKeyBase64, 'base64'),
                format: 'der', type: 'spki'
            });
            sharedSecret = crypto.diffieHellman({
                privateKey: ephemeralKeyPair.privateKey,
                publicKey: senderPubKey
            });
        } 
        else if (msg.startsWith("SECURE_KEY_PUSH:")) {
            try {
                const [encKey, ivBase64, tagBase64] = msg.replace("SECURE_KEY_PUSH:", "").trim().split('|');
                const decipher = crypto.createDecipheriv('aes-256-gcm', sharedSecret.slice(0, 32), Buffer.from(ivBase64, 'base64'));
                decipher.setAuthTag(Buffer.from(tagBase64, 'base64'));
                let decryptedKey = decipher.update(encKey, 'base64', 'utf8');
                decryptedKey += decipher.final('utf8');
                
                mainWindow.webContents.send('auto-key-received', decryptedKey);
            } catch (e) {
                console.error("Gagal dekripsi kunci push.");
            }
        } 
        else {
            fileStream.write(data);
        }
    });

    fileStream.on('finish', () => {
        mainWindow.webContents.send('file-received', tempSdpPath);
    });
});

ipcMain.handle('decrypt-and-view', async (event, sdpPath, privKeyB64) => {
    return new Promise((resolve) => {
        const pythonPath = getPythonPath();
        const scriptPath = path.join(__dirname, 'backend', 'decrypt_and_render.py');
        const workDir = path.join(os.tmpdir(), 'sendcript_previews');
        if (!fs.existsSync(workDir)) fs.mkdirSync(workDir, { recursive: true });

        const tempKeyPath = path.join(workDir, 'temp_key.txt');
        fs.writeFileSync(tempKeyPath, privKeyB64);

        const pyProcess = spawn(pythonPath, [scriptPath, sdpPath, tempKeyPath, workDir]);
        let output = '';
        pyProcess.stdout.on('data', (data) => { output += data.toString(); });
        pyProcess.on('close', (code) => {
            if (fs.existsSync(tempKeyPath)) fs.unlinkSync(tempKeyPath);
            if (code === 0 && output.includes('RENDER_SUCCESS')) {
                const pdfPath = output.split('|')[1].trim().replace(/\r?\n|\r/g, "");
                resolve({ success: true, path: pdfPath });
            } else {
                resolve({ success: false });
            }
        });
    });
});

app.whenReady().then(createWindow);
app.on('window-all-closed', () => { if (process.platform !== 'darwin') app.quit(); });