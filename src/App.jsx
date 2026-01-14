import React, { useState, useEffect, useRef } from 'react';

function App() {
  const [ip, setIp] = useState("127.0.0.1");
  const [role, setRole] = useState(null); 
  const [status, setStatus] = useState("Silahkan pilih mode");
  const [pdfPath, setPdfPath] = useState(null);
  const [isProcessing, setIsProcessing] = useState(false);
  const [localIP, setLocalIP] = useState("");
  const [tempSdpPath, setTempSdpPath] = useState(null); 

  // Menggunakan Ref untuk menyimpan path terbaru agar bisa diakses di listener
  const sdpPathRef = useRef(null);

  useEffect(() => {
    // 1. PROTEKSI UI: Blokir Klik Kanan & Shortcut
    const handleContextAndKeys = (e) => {
        if (e.type === 'contextmenu') e.preventDefault();
        if (e.ctrlKey && ['p', 's', 'c', 'u'].includes(e.key.toLowerCase())) {
            e.preventDefault();
            alert("Aksi dilarang demi keamanan.");
        }
    };

    window.addEventListener('contextmenu', handleContextAndKeys);
    window.addEventListener('keydown', handleContextAndKeys);

    let unsubsFile = () => {};
    let unsubsStatus = () => {};
    let unsubsAutoKey = () => {};

    if (window.electronAPI) {
        // 2. LISTENER: File .sdp diterima
        unsubsFile = window.electronAPI.onFileReceived((path) => {
            setTempSdpPath(path);
            sdpPathRef.current = path; // Update ref
            setStatus("File Diterima! Menunggu kunci aman...");
        });
        
        // 3. LISTENER: Status dari backend
        unsubsStatus = window.electronAPI.onTransferStatus((msg) => {
            setStatus(msg);
        });

        // 4. LISTENER: Kunci Otomatis (Handshake Sukses)
        unsubsAutoKey = window.electronAPI.onAutoKeyReceived(async (key) => {
            if (sdpPathRef.current) {
                console.log("Kunci otomatis diterima, mengeksekusi dekripsi...");
                handleAutoDecrypt(sdpPathRef.current, key);
            }
        });
    }

    return () => {
        window.removeEventListener('contextmenu', handleContextAndKeys);
        window.removeEventListener('keydown', handleContextAndKeys);
        unsubsFile();
        unsubsStatus();
        unsubsAutoKey();
    };
  }, []);

  // Fungsi Internal untuk Dekripsi Otomatis
  const handleAutoDecrypt = async (sdpPath, key) => {
    setIsProcessing(true);
    setStatus("Membuka Dokumen Secara Aman...");
    
    const result = await window.electronAPI.decryptAndView(sdpPath, key);
    
    if (result.success) {
        setPdfPath(`${result.path}?t=${Date.now()}#toolbar=0&navpanes=0&view=FitH`);
        setStatus("Mode Preview Aman Aktif");
    } else {
        setStatus("Gagal dekripsi otomatis.");
    }
    setIsProcessing(false);
  };

  const handleStartSender = async () => {
    await window.electronAPI.startSenderServer();
    const ipAddress = await window.electronAPI.getLocalIP();
    setLocalIP(ipAddress);
    setRole("sender");
    setStatus(`Server Aktif di IP: ${ipAddress}`);
  };

  const handleConnectToSender = async () => {
    setStatus("Menyambung ke " + ip + "...");
    await window.electronAPI.connectToSender(ip);
    setRole("receiver");
  };

  const handleReset = async () => {
    setIsProcessing(true);
    if (window.electronAPI.clearPreviewSession) {
        await window.electronAPI.clearPreviewSession();
    }
    setPdfPath(null);
    setTempSdpPath(null);
    sdpPathRef.current = null;
    setStatus("Sesi dibersihkan.");
    setRole(null);
    setIsProcessing(false);
  };

  return (
    <div style={styles.container}>
      <header style={styles.header}>
        <h2 style={{margin: 0}}>Sendcript <small style={{fontSize: '0.5em', color: '#666'}}>v1.0 - Secure Push</small></h2>
        <p style={{margin: '5px 0'}}>Status: <span style={styles.statusBadge}>{status}</span></p>
      </header>

      {/* SETUP MODE */}
      {!role && (
        <div style={styles.setupBox}>
          <div style={styles.card}>
            <h3>Mode Pengirim</h3>
            <p style={styles.description}>Kirim file dengan proteksi Anti-Copy & Auto-Key.</p>
            <button style={styles.btnPrimary} onClick={handleStartSender}>Mulai Server Pengirim</button>
          </div>
          <div style={styles.card}>
            <h3>Mode Penerima</h3>
            <p style={styles.description}>Masukkan IP Pengirim untuk menerima dokumen.</p>
            <input 
              style={styles.input} 
              placeholder="IP Address Pengirim" 
              value={ip} 
              onChange={(e) => setIp(e.target.value)} 
            />
            <button style={styles.btnSecondary} onClick={handleConnectToSender}>Connect ke Pengirim</button>
          </div>
        </div>
      )}

      {/* SENDER PANEL */}
      {role === 'sender' && (
        <div style={styles.centerBox}>
            <div style={styles.card}>
                <h3>Panel Pengirim</h3>
                <p>IP Anda: <strong style={{color: '#2196F3'}}>{localIP}</strong></p>
                <button style={styles.btnPrimary} onClick={() => window.electronAPI.selectFileAndSend()}>📁 Pilih & Kirim File</button>
                <button style={{...styles.btnSmall, marginTop: '15px', width: '100%'}} onClick={handleReset}>Hentikan Sesi</button>
            </div>
        </div>
      )}

      {/* RECEIVER WAITING (Hanya muncul jika auto-decrypt gagal) */}
      {role === 'receiver' && tempSdpPath && !pdfPath && (
        <div style={styles.centerBox}>
            <div style={styles.card}>
                <div style={styles.spinner}></div>
                <h4>Menerima Dokumen...</h4>
                <p style={{fontSize: '0.8em'}}>Kunci sedang dikirim melalui jalur rahasia.</p>
            </div>
        </div>
      )}

      {/* SECURE VIEWER */}
      {pdfPath && (
        <div style={styles.viewerContainer}>
          <div style={styles.viewerHeader}>
            <span>🛡️ Preview Terproteksi (Data Tidak Tersimpan)</span>
            <button style={styles.btnSmall} onClick={handleReset}>Hapus Jejak & Tutup</button>
          </div>
          <div style={{ position: 'relative', flexGrow: 1, overflow: 'hidden', backgroundColor: '#525659' }}>
            <iframe src={`file://${pdfPath}`} style={styles.iframe} title="Secure Viewer" />
            <div style={styles.securityOverlay} />
          </div>
        </div>
      )}

      {/* LOADING OVERLAY */}
      {isProcessing && (
        <div style={styles.overlay}>
            <div style={styles.loader}>
                <div style={styles.spinner}></div>
                <p>Memproses Keamanan...</p>
            </div>
        </div>
      )}
    </div>
  );
}

const styles = {
  container: { padding: '20px', backgroundColor: '#f5f7fa', minHeight: '100vh', fontFamily: 'Segoe UI, sans-serif' },
  header: { borderBottom: '2px solid #ddd', marginBottom: '20px', paddingBottom: '10px' },
  statusBadge: { backgroundColor: '#e1f5fe', color: '#0288d1', padding: '4px 12px', borderRadius: '4px', fontSize: '0.85em', fontWeight: 'bold' },
  setupBox: { display: 'flex', gap: '30px', justifyContent: 'center', marginTop: '80px' },
  centerBox: { display: 'flex', justifyContent: 'center', marginTop: '80px' },
  card: { backgroundColor: 'white', padding: '30px', borderRadius: '12px', boxShadow: '0 4px 12px rgba(0,0,0,0.1)', width: '320px', textAlign: 'center' },
  description: { fontSize: '0.85em', color: '#777', marginBottom: '20px' },
  input: { width: '90%', padding: '12px', marginBottom: '15px', borderRadius: '6px', border: '1px solid #ccc', textAlign: 'center' },
  btnPrimary: { backgroundColor: '#4CAF50', color: 'white', border: 'none', padding: '12px 20px', borderRadius: '6px', cursor: 'pointer', width: '100%', fontWeight: 'bold' },
  btnSecondary: { backgroundColor: '#2196F3', color: 'white', border: 'none', padding: '12px 20px', borderRadius: '6px', cursor: 'pointer', width: '100%', fontWeight: 'bold' },
  btnSmall: { backgroundColor: '#f44336', color: 'white', border: 'none', padding: '8px 15px', borderRadius: '4px', cursor: 'pointer' },
  viewerContainer: { marginTop: '10px', height: '80vh', backgroundColor: '#333', borderRadius: '8px', overflow: 'hidden', display: 'flex', flexDirection: 'column' },
  viewerHeader: { padding: '10px 20px', backgroundColor: '#111', color: '#fff', display: 'flex', justifyContent: 'space-between', alignItems: 'center', fontSize: '0.9em' },
  iframe: { width: '100%', height: '100%', border: 'none' },
  securityOverlay: { position: 'absolute', top: 0, left: 0, right: 0, bottom: 0, zIndex: 100 },
  overlay: { position: 'fixed', top: 0, left: 0, right: 0, bottom: 0, backgroundColor: 'rgba(0,0,0,0.8)', display: 'flex', justifyContent: 'center', alignItems: 'center', color: 'white', zIndex: 9999 },
  loader: { textAlign: 'center' },
  spinner: { width: '40px', height: '40px', border: '4px solid #f3f3f3', borderTop: '4px solid #2196F3', borderRadius: '50%', animation: 'spin 1s linear infinite', margin: '0 auto 10px' }
};

if (typeof document !== 'undefined') {
    const styleSheet = document.createElement("style");
    styleSheet.innerText = `@keyframes spin { 0% { transform: rotate(0deg); } 100% { transform: rotate(360deg); } }`;
    document.head.appendChild(styleSheet);
}

export default App;