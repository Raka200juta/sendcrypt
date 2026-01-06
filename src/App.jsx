import React, { useState, useEffect } from 'react';

function App() {
  const [ip, setIp] = useState("127.0.0.1");
  const [role, setRole] = useState(null); 
  const [status, setStatus] = useState("Silahkan pilih mode");
  const [pdfPath, setPdfPath] = useState(null);
  const [isProcessing, setIsProcessing] = useState(false);
  const [localIP, setLocalIP] = useState("");
  const [tempSdpPath, setTempSdpPath] = useState(null); 

  useEffect(() => {
    const handleContextAndKeys = (e) => {
        if (e.type === 'contextmenu') e.preventDefault();
        if (e.ctrlKey && ['p', 's', 'c', 'u'].includes(e.key.toLowerCase())) {
            e.preventDefault();
            alert("Aksi ini dilarang untuk dokumen rahasia.");
        }
    };

    window.addEventListener('contextmenu', handleContextAndKeys);
    window.addEventListener('keydown', handleContextAndKeys);

    if (window.electronAPI) {
        window.electronAPI.onFileReceived((path) => {
            setTempSdpPath(path);
            setStatus("File Berhasil Diterima!");
        });
        
        window.electronAPI.onTransferStatus((msg) => {
            setStatus(msg);
        });
    }

    return () => {
        window.removeEventListener('contextmenu', handleContextAndKeys);
        window.removeEventListener('keydown', handleContextAndKeys);
    };
  }, []);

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

  const handleUploadKeyAndDecrypt = async () => {
    const keyHex = await window.electronAPI.selectPrivateKeyFile();
    if (!keyHex) return;

    setIsProcessing(true);
    setStatus("Mendekripsi dokumen...");

    const result = await window.electronAPI.decryptAndView(tempSdpPath, keyHex);
    
    if (result.success) {
        // FitH = Fit Horizontal (cocok untuk slide agar pas lebar layar)
        setPdfPath(`${result.path}?t=${Date.now()}#toolbar=0&navpanes=0&view=FitH`);
        setStatus("Preview Siap (Read-Only)");
    } else {
        setStatus("Gagal Dekripsi: Kunci tidak cocok!");
    }
    setIsProcessing(false);
  };

  const handleReset = () => {
    setPdfPath(null);
    setTempSdpPath(null);
    setStatus("Silahkan pilih mode");
    setRole(null);
  };

  return (
    <div style={styles.container}>
      <header style={styles.header}>
        <h2>Sendcript <small style={{fontSize: '0.5em'}}>v1.0</small></h2>
        <p>Status: <span style={styles.statusBadge}>{status}</span></p>
      </header>

      {!role && (
        <div style={styles.setupBox}>
          <div style={styles.card}>
            <h3>Mode Pengirim</h3>
            <button style={styles.btnPrimary} onClick={handleStartSender}>Mulai Server Pengirim</button>
          </div>
          <div style={styles.card}>
            <h3>Mode Penerima</h3>
            <input style={styles.input} value={ip} onChange={(e) => setIp(e.target.value)} />
            <button style={styles.btnSecondary} onClick={handleConnectToSender}>Connect ke Pengirim</button>
          </div>
        </div>
      )}

      {role === 'sender' && (
        <div style={{ display: 'flex', justifyContent: 'center', marginTop: '50px' }}>
            <div style={styles.card}>
                <h3>Panel Pengirim</h3>
                <p>IP: <strong>{localIP}</strong></p>
                <button style={styles.btnPrimary} onClick={() => window.electronAPI.selectFileAndSend()}>📁 Pilih & Kirim File</button>
                <button style={{...styles.btnSmall, marginTop: '10px', width: '100%'}} onClick={handleReset}>Reset</button>
            </div>
        </div>
      )}

      {role === 'receiver' && tempSdpPath && !pdfPath && (
        <div style={{ display: 'flex', justifyContent: 'center', marginTop: '20px' }}>
            <div style={styles.card}>
                <h4>🔓 File Diterima</h4>
                <button style={styles.btnSecondary} onClick={handleUploadKeyAndDecrypt}>Upload Key & Buka</button>
            </div>
        </div>
      )}

      {pdfPath && (
        <div style={styles.viewerContainer}>
          <div style={styles.viewerHeader}>
            <span>🛡️ Preview Aman (Scroll Aktif)</span>
            <button style={styles.btnSmall} onClick={handleReset}>Tutup</button>
          </div>
          
          <div style={{ position: 'relative', flexGrow: 1, overflow: 'hidden' }}>
            <iframe 
              src={`file://${pdfPath}`} 
              style={styles.iframe}
              title="Secure Viewer"
            />
            {/* Overlay transparan yang membiarkan scroll tapi memblokir interaksi klik */}
            <div style={styles.securityOverlay} />
          </div>
        </div>
      )}

      {isProcessing && (
        <div style={styles.overlay}><div style={styles.loader}>Memproses...</div></div>
      )}
    </div>
  );
}

const styles = {
  container: { padding: '20px', backgroundColor: '#f5f7fa', minHeight: '100vh', fontFamily: 'Segoe UI, sans-serif' },
  header: { borderBottom: '2px solid #ddd', marginBottom: '20px', paddingBottom: '10px' },
  statusBadge: { backgroundColor: '#e1f5fe', color: '#0288d1', padding: '4px 8px', borderRadius: '4px', fontWeight: 'bold' },
  setupBox: { display: 'flex', gap: '20px', justifyContent: 'center', marginTop: '50px' },
  card: { backgroundColor: 'white', padding: '20px', borderRadius: '8px', boxShadow: '0 4px 6px rgba(0,0,0,0.1)', width: '300px', textAlign: 'center' },
  input: { width: '80%', padding: '10px', marginBottom: '10px', borderRadius: '4px', border: '1px solid #ccc' },
  btnPrimary: { backgroundColor: '#4CAF50', color: 'white', border: 'none', padding: '10px 20px', borderRadius: '4px', cursor: 'pointer', width: '100%' },
  btnSecondary: { backgroundColor: '#2196F3', color: 'white', border: 'none', padding: '10px 20px', borderRadius: '4px', cursor: 'pointer', width: '100%' },
  btnSmall: { backgroundColor: '#f44336', color: 'white', border: 'none', padding: '5px 10px', borderRadius: '4px', cursor: 'pointer' },
  
  // STYLE UNTUK PDF PANJANG
  viewerContainer: { 
    marginTop: '20px', 
    height: '85vh', 
    backgroundColor: '#525659', 
    borderRadius: '8px', 
    overflow: 'hidden', 
    display: 'flex', 
    flexDirection: 'column',
    boxShadow: '0 0 20px rgba(0,0,0,0.2)' 
  },
  viewerHeader: { padding: '10px', backgroundColor: '#333', color: 'white', display: 'flex', justifyContent: 'space-between', alignItems: 'center' },
  iframe: { width: '100%', height: '100%', border: 'none', backgroundColor: 'white' },
  securityOverlay: { 
    position: 'absolute', 
    top: 0, left: 0, right: 0, bottom: 0, 
    backgroundColor: 'rgba(255,255,255,0)', 
    zIndex: 999, 
    pointerEvents: 'none' // PENTING: Scroll wheel bisa tembus ke PDF, tapi klik kanan tetap diblokir window listener
  },
  overlay: { position: 'fixed', top: 0, left: 0, right: 0, bottom: 0, backgroundColor: 'rgba(0,0,0,0.7)', display: 'flex', justifyContent: 'center', alignItems: 'center', color: 'white', zIndex: 1000 },
  loader: { padding: '20px', background: '#333', borderRadius: '8px' }
};

export default App;