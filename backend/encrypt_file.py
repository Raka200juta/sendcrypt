import sys
import os
import subprocess
import tempfile
import base64

# Pastikan path sdp-crypto terdaftar
current_dir = os.path.dirname(os.path.abspath(__file__))
project_root = os.path.abspath(os.path.join(current_dir, ".."))
sys.path.append(os.path.join(project_root, "sdp-crypto"))

try:
    from sdp_crypto.core import SDPCrypto
except ImportError:
    print("ENCRYPT_ERROR|Library sdp-crypto tidak ditemukan.")
    sys.exit(1)

def fast_encrypt(input_path, output_sdp):
    # 1. Gunakan folder temp sistem agar tidak dicurigai antivirus
    temp_dir = tempfile.gettempdir()
    output_temp = os.path.join(temp_dir, "flat_preview.pdf")

    # 2. KONFIGURASI GHOSTSCRIPT TERCEPAT
    # Menggunakan preset /screen dan mematikan fungsi pencarian teks total
    command = [
        "gs",
        "-dSAFER", "-dBATCH", "-dNOPAUSE",
        "-sDEVICE=pdfwrite",
        "-dQUIET",
        "-dPDFSETTINGS=/screen",       # Kualitas layar (tercepat)
        "-dColorImageResolution=120",  # Turunkan ke 120 DPI (Sangat cepat & cukup jelas)
        "-dGrayImageResolution=120",
        "-dMonoImageResolution=120",
        "-dDoThumbnails=false",        # Jangan buat thumbnail
        "-dCreateJobTicket=false",     # Abaikan metadata
        "-dPreserveAnnots=false",      # Hapus anotasi (mempercepat proses)
        "-dNoOutputFonts",             # PAKSA: Hilangkan data font (Teks jadi vektor/gambar)
        f"-sOutputFile={output_temp}",
        input_path
    ]

    try:
        # Jalankan Ghostscript
        subprocess.run(command, check=True, capture_output=True)

        # 3. ENKRIPSI KE SDP
        # Generate kunci 32 bytes secara random
        import secrets
        priv_key = secrets.token_bytes(32)
        
        # Enkripsi menggunakan SDPCrypto
        SDPCrypto.encrypt_to_sdp(
            recipient_public_key=priv_key, # Dalam mode P2P kita pakai kunci simetris/langsung
            input_path=output_temp,
            output_path=output_sdp
        )

        # Hapus file temp hasil ghostscript agar tidak menumpuk
        if os.path.exists(output_temp):
            os.unlink(output_temp)

        # Kirim hasil ke Electron (Success | Path Kunci)
        key_b64 = base64.b64encode(priv_key).decode('utf-8')
        
        # Simpan kunci sementara di file untuk dibaca main.js
        key_file = output_sdp + ".key"
        with open(key_file, "w") as f:
            f.write(key_b64)
            
        print(f"ENCRYPT_SUCCESS|{key_file}")

    except Exception as e:
        print(f"ENCRYPT_ERROR|{str(e)}")
        sys.exit(1)

if __name__ == "__main__":
    if len(sys.argv) < 3:
        print("Usage: python encrypt_file.py <input> <output_sdp>")
    else:
        fast_encrypt(sys.argv[1], sys.argv[2])