import sys
import os
import binascii
import base64

# 1. SETUP PATH KE sdp-crypto
# Mencari folder sdp-crypto relatif terhadap file ini
current_dir = os.path.dirname(os.path.abspath(__file__))
project_root = os.path.abspath(os.path.join(current_dir, ".."))
repo_path = os.path.join(project_root, "sdp-crypto")

if repo_path not in sys.path:
    sys.path.append(repo_path)

try:
    from sdp_crypto.core import SDPCrypto
except ImportError as e:
    print(f"ENCRYPT_ERROR|Gagal mengimpor SDPCrypto. Pastikan folder sdp-crypto ada: {str(e)}")
    sys.exit(1)

def main():
    # Cek argumen (input_path dan output_path dikirim oleh Electron)
    if len(sys.argv) < 3:
        print("USAGE: python encrypt_file.py <input_path> <output_sdp>")
        return

    input_path = sys.argv[1]
    output_sdp = sys.argv[2]

    try:
        # Validasi file input
        if not os.path.exists(input_path):
            raise FileNotFoundError(f"File tidak ditemukan: {input_path}")

        # 2. GENERATE KEYPAIR (X25519)
        # priv_bytes: kunci rahasia (32 bytes biner)
        # pub_bytes: kunci publik (32 bytes biner)
        priv_bytes, pub_bytes = SDPCrypto.generate_keypair()

        # 3. SIMPAN PRIVATE KEY SEBAGAI BASE64
        # Menggunakan Base64 agar lebih aman saat ditransfer sebagai teks
        priv_b64 = base64.b64encode(priv_bytes).decode('utf-8')
        priv_key_path = os.path.join(project_root, "private_key.pem")
        
        with open(priv_key_path, "w") as f:
            f.write(priv_b64)

        # 4. PROSES ENKRIPSI
        # Mengunci file menggunakan public key yang baru saja dibuat
        SDPCrypto.encrypt_to_sdp(
            recipient_public_key=pub_bytes, 
            input_path=input_path, 
            output_path=output_sdp
        )

        # 5. OUTPUT UNTUK ELECTRON
        # Electron akan menangkap string ini untuk status UI
        print(f"ENCRYPT_SUCCESS|{priv_key_path}")

    except Exception as e:
        # Jika error, kirim pesan error agar muncul di UI Electron
        print(f"ENCRYPT_ERROR|{str(e)}")

if __name__ == "__main__":
    main()