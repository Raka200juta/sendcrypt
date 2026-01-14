import sys
import os
import base64
import binascii

# 1. SETUP PATH KE sdp-crypto
current_dir = os.path.dirname(os.path.abspath(__file__))
project_root = os.path.abspath(os.path.join(current_dir, ".."))
repo_path = os.path.join(project_root, "sdp-crypto")

if repo_path not in sys.path:
    sys.path.append(repo_path)

try:
    from sdp_crypto.core import SDPCrypto
except ImportError as e:
    print(f"DECRYPT_ERROR|Gagal mengimpor SDPCrypto: {str(e)}")
    sys.exit(1)

def main():
    # Menerima argumen dari Electron: <file_sdp> <file_kunci_temp> <folder_output>
    if len(sys.argv) < 4:
        print("USAGE: python decrypt_and_render.py <sdp_path> <key_file> <work_dir>")
        return

    sdp_path = sys.argv[1]
    key_file = sys.argv[2]
    work_dir = sys.argv[3]

    try:
        # 2. BACA KUNCI DARI FILE TEMPORER
        if not os.path.exists(key_file):
            raise FileNotFoundError("File kunci temporer tidak ditemukan.")

        with open(key_file, 'r') as f:
            key_data = f.read().strip()

        # 3. KONVERSI BASE64 KE BYTES
        try:
            # Pastikan padding base64 benar jika ada yang terpotong
            missing_padding = len(key_data) % 4
            if missing_padding:
                key_data += '=' * (4 - missing_padding)
            priv_bytes = base64.b64decode(key_data)
        except Exception:
            # Fallback jika kunci dalam format HEX
            priv_bytes = binascii.unhexlify(key_data)

        if len(priv_bytes) != 32:
            raise ValueError(f"Kunci tidak valid (32 bytes required).")

        # 4. PROSES DEKRIPSI
        # SDPCrypto akan mengembalikan path file yang sudah didekripsi (misal .pdf raster)
        decrypted_path = SDPCrypto.decrypt_from_sdp(
            recipient_private_key=priv_bytes,
            input_path=sdp_path,
            output_dir=work_dir
        )

        # 5. VERIFIKASI & OUTPUT
        if decrypted_path and os.path.exists(decrypted_path):
            # Gunakan os.path.abspath untuk memastikan path dikenali Electron dengan baik
            final_path = os.path.abspath(decrypted_path)
            print(f"RENDER_SUCCESS|{final_path}")
        else:
            print("DECRYPT_ERROR|Gagal menghasilkan file output di folder preview.")

    except Exception as e:
        # Kirim error ke stderr agar ditangkap oleh errorOutput di main.js
        print(f"DECRYPT_ERROR|{str(e)}", file=sys.stderr)
        sys.exit(1)

if __name__ == "__main__":
    main()