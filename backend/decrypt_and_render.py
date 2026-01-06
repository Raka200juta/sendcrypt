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

        # 3. KONVERSI BASE64 KE BYTES (32 BYTES)
        try:
            priv_bytes = base64.b64decode(key_data)
            if len(priv_bytes) != 32:
                raise ValueError(f"Kunci tidak valid! Harus 32 bytes, terbaca {len(priv_bytes)} bytes.")
        except Exception:
            # Fallback jika ternyata kunci dikirim dalam format HEX (64 karakter)
            priv_bytes = binascii.unhexlify(key_data)

        # 4. PROSES DEKRIPSI MENGGUNAKAN CORE.PY
        # Fungsi ini akan mengembalikan path file asli (misal: .pdf)
        decrypted_path = SDPCrypto.decrypt_from_sdp(
            recipient_private_key=priv_bytes,
            input_path=sdp_path,
            output_dir=work_dir
        )

        if os.path.exists(decrypted_path):
            # 5. BERIKAN OUTPUT KE ELECTRON
            # RENDER_SUCCESS akan dibaca oleh main.js untuk memuat file ke iframe
            print(f"RENDER_SUCCESS|{decrypted_path}")
        else:
            print("DECRYPT_ERROR|File berhasil didekripsi tapi tidak ditemukan di disk.")

    except Exception as e:
        # Kirim pesan error spesifik ke terminal Electron
        print(f"DECRYPT_ERROR|{str(e)}", file=sys.stderr)
        sys.exit(1)

if __name__ == "__main__":
    main()