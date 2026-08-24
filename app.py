import os
import hashlib
import secrets
import json
import datetime
from flask import Flask, render_template, request, send_file, flash, redirect, url_for, jsonify, session
from PIL import Image
from Crypto.Cipher import AES, ChaCha20_Poly1305, DES3
from Crypto.PublicKey import RSA
from Crypto.Cipher import PKCS1_OAEP
from Crypto.Util.Padding import pad, unpad
from Crypto.Protocol.KDF import PBKDF2, scrypt
from Crypto.Random import get_random_bytes
import base64
import mimetypes

app = Flask(__name__)
app.secret_key = 'your-secret-key-change-this-in-production'

# Enable Jinja2 'do' extension
app.jinja_env.add_extension('jinja2.ext.do')

# Get the absolute base directory
BASE_DIR = os.path.dirname(os.path.abspath(__file__))

# Master encryption key
MASTER_KEY = b'this_is_a_32_byte_key_for_aes256'

# Create absolute paths for directories
UPLOADS_DIR = os.path.join(BASE_DIR, 'uploads')
DOWNLOADS_DIR = os.path.join(BASE_DIR, 'downloads')
TEMPLATES_DIR = os.path.join(BASE_DIR, 'templates')
STATIC_DIR = os.path.join(BASE_DIR, 'static')
LOGS_DIR = os.path.join(BASE_DIR, 'logs')
KEYS_DIR = os.path.join(BASE_DIR, 'keys')

# Ensure required directories exist
os.makedirs(UPLOADS_DIR, exist_ok=True)
os.makedirs(DOWNLOADS_DIR, exist_ok=True)
os.makedirs(TEMPLATES_DIR, exist_ok=True)
os.makedirs(STATIC_DIR, exist_ok=True)
os.makedirs(LOGS_DIR, exist_ok=True)
os.makedirs(KEYS_DIR, exist_ok=True)

ACTIVITY_LOG_FILE = os.path.join(LOGS_DIR, 'activity.json')

# ==================== ENCRYPTION PROTOCOLS ====================

class CryptoProtocol:
    """Base class for encryption protocols"""
    
    @staticmethod
    def generate_key(password=None, salt=None):
        """Generate encryption key"""
        raise NotImplementedError
    
    @staticmethod
    def encrypt(data, key, metadata=None):
        """Encrypt data"""
        raise NotImplementedError
    
    @staticmethod
    def decrypt(encrypted_data, key, metadata=None):
        """Decrypt data"""
        raise NotImplementedError

class AES256Protocol(CryptoProtocol):
    """AES-256 encryption in CBC mode"""
    
    @staticmethod
    def generate_key(password=None, salt=None):
        if password:
            salt = salt or get_random_bytes(16)
            key = PBKDF2(password, salt, dkLen=32, count=100000)
            return key, salt
        return get_random_bytes(32), None
    
    @staticmethod
    def encrypt(data, key, metadata=None):
        cipher = AES.new(key, AES.MODE_CBC)
        encrypted = cipher.encrypt(pad(data, AES.block_size))
        return {
            'data': cipher.iv + encrypted,
            'algorithm': 'AES-256-CBC',
            'iv_length': 16
        }
    
    @staticmethod
    def decrypt(encrypted_data, key, metadata=None):
        iv = encrypted_data[:16]
        cipher = AES.new(key, AES.MODE_CBC, iv)
        return unpad(cipher.decrypt(encrypted_data[16:]), AES.block_size)

class AESGCMProtocol(CryptoProtocol):
    """AES-256 encryption in GCM mode (authenticated encryption)"""
    
    @staticmethod
    def generate_key(password=None, salt=None):
        if password:
            salt = salt or get_random_bytes(16)
            key = PBKDF2(password, salt, dkLen=32, count=100000)
            return key, salt
        return get_random_bytes(32), None
    
    @staticmethod
    def encrypt(data, key, metadata=None):
        cipher = AES.new(key, AES.MODE_GCM)
        encrypted, tag = cipher.encrypt_and_digest(data)
        return {
            'data': cipher.nonce + tag + encrypted,
            'algorithm': 'AES-256-GCM',
            'nonce_length': 16,
            'tag_length': 16
        }
    
    @staticmethod
    def decrypt(encrypted_data, key, metadata=None):
        nonce = encrypted_data[:16]
        tag = encrypted_data[16:32]
        ciphertext = encrypted_data[32:]
        cipher = AES.new(key, AES.MODE_GCM, nonce=nonce)
        return cipher.decrypt_and_verify(ciphertext, tag)

class ChaCha20Protocol(CryptoProtocol):
    """ChaCha20-Poly1305 encryption (modern, fast, secure)"""
    
    @staticmethod
    def generate_key(password=None, salt=None):
        if password:
            salt = salt or get_random_bytes(16)
            key = scrypt(password, salt, key_len=32, N=2**14, r=8, p=1)
            return key, salt
        return get_random_bytes(32), None
    
    @staticmethod
    def encrypt(data, key, metadata=None):
        cipher = ChaCha20_Poly1305.new(key=key)
        encrypted, tag = cipher.encrypt_and_digest(data)
        return {
            'data': cipher.nonce + tag + encrypted,
            'algorithm': 'ChaCha20-Poly1305',
            'nonce_length': 12,
            'tag_length': 16
        }
    
    @staticmethod
    def decrypt(encrypted_data, key, metadata=None):
        nonce = encrypted_data[:12]
        tag = encrypted_data[12:28]
        ciphertext = encrypted_data[28:]
        cipher = ChaCha20_Poly1305.new(key=key, nonce=nonce)
        return cipher.decrypt_and_verify(ciphertext, tag)

class TripleDESProtocol(CryptoProtocol):
    """Triple DES encryption (legacy support)"""
    
    @staticmethod
    def generate_key(password=None, salt=None):
        if password:
            salt = salt or get_random_bytes(16)
            key = PBKDF2(password, salt, dkLen=24, count=100000)
            return key, salt
        return DES3.adjust_key_parity(get_random_bytes(24)), None
    
    @staticmethod
    def encrypt(data, key, metadata=None):
        cipher = DES3.new(key, DES3.MODE_CBC)
        encrypted = cipher.encrypt(pad(data, DES3.block_size))
        return {
            'data': cipher.iv + encrypted,
            'algorithm': '3DES-CBC',
            'iv_length': 8
        }
    
    @staticmethod
    def decrypt(encrypted_data, key, metadata=None):
        iv = encrypted_data[:8]
        cipher = DES3.new(key, DES3.MODE_CBC, iv)
        return unpad(cipher.decrypt(encrypted_data[8:]), DES3.block_size)

class HybridRSAProtocol(CryptoProtocol):
    """Hybrid RSA + AES encryption for large files"""
    
    @staticmethod
    def generate_key(password=None, salt=None):
        """Generate RSA key pair"""
        key = RSA.generate(2048)
        private_key = key.export_key()
        public_key = key.publickey().export_key()
        
        # Save keys
        key_id = secrets.token_hex(8)
        with open(os.path.join(KEYS_DIR, f'private_{key_id}.pem'), 'wb') as f:
            f.write(private_key)
        with open(os.path.join(KEYS_DIR, f'public_{key_id}.pem'), 'wb') as f:
            f.write(public_key)
        
        return key_id, None
    
    @staticmethod
    def encrypt(data, key_id, metadata=None):
        # Load public key
        with open(os.path.join(KEYS_DIR, f'public_{key_id}.pem'), 'rb') as f:
            public_key = RSA.import_key(f.read())
        
        # Generate random AES key
        aes_key = get_random_bytes(32)
        
        # Encrypt data with AES
        cipher_aes = AES.new(aes_key, AES.MODE_GCM)
        encrypted_data, tag = cipher_aes.encrypt_and_digest(data)
        
        # Encrypt AES key with RSA
        cipher_rsa = PKCS1_OAEP.new(public_key)
        encrypted_aes_key = cipher_rsa.encrypt(aes_key)
        
        # Combine everything
        combined = encrypted_aes_key + cipher_aes.nonce + tag + encrypted_data
        
        return {
            'data': combined,
            'algorithm': 'RSA-2048-AES-256-GCM',
            'key_id': key_id,
            'rsa_key_length': len(encrypted_aes_key)
        }
    
    @staticmethod
    def decrypt(encrypted_data, key_id, metadata=None):
        # Load private key
        with open(os.path.join(KEYS_DIR, f'private_{key_id}.pem'), 'rb') as f:
            private_key = RSA.import_key(f.read())
        
        # Extract components
        rsa_key_length = metadata.get('rsa_key_length', 256)
        encrypted_aes_key = encrypted_data[:rsa_key_length]
        nonce = encrypted_data[rsa_key_length:rsa_key_length+16]
        tag = encrypted_data[rsa_key_length+16:rsa_key_length+32]
        ciphertext = encrypted_data[rsa_key_length+32:]
        
        # Decrypt AES key with RSA
        cipher_rsa = PKCS1_OAEP.new(private_key)
        aes_key = cipher_rsa.decrypt(encrypted_aes_key)
        
        # Decrypt data with AES
        cipher_aes = AES.new(aes_key, AES.MODE_GCM, nonce=nonce)
        return cipher_aes.decrypt_and_verify(ciphertext, tag)

class MultiLayerProtocol(CryptoProtocol):
    """Multi-layer encryption using multiple algorithms"""
    
    @staticmethod
    def generate_key(password=None, salt=None):
        salt = salt or get_random_bytes(16)
        # Generate keys for each layer
        aes_key = PBKDF2(password or 'default', salt, dkLen=32, count=100000)
        chacha_key = scrypt(password or 'default', salt, key_len=32, N=2**14, r=8, p=1)
        return {'aes': aes_key, 'chacha': chacha_key}, salt
    
    @staticmethod
    def encrypt(data, keys, metadata=None):
        # Layer 1: AES-GCM
        result1 = AESGCMProtocol.encrypt(data, keys['aes'])
        
        # Layer 2: ChaCha20-Poly1305
        result2 = ChaCha20Protocol.encrypt(result1['data'], keys['chacha'])
        
        return {
            'data': result2['data'],
            'algorithm': 'Multi-Layer (AES-256-GCM + ChaCha20)',
            'layers': 2
        }
    
    @staticmethod
    def decrypt(encrypted_data, keys, metadata=None):
        # Layer 2: ChaCha20-Poly1305
        data1 = ChaCha20Protocol.decrypt(encrypted_data, keys['chacha'])
        
        # Layer 1: AES-GCM
        return AESGCMProtocol.decrypt(data1, keys['aes'])

# Protocol registry
PROTOCOLS = {
    'aes256': AES256Protocol,
    'aes_gcm': AESGCMProtocol,
    'chacha20': ChaCha20Protocol,
    'triple_des': TripleDESProtocol,
    'rsa_hybrid': HybridRSAProtocol,
    'multi_layer': MultiLayerProtocol
}

# ==================== HELPER FUNCTIONS ====================

def log_activity(action, file_type=None, file_size=None, success=True, protocol=None):
    """Log user activities for the analytics dashboard."""
    try:
        logs = []
        if os.path.exists(ACTIVITY_LOG_FILE):
            with open(ACTIVITY_LOG_FILE, 'r') as f:
                logs = json.load(f)
        
        log_entry = {
            'timestamp': datetime.datetime.now().isoformat(),
            'action': action,
            'file_type': file_type,
            'file_size': file_size,
            'success': success,
            'protocol': protocol,
            'session_id': session.get('session_id', 'anonymous')
        }
        logs.append(log_entry)
        logs = logs[-1000:]
        
        with open(ACTIVITY_LOG_FILE, 'w') as f:
            json.dump(logs, f, indent=2)
    except Exception as e:
        print(f"Logging error: {e}")

def get_file_type(filename):
    """Determine the general file type from its extension."""
    if not filename:
        return 'unknown'
    ext = os.path.splitext(filename)[1].lower()
    type_mapping = {
        # Documents
        '.txt': 'text', '.doc': 'document', '.docx': 'document', '.pdf': 'document',
        '.rtf': 'document', '.odt': 'document',
        
        # Images
        '.jpg': 'image', '.jpeg': 'image', '.png': 'image', '.gif': 'image',
        '.bmp': 'image', '.svg': 'image', '.webp': 'image', '.ico': 'image',
        
        # Videos
        '.mp4': 'video', '.avi': 'video', '.mov': 'video', '.mkv': 'video',
        '.flv': 'video', '.wmv': 'video', '.webm': 'video',
        
        # Audio
        '.mp3': 'audio', '.wav': 'audio', '.flac': 'audio', '.aac': 'audio',
        '.ogg': 'audio', '.m4a': 'audio', '.wma': 'audio',
        
        # Archives
        '.zip': 'archive', '.rar': 'archive', '.7z': 'archive', '.tar': 'archive',
        '.gz': 'archive', '.bz2': 'archive',
        
        # Executables & Libraries
        '.exe': 'executable', '.msi': 'executable', '.bat': 'executable',
        '.cmd': 'executable', '.com': 'executable', '.scr': 'executable',
        '.dll': 'library', '.so': 'library', '.dylib': 'library',
        
        # Code/Scripts
        '.py': 'code', '.js': 'code', '.java': 'code', '.cpp': 'code',
        '.c': 'code', '.h': 'code', '.cs': 'code', '.php': 'code',
        '.html': 'code', '.css': 'code', '.sql': 'code', '.sh': 'code',
        
        # Data files
        '.json': 'data', '.xml': 'data', '.csv': 'data', '.db': 'data',
        '.sqlite': 'data', '.xlsx': 'data', '.xls': 'data'
    }
    return type_mapping.get(ext, 'other')

def calculate_multiple_hashes(data):
    """Calculate multiple hash types for enhanced security."""
    return {
        'sha256': hashlib.sha256(data).hexdigest(),
        'md5': hashlib.md5(data).hexdigest(),
        'sha1': hashlib.sha1(data).hexdigest(),
        'sha512': hashlib.sha512(data).hexdigest()
    }

def advanced_lsb_encode(cover_image_path, secret_data):
    """Embed secret data into an image using LSB steganography."""
    img = Image.open(cover_image_path).convert('RGB')
    metadata = {
        'original_size': len(secret_data),
        'timestamp': datetime.datetime.now().isoformat()
    }
    metadata_json = json.dumps(metadata).encode('utf-8')
    full_data = len(metadata_json).to_bytes(4, 'big') + metadata_json + secret_data + b"<END>"
    
    if len(full_data) * 8 > img.size[0] * img.size[1] * 3:
        raise ValueError("Image is too small to hold the secret data.")
        
    binary_data = ''.join(format(byte, '08b') for byte in full_data)
    pixels = list(img.getdata())
    data_index = 0
    modified_pixels = []

    for r, g, b in pixels:
        if data_index < len(binary_data):
            r = (r & 0xFE) | int(binary_data[data_index])
            data_index += 1
        if data_index < len(binary_data):
            g = (g & 0xFE) | int(binary_data[data_index])
            data_index += 1
        if data_index < len(binary_data):
            b = (b & 0xFE) | int(binary_data[data_index])
            data_index += 1
        modified_pixels.append((r, g, b))
    
    stego_img = Image.new('RGB', img.size)
    stego_img.putdata(modified_pixels)
    return stego_img, metadata

def advanced_lsb_decode(stego_image_path):
    """Extract secret data from an image."""
    img = Image.open(stego_image_path).convert('RGB')
    binary_data = "".join(str(c & 1) for pixel in img.getdata() for c in pixel)
    
    all_bytes = bytearray(int(binary_data[i:i+8], 2) for i in range(0, len(binary_data), 8))
    
    metadata_size = int.from_bytes(all_bytes[:4], 'big')
    metadata_json = all_bytes[4:4+metadata_size].decode('utf-8')
    metadata = json.loads(metadata_json)
    
    data_start = 4 + metadata_size
    secret_data = all_bytes[data_start:]
    
    delimiter_index = secret_data.find(b"<END>")
    if delimiter_index == -1:
        raise ValueError("Data delimiter not found. The image may be corrupt or not a stego-image.")
    
    return secret_data[:delimiter_index], metadata

# ==================== ROUTES ====================

@app.before_request
def before_request():
    if 'session_id' not in session:
        session['session_id'] = secrets.token_hex(16)

@app.route('/')
def index():
    return render_template('dashboard.html')

@app.route('/encode')
def encode_page():
    return render_template('encode.html', protocols=PROTOCOLS.keys())

@app.route('/decode')
def decode_page():
    return render_template('decode.html')

@app.route('/analytics')
def analytics_page():
    logs = []
    if os.path.exists(ACTIVITY_LOG_FILE):
        with open(ACTIVITY_LOG_FILE, 'r') as f:
            logs = json.load(f)
    
    total = len(logs)
    successful = sum(1 for log in logs if log['success'])
    file_types = {}
    protocols_used = {}
    
    for log in logs:
        if log.get('file_type'):
            file_types[log['file_type']] = file_types.get(log['file_type'], 0) + 1
        if log.get('protocol'):
            protocols_used[log['protocol']] = protocols_used.get(log['protocol'], 0) + 1
            
    return render_template('analytics.html', analytics={
        'total_operations': total,
        'successful_operations': successful,
        'failed_operations': total - successful,
        'success_rate': round((successful / total * 100), 2) if total > 0 else 0,
        'file_types': file_types,
        'protocols_used': protocols_used,
        'recent_activity': logs[-10:]
    })

@app.route('/process_encode', methods=['POST'])
def process_encode():
    try:
        secret_file = request.files['secret_file']
        cover_image = request.files['cover_image']
        protocol_name = request.form.get('protocol', 'aes256')
        password = request.form.get('password', None)
        
        if protocol_name not in PROTOCOLS:
            raise ValueError(f"Unknown protocol: {protocol_name}")
        
        protocol = PROTOCOLS[protocol_name]
        secret_data = secret_file.read()
        file_type = get_file_type(secret_file.filename)
        
        log_activity('encode_start', file_type, len(secret_data), protocol=protocol_name)

        # Generate encryption key
        if password:
            key, salt = protocol.generate_key(password=password.encode('utf-8'))
        else:
            key, salt = protocol.generate_key()
        
        # Encrypt data
        encryption_result = protocol.encrypt(secret_data, key)
        encrypted_data = encryption_result['data']
        
        # Calculate hashes
        hash_data = calculate_multiple_hashes(encrypted_data)

        # Save cover image
        cover_image_path = os.path.join(UPLOADS_DIR, f'cover_{secrets.token_hex(8)}.png')
        cover_image.save(cover_image_path)
        
        # Embed in image
        stego_image, stego_metadata = advanced_lsb_encode(cover_image_path, encrypted_data)
        
        stego_filename = f'stego_{secrets.token_hex(8)}.png'
        stego_image.save(os.path.join(DOWNLOADS_DIR, stego_filename))
        
        # Prepare security metadata
        security_data = {
            'hashes': hash_data,
            'stego_metadata': stego_metadata,
            'original_filename': secret_file.filename,
            'protocol': protocol_name,
            'algorithm': encryption_result['algorithm']
        }
        
        # Add salt if password was used
        if salt:
            security_data['salt'] = base64.b64encode(salt).decode('utf-8')
        
        # Add key_id for RSA hybrid
        if 'key_id' in encryption_result:
            security_data['key_id'] = encryption_result['key_id']
            security_data['rsa_key_length'] = encryption_result['rsa_key_length']
        
        security_filename = f'security_{secrets.token_hex(8)}.json'
        with open(os.path.join(DOWNLOADS_DIR, security_filename), 'w') as f:
            json.dump(security_data, f, indent=2)
        
        # Cleanup
        os.remove(cover_image_path)
        log_activity('encode_complete', file_type, len(secret_data), True, protocol_name)
        
        flash(f'Files encoded successfully using {encryption_result["algorithm"]}!', 'success')
        session['stego_file'] = stego_filename
        session['security_file'] = security_filename
        return redirect(url_for('encode_page'))
        
    except Exception as e:
        log_activity('encode_failed', success=False, protocol=request.form.get('protocol'))
        flash(f'Encoding error: {str(e)}', 'error')
        return redirect(url_for('encode_page'))

@app.route('/process_decode', methods=['POST'])
def process_decode():
    try:
        stego_image_file = request.files['stego_image']
        security_file = request.files['security_file']
        password = request.form.get('password', None)
        
        log_activity('decode_start')
        
        # Save stego image
        stego_path = os.path.join(UPLOADS_DIR, f'stego_{secrets.token_hex(8)}.png')
        stego_image_file.save(stego_path)
        
        # Load security metadata
        security_data = json.load(security_file)
        protocol_name = security_data.get('protocol', 'aes256')
        expected_hashes = security_data['hashes']
        
        if protocol_name not in PROTOCOLS:
            raise ValueError(f"Unknown protocol: {protocol_name}")
        
        protocol = PROTOCOLS[protocol_name]
        
        # Extract data from image
        extracted_data, _ = advanced_lsb_decode(stego_path)
        
        # Verify hash
        if calculate_multiple_hashes(extracted_data)['sha256'] != expected_hashes['sha256']:
            raise Exception("Hash verification failed. The file may be corrupted or tampered with.")
        
        # Reconstruct decryption key
        if password:
            salt = base64.b64decode(security_data['salt']) if 'salt' in security_data else None
            key, _ = protocol.generate_key(password=password.encode('utf-8'), salt=salt)
        elif 'key_id' in security_data:
            # For RSA hybrid
            key = security_data['key_id']
        else:
            key, _ = protocol.generate_key()
        
        # Decrypt data
        decrypted_data = protocol.decrypt(extracted_data, key, metadata=security_data)
        
        # Save decrypted file
        original_filename = security_data.get('original_filename', 'decrypted_file.bin')
        safe_filename = f'decrypted_{secrets.token_hex(6)}_{original_filename}'
        with open(os.path.join(DOWNLOADS_DIR, safe_filename), 'wb') as f:
            f.write(decrypted_data)
        
        # Cleanup
        os.remove(stego_path)
        log_activity('decode_complete', get_file_type(original_filename), len(decrypted_data), True, protocol_name)
        
        flash(f'File decoded and verified successfully using {security_data["algorithm"]}!', 'success')
        session['decrypted_file'] = safe_filename
        return redirect(url_for('decode_page'))
        
    except Exception as e:
        log_activity('decode_failed', success=False)
        flash(f'Decoding error: {str(e)}', 'error')
        return redirect(url_for('decode_page'))

@app.route('/download/<filename>')
def download_file(filename):
    """Download a file with proper error handling and security checks"""
    # Security: Prevent directory traversal attacks
    if '..' in filename or '/' in filename or '\\' in filename:
        flash('Invalid filename.', 'error')
        return redirect(url_for('index'))
    
    # Use absolute path
    file_path = os.path.join(DOWNLOADS_DIR, filename)
    
    # Normalize the path to prevent any path traversal
    file_path = os.path.normpath(file_path)
    downloads_dir_norm = os.path.normpath(DOWNLOADS_DIR)
    
    # Ensure the file is within the downloads directory
    if not file_path.startswith(downloads_dir_norm):
        flash('Invalid file path.', 'error')
        return redirect(url_for('index'))
    
    # Check if file exists
    if not os.path.exists(file_path):
        flash(f'File not found: {filename}. It may have expired or been deleted.', 'error')
        return redirect(url_for('index'))
    
    # Check if it's actually a file (not a directory)
    if not os.path.isfile(file_path):
        flash('Invalid file path.', 'error')
        return redirect(url_for('index'))
    
    try:
        # Detect MIME type
        mime_type = mimetypes.guess_type(filename)[0] or 'application/octet-stream'
        
        return send_file(
            file_path, 
            as_attachment=True,
            download_name=filename,
            mimetype=mime_type
        )
    except Exception as e:
        flash(f'Error downloading file: {str(e)}', 'error')
        return redirect(url_for('index'))

@app.route('/api/protocols')
def get_protocols():
    """API endpoint to get available protocols and their descriptions"""
    protocol_info = {
        'aes256': {
            'name': 'AES-256-CBC',
            'description': 'Standard AES encryption with 256-bit key',
            'security': 'High',
            'speed': 'Fast'
        },
        'aes_gcm': {
            'name': 'AES-256-GCM',
            'description': 'AES with authenticated encryption',
            'security': 'Very High',
            'speed': 'Fast'
        },
        'chacha20': {
            'name': 'ChaCha20-Poly1305',
            'description': 'Modern stream cipher with authentication',
            'security': 'Very High',
            'speed': 'Very Fast'
        },
        'triple_des': {
            'name': '3DES-CBC',
            'description': 'Legacy triple DES encryption',
            'security': 'Medium',
            'speed': 'Slow'
        },
        'rsa_hybrid': {
            'name': 'RSA-2048 + AES-256',
            'description': 'Hybrid public key encryption',
            'security': 'Very High',
            'speed': 'Medium'
        },
        'multi_layer': {
            'name': 'Multi-Layer Encryption',
            'description': 'Double encryption with AES + ChaCha20',
            'security': 'Extreme',
            'speed': 'Medium'
        }
    }
    return jsonify(protocol_info)

if __name__ == '__main__':
    app.run(debug=True, host='0.0.0.0', port=5000)