import os
from flask import Flask, request, send_file, render_template, redirect, url_for
from Crypto.Cipher import AES
from Crypto.Util.Padding import pad, unpad
from Crypto.Random import get_random_bytes
from dotenv import load_dotenv
import base64 

# Load the encryption key from the .env file
load_dotenv()
KEY = base64.b64decode(os.getenv('SECRET_KEY_FOR_AES'))

app = Flask(__name__)
UPLOAD_FOLDER = 'encrypted_files'
os.makedirs(UPLOAD_FOLDER, exist_ok=True)
app.config['UPLOAD_FOLDER'] = UPLOAD_FOLDER

# --- Encryption and Decryption Functions ---

def encrypt_file(file_data):
    """Encrypts file data using AES-256 in CBC mode."""
    cipher = AES.new(KEY, AES.MODE_CBC)
    ciphertext = cipher.encrypt(pad(file_data, AES.block_size))
    # Prepend the IV to the ciphertext for decryption
    return cipher.iv + ciphertext

def decrypt_file(file_data):
    """Decrypts file data using AES-256 in CBC mode."""
    iv = file_data[:AES.block_size]
    ciphertext = file_data[AES.block_size:]
    cipher = AES.new(KEY, AES.MODE_CBC, iv=iv)
    plaintext = unpad(cipher.decrypt(ciphertext), AES.block_size)
    return plaintext

# --- Web Routes ---

@app.route('/')
def index():
    """Renders the upload and download page."""
    files = os.listdir(app.config['UPLOAD_FOLDER'])
    return render_template('index.html', files=files)

@app.route('/upload', methods=['POST'])
def upload_file():
    """Handles file upload, encryption, and saving."""
    if 'file' not in request.files:
        return redirect(request.url)

    file = request.files['file']
    if file.filename == '':
        return redirect(request.url)

    if file:
        file_data = file.read()
        encrypted_data = encrypt_file(file_data)
        file_path = os.path.join(app.config['UPLOAD_FOLDER'], file.filename + '.enc')
        
        with open(file_path, 'wb') as f:
            f.write(encrypted_data)
            
        return redirect(url_for('index'))

@app.route('/download/<filename>')
def download_file(filename):
    """Handles file decryption and download."""
    encrypted_file_path = os.path.join(app.config['UPLOAD_FOLDER'], filename)

    if not os.path.exists(encrypted_file_path):
        return "File not found.", 404

    with open(encrypted_file_path, 'rb') as f:
        encrypted_data = f.read()
    
    decrypted_data = decrypt_file(encrypted_data)
    
    # Send the decrypted file back to the user
    original_filename = filename.replace('.enc', '')
    return send_file(
        io.BytesIO(decrypted_data),
        mimetype='application/octet-stream',
        as_attachment=True,
        download_name=original_filename
    )

if __name__ == '__main__':
    # For a real application, you should use a more secure key handling mechanism and not run with debug=True
    app.run(debug=True)