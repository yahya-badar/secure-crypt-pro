# main.py - Enhanced Encryption Suite with Proper Image Encryption

import tkinter as tk
from tkinter import ttk, filedialog, messagebox, scrolledtext
import hashlib
import sqlite3
import os
from datetime import datetime
import base64
import json
import pyperclip
import string
import random
from itertools import cycle
import struct

# Try to import optional dependencies with error handling
try:
    from PIL import Image, ImageFile
    PIL_AVAILABLE = True
    # Allow loading of truncated images
    ImageFile.LOAD_TRUNCATED_IMAGES = True
except ImportError:
    PIL_AVAILABLE = False
    print("Note: Pillow library not installed. Install with: pip install Pillow")

try:
    import pytesseract
    TESSERACT_AVAILABLE = True
    # Try to find Tesseract automatically
    try:
        pytesseract.get_tesseract_version()
    except:
        # Common installation paths
        common_paths = [
            r'C:\Program Files\Tesseract-OCR\tesseract.exe',
            r'C:\Program Files (x86)\Tesseract-OCR\tesseract.exe',
            '/usr/bin/tesseract',
            '/usr/local/bin/tesseract'
        ]
        for path in common_paths:
            if os.path.exists(path):
                pytesseract.pytesseract.tesseract_cmd = path
                print(f"Found Tesseract at: {path}")
                break
        else:
            print("Warning: Tesseract not found. OCR features will be disabled.")
            TESSERACT_AVAILABLE = False
except ImportError:
    TESSERACT_AVAILABLE = False
    print("Note: pytesseract not installed. Install with: pip install pytesseract")

# ============================================
# ENHANCED IMAGE ENCRYPTION FUNCTIONS
# ============================================

def xor_encrypt_image(image_path, key, preserve_format=True):
    """
    Encrypt image while preserving format compatibility
    preserve_format=True: Keep image headers intact, only encrypt pixel data
    preserve_format=False: Full XOR encryption (breaks format but more secure)
    """
    try:
        with open(image_path, 'rb') as f:
            data = bytearray(f.read())
        
        if preserve_format:
            # For common image formats, preserve headers
            ext = os.path.splitext(image_path)[1].lower()
            
            if ext in ['.jpg', '.jpeg']:
                # JPEG: Keep first ~600 bytes (header section)
                header_size = min(600, len(data))
                for i in range(header_size, len(data)):
                    data[i] ^= key[i % len(key)] if isinstance(key, (bytes, bytearray)) else ord(key[i % len(key)])
            
            elif ext == '.png':
                # PNG: Keep PNG signature (8 bytes) and IHDR chunk
                # Find IHDR chunk (bytes 8-33 typically contain critical info)
                chunk_start = 8
                while chunk_start < len(data) - 8:
                    chunk_length = int.from_bytes(data[chunk_start:chunk_start+4], 'big')
                    chunk_type = data[chunk_start+4:chunk_start+8]
                    
                    if chunk_type == b'IHDR':
                        # Keep PNG signature and IHDR chunk (about 41 bytes total)
                        keep_size = chunk_start + 8 + chunk_length + 4  # +4 for CRC
                        for i in range(keep_size, len(data)):
                            data[i] ^= key[i % len(key)] if isinstance(key, (bytes, bytearray)) else ord(key[i % len(key)])
                        break
                    chunk_start += 12 + chunk_length  # Move to next chunk
            
            elif ext == '.bmp':
                # BMP: Keep header (54 bytes)
                header_size = 54
                for i in range(header_size, len(data)):
                    data[i] ^= key[i % len(key)] if isinstance(key, (bytes, bytearray)) else ord(key[i % len(key)])
            
            else:
                # For other formats or if we can't preserve, do full encryption
                for i in range(len(data)):
                    data[i] ^= key[i % len(key)] if isinstance(key, (bytes, bytearray)) else ord(key[i % len(key)])
        
        else:
            # Full encryption - breaks format but more secure
            for i in range(len(data)):
                data[i] ^= key[i % len(key)] if isinstance(key, (bytes, bytearray)) else ord(key[i % len(key)])
        
        return bytes(data)
    
    except Exception as e:
        raise Exception(f"Image encryption failed: {str(e)}")

def xor_decrypt_image(encrypted_path, key, was_preserved=True):
    """
    Decrypt image - XOR is symmetric, so encryption == decryption
    """
    try:
        with open(encrypted_path, 'rb') as f:
            data = bytearray(f.read())
        
        if was_preserved:
            # Apply the same logic as encryption
            ext = os.path.splitext(encrypted_path)[1].lower()
            
            if ext in ['.jpg', '.jpeg']:
                header_size = min(600, len(data))
                for i in range(header_size, len(data)):
                    data[i] ^= key[i % len(key)] if isinstance(key, (bytes, bytearray)) else ord(key[i % len(key)])
            
            elif ext == '.png':
                chunk_start = 8
                while chunk_start < len(data) - 8:
                    chunk_length = int.from_bytes(data[chunk_start:chunk_start+4], 'big')
                    chunk_type = data[chunk_start+4:chunk_start+8]
                    
                    if chunk_type == b'IHDR':
                        keep_size = chunk_start + 8 + chunk_length + 4
                        for i in range(keep_size, len(data)):
                            data[i] ^= key[i % len(key)] if isinstance(key, (bytes, bytearray)) else ord(key[i % len(key)])
                        break
                    chunk_start += 12 + chunk_length
            
            elif ext == '.bmp':
                header_size = 54
                for i in range(header_size, len(data)):
                    data[i] ^= key[i % len(key)] if isinstance(key, (bytes, bytearray)) else ord(key[i % len(key)])
            
            else:
                for i in range(len(data)):
                    data[i] ^= key[i % len(key)] if isinstance(key, (bytes, bytearray)) else ord(key[i % len(key)])
        
        else:
            # Full decryption
            for i in range(len(data)):
                data[i] ^= key[i % len(key)] if isinstance(key, (bytes, bytearray)) else ord(key[i % len(key)])
        
        return bytes(data)
    
    except Exception as e:
        raise Exception(f"Image decryption failed: {str(e)}")

def is_valid_image(file_path):
    """Check if a file is a valid image by trying to open it"""
    if not PIL_AVAILABLE:
        return False
    
    try:
        with Image.open(file_path) as img:
            img.verify()  # Verify it's a valid image
        return True
    except:
        return False

def create_preview_image(image_path, encrypted_path, preview_size=(300, 300)):
    """Create a preview image showing original vs encrypted"""
    if not PIL_AVAILABLE:
        return None
    
    try:
        # Try to open original image
        original_img = Image.open(image_path)
        original_img.thumbnail(preview_size, Image.Resampling.LANCZOS)
        
        # Try to create a visual representation of encrypted image
        with open(encrypted_path, 'rb') as f:
            encrypted_data = f.read(1024)  # Read first 1KB
        
        # Create a visual representation of encrypted data
        width = min(32, len(encrypted_data) // 32)
        if width == 0:
            width = 1
        height = len(encrypted_data) // width
        
        preview_img = Image.new('RGB', (width, height))
        pixels = []
        
        for i in range(min(len(encrypted_data), width * height)):
            byte_val = encrypted_data[i]
            # Create color from byte value
            r = (byte_val * 7) % 256
            g = (byte_val * 13) % 256
            b = (byte_val * 17) % 256
            pixels.append((r, g, b))
        
        preview_img.putdata(pixels)
        preview_img = preview_img.resize(preview_size, Image.Resampling.NEAREST)
        
        # Combine images side by side
        combined = Image.new('RGB', (preview_size[0] * 2, preview_size[1]))
        combined.paste(original_img, (0, 0))
        combined.paste(preview_img, (preview_size[0], 0))
        
        return combined
        
    except Exception as e:
        print(f"Preview creation failed: {e}")
        return None

# ============================================
# CIPHER FUNCTIONS (All original ciphers preserved)
# ============================================

def caesar_cipher(text, shift):
    """Caesar cipher implementation"""
    result = []
    for char in text:
        if char.isalpha():
            shift_base = 65 if char.isupper() else 97
            result.append(chr((ord(char) - shift_base + shift) % 26 + shift_base))
        else:
            result.append(char)
    return ''.join(result)

def vigenere_cipher(text, key, encrypt=True):
    """Vigenère cipher implementation"""
    result = []
    key = key.upper()
    key_index = 0
    
    for char in text:
        if char.isalpha():
            shift_base = 65 if char.isupper() else 97
            key_char = key[key_index % len(key)]
            key_shift = ord(key_char) - 65
            
            if encrypt:
                new_char = chr((ord(char) - shift_base + key_shift) % 26 + shift_base)
            else:
                new_char = chr((ord(char) - shift_base - key_shift) % 26 + shift_base)
            
            result.append(new_char)
            key_index += 1
        else:
            result.append(char)
    
    return ''.join(result)

def playfair_cipher(text, key, encrypt=True):
    """Playfair cipher implementation"""
    # Create Playfair matrix
    key = key.upper().replace('J', 'I')
    alphabet = 'ABCDEFGHIKLMNOPQRSTUVWXYZ'
    matrix = []
    
    for char in key + alphabet:
        if char not in matrix and char in alphabet:
            matrix.append(char)
    
    matrix = [matrix[i:i+5] for i in range(0, 25, 5)]
    
    # Prepare text
    text = text.upper().replace('J', 'I')
    pairs = []
    i = 0
    while i < len(text):
        if i == len(text) - 1 or text[i] == text[i+1]:
            pairs.append(text[i] + 'X')
            i += 1
        else:
            pairs.append(text[i:i+2])
            i += 2
    
    # Encrypt/decrypt pairs
    result = []
    for pair in pairs:
        if len(pair) != 2:
            result.append(pair)
            continue
            
        # Find positions
        pos1 = pos2 = None
        for row in range(5):
            for col in range(5):
                if matrix[row][col] == pair[0]:
                    pos1 = (row, col)
                if matrix[row][col] == pair[1]:
                    pos2 = (row, col)
        
        if not pos1 or not pos2:
            result.append(pair)
            continue
        
        if encrypt:
            # Same row
            if pos1[0] == pos2[0]:
                result.append(matrix[pos1[0]][(pos1[1]+1)%5] + matrix[pos2[0]][(pos2[1]+1)%5])
            # Same column
            elif pos1[1] == pos2[1]:
                result.append(matrix[(pos1[0]+1)%5][pos1[1]] + matrix[(pos2[0]+1)%5][pos2[1]])
            # Rectangle
            else:
                result.append(matrix[pos1[0]][pos2[1]] + matrix[pos2[0]][pos1[1]])
        else:
            # Same row
            if pos1[0] == pos2[0]:
                result.append(matrix[pos1[0]][(pos1[1]-1)%5] + matrix[pos2[0]][(pos2[1]-1)%5])
            # Same column
            elif pos1[1] == pos2[1]:
                result.append(matrix[(pos1[0]-1)%5][pos1[1]] + matrix[(pos2[0]-1)%5][pos2[1]])
            # Rectangle
            else:
                result.append(matrix[pos1[0]][pos2[1]] + matrix[pos2[0]][pos1[1]])
    
    return ''.join(result)

def rail_fence_cipher(text, rails, encrypt=True):
    """Rail Fence cipher implementation"""
    if encrypt:
        fence = [[] for _ in range(rails)]
        rail = 0
        direction = 1
        
        for char in text:
            fence[rail].append(char)
            rail += direction
            if rail == rails - 1 or rail == 0:
                direction = -direction
        
        return ''.join([''.join(rail) for rail in fence])
    else:
        # Create empty fence
        fence = [['' for _ in range(len(text))] for _ in range(rails)]
        
        # Mark positions with '*'
        rail = 0
        direction = 1
        for i in range(len(text)):
            fence[rail][i] = '*'
            rail += direction
            if rail == rails - 1 or rail == 0:
                direction = -direction
        
        # Fill marked positions with cipher text
        index = 0
        for i in range(rails):
            for j in range(len(text)):
                if fence[i][j] == '*' and index < len(text):
                    fence[i][j] = text[index]
                    index += 1
        
        # Read fence
        result = []
        rail = 0
        direction = 1
        for i in range(len(text)):
            result.append(fence[rail][i])
            rail += direction
            if rail == rails - 1 or rail == 0:
                direction = -direction
        
        return ''.join(result)

def affine_cipher(text, a, b, encrypt=True):
    """Affine cipher implementation"""
    result = []
    m = 26  # Alphabet size
    
    for char in text:
        if char.isalpha():
            x = ord(char.upper()) - 65
            if encrypt:
                y = (a * x + b) % m
            else:
                # Modular inverse of a
                a_inv = pow(a, -1, m)  # Python 3.8+
                y = (a_inv * (x - b)) % m
            
            result_char = chr(y + 65)
            if char.islower():
                result_char = result_char.lower()
            result.append(result_char)
        else:
            result.append(char)
    
    return ''.join(result)

def substitution_cipher(text, key, encrypt=True):
    """Simple substitution cipher"""
    alphabet = string.ascii_letters + string.digits + string.punctuation + ' '
    
    if encrypt:
        # Create substitution mapping
        if len(key) < len(alphabet):
            key = key * (len(alphabet) // len(key) + 1)
        key = key[:len(alphabet)]
        
        mapping = dict(zip(alphabet, key))
        result = ''.join(mapping.get(c, c) for c in text)
    else:
        # Reverse mapping
        if len(key) < len(alphabet):
            key = key * (len(alphabet) // len(key) + 1)
        key = key[:len(alphabet)]
        
        mapping = dict(zip(key, alphabet))
        result = ''.join(mapping.get(c, c) for c in text)
    
    return result

def base64_cipher(text, encrypt=True):
    """Base64 encoding/decoding"""
    if encrypt:
        return base64.b64encode(text.encode()).decode()
    else:
        try:
            return base64.b64decode(text).decode()
        except:
            return base64.b64decode(text.encode()).decode()

def xor_cipher(text, key):
    """XOR cipher implementation for text"""
    result = []
    for i, char in enumerate(text):
        key_char = key[i % len(key)]
        result.append(chr(ord(char) ^ ord(key_char)))
    return ''.join(result)

def xor_cipher_bytes(data, key):
    """XOR cipher for bytes"""
    result = bytearray()
    for i, byte in enumerate(data):
        key_byte = key[i % len(key)]
        result.append(byte ^ key_byte)
    return bytes(result)

def cipher_chain(text, key, encrypt=True):
    """Apply multiple ciphers in sequence"""
    result = text
    
    # Split key to get cipher sequence and parameters
    parts = key.split(':')
    if len(parts) < 2:
        return text
    
    cipher_sequence = parts[0].split(',')
    params = parts[1] if len(parts) > 1 else ''
    
    for cipher in cipher_sequence:
        if cipher == 'caesar':
            shift = int(params) if params.isdigit() else 3
            if encrypt:
                result = caesar_cipher(result, shift)
            else:
                result = caesar_cipher(result, -shift)
        elif cipher == 'vigenere':
            vigenere_key = params if params else 'KEY'
            result = vigenere_cipher(result, vigenere_key, encrypt)
        elif cipher == 'base64':
            result = base64_cipher(result, encrypt)
        elif cipher == 'xor':
            xor_key = params if params else 'SECRET'
            result = xor_cipher(result, xor_key)
    
    return result

# ============================================
# HELPER CLASSES
# ============================================

class UserAuth:
    def __init__(self):
        self.db_path = "users.db"
        self.init_database()
    
    def init_database(self):
        conn = sqlite3.connect(self.db_path)
        cursor = conn.cursor()
        cursor.execute('''
            CREATE TABLE IF NOT EXISTS users (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                username TEXT UNIQUE NOT NULL,
                password_hash TEXT NOT NULL,
                created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
            )
        ''')
        conn.commit()
        conn.close()
    
    def hash_password(self, password):
        return hashlib.sha256(password.encode()).hexdigest()
    
    def register(self, username, password):
        conn = sqlite3.connect(self.db_path)
        cursor = conn.cursor()
        try:
            password_hash = self.hash_password(password)
            cursor.execute(
                "INSERT INTO users (username, password_hash) VALUES (?, ?)",
                (username, password_hash)
            )
            conn.commit()
            return True
        except sqlite3.IntegrityError:
            return False
        finally:
            conn.close()
    
    def login(self, username, password):
        conn = sqlite3.connect(self.db_path)
        cursor = conn.cursor()
        cursor.execute(
            "SELECT password_hash FROM users WHERE username = ?",
            (username,)
        )
        result = cursor.fetchone()
        conn.close()
        if result:
            stored_hash = result[0]
            input_hash = self.hash_password(password)
            return stored_hash == input_hash
        return False

class FileProcessor:
    def __init__(self):
        self.supported_text_extensions = ['.txt', '.py', '.java', '.cpp', '.c', '.html', 
                                         '.css', '.js', '.json', '.xml', '.docx', '.doc']
        self.supported_image_extensions = ['.png', '.jpg', '.jpeg', '.bmp', '.gif', '.tiff', '.webp']
    
    def read_text_file(self, filepath):
        """Read text file with encoding detection"""
        ext = os.path.splitext(filepath)[1].lower()
        
        # Handle DOCX files
        if ext == '.docx':
            try:
                import docx
                doc = docx.Document(filepath)
                full_text = []
                for para in doc.paragraphs:
                    full_text.append(para.text)
                return '\n'.join(full_text)
            except ImportError:
                return "python-docx library not installed. Install with: pip install python-docx"
            except Exception as e:
                return f"Error reading DOCX file: {str(e)}"
        
        # Handle plain text files
        try:
            with open(filepath, 'r', encoding='utf-8') as f:
                return f.read()
        except UnicodeDecodeError:
            try:
                with open(filepath, 'r', encoding='latin-1') as f:
                    return f.read()
            except:
                return "Unable to decode file"
    
    def read_image_file(self, filepath):
        """Extract text from image using OCR"""
        if not PIL_AVAILABLE:
            return "Pillow library not installed. Install with: pip install Pillow"
        
        if not TESSERACT_AVAILABLE:
            return ("Tesseract OCR not available.\n"
                   "Please install Tesseract OCR from:\n"
                   "https://github.com/UB-Mannheim/tesseract/wiki\n\n"
                   "Then add it to your PATH or specify the path in the code.")
        
        try:
            image = Image.open(filepath)
            text = pytesseract.image_to_string(image)
            return text if text.strip() else "No text found in image"
        except Exception as e:
            return f"Error reading image: {str(e)}\n\nMake sure Tesseract OCR is installed correctly."
    
    def read_binary_file(self, filepath):
        """Read binary file and display hex dump"""
        with open(filepath, 'rb') as f:
            data = f.read(1024)
        
        hex_dump = []
        for i in range(0, len(data), 16):
            chunk = data[i:i+16]
            hex_str = ' '.join(f'{b:02x}' for b in chunk)
            ascii_str = ''.join(chr(b) if 32 <= b < 127 else '.' for b in chunk)
            hex_dump.append(f'{i:08x}: {hex_str:<48} {ascii_str}')
        
        return f"Binary file (first 1KB):\n\n" + '\n'.join(hex_dump)
    
    def get_file_info(self, filepath):
        """Get information about a file"""
        try:
            stat = os.stat(filepath)
            ext = os.path.splitext(filepath)[1].lower()
            
            info = f"File: {os.path.basename(filepath)}\n"
            info += f"Size: {stat.st_size:,} bytes\n"
            info += f"Type: {ext if ext else 'No extension'}\n"
            info += f"Created: {datetime.fromtimestamp(stat.st_ctime).strftime('%Y-%m-%d %H:%M:%S')}\n"
            info += f"Modified: {datetime.fromtimestamp(stat.st_mtime).strftime('%Y-%m-%d %H:%M:%S')}\n"
            
            if ext in self.supported_image_extensions:
                if PIL_AVAILABLE:
                    try:
                        with Image.open(filepath) as img:
                            info += f"Image: {img.width} x {img.height} pixels\n"
                            info += f"Mode: {img.mode}\n"
                            info += f"Format: {img.format}\n"
                    except:
                        info += "Image: Could not read image properties\n"
            
            return info
        except Exception as e:
            return f"Error getting file info: {str(e)}"

class HistoryManager:
    def __init__(self):
        self.db_path = "history.db"
        self.init_database()
    
    def init_database(self):
        conn = sqlite3.connect(self.db_path)
        cursor = conn.cursor()
        cursor.execute('''
            CREATE TABLE IF NOT EXISTS history (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                username TEXT NOT NULL,
                timestamp TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                operation TEXT NOT NULL,
                cipher TEXT,
                key_used TEXT,
                filename TEXT,
                details TEXT
            )
        ''')
        cursor.execute('CREATE INDEX IF NOT EXISTS idx_username ON history(username)')
        cursor.execute('CREATE INDEX IF NOT EXISTS idx_timestamp ON history(timestamp)')
        conn.commit()
        conn.close()
    
    def log_operation(self, username, operation, cipher, key_used, details, filename=None):
        conn = sqlite3.connect(self.db_path)
        cursor = conn.cursor()
        cursor.execute('''
            INSERT INTO history (username, operation, cipher, key_used, filename, details)
            VALUES (?, ?, ?, ?, ?, ?)
        ''', (username, operation, cipher, key_used, filename, details))
        conn.commit()
        conn.close()
    
    def get_user_history(self, username, limit=100):
        conn = sqlite3.connect(self.db_path)
        cursor = conn.cursor()
        cursor.execute('''
            SELECT timestamp, operation, cipher, filename, details
            FROM history 
            WHERE username = ? 
            ORDER BY timestamp DESC 
            LIMIT ?
        ''', (username, limit))
        history = cursor.fetchall()
        conn.close()
        
        formatted_history = []
        for record in history:
            timestamp = record[0]
            if 'T' in timestamp:
                dt = datetime.fromisoformat(timestamp.replace('Z', '+00:00'))
                formatted_time = dt.strftime("%Y-%m-%d %H:%M:%S")
            else:
                formatted_time = timestamp
            
            formatted_history.append((
                formatted_time,
                record[1],
                record[2] if record[2] else 'N/A',
                record[3] if record[3] else 'N/A',
                record[4] if record[4] else 'N/A'
            ))
        return formatted_history
    
    def clear_user_history(self, username):
        conn = sqlite3.connect(self.db_path)
        cursor = conn.cursor()
        cursor.execute('DELETE FROM history WHERE username = ?', (username,))
        conn.commit()
        conn.close()

# ============================================
# ENHANCED ENCRYPTION APP WITH BETTER IMAGE SUPPORT
# ============================================

class EncryptionApp:
    def __init__(self, root):
        self.root = root
        self.root.title("secure crypto")
        self.root.geometry("1200x800")
        
        # Initialize modules
        self.user_auth = UserAuth()
        self.file_processor = FileProcessor()
        self.history_manager = HistoryManager()
        self.current_user = None
        
        # Image encryption settings
        self.preserve_image_format = tk.BooleanVar(value=True)
        
        # Configure styles
        self.setup_styles()
        
        # Create main interface
        self.create_main_interface()
        
        # Check if user is logged in
        self.check_login_status()

    def setup_styles(self):
        """Configure application styles"""
        style = ttk.Style()
        style.theme_use('clam')
        
        # Color scheme
        self.bg_color = "#a02321"
        self.fg_color = "#ecf0f1"
        self.accent_color = "#3498db"
        self.secondary_color = "#0fb53e"
        
        style.configure("TFrame", background=self.bg_color)
        style.configure("TLabel", background=self.bg_color, foreground=self.fg_color, font=('Arial', 10))
        style.configure("TButton", background=self.secondary_color, foreground=self.fg_color, font=('Arial', 10))
        style.map("TButton", background=[('active', self.accent_color)])
        style.configure("Title.TLabel", font=('Arial', 16, 'bold'))
        style.configure("Header.TLabel", font=('Arial', 12, 'bold'))
        
        self.root.configure(bg=self.bg_color)

    def create_main_interface(self):
        """Create the main application interface"""
        # Main container
        main_container = ttk.Frame(self.root)
        main_container.pack(fill=tk.BOTH, expand=True, padx=10, pady=10)
        
        # Create notebook for tabs
        self.notebook = ttk.Notebook(main_container)
        self.notebook.pack(fill=tk.BOTH, expand=True)
        
        # Create tabs
        self.login_frame = self.create_login_tab()
        self.cipher_frame = self.create_cipher_tab()
        self.file_frame = self.create_file_tab()
        self.history_frame = self.create_history_tab()
        self.about_frame = self.create_about_tab()
        
        # Add tabs to notebook
        self.notebook.add(self.login_frame, text="🔐 Login")
        self.notebook.add(self.cipher_frame, text="🔒 Ciphers")
        self.notebook.add(self.file_frame, text="📁 Files")
        self.notebook.add(self.history_frame, text="📊 History")
        self.notebook.add(self.about_frame, text="ℹ️ About")
        
        # Status bar
        self.status_var = tk.StringVar()
        self.status_var.set("Ready")
        status_bar = ttk.Label(self.root, textvariable=self.status_var, relief=tk.SUNKEN, anchor=tk.W)
        status_bar.pack(side=tk.BOTTOM, fill=tk.X)

    def create_login_tab(self):
        """Create login/register tab"""
        frame = ttk.Frame(self.notebook)
        
        # Login section
        login_frame = ttk.LabelFrame(frame, text="Login", padding=20)
        login_frame.grid(row=0, column=0, padx=10, pady=10, sticky="nsew")
        
        ttk.Label(login_frame, text="Username:").grid(row=0, column=0, sticky="w", pady=5)
        self.login_username = ttk.Entry(login_frame, width=30)
        self.login_username.grid(row=0, column=1, padx=5, pady=5)
        
        ttk.Label(login_frame, text="Password:").grid(row=1, column=0, sticky="w", pady=5)
        self.login_password = ttk.Entry(login_frame, width=30, show="*")
        self.login_password.grid(row=1, column=1, padx=5, pady=5)
        
        ttk.Button(login_frame, text="Login", command=self.login_user).grid(row=2, column=0, columnspan=2, pady=10)
        
        # Register section
        register_frame = ttk.LabelFrame(frame, text="Register New User", padding=20)
        register_frame.grid(row=0, column=1, padx=10, pady=10, sticky="nsew")
        
        ttk.Label(register_frame, text="Username:").grid(row=0, column=0, sticky="w", pady=5)
        self.reg_username = ttk.Entry(register_frame, width=30)
        self.reg_username.grid(row=0, column=1, padx=5, pady=5)
        
        ttk.Label(register_frame, text="Password:").grid(row=1, column=0, sticky="w", pady=5)
        self.reg_password = ttk.Entry(register_frame, width=30, show="*")
        self.reg_password.grid(row=1, column=1, padx=5, pady=5)
        
        ttk.Label(register_frame, text="Confirm Password:").grid(row=2, column=0, sticky="w", pady=5)
        self.reg_confirm = ttk.Entry(register_frame, width=30, show="*")
        self.reg_confirm.grid(row=2, column=1, padx=5, pady=5)
        
        ttk.Button(register_frame, text="Register", command=self.register_user).grid(row=3, column=0, columnspan=2, pady=10)
        
        # User info section
        self.user_info_frame = ttk.LabelFrame(frame, text="Current User", padding=20)
        self.user_info_frame.grid(row=1, column=0, columnspan=2, padx=10, pady=10, sticky="ew")
        
        self.user_info_label = ttk.Label(self.user_info_frame, text="Not logged in")
        self.user_info_label.pack()
        
        ttk.Button(self.user_info_frame, text="Logout", command=self.logout_user).pack(pady=5)
        
        frame.columnconfigure(0, weight=1)
        frame.columnconfigure(1, weight=1)
        
        return frame

    def create_cipher_tab(self):
        """Create cipher operations tab"""
        frame = ttk.Frame(self.notebook)
        
        # Cipher selection
        cipher_frame = ttk.LabelFrame(frame, text="Select Cipher", padding=15)
        cipher_frame.grid(row=0, column=0, padx=10, pady=10, sticky="ew")
        
        self.cipher_var = tk.StringVar(value="caesar")
        ciphers = [
            ("Caesar Cipher", "caesar"),
            ("Vigenère Cipher", "vigenere"),
            ("Playfair Cipher", "playfair"),
            ("Rail Fence Cipher", "railfence"),
            ("Affine Cipher", "affine"),
            ("Substitution Cipher", "substitution"),
            ("Base64 Encoding", "base64"),
            ("XOR Cipher", "xor"),
            ("Cipher Chain (Multiple)", "chain")
        ]
        
        for i, (text, value) in enumerate(ciphers):
            ttk.Radiobutton(cipher_frame, text=text, variable=self.cipher_var, 
                           value=value).grid(row=i//3, column=i%3, sticky="w", padx=5, pady=2)
        
        # Cipher parameters
        params_frame = ttk.LabelFrame(frame, text="Cipher Parameters", padding=15)
        params_frame.grid(row=1, column=0, padx=10, pady=10, sticky="ew")
        
        ttk.Label(params_frame, text="Key/Shift:").grid(row=0, column=0, sticky="w", pady=5)
        self.key_entry = ttk.Entry(params_frame, width=30)
        self.key_entry.grid(row=0, column=1, padx=5, pady=5)
        self.key_entry.insert(0, "3")  # Default Caesar shift
        
        # Image encryption option
        ttk.Label(params_frame, text="For Images:").grid(row=1, column=0, sticky="w", pady=5)
        ttk.Checkbutton(params_frame, text="Preserve image format", 
                       variable=self.preserve_image_format).grid(row=1, column=1, sticky="w", padx=5)
        
        # Input/Output section
        io_frame = ttk.LabelFrame(frame, text="Text Processing", padding=15)
        io_frame.grid(row=2, column=0, padx=10, pady=10, sticky="nsew")
        
        ttk.Label(io_frame, text="Input Text:").grid(row=0, column=0, sticky="w", pady=5)
        self.input_text = scrolledtext.ScrolledText(io_frame, width=60, height=8)
        self.input_text.grid(row=1, column=0, columnspan=3, padx=5, pady=5)
        
        ttk.Label(io_frame, text="Output Text:").grid(row=2, column=0, sticky="w", pady=5)
        self.output_text = scrolledtext.ScrolledText(io_frame, width=60, height=8, state=tk.DISABLED)
        self.output_text.grid(row=3, column=0, columnspan=3, padx=5, pady=5)
        
        # Action buttons
        button_frame = ttk.Frame(io_frame)
        button_frame.grid(row=4, column=0, columnspan=3, pady=10)
        
        ttk.Button(button_frame, text="Encrypt", command=self.encrypt_text).pack(side=tk.LEFT, padx=5)
        ttk.Button(button_frame, text="Decrypt", command=self.decrypt_text).pack(side=tk.LEFT, padx=5)
        ttk.Button(button_frame, text="Clear", command=self.clear_texts).pack(side=tk.LEFT, padx=5)
        ttk.Button(button_frame, text="Copy Output", command=self.copy_output).pack(side=tk.LEFT, padx=5)
        
        frame.rowconfigure(2, weight=1)
        frame.columnconfigure(0, weight=1)
        
        return frame

    def create_file_tab(self):
        """Create file operations tab"""
        frame = ttk.Frame(self.notebook)
        
        # File selection
        file_frame = ttk.LabelFrame(frame, text="File Operations", padding=15)
        file_frame.grid(row=0, column=0, padx=10, pady=10, sticky="ew")
        
        self.file_path_var = tk.StringVar()
        ttk.Entry(file_frame, textvariable=self.file_path_var, width=60).grid(row=0, column=0, padx=5, pady=5)
        ttk.Button(file_frame, text="Browse", command=self.browse_file).grid(row=0, column=1, padx=5, pady=5)
        
        # File info display
        self.file_info_text = tk.StringVar()
        ttk.Label(file_frame, textvariable=self.file_info_text, wraplength=500).grid(row=1, column=0, columnspan=2, sticky="w", pady=5)
        
        # File type selection
        ttk.Label(file_frame, text="File Type:").grid(row=2, column=0, sticky="w", pady=5)
        self.file_type = tk.StringVar(value="auto")
        ttk.Radiobutton(file_frame, text="Auto Detect", variable=self.file_type, 
                       value="auto").grid(row=2, column=1, sticky="w", padx=5)
        ttk.Radiobutton(file_frame, text="Text", variable=self.file_type, 
                       value="text").grid(row=2, column=2, sticky="w", padx=5)
        ttk.Radiobutton(file_frame, text="Image", variable=self.file_type, 
                       value="image").grid(row=2, column=3, sticky="w", padx=5)
        
        # OCR Options (for images) - disable if Tesseract not available
        self.ocr_var = tk.BooleanVar(value=True)
        ocr_check = ttk.Checkbutton(file_frame, text="Extract text with OCR", 
                                   variable=self.ocr_var)
        ocr_check.grid(row=3, column=0, columnspan=4, sticky="w", pady=5)
        
        if not TESSERACT_AVAILABLE:
            ocr_check.state(['disabled'])
            self.ocr_var.set(False)
        
        # Action buttons
        button_frame = ttk.Frame(file_frame)
        button_frame.grid(row=4, column=0, columnspan=4, pady=10)
        
        ttk.Button(button_frame, text="Read File", command=self.read_file).pack(side=tk.LEFT, padx=5)
        ttk.Button(button_frame, text="Get Info", command=self.show_file_info).pack(side=tk.LEFT, padx=5)
        ttk.Button(button_frame, text="Encrypt File", command=self.encrypt_file).pack(side=tk.LEFT, padx=5)
        ttk.Button(button_frame, text="Decrypt File", command=self.decrypt_file).pack(side=tk.LEFT, padx=5)
        ttk.Button(button_frame, text="Preview", command=self.preview_image).pack(side=tk.LEFT, padx=5)
        
        # File content display
        content_frame = ttk.LabelFrame(frame, text="File Content", padding=15)
        content_frame.grid(row=1, column=0, padx=10, pady=10, sticky="nsew")
        
        self.file_content = scrolledtext.ScrolledText(content_frame, width=80, height=20)
        self.file_content.pack(fill=tk.BOTH, expand=True)
        
        frame.rowconfigure(1, weight=1)
        frame.columnconfigure(0, weight=1)
        
        return frame

    def create_history_tab(self):
        """Create user history tab"""
        frame = ttk.Frame(self.notebook)
        
        # History display
        history_frame = ttk.LabelFrame(frame, text="User History", padding=15)
        history_frame.grid(row=0, column=0, padx=10, pady=10, sticky="nsew")
        
        # Treeview for history
        columns = ("timestamp", "operation", "cipher", "filename", "details")
        self.history_tree = ttk.Treeview(history_frame, columns=columns, show="headings", height=15)
        
        # Define headings
        self.history_tree.heading("timestamp", text="Timestamp")
        self.history_tree.heading("operation", text="Operation")
        self.history_tree.heading("cipher", text="Cipher")
        self.history_tree.heading("filename", text="Filename")
        self.history_tree.heading("details", text="Details")
        
        # Define columns
        self.history_tree.column("timestamp", width=150)
        self.history_tree.column("operation", width=100)
        self.history_tree.column("cipher", width=100)
        self.history_tree.column("filename", width=150)
        self.history_tree.column("details", width=300)
        
        # Add scrollbar
        scrollbar = ttk.Scrollbar(history_frame, orient=tk.VERTICAL, command=self.history_tree.yview)
        self.history_tree.configure(yscrollcommand=scrollbar.set)
        
        self.history_tree.grid(row=0, column=0, sticky="nsew")
        scrollbar.grid(row=0, column=1, sticky="ns")
        
        # Control buttons
        button_frame = ttk.Frame(history_frame)
        button_frame.grid(row=1, column=0, columnspan=2, pady=10)
        
        ttk.Button(button_frame, text="Refresh", command=self.refresh_history).pack(side=tk.LEFT, padx=5)
        ttk.Button(button_frame, text="Clear History", command=self.clear_history).pack(side=tk.LEFT, padx=5)
        ttk.Button(button_frame, text="Export History", command=self.export_history).pack(side=tk.LEFT, padx=5)
        
        history_frame.rowconfigure(0, weight=1)
        history_frame.columnconfigure(0, weight=1)
        frame.rowconfigure(0, weight=1)
        frame.columnconfigure(0, weight=1)
        
        return frame

    def create_about_tab(self):
        """Create about/info tab"""
        frame = ttk.Frame(self.notebook)
        
        # Check system status
        ocr_status = "Available" if TESSERACT_AVAILABLE else "Not available (install Tesseract OCR)"
        pillow_status = "Available" if PIL_AVAILABLE else "Not available (install Pillow)"
        
        about_text = f"""
        ADVANCED ENCRYPTION SUITE WITH IMAGE SUPPORT
        
        Features:
        • Multiple encryption ciphers (Caesar, Vigenère, Playfair, etc.)
        • Secure user authentication with hashed passwords
        • File encryption and decryption
        • Text extraction from images using OCR
        • User operation history tracking
        • Cipher chaining (multiple ciphers in sequence)
        • Image encryption with format preservation
        
        Supported File Types:
        • Text files (.txt, .docx, .doc)
        • Image files (.png, .jpg, .jpeg, .bmp, .gif, .tiff, .webp)
        
        Image Encryption Options:
        • Preserve Format: Keeps image headers intact for compatibility
        • Full Encryption: More secure but breaks image format
        
        System Status:
        • Tesseract OCR: {ocr_status}
        • Pillow (Image processing): {pillow_status}
        
        Installation Notes:
        • Install Tesseract OCR from: https://github.com/UB-Mannheim/tesseract/wiki
        • Add Tesseract to your PATH or modify the path in the code
        • For DOCX support: pip install python-docx
        • For image processing: pip install Pillow
        • For OCR: pip install pytesseract
        
        Created as a comprehensive encryption tool for educational purposes.
        """
        
        text_widget = scrolledtext.ScrolledText(frame, width=80, height=30, font=('Arial', 10))
        text_widget.pack(padx=20, pady=20, fill=tk.BOTH, expand=True)
        text_widget.insert(tk.END, about_text)
        text_widget.config(state=tk.DISABLED)
        
        return frame

    # ============================================
    # AUTHENTICATION METHODS
    # ============================================

    def login_user(self):
        """Handle user login"""
        username = self.login_username.get()
        password = self.login_password.get()
        
        if not username or not password:
            messagebox.showerror("Error", "Please enter username and password")
            return
            
        if self.user_auth.login(username, password):
            self.current_user = username
            self.update_user_info()
            self.notebook.select(1)  # Switch to cipher tab
            self.status_var.set(f"Logged in as {username}")
            messagebox.showinfo("Success", f"Welcome {username}!")
            self.refresh_history()
        else:
            messagebox.showerror("Error", "Invalid username or password")
            
    def register_user(self):
        """Handle new user registration"""
        username = self.reg_username.get()
        password = self.reg_password.get()
        confirm = self.reg_confirm.get()
        
        if not username or not password:
            messagebox.showerror("Error", "Please enter username and password")
            return
            
        if password != confirm:
            messagebox.showerror("Error", "Passwords do not match")
            return
            
        if self.user_auth.register(username, password):
            messagebox.showinfo("Success", "User registered successfully!")
            self.reg_username.delete(0, tk.END)
            self.reg_password.delete(0, tk.END)
            self.reg_confirm.delete(0, tk.END)
        else:
            messagebox.showerror("Error", "Username already exists")

    def logout_user(self):
        """Handle user logout"""
        self.current_user = None
        self.update_user_info()
        self.notebook.select(0)  # Switch to login tab
        self.status_var.set("Logged out")
        
    def update_user_info(self):
        """Update user information display"""
        if self.current_user:
            self.user_info_label.config(text=f"Logged in as: {self.current_user}")
            # Enable all tabs except login
            for i in range(1, self.notebook.index("end")):
                self.notebook.tab(i, state="normal")
        else:
            self.user_info_label.config(text="Not logged in")
            # Disable all tabs except login
            for i in range(1, self.notebook.index("end")):
                self.notebook.tab(i, state="disabled")
                
    def check_login_status(self):
        """Check and update login status on startup"""
        self.update_user_info()

    # ============================================
    # TEXT CIPHER METHODS
    # ============================================

    def encrypt_text(self):
        """Encrypt input text using selected cipher"""
        if not self.current_user:
            messagebox.showwarning("Warning", "Please login first")
            self.notebook.select(0)
            return
            
        text = self.input_text.get("1.0", tk.END).strip()
        if not text:
            messagebox.showwarning("Warning", "Please enter text to encrypt")
            return
            
        cipher_type = self.cipher_var.get()
        key = self.key_entry.get()
        
        try:
            if cipher_type == "caesar":
                shift = int(key) if key.isdigit() else 3
                result = caesar_cipher(text, shift)
            elif cipher_type == "vigenere":
                result = vigenere_cipher(text, key, encrypt=True)
            elif cipher_type == "playfair":
                result = playfair_cipher(text, key, encrypt=True)
            elif cipher_type == "railfence":
                rails = int(key) if key.isdigit() else 3
                result = rail_fence_cipher(text, rails, encrypt=True)
            elif cipher_type == "affine":
                a, b = map(int, key.split()) if ' ' in key else (5, 8)
                result = affine_cipher(text, a, b, encrypt=True)
            elif cipher_type == "substitution":
                result = substitution_cipher(text, key, encrypt=True)
            elif cipher_type == "base64":
                result = base64_cipher(text, encrypt=True)
            elif cipher_type == "xor":
                result = xor_cipher(text, key)
            elif cipher_type == "chain":
                result = cipher_chain(text, key, encrypt=True)
            else:
                result = "Cipher not implemented"
                
            self.output_text.config(state=tk.NORMAL)
            self.output_text.delete("1.0", tk.END)
            self.output_text.insert("1.0", result)
            self.output_text.config(state=tk.DISABLED)
            
            # Log the operation
            self.history_manager.log_operation(
                self.current_user, 
                "encrypt_text", 
                cipher_type, 
                key, 
                f"Text length: {len(text)}"
            )
            self.refresh_history()
            self.status_var.set(f"Text encrypted using {cipher_type}")
            
        except Exception as e:
            messagebox.showerror("Error", f"Encryption failed: {str(e)}")

    def decrypt_text(self):
        """Decrypt input text using selected cipher"""
        if not self.current_user:
            messagebox.showwarning("Warning", "Please login first")
            self.notebook.select(0)
            return
            
        text = self.input_text.get("1.0", tk.END).strip()
        if not text:
            messagebox.showwarning("Warning", "Please enter text to decrypt")
            return
            
        cipher_type = self.cipher_var.get()
        key = self.key_entry.get()
        
        try:
            if cipher_type == "caesar":
                shift = int(key) if key.isdigit() else 3
                result = caesar_cipher(text, -shift)
            elif cipher_type == "vigenere":
                result = vigenere_cipher(text, key, encrypt=False)
            elif cipher_type == "playfair":
                result = playfair_cipher(text, key, encrypt=False)
            elif cipher_type == "railfence":
                rails = int(key) if key.isdigit() else 3
                result = rail_fence_cipher(text, rails, encrypt=False)
            elif cipher_type == "affine":
                a, b = map(int, key.split()) if ' ' in key else (5, 8)
                result = affine_cipher(text, a, b, encrypt=False)
            elif cipher_type == "substitution":
                result = substitution_cipher(text, key, encrypt=False)
            elif cipher_type == "base64":
                result = base64_cipher(text, encrypt=False)
            elif cipher_type == "xor":
                result = xor_cipher(text, key)  # XOR is symmetric
            elif cipher_type == "chain":
                result = cipher_chain(text, key, encrypt=False)
            else:
                result = "Cipher not implemented"
                
            self.output_text.config(state=tk.NORMAL)
            self.output_text.delete("1.0", tk.END)
            self.output_text.insert("1.0", result)
            self.output_text.config(state=tk.DISABLED)
            
            # Log the operation
            self.history_manager.log_operation(
                self.current_user, 
                "decrypt_text", 
                cipher_type, 
                key, 
                f"Text length: {len(text)}"
            )
            self.refresh_history()
            self.status_var.set(f"Text decrypted using {cipher_type}")
            
        except Exception as e:
            messagebox.showerror("Error", f"Decryption failed: {str(e)}")

    def clear_texts(self):
        """Clear input and output text areas"""
        self.input_text.delete("1.0", tk.END)
        self.output_text.config(state=tk.NORMAL)
        self.output_text.delete("1.0", tk.END)
        self.output_text.config(state=tk.DISABLED)

    def copy_output(self):
        """Copy output text to clipboard"""
        output = self.output_text.get("1.0", tk.END).strip()
        if output:
            pyperclip.copy(output)
            self.status_var.set("Output copied to clipboard")

    # ============================================
    # ENHANCED FILE OPERATIONS
    # ============================================

    def browse_file(self):
        """Browse for files"""
        filetypes = [
            ("All files", "*.*"),
            ("Text files", "*.txt"),
            ("Word documents", "*.docx *.doc"),
            ("Image files", "*.png *.jpg *.jpeg *.bmp *.gif *.tiff *.webp"),
            ("Encrypted files", "*_ENCRYPTED.* *.enc")
        ]
        
        filename = filedialog.askopenfilename(filetypes=filetypes)
        if filename:
            self.file_path_var.set(filename)
            # Update file info
            self.update_file_info(filename)
    
    def update_file_info(self, filepath):
        """Update file information display"""
        if filepath and os.path.exists(filepath):
            info = self.file_processor.get_file_info(filepath)
            self.file_info_text.set(info)
            
            # Auto-detect file type
            ext = os.path.splitext(filepath)[1].lower()
            if ext in self.file_processor.supported_image_extensions:
                self.file_type.set("image")
            elif ext in self.file_processor.supported_text_extensions or ext in ['.txt']:
                self.file_type.set("text")
            else:
                self.file_type.set("auto")
    
    def show_file_info(self):
        """Display detailed file information"""
        filepath = self.file_path_var.get()
        if not filepath or not os.path.exists(filepath):
            messagebox.showerror("Error", "Please select a valid file")
            return
            
        info = self.file_processor.get_file_info(filepath)
        self.file_content.delete("1.0", tk.END)
        self.file_content.insert("1.0", info)
        self.status_var.set(f"File info displayed: {os.path.basename(filepath)}")

    def read_file(self):
        """Read and display file content"""
        filepath = self.file_path_var.get()
        if not filepath or not os.path.exists(filepath):
            messagebox.showerror("Error", "Please select a valid file")
            return
            
        try:
            # Determine file type
            ext = os.path.splitext(filepath)[1].lower()
            file_type = self.file_type.get()
            
            if file_type == "auto":
                # Auto-detect
                if ext in self.file_processor.supported_image_extensions:
                    file_type = "image"
                else:
                    file_type = "text"
            
            if file_type == "text":
                content = self.file_processor.read_text_file(filepath)
            elif file_type == "image":
                if self.ocr_var.get() and TESSERACT_AVAILABLE:
                    content = self.file_processor.read_image_file(filepath)
                else:
                    content = self.file_processor.get_file_info(filepath)
            else:
                content = self.file_processor.read_binary_file(filepath)
                
            self.file_content.delete("1.0", tk.END)
            self.file_content.insert("1.0", content)
            
            if self.current_user:
                self.history_manager.log_operation(
                    self.current_user, 
                    "read_file", 
                    "none", 
                    "", 
                    f"File: {os.path.basename(filepath)}"
                )
                self.refresh_history()
                
            self.status_var.set(f"File read: {os.path.basename(filepath)}")
            
        except Exception as e:
            messagebox.showerror("Error", f"Failed to read file: {str(e)}")

    def encrypt_file(self):
        """Encrypt a file with enhanced image support"""
        if not self.current_user:
            messagebox.showwarning("Warning", "Please login first")
            self.notebook.select(0)
            return
            
        filepath = self.file_path_var.get()
        if not filepath or not os.path.exists(filepath):
            messagebox.showerror("Error", "Please select a valid file")
            return
            
        cipher_type = self.cipher_var.get()
        key = self.key_entry.get()
        
        if not key:
            messagebox.showerror("Error", "Please enter an encryption key")
            return
        
        try:
            ext = os.path.splitext(filepath)[1].lower()
            
            # Handle images differently
            if ext in self.file_processor.supported_image_extensions:
                # Ask for image encryption mode
                if self.preserve_image_format.get():
                    response = messagebox.askyesnocancel(
                        "Image Encryption",
                        "Choose encryption mode:\n\n"
                        "YES: Preserve image format (viewable but less secure)\n"
                        "NO: Full encryption (more secure but breaks format)\n"
                        "CANCEL: Abort operation"
                    )
                    
                    if response is None:
                        return
                    
                    preserve_format = response
                else:
                    preserve_format = False
                
                # Get output path
                base_name = os.path.splitext(filepath)[0]
                save_path = f"{base_name}_ENCRYPTED{ext}"
                
                # Encrypt image
                encrypted_data = xor_encrypt_image(
                    filepath, 
                    key.encode(), 
                    preserve_format=preserve_format
                )
                
                # Save encrypted image
                with open(save_path, 'wb') as f:
                    f.write(encrypted_data)
                
                # Test if image is still viewable (if format was preserved)
                is_viewable = preserve_format and is_valid_image(save_path)
                
                # Log operation
                operation_type = "encrypt_image_preserved" if preserve_format else "encrypt_image_full"
                details = f"Image: {os.path.basename(filepath)} -> {os.path.basename(save_path)}"
                if preserve_format:
                    details += f" | Viewable: {'Yes' if is_viewable else 'No'}"
                
                self.history_manager.log_operation(
                    self.current_user, 
                    operation_type, 
                    "xor (image)", 
                    key, 
                    details,
                    os.path.basename(filepath)
                )
                self.refresh_history()
                
                # Show success message
                if preserve_format and is_viewable:
                    messagebox.showinfo("Success", 
                        f"Image encrypted and saved as:\n{save_path}\n\n"
                        f"The image format was preserved and should be viewable.")
                else:
                    messagebox.showinfo("Success", 
                        f"Image encrypted and saved as:\n{save_path}\n\n"
                        f"Note: Use this application to decrypt and view the image.")
                
                self.status_var.set(f"Image encrypted: {os.path.basename(filepath)}")
                
            else:
                # Handle non-image files (text, docx, etc.)
                if ext == '.docx':
                    choice = messagebox.askyesnocancel(
                        "DOCX Encryption",
                        "Choose encryption method:\n\n"
                        "YES: Preserve DOCX format (requires python-docx)\n"
                        "NO: Save as encrypted text file\n"
                        "CANCEL: Cancel operation"
                    )
                    
                    if choice is None:
                        return
                        
                    elif choice:  # Preserve DOCX format
                        try:
                            import docx
                            from docx import Document
                            
                            doc = Document(filepath)
                            text_content = '\n'.join([para.text for para in doc.paragraphs if para.text.strip()])
                            
                            if not text_content.strip():
                                messagebox.showerror("Error", "DOCX file appears to be empty")
                                return
                            
                            encrypted_text = self.encrypt_with_cipher(text_content, cipher_type, key)
                            save_path = filepath.replace('.docx', '_ENCRYPTED.docx')
                            
                            encrypted_doc = Document()
                            encrypted_doc.add_paragraph("=== ENCRYPTED DOCUMENT ===")
                            encrypted_doc.add_paragraph(f"Original: {os.path.basename(filepath)}")
                            encrypted_doc.add_paragraph(f"Cipher: {cipher_type}")
                            encrypted_doc.add_paragraph(f"Key: {key}")
                            encrypted_doc.add_paragraph("=" * 40)
                            encrypted_doc.add_paragraph(encrypted_text)
                            encrypted_doc.save(save_path)
                            
                        except ImportError:
                            messagebox.showerror("Error", 
                                "python-docx library required for DOCX preservation.\n"
                                "Install with: pip install python-docx")
                            return
                        
                    else:  # Save as text file
                        with open(filepath, 'r', encoding='utf-8', errors='ignore') as f:
                            content = f.read()
                        
                        encrypted_text = self.encrypt_with_cipher(content, cipher_type, key)
                        save_path = filepath.replace('.docx', '_ENCRYPTED.txt')
                        
                        with open(save_path, 'w', encoding='utf-8') as f:
                            f.write(encrypted_text)
                        
                else:
                    # Regular text files
                    with open(filepath, 'r', encoding='utf-8', errors='ignore') as f:
                        text_content = f.read()
                    
                    encrypted_text = self.encrypt_with_cipher(text_content, cipher_type, key)
                    
                    if ext:
                        save_path = filepath.replace(ext, f'_ENCRYPTED{ext}')
                    else:
                        save_path = filepath + '_ENCRYPTED.txt'
                    
                    with open(save_path, 'w', encoding='utf-8') as f:
                        f.write(encrypted_text)
                
                # Log operation for non-image files
                self.history_manager.log_operation(
                    self.current_user, 
                    "encrypt_file", 
                    cipher_type, 
                    key, 
                    f"File: {os.path.basename(filepath)} -> {os.path.basename(save_path)}",
                    os.path.basename(filepath)
                )
                self.refresh_history()
                
                messagebox.showinfo("Success", f"File encrypted and saved as:\n{save_path}")
                self.status_var.set(f"File encrypted: {os.path.basename(filepath)}")
            
        except Exception as e:
            messagebox.showerror("Error", f"File encryption failed: {str(e)}")
            print(f"Encryption error details: {e}")

    def decrypt_file(self):
        """Decrypt a file with enhanced image support"""
        if not self.current_user:
            messagebox.showwarning("Warning", "Please login first")
            self.notebook.select(0)
            return
            
        filepath = self.file_path_var.get()
        if not filepath or not os.path.exists(filepath):
            messagebox.showerror("Error", "Please select a valid file")
            return
            
        cipher_type = self.cipher_var.get()
        key = self.key_entry.get()
        
        if not key:
            messagebox.showerror("Error", "Please enter the decryption key")
            return
        
        try:
            # Check if it's an encrypted file
            if not ('_ENCRYPTED.' in filepath or filepath.endswith('.enc')):
                messagebox.showerror("Error", "Not a recognized encrypted file")
                return
            
            ext = os.path.splitext(filepath)[1].lower()
            
            # Handle encrypted images
            if ext in self.file_processor.supported_image_extensions and '_ENCRYPTED' in filepath:
                # Determine if format was preserved
                preserve_format = True  # Default assumption
                
                # Check if we can detect the original format
                original_ext = ext
                for img_ext in ['.png', '.jpg', '.jpeg', '.bmp', '.gif', '.tiff', '.webp']:
                    if f'_ENCRYPTED{img_ext}' in filepath:
                        original_ext = img_ext
                        break
                
                # Ask user if they know the encryption mode
                if self.preserve_image_format.get():
                    response = messagebox.askyesnocancel(
                        "Image Decryption",
                        "Choose decryption mode:\n\n"
                        "YES: Format was preserved during encryption\n"
                        "NO: Full encryption was used\n"
                        "CANCEL: Abort operation"
                    )
                    
                    if response is None:
                        return
                    
                    preserve_format = response
                else:
                    preserve_format = False
                
                # Decrypt image
                decrypted_data = xor_decrypt_image(
                    filepath, 
                    key.encode(), 
                    was_preserved=preserve_format
                )
                
                # Save decrypted image
                save_path = filepath.replace(f'_ENCRYPTED{original_ext}', f'_DECRYPTED{original_ext}')
                with open(save_path, 'wb') as f:
                    f.write(decrypted_data)
                
                # Check if decryption was successful
                is_valid = is_valid_image(save_path)
                
                # Log operation
                operation_type = "decrypt_image_preserved" if preserve_format else "decrypt_image_full"
                details = f"Image: {os.path.basename(filepath)} -> {os.path.basename(save_path)}"
                details += f" | Valid: {'Yes' if is_valid else 'No'}"
                
                self.history_manager.log_operation(
                    self.current_user, 
                    operation_type, 
                    "xor (image)", 
                    key, 
                    details,
                    os.path.basename(filepath)
                )
                self.refresh_history()
                
                # Show result
                if is_valid:
                    messagebox.showinfo("Success", 
                        f"Image decrypted and saved as:\n{save_path}\n\n"
                        f"The image should be viewable now.")
                else:
                    messagebox.showwarning("Warning", 
                        f"Image decrypted and saved as:\n{save_path}\n\n"
                        f"Note: The image may not be viewable. Try different decryption settings.")
                
                self.status_var.set(f"Image decrypted: {os.path.basename(filepath)}")
                
            else:
                # Handle non-image encrypted files
                if filepath.endswith('_ENCRYPTED.docx'):
                    try:
                        import docx
                        from docx import Document
                        
                        encrypted_doc = Document(filepath)
                        paragraphs = [para.text for para in encrypted_doc.paragraphs]
                        encrypted_text = '\n'.join(paragraphs[5:]) if len(paragraphs) > 5 else '\n'.join(paragraphs)
                        
                        decrypted_text = self.decrypt_with_cipher(encrypted_text, cipher_type, key)
                        save_path = filepath.replace('_ENCRYPTED.docx', '_DECRYPTED.docx')
                        
                        decrypted_doc = Document()
                        for line in decrypted_text.split('\n'):
                            if line.strip():
                                decrypted_doc.add_paragraph(line)
                        decrypted_doc.save(save_path)
                        
                    except ImportError:
                        messagebox.showerror("Error", 
                            "python-docx library required for DOCX decryption.\n"
                            "Install with: pip install python-docx")
                        return
                
                else:
                    with open(filepath, 'r', encoding='utf-8', errors='ignore') as f:
                        encrypted_text = f.read()
                    
                    decrypted_text = self.decrypt_with_cipher(encrypted_text, cipher_type, key)
                    
                    if '_ENCRYPTED.' in filepath:
                        save_path = filepath.replace('_ENCRYPTED.', '_DECRYPTED.')
                    elif filepath.endswith('.enc'):
                        save_path = filepath.replace('.enc', '_DECRYPTED.txt')
                    else:
                        save_path = filepath + '_DECRYPTED.txt'
                    
                    with open(save_path, 'w', encoding='utf-8') as f:
                        f.write(decrypted_text)
                
                # Log operation for non-image files
                self.history_manager.log_operation(
                    self.current_user, 
                    "decrypt_file", 
                    cipher_type, 
                    key, 
                    f"File: {os.path.basename(filepath)} -> {os.path.basename(save_path)}",
                    os.path.basename(filepath)
                )
                self.refresh_history()
                
                messagebox.showinfo("Success", f"File decrypted and saved as:\n{save_path}")
                self.status_var.set(f"File decrypted: {os.path.basename(filepath)}")
            
        except Exception as e:
            messagebox.showerror("Error", f"File decryption failed: {str(e)}")
            print(f"Decryption error details: {e}")

    def preview_image(self):
        """Show preview of image encryption"""
        if not PIL_AVAILABLE:
            messagebox.showerror("Error", "Pillow library not installed. Install with: pip install Pillow")
            return
            
        filepath = self.file_path_var.get()
        if not filepath or not os.path.exists(filepath):
            messagebox.showerror("Error", "Please select a valid file")
            return
            
        ext = os.path.splitext(filepath)[1].lower()
        if ext not in self.file_processor.supported_image_extensions:
            messagebox.showerror("Error", "Please select an image file")
            return
        
        try:
            # Create a temporary encrypted version for preview
            key = self.key_entry.get() or "preview_key"
            preserve = self.preserve_image_format.get()
            
            # Create encrypted version in memory
            encrypted_data = xor_encrypt_image(filepath, key.encode(), preserve_format=preserve)
            
            # Save temporary encrypted file
            temp_path = filepath.replace(ext, f'_TEMP_ENCRYPTED{ext}')
            with open(temp_path, 'wb') as f:
                f.write(encrypted_data)
            
            # Create preview
            preview_img = create_preview_image(filepath, temp_path)
            
            if preview_img:
                # Show preview in a new window
                preview_window = tk.Toplevel(self.root)
                preview_window.title("Encryption Preview")
                preview_window.geometry("700x400")
                
                # Convert PIL Image to PhotoImage
                from PIL import ImageTk
                photo = ImageTk.PhotoImage(preview_img)
                
                # Display image
                label = tk.Label(preview_window, image=photo)
                label.image = photo  # Keep a reference
                label.pack(padx=10, pady=10)
                
                # Add labels
                info_frame = ttk.Frame(preview_window)
                info_frame.pack(pady=10)
                
                ttk.Label(info_frame, text="Original (Left) vs Encrypted Data Visualization (Right)", 
                         font=('Arial', 10, 'bold')).pack()
                ttk.Label(info_frame, 
                         text="The right side shows a visual representation of the encrypted byte data").pack()
                
                # Clean up temporary file
                try:
                    os.remove(temp_path)
                except:
                    pass
            else:
                messagebox.showerror("Error", "Could not create preview")
            
        except Exception as e:
            messagebox.showerror("Error", f"Preview failed: {str(e)}")

    def encrypt_with_cipher(self, text, cipher_type, key):
        """Helper method to encrypt text with specified cipher"""
        if cipher_type == "caesar":
            shift = int(key) if key.isdigit() else 3
            return caesar_cipher(text, shift)
        elif cipher_type == "vigenere":
            return vigenere_cipher(text, key, encrypt=True)
        elif cipher_type == "playfair":
            return playfair_cipher(text, key, encrypt=True)
        elif cipher_type == "railfence":
            rails = int(key) if key.isdigit() else 3
            return rail_fence_cipher(text, rails, encrypt=True)
        elif cipher_type == "affine":
            a, b = map(int, key.split()) if ' ' in key else (5, 8)
            return affine_cipher(text, a, b, encrypt=True)
        elif cipher_type == "substitution":
            return substitution_cipher(text, key, encrypt=True)
        elif cipher_type == "base64":
            return base64_cipher(text, encrypt=True)
        elif cipher_type == "xor":
            return xor_cipher(text, key)
        elif cipher_type == "chain":
            return cipher_chain(text, key, encrypt=True)
        else:
            return text

    def decrypt_with_cipher(self, text, cipher_type, key):
        """Helper method to decrypt text with specified cipher"""
        if cipher_type == "caesar":
            shift = int(key) if key.isdigit() else 3
            return caesar_cipher(text, -shift)
        elif cipher_type == "vigenere":
            return vigenere_cipher(text, key, encrypt=False)
        elif cipher_type == "playfair":
            return playfair_cipher(text, key, encrypt=False)
        elif cipher_type == "railfence":
            rails = int(key) if key.isdigit() else 3
            return rail_fence_cipher(text, rails, encrypt=False)
        elif cipher_type == "affine":
            a, b = map(int, key.split()) if ' ' in key else (5, 8)
            return affine_cipher(text, a, b, encrypt=False)
        elif cipher_type == "substitution":
            return substitution_cipher(text, key, encrypt=False)
        elif cipher_type == "base64":
            return base64_cipher(text, encrypt=False)
        elif cipher_type == "xor":
            return xor_cipher(text, key)  # XOR is symmetric
        elif cipher_type == "chain":
            return cipher_chain(text, key, encrypt=False)
        else:
            return text

    # ============================================
    # HISTORY OPERATIONS
    # ============================================

    def refresh_history(self):
        """Refresh history display"""
        if not self.current_user:
            return
            
        # Clear existing items
        for item in self.history_tree.get_children():
            self.history_tree.delete(item)
            
        # Get user history
        history = self.history_manager.get_user_history(self.current_user)
        
        # Add items to treeview
        for record in history:
            self.history_tree.insert("", tk.END, values=record)

    def clear_history(self):
        """Clear user history"""
        if not self.current_user:
            return
            
        if messagebox.askyesno("Confirm", "Clear all history for current user?"):
            self.history_manager.clear_user_history(self.current_user)
            self.refresh_history()
            self.status_var.set("History cleared")

    def export_history(self):
        """Export history to file"""
        if not self.current_user:
            return
            
        filename = filedialog.asksaveasfilename(
            defaultextension=".txt",
            filetypes=[("Text files", "*.txt"), ("CSV files", "*.csv"), ("JSON files", "*.json")]
        )
        
        if filename:
            try:
                history = self.history_manager.get_user_history(self.current_user)
                
                if filename.endswith('.json'):
                    import json
                    data = [
                        {
                            "timestamp": h[0],
                            "operation": h[1],
                            "cipher": h[2],
                            "filename": h[3],
                            "details": h[4]
                        }
                        for h in history
                    ]
                    with open(filename, 'w') as f:
                        json.dump(data, f, indent=2)
                elif filename.endswith('.csv'):
                    import csv
                    with open(filename, 'w', newline='') as f:
                        writer = csv.writer(f)
                        writer.writerow(["Timestamp", "Operation", "Cipher", "Filename", "Details"])
                        writer.writerows(history)
                else:  # txt
                    with open(filename, 'w') as f:
                        f.write("User History\n")
                        f.write("=" * 50 + "\n\n")
                        for record in history:
                            f.write(f"Time: {record[0]}\n")
                            f.write(f"Operation: {record[1]}\n")
                            f.write(f"Cipher: {record[2]}\n")
                            f.write(f"File: {record[3]}\n")
                            f.write(f"Details: {record[4]}\n")
                            f.write("-" * 30 + "\n")
                
                self.status_var.set(f"History exported to {os.path.basename(filename)}")
                messagebox.showinfo("Success", f"History exported successfully!")
                
            except Exception as e:
                messagebox.showerror("Error", f"Export failed: {str(e)}")

# ============================================
# MAIN EXECUTION
# ============================================

def main():
    """Main entry point"""
    print("Advanced Encryption Suite with Image Support")
    print("=" * 50)
    
    # Check dependencies
    if not PIL_AVAILABLE:
        print("Warning: Pillow library not installed.")
        print("Install with: pip install Pillow")
        print("Image processing features will be limited.")
    
    if not TESSERACT_AVAILABLE:
        print("Warning: Tesseract OCR not found.")
        print("Download from: https://github.com/UB-Mannheim/tesseract/wiki")
        print("OCR features will be disabled.")
    
    try:
        import docx
    except ImportError:
        print("Note: For DOCX support, install: pip install python-docx")
    
    print("\nStarting application...")
    
    # Create and run application
    root = tk.Tk()
    app = EncryptionApp(root)
    root.mainloop()

if __name__ == "__main__":
    main()