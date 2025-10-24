from flask import Flask, request, jsonify, send_file
from flask_cors import CORS
from werkzeug.utils import secure_filename
import mongodb_db as db
import secrets
import os
import jwt
from datetime import datetime, timedelta
from functools import wraps
from dotenv import load_dotenv

# Load environment variables
load_dotenv()

# Get the parent directory (project root)
BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

app = Flask(__name__)

# CORS Configuration - allow specific origins in production
frontend_url = os.getenv('FRONTEND_URL', '*')
if frontend_url == '*':
    CORS(app)  # Development: Allow all origins
else:
    CORS(app, origins=[frontend_url])  # Production: Specific origin only

# Configuration
app.config['SECRET_KEY'] = os.getenv('JWT_SECRET', secrets.token_hex(32))
app.config['JWT_SECRET_KEY'] = os.getenv('JWT_SECRET', secrets.token_hex(32))
app.config['JWT_EXPIRATION_HOURS'] = 24

# File upload configuration
UPLOAD_FOLDER = os.path.join(BASE_DIR, 'uploads')
DOCUMENTS_FOLDER = os.path.join(UPLOAD_FOLDER, 'documents')
IMAGES_FOLDER = os.path.join(UPLOAD_FOLDER, 'images')
ALLOWED_DOCUMENTS = {'pdf', 'doc', 'docx', 'txt', 'xls', 'xlsx', 'ppt', 'pptx'}
ALLOWED_IMAGES = {'png', 'jpg', 'jpeg', 'gif', 'bmp', 'webp'}
MAX_FILE_SIZE = 16 * 1024 * 1024  # 16 MB

app.config['UPLOAD_FOLDER'] = UPLOAD_FOLDER
app.config['MAX_CONTENT_LENGTH'] = MAX_FILE_SIZE

# Create upload directories
os.makedirs(DOCUMENTS_FOLDER, exist_ok=True)
os.makedirs(IMAGES_FOLDER, exist_ok=True)

# ============================================
# JWT TOKEN HELPERS
# ============================================

def generate_token(username):
    """Generate JWT token for user"""
    payload = {
        'username': username,
        'exp': datetime.utcnow() + timedelta(hours=app.config['JWT_EXPIRATION_HOURS']),
        'iat': datetime.utcnow()
    }
    token = jwt.encode(payload, app.config['JWT_SECRET_KEY'], algorithm='HS256')
    return token

def verify_token(token):
    """Verify JWT token and return username"""
    try:
        payload = jwt.decode(token, app.config['JWT_SECRET_KEY'], algorithms=['HS256'])
        return payload['username']
    except jwt.ExpiredSignatureError:
        return None
    except jwt.InvalidTokenError:
        return None

def token_required(f):
    """Decorator to require JWT token for routes"""
    @wraps(f)
    def decorated(*args, **kwargs):
        token = request.headers.get('Authorization')
        
        if not token:
            return jsonify({'error': 'Token is missing'}), 401
        
        try:
            # Remove 'Bearer ' prefix if present
            if token.startswith('Bearer '):
                token = token[7:]
            
            username = verify_token(token)
            if not username:
                return jsonify({'error': 'Invalid or expired token'}), 401
            
            # Add username to request context
            request.username = username
            
        except Exception as e:
            return jsonify({'error': 'Token verification failed'}), 401
        
        return f(*args, **kwargs)
    
    return decorated

def allowed_file(filename, allowed_extensions):
    """Check if file has an allowed extension"""
    return '.' in filename and filename.rsplit('.', 1)[1].lower() in allowed_extensions

# ============================================
# API ROUTES
# ============================================

@app.route('/api/health', methods=['GET'])
def health_check():
    """Health check endpoint"""
    return jsonify({
        'status': 'healthy',
        'message': 'Secure Vault API is running',
        'database': 'connected' if db.db is not None else 'disconnected'
    }), 200

# ============================================
# AUTHENTICATION ROUTES
# ============================================

@app.route('/api/register', methods=['POST'])
def register():
    """Register a new user"""
    try:
        data = request.get_json()
        
        username = data.get('username')
        email = data.get('email')
        password = data.get('password')
        master_password = data.get('master_password')
        
        # Validate input
        if not all([username, email, password, master_password]):
            return jsonify({'error': 'All fields are required'}), 400
        
        # Check if user exists
        if db.user_exists(username=username):
            return jsonify({'error': 'Username already exists'}), 409
        
        if db.user_exists(email=email):
            return jsonify({'error': 'Email already exists'}), 409
        
        # Add user
        if db.add_user(username, email, password, master_password):
            return jsonify({
                'message': 'Registration successful',
                'username': username
            }), 201
        else:
            return jsonify({'error': 'Registration failed'}), 500
            
    except Exception as e:
        return jsonify({'error': str(e)}), 500

@app.route('/api/login', methods=['POST'])
def login():
    """Login user and return JWT token"""
    try:
        data = request.get_json()
        
        username = data.get('username')
        password = data.get('password')
        
        if not username or not password:
            return jsonify({'error': 'Username and password required'}), 400
        
        # Verify credentials
        if db.verify_user(username, password):
            token = generate_token(username)
            return jsonify({
                'message': 'Login successful',
                'token': token,
                'username': username
            }), 200
        else:
            return jsonify({'error': 'Invalid credentials'}), 401
            
    except Exception as e:
        return jsonify({'error': str(e)}), 500

@app.route('/api/verify-master', methods=['POST'])
@token_required
def verify_master():
    """Verify master password"""
    try:
        data = request.get_json()
        master_password = data.get('master_password')
        
        if not master_password:
            return jsonify({'error': 'Master password required'}), 400
        
        if db.verify_master_password(request.username, master_password):
            return jsonify({
                'message': 'Master password verified',
                'verified': True
            }), 200
        else:
            return jsonify({'error': 'Invalid master password'}), 401
            
    except Exception as e:
        return jsonify({'error': str(e)}), 500

# ============================================
# PASSWORD ROUTES
# ============================================

@app.route('/api/passwords', methods=['GET'])
@token_required
def get_passwords():
    """Get all passwords for user"""
    try:
        master_password = request.headers.get('X-Master-Password')
        
        passwords = db.get_user_passwords(request.username, master_password)
        
        # Convert ObjectId to string and mark encrypted status
        for pwd in passwords:
            pwd['id'] = str(pwd['id'])
            pwd['is_decrypted'] = bool(master_password)
        
        return jsonify({
            'passwords': passwords,
            'count': len(passwords)
        }), 200
        
    except Exception as e:
        return jsonify({'error': str(e)}), 500

@app.route('/api/passwords', methods=['POST'])
@token_required
def add_password():
    """Add a new password"""
    try:
        data = request.get_json()
        
        website = data.get('website')
        username = data.get('username')
        password = data.get('password')
        master_password = data.get('master_password')
        notes = data.get('notes', '')
        
        if not all([website, username, password, master_password]):
            return jsonify({'error': 'Website, username, password, and master password are required'}), 400
        
        # Verify master password
        if not db.verify_master_password(request.username, master_password):
            return jsonify({'error': 'Invalid master password'}), 401
        
        if db.add_password(request.username, website, username, password, master_password, notes):
            return jsonify({'message': 'Password added successfully'}), 201
        else:
            return jsonify({'error': 'Failed to add password'}), 500
            
    except Exception as e:
        return jsonify({'error': str(e)}), 500

@app.route('/api/passwords/<password_id>', methods=['DELETE'])
@token_required
def delete_password(password_id):
    """Delete a password"""
    try:
        if db.delete_password(password_id, request.username):
            return jsonify({'message': 'Password deleted successfully'}), 200
        else:
            return jsonify({'error': 'Failed to delete password'}), 500
            
    except Exception as e:
        return jsonify({'error': str(e)}), 500

# ============================================
# DOCUMENT ROUTES
# ============================================

@app.route('/api/documents', methods=['GET'])
@token_required
def get_documents():
    """Get all documents for user"""
    try:
        documents = db.get_user_documents(request.username)
        
        # Convert ObjectId to string
        for doc in documents:
            doc['id'] = str(doc['id'])
            doc['is_encrypted'] = True  # Always encrypted
        
        return jsonify({
            'documents': documents,
            'count': len(documents)
        }), 200
        
    except Exception as e:
        return jsonify({'error': str(e)}), 500

@app.route('/api/documents', methods=['POST'])
@token_required
def upload_document():
    """Upload a new document"""
    try:
        if 'document' not in request.files:
            return jsonify({'error': 'No file provided'}), 400
        
        file = request.files['document']
        master_password = request.form.get('master_password')
        title = request.form.get('title', '')
        description = request.form.get('description', '')
        
        if not master_password:
            return jsonify({'error': 'Master password required'}), 400
        
        # Verify master password
        if not db.verify_master_password(request.username, master_password):
            return jsonify({'error': 'Invalid master password'}), 401
        
        if file.filename == '':
            return jsonify({'error': 'No file selected'}), 400
        
        if file and allowed_file(file.filename, ALLOWED_DOCUMENTS):
            original_name = secure_filename(file.filename)
            filename = f"{secrets.token_hex(8)}_{original_name}"
            file_path = os.path.join(DOCUMENTS_FOLDER, filename)
            
            file.save(file_path)
            file_size = os.path.getsize(file_path)
            file_type = original_name.rsplit('.', 1)[1].lower()
            
            if db.add_document(request.username, filename, original_name, file_path, file_size, file_type, master_password, title, description):
                return jsonify({'message': 'Document uploaded successfully'}), 201
            else:
                os.remove(file_path)
                return jsonify({'error': 'Failed to save document'}), 500
        else:
            return jsonify({'error': 'Invalid file type'}), 400
            
    except Exception as e:
        return jsonify({'error': str(e)}), 500

@app.route('/api/documents/<document_id>', methods=['DELETE'])
@token_required
def delete_document(document_id):
    """Delete a document"""
    try:
        if db.delete_document(document_id, request.username):
            return jsonify({'message': 'Document deleted successfully'}), 200
        else:
            return jsonify({'error': 'Failed to delete document'}), 500
            
    except Exception as e:
        return jsonify({'error': str(e)}), 500

@app.route('/api/documents/<document_id>/download', methods=['GET'])
@token_required
def download_document(document_id):
    """Download a document"""
    try:
        master_password = request.headers.get('X-Master-Password')
        
        if not master_password:
            return jsonify({'error': 'Master password required'}), 400
        
        # Verify master password
        if not db.verify_master_password(request.username, master_password):
            return jsonify({'error': 'Invalid master password'}), 401
        
        docs = db.get_user_documents(request.username)
        doc = next((d for d in docs if str(d['id']) == document_id), None)
        
        if doc and os.path.exists(doc['file_path']):
            # Decrypt file contents
            decrypted_data = db.decrypt_file(doc['file_path'], master_password)
            if decrypted_data is None:
                return jsonify({'error': 'Failed to decrypt document'}), 500
            
            # Create temporary file for download
            import tempfile
            temp_file = tempfile.NamedTemporaryFile(delete=False)
            temp_file.write(decrypted_data)
            temp_file.close()
            
            return send_file(temp_file.name, as_attachment=True, download_name=doc['original_name'])
        else:
            return jsonify({'error': 'Document not found'}), 404
            
    except Exception as e:
        return jsonify({'error': str(e)}), 500

# ============================================
# IMAGE ROUTES
# ============================================

@app.route('/api/images', methods=['GET'])
@token_required
def get_images():
    """Get all images for user"""
    try:
        folder_id = request.args.get('folder_id')
        
        images = db.get_user_images(request.username, folder_id)
        
        # Convert ObjectId to string
        for img in images:
            img['id'] = str(img['id'])
            if img.get('folder_id'):
                img['folder_id'] = str(img['folder_id'])
            img['is_encrypted'] = True  # Always encrypted
        
        return jsonify({
            'images': images,
            'count': len(images)
        }), 200
        
    except Exception as e:
        return jsonify({'error': str(e)}), 500

@app.route('/api/images', methods=['POST'])
@token_required
def upload_image():
    """Upload a new image"""
    try:
        if 'image' not in request.files:
            return jsonify({'error': 'No file provided'}), 400
        
        file = request.files['image']
        folder_id = request.form.get('folder_id')
        master_password = request.form.get('master_password')
        title = request.form.get('title', '')
        description = request.form.get('description', '')
        
        if not master_password:
            return jsonify({'error': 'Master password required'}), 400
        
        # Verify master password
        if not db.verify_master_password(request.username, master_password):
            return jsonify({'error': 'Invalid master password'}), 401
        
        if file.filename == '':
            return jsonify({'error': 'No file selected'}), 400
        
        if file and allowed_file(file.filename, ALLOWED_IMAGES):
            original_name = secure_filename(file.filename)
            filename = f"{secrets.token_hex(8)}_{original_name}"
            file_path = os.path.join(IMAGES_FOLDER, filename)
            
            file.save(file_path)
            file_size = os.path.getsize(file_path)
            
            if db.add_image(request.username, folder_id, filename, original_name, file_path, file_size, master_password, title, description):
                return jsonify({'message': 'Image uploaded successfully'}), 201
            else:
                os.remove(file_path)
                return jsonify({'error': 'Failed to save image'}), 500
        else:
            return jsonify({'error': 'Invalid file type'}), 400
            
    except Exception as e:
        return jsonify({'error': str(e)}), 500

@app.route('/api/images/<image_id>', methods=['DELETE'])
@token_required
def delete_image(image_id):
    """Delete an image"""
    try:
        if db.delete_image(image_id, request.username):
            return jsonify({'message': 'Image deleted successfully'}), 200
        else:
            return jsonify({'error': 'Failed to delete image'}), 500
            
    except Exception as e:
        return jsonify({'error': str(e)}), 500

@app.route('/api/images/<image_id>/download', methods=['GET'])
@token_required
def download_image(image_id):
    """Download/view an image"""
    try:
        master_password = request.headers.get('X-Master-Password')
        
        if not master_password:
            return jsonify({'error': 'Master password required'}), 400
        
        # Verify master password
        if not db.verify_master_password(request.username, master_password):
            return jsonify({'error': 'Invalid master password'}), 401
        
        images = db.get_user_images(request.username, None)
        img = next((i for i in images if str(i['id']) == image_id), None)
        
        if img and os.path.exists(img['file_path']):
            # Decrypt file contents
            decrypted_data = db.decrypt_file(img['file_path'], master_password)
            if decrypted_data is None:
                return jsonify({'error': 'Failed to decrypt image'}), 500
            
            # Create temporary file for display
            import tempfile
            temp_file = tempfile.NamedTemporaryFile(delete=False)
            temp_file.write(decrypted_data)
            temp_file.close()
            
            return send_file(temp_file.name, mimetype='image/*')
        else:
            return jsonify({'error': 'Image not found'}), 404
            
    except Exception as e:
        return jsonify({'error': str(e)}), 500

# ============================================
# FOLDER ROUTES
# ============================================

@app.route('/api/folders', methods=['GET'])
@token_required
def get_folders():
    """Get all folders for user"""
    try:
        folders = db.get_user_folders(request.username)
        
        # Convert ObjectId to string
        for folder in folders:
            folder['id'] = str(folder['id'])
        
        return jsonify({
            'folders': folders,
            'count': len(folders)
        }), 200
        
    except Exception as e:
        return jsonify({'error': str(e)}), 500

@app.route('/api/folders', methods=['POST'])
@token_required
def create_folder():
    """Create a new folder"""
    try:
        data = request.get_json()
        folder_name = data.get('folder_name')
        
        if not folder_name:
            return jsonify({'error': 'Folder name is required'}), 400
        
        if db.create_folder(request.username, folder_name):
            return jsonify({'message': 'Folder created successfully'}), 201
        else:
            return jsonify({'error': 'Failed to create folder'}), 500
            
    except Exception as e:
        return jsonify({'error': str(e)}), 500

@app.route('/api/folders/<folder_id>', methods=['DELETE'])
@token_required
def delete_folder(folder_id):
    """Delete a folder"""
    try:
        if db.delete_folder(folder_id, request.username):
            return jsonify({'message': 'Folder deleted successfully'}), 200
        else:
            return jsonify({'error': 'Failed to delete folder'}), 500
            
    except Exception as e:
        return jsonify({'error': str(e)}), 500

# ============================================
# STATS ROUTE
# ============================================

@app.route('/api/stats', methods=['GET'])
@token_required
def get_stats():
    """Get user statistics"""
    try:
        stats = db.get_user_stats(request.username)
        return jsonify(stats), 200
        
    except Exception as e:
        return jsonify({'error': str(e)}), 500

if __name__ == '__main__':
    port = int(os.getenv('PORT', 5000))
    debug_mode = os.getenv('FLASK_ENV', 'production') != 'production'
    
    print("\n" + "="*50)
    print("🚀 Secure Vault API Server")
    print("="*50)
    print("📱 Ready for Flutter Mobile App")
    print(f"🌐 API running on: http://0.0.0.0:{port}")
    print(f"🔧 Environment: {os.getenv('FLASK_ENV', 'production')}")
    print("="*50 + "\n")
    app.run(host='0.0.0.0', port=port, debug=debug_mode)
