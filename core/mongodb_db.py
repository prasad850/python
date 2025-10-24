from pymongo import MongoClient
from datetime import datetime
import hashlib
from cryptography.fernet import Fernet
import base64
import os
from dotenv import load_dotenv

# Load environment variables from .env file
load_dotenv()

# MongoDB Atlas connection string from environment variable
MONGO_URI = os.getenv('MONGO_URI', 'mongodb://localhost:27017/')
DB_NAME = os.getenv('DB_NAME', 'flutterdb')

try:
    # Connect to MongoDB
    client = MongoClient(MONGO_URI, serverSelectionTimeoutMS=5000)
    # Test connection
    client.server_info()
    db = client[DB_NAME]
    print("✅ Connected to MongoDB Atlas successfully!")
except Exception as e:
    print(f"❌ MongoDB connection failed: {e}")
    print("⚠️ Please set MONGO_URI environment variable with your MongoDB connection string")
    db = None

# Collections
if db is not None:
    users_col = db['users']
    passwords_col = db['passwords']
    documents_col = db['documents']
    folders_col = db['folders']
    images_col = db['images']

# ============================================
# ENCRYPTION FUNCTIONS
# ============================================

def hash_password(password: str) -> str:
    """Hash password using SHA-256"""
    return hashlib.sha256(password.encode()).hexdigest()

def generate_key_from_password(password: str) -> bytes:
    """Generate Fernet key from password using SHA-256"""
    hash_bytes = hashlib.sha256(password.encode()).digest()
    return base64.urlsafe_b64encode(hash_bytes)

def encrypt_data(data: str, master_password: str) -> str:
    """Encrypt data using master password"""
    try:
        key = generate_key_from_password(master_password)
        cipher = Fernet(key)
        return cipher.encrypt(data.encode()).decode()
    except Exception as e:
        print(f"Encryption error: {e}")
        return data

def decrypt_data(encrypted: str, master_password: str) -> str:
    """Decrypt data using master password"""
    try:
        key = generate_key_from_password(master_password)
        cipher = Fernet(key)
        return cipher.decrypt(encrypted.encode()).decode()
    except:
        return "[DECRYPTION FAILED]"

def encrypt_file(file_path: str, master_password: str) -> bool:
    """Encrypt file contents in place"""
    try:
        with open(file_path, 'rb') as f:
            data = f.read()
        
        key = generate_key_from_password(master_password)
        cipher = Fernet(key)
        encrypted = cipher.encrypt(data)
        
        with open(file_path, 'wb') as f:
            f.write(encrypted)
        
        return True
    except Exception as e:
        print(f"File encryption error: {e}")
        return False

def decrypt_file(file_path: str, master_password: str):
    """Decrypt file contents and return bytes"""
    try:
        with open(file_path, 'rb') as f:
            encrypted_data = f.read()
        
        key = generate_key_from_password(master_password)
        cipher = Fernet(key)
        return cipher.decrypt(encrypted_data)
    except Exception as e:
        print(f"File decryption error: {e}")
        return None

# ============================================
# DATABASE INITIALIZATION
# ============================================

def initialize_database():
    """Create indexes for better performance"""
    if db is None:
        print("❌ Database not connected. Please check MongoDB Atlas connection.")
        return False
    
    try:
        print("Initializing MongoDB database...")
        
        # Create unique indexes
        users_col.create_index("username", unique=True)
        users_col.create_index("email", unique=True)
        
        # Create indexes for faster queries
        passwords_col.create_index("username")
        documents_col.create_index("username")
        folders_col.create_index("username")
        images_col.create_index("username")
        images_col.create_index([("username", 1), ("folder_id", 1)])
        
        print("✅ MongoDB indexes created successfully!")
        print(f"✅ Database '{DB_NAME}' initialized!")
        return True
    except Exception as e:
        print(f"❌ Error creating indexes: {e}")
        return False

# ============================================
# USER OPERATIONS
# ============================================

def user_exists(username=None, email=None):
    """Check if user exists"""
    if db is None:
        return False
    
    try:
        if username:
            return users_col.find_one({"username": username}) is not None
        if email:
            return users_col.find_one({"email": email}) is not None
        return False
    except Exception as e:
        print(f"Error checking user existence: {e}")
        return False

def add_user(username, email, password, master_password):
    """Add new user"""
    if db is None:
        print("❌ Database not connected")
        return False
    
    try:
        user_doc = {
            "username": username,
            "email": email,
            "password": hash_password(password),
            "master_password": hash_password(master_password),
            "created_at": datetime.now()
        }
        users_col.insert_one(user_doc)
        print(f"✅ User '{username}' added successfully")
        return True
    except Exception as e:
        print(f"❌ Error adding user: {e}")
        return False

def verify_user(username, password):
    """Verify user credentials"""
    if db is None:
        return False
    
    try:
        user = users_col.find_one({
            "username": username,
            "password": hash_password(password)
        })
        return user is not None
    except Exception as e:
        print(f"Error verifying user: {e}")
        return False

def verify_master_password(username, master_password):
    """Verify master password"""
    if db is None:
        return False
    
    try:
        user = users_col.find_one({
            "username": username,
            "master_password": hash_password(master_password)
        })
        return user is not None
    except Exception as e:
        print(f"Error verifying master password: {e}")
        return False

def get_user_by_username(username):
    """Get user by username"""
    if db is None:
        return None
    
    try:
        return users_col.find_one({"username": username})
    except Exception as e:
        print(f"Error getting user: {e}")
        return None

# ============================================
# PASSWORD OPERATIONS
# ============================================

def add_password(username, website, username_field, password, master_password, notes=''):
    """Add encrypted password"""
    if db is None:
        return False
    
    try:
        password_doc = {
            "username": username,
            "website": website,
            "username_field": encrypt_data(username_field, master_password),
            "password": encrypt_data(password, master_password),
            "notes": notes,
            "created_at": datetime.now()
        }
        passwords_col.insert_one(password_doc)
        return True
    except Exception as e:
        print(f"❌ Error adding password: {e}")
        return False

def get_user_passwords(username, master_password=None):
    """Get user passwords (decrypted if master password provided)"""
    if db is None:
        return []
    
    try:
        passwords = list(passwords_col.find({"username": username}).sort("created_at", -1))
        
        result = []
        for pwd in passwords:
            if master_password:
                result.append({
                    "id": str(pwd["_id"]),
                    "website": pwd["website"],
                    "username": decrypt_data(pwd["username_field"], master_password),
                    "password": decrypt_data(pwd["password"], master_password),
                    "notes": pwd.get("notes", ""),
                    "created_at": pwd.get("created_at")
                })
            else:
                result.append({
                    "id": str(pwd["_id"]),
                    "website": pwd["website"],
                    "username": "Encrypted",
                    "password": "Encrypted",
                    "notes": "",
                    "created_at": pwd.get("created_at")
                })
        
        return result
    except Exception as e:
        print(f"❌ Error getting passwords: {e}")
        return []

def delete_password(password_id, username):
    """Delete password"""
    if db is None:
        return False
    
    try:
        from bson.objectid import ObjectId
        result = passwords_col.delete_one({
            "_id": ObjectId(password_id),
            "username": username
        })
        return result.deleted_count > 0
    except Exception as e:
        print(f"❌ Error deleting password: {e}")
        return False

# ============================================
# DOCUMENT OPERATIONS
# ============================================

def add_document(username, file_name, original_name, file_path, file_size, file_type, master_password, title='', description=''):
    """Add document and encrypt it"""
    if db is None:
        return False
    
    try:
        # Encrypt the file
        if not encrypt_file(file_path, master_password):
            return False
        
        doc = {
            "username": username,
            "file_name": file_name,
            "original_name": original_name,
            "file_path": file_path,
            "file_size": file_size,
            "file_type": file_type,
            "title": title,
            "description": description,
            "created_at": datetime.now()
        }
        documents_col.insert_one(doc)
        return True
    except Exception as e:
        print(f"❌ Error adding document: {e}")
        return False

def get_user_documents(username):
    """Get user documents"""
    if db is None:
        return []
    
    try:
        docs = list(documents_col.find({"username": username}).sort("created_at", -1))
        return [{
            "id": str(doc["_id"]),
            "file_name": doc["file_name"],
            "original_name": doc["original_name"],
            "file_path": doc["file_path"],
            "file_size": doc["file_size"],
            "file_type": doc["file_type"],
            "title": doc.get("title", ""),
            "description": doc.get("description", ""),
            "created_at": doc.get("created_at")
        } for doc in docs]
    except Exception as e:
        print(f"❌ Error getting documents: {e}")
        return []

def delete_document(document_id, username):
    """Delete document"""
    if db is None:
        return False
    
    try:
        from bson.objectid import ObjectId
        
        # Get document to delete file
        doc = documents_col.find_one({
            "_id": ObjectId(document_id),
            "username": username
        })
        
        if doc:
            # Delete file
            if os.path.exists(doc["file_path"]):
                os.remove(doc["file_path"])
            
            # Delete from database
            documents_col.delete_one({"_id": ObjectId(document_id)})
            return True
        return False
    except Exception as e:
        print(f"❌ Error deleting document: {e}")
        return False

# ============================================
# FOLDER OPERATIONS
# ============================================

def create_folder(username, folder_name):
    """Create image folder"""
    if db is None:
        return False
    
    try:
        # Check if folder already exists
        existing = folders_col.find_one({
            "username": username,
            "folder_name": folder_name
        })
        
        if existing:
            return False
        
        folder_doc = {
            "username": username,
            "folder_name": folder_name,
            "created_at": datetime.now()
        }
        folders_col.insert_one(folder_doc)
        return True
    except Exception as e:
        print(f"❌ Error creating folder: {e}")
        return False

def get_user_folders(username):
    """Get user folders"""
    if db is None:
        return []
    
    try:
        folders = list(folders_col.find({"username": username}).sort("created_at", -1))
        return [{
            "id": str(folder["_id"]),
            "folder_name": folder["folder_name"],
            "created_at": folder.get("created_at")
        } for folder in folders]
    except Exception as e:
        return []

def delete_folder(folder_id, username):
    """Delete folder (images remain, just unlinked from folder)"""
    if db is None:
        return False
    
    try:
        from bson.objectid import ObjectId
        
        # Update images to remove folder reference
        images_col.update_many(
            {"username": username, "folder_id": folder_id},
            {"$set": {"folder_id": None}}
        )
        
        # Delete folder
        result = folders_col.delete_one({
            "_id": ObjectId(folder_id),
            "username": username
        })
        return result.deleted_count > 0
    except Exception as e:
        print(f"❌ Error deleting folder: {e}")
        return False

# ============================================
# IMAGE OPERATIONS
# ============================================

def add_image(username, folder_id, file_name, original_name, file_path, file_size, master_password, title='', description=''):
    """Add image and encrypt it"""
    if db is None:
        return False
    
    try:
        # Encrypt the file
        if not encrypt_file(file_path, master_password):
            return False
        
        img_doc = {
            "username": username,
            "folder_id": folder_id,
            "file_name": file_name,
            "original_name": original_name,
            "file_path": file_path,
            "file_size": file_size,
            "title": title,
            "description": description,
            "created_at": datetime.now()
        }
        images_col.insert_one(img_doc)
        return True
    except Exception as e:
        print(f"❌ Error adding image: {e}")
        return False

def get_user_images(username, folder_id=None):
    """Get user images with folder names"""
    if db is None:
        return []
    
    try:
        query = {"username": username}
        if folder_id:
            query["folder_id"] = folder_id
        
        imgs = list(images_col.find(query).sort("created_at", -1))
        
        # Get all folders for name lookup
        folders = {str(f["_id"]): f["folder_name"] for f in folders_col.find({"username": username})}
        
        result = []
        for img in imgs:
            folder_id_str = img.get("folder_id")
            result.append({
                "id": str(img["_id"]),
                "folder_id": folder_id_str,
                "folder_name": folders.get(folder_id_str) if folder_id_str else None,
                "file_name": img["file_name"],
                "original_name": img["original_name"],
                "file_path": img["file_path"],
                "file_size": img["file_size"],
                "title": img.get("title", ""),
                "description": img.get("description", ""),
                "created_at": img.get("created_at")
            })
        
        return result
    except Exception as e:
        print(f"❌ Error getting images: {e}")
        return []

def delete_image(image_id, username):
    """Delete image"""
    if db is None:
        return False
    
    try:
        from bson.objectid import ObjectId
        
        # Get image to delete file
        img = images_col.find_one({
            "_id": ObjectId(image_id),
            "username": username
        })
        
        if img:
            # Delete file
            if os.path.exists(img["file_path"]):
                os.remove(img["file_path"])
            
            # Delete from database
            images_col.delete_one({"_id": ObjectId(image_id)})
            return True
        return False
    except Exception as e:
        print(f"❌ Error deleting image: {e}")
        return False

def move_image_to_folder(image_id, folder_id, username):
    """Move image to different folder"""
    if db is None:
        return False
    
    try:
        from bson.objectid import ObjectId
        
        result = images_col.update_one(
            {"_id": ObjectId(image_id), "username": username},
            {"$set": {"folder_id": folder_id}}
        )
        return result.modified_count > 0
    except Exception as e:
        print(f"❌ Error moving image: {e}")
        return False

# ============================================
# STATS OPERATIONS
# ============================================

def get_user_stats(username):
    """Get user statistics"""
    if db is None:
        return {"passwords": 0, "documents": 0, "images": 0, "folders": 0}
    
    try:
        return {
            "passwords": passwords_col.count_documents({"username": username}),
            "documents": documents_col.count_documents({"username": username}),
            "images": images_col.count_documents({"username": username}),
            "folders": folders_col.count_documents({"username": username})
        }
    except Exception as e:
        print(f"Error getting stats: {e}")
        return {"passwords": 0, "documents": 0, "images": 0, "folders": 0}

# ============================================
# MIGRATION FUNCTION (for compatibility)
# ============================================

def migrate_master_password_column():
    """Compatibility function - not needed for MongoDB"""
    print("✅ MongoDB doesn't require schema migrations")
    return True

# Run initialization when module is executed directly
if __name__ == '__main__':
    initialize_database()
