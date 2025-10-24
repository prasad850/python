"""
Secure Vault API Server
Run this file to start the Flask API server
"""
from api import app

if __name__ == '__main__':
    print("=" * 60)
    print("🔐 Secure Vault API Server Starting...")
    print("=" * 60)
    print("📡 Server will run on: http://0.0.0.0:5000")
    print("🌐 Access from mobile: http://YOUR_IP:5000/api")
    print("=" * 60)
    print("\n✅ API Endpoints Available:")
    print("   POST /api/register - Register new user")
    print("   POST /api/login - Login user")
    print("   POST /api/verify-master - Verify master password")
    print("   GET  /api/passwords - Get all passwords")
    print("   POST /api/passwords - Add new password")
    print("   DELETE /api/passwords/<id> - Delete password")
    print("   GET  /api/stats - Get statistics")
    print("=" * 60)
    print("\n🚀 Starting server...\n")
    
    app.run(host='0.0.0.0', port=5000, debug=True)
