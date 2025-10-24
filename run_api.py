"""
API entry point for Secure Vault - Flutter Backend
Run this file to start the REST API server for mobile app.
"""

import os
import sys
from dotenv import load_dotenv

# Load environment variables
load_dotenv()

# Add the core directory to the Python path
sys.path.insert(0, os.path.join(os.path.dirname(__file__), 'core'))

# Import the API app from core
from core.api import app

if __name__ == '__main__':
    port = int(os.getenv('PORT', 5000))
    debug_mode = os.getenv('FLASK_ENV', 'production') != 'production'
    
    print("\n" + "="*50)
    print("🚀 Secure Vault REST API")
    print("="*50)
    print("📱 Backend for Flutter Mobile App")
    print(f"🌐 Server: http://0.0.0.0:{port}")
    print("📡 MongoDB Atlas: Connected")
    print(f"🔧 Environment: {os.getenv('FLASK_ENV', 'production')}")
    print("="*50 + "\n")
    
    # Run API on all interfaces so Flutter can connect
    app.run(host='0.0.0.0', port=port, debug=debug_mode)
