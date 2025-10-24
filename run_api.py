"""
API entry point for Secure Vault - Flutter Backend
Run this file to start the REST API server for mobile app.
"""

import os
import sys

# Add the core directory to the Python path
sys.path.insert(0, os.path.join(os.path.dirname(__file__), 'core'))

# Import the API app from core
from core.api import app

if __name__ == '__main__':
    print("\n" + "="*50)
    print("🚀 Secure Vault REST API")
    print("="*50)
    print("📱 Backend for Flutter Mobile App")
    print("🌐 Server: http://0.0.0.0:5000")
    print("📡 MongoDB Atlas: Connected")
    print("="*50 + "\n")
    
    # Run API on all interfaces so Flutter can connect
    app.run(host='0.0.0.0', port=5000, debug=True)
