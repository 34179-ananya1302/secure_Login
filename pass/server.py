"""
Secure Login System - Backend Server
Project: PRJN-260
Domain: Cybersecurity & Digital Forensics
Technology: Python with SHA-256 Password Hashing

This server handles user registration and authentication with secure password hashing.
"""

import hashlib
import json
import os
from http.server import HTTPServer, BaseHTTPRequestHandler
from urllib.parse import parse_qs

# Configuration
USERS_FILE = 'users.json'
SERVER_PORT = 8000

class LoginHandler(BaseHTTPRequestHandler):
    """
    HTTP Request Handler for login and registration endpoints
    """
    
    def _set_headers(self, content_type='text/html', status=200):
        """
        Set HTTP response headers with CORS support
        
        Args:
            content_type: MIME type of the response
            status: HTTP status code
        """
        self.send_response(status)
        self.send_header('Content-type', content_type)
        self.send_header('Access-Control-Allow-Origin', '*')
        self.send_header('Access-Control-Allow-Methods', 'GET, POST, OPTIONS')
        self.send_header('Access-Control-Allow-Headers', 'Content-Type')
        self.end_headers()
    
    def do_OPTIONS(self):
        """Handle CORS preflight requests"""
        self._set_headers()
    
    def do_GET(self):
        """
        Handle GET requests - serve the HTML login page
        """
        if self.path == '/' or self.path == '/index.html':
            try:
                with open('login.html', 'r', encoding='utf-8') as f:
                    content = f.read()
                self._set_headers('text/html')
                self.wfile.write(content.encode('utf-8'))
                print(f"✓ Served login page to {self.client_address[0]}")
            except FileNotFoundError:
                self._set_headers('text/html', 404)
                error_msg = '<h1>404 - Login page not found</h1><p>Make sure login.html is in the same directory as server.py</p>'
                self.wfile.write(error_msg.encode('utf-8'))
                print(f"✗ login.html not found")
        else:
            self._set_headers('text/html', 404)
            self.wfile.write(b'<h1>404 - Page not found</h1>')
    
    def do_POST(self):
        """
        Handle POST requests for authentication endpoints
        """
        content_length = int(self.headers.get('Content-Length', 0))
        post_data = self.rfile.read(content_length).decode('utf-8')
        params = parse_qs(post_data)
        
        if self.path == '/register':
            self.handle_register(params)
        elif self.path == '/login':
            self.handle_login(params)
        else:
            self._set_headers('application/json', 404)
            response = json.dumps({
                'success': False,
                'message': 'Endpoint not found'
            })
            self.wfile.write(response.encode('utf-8'))
    
    def handle_register(self, params):
        """
        Handle user registration with password hashing
        
        Security Features:
        - SHA-256 password hashing
        - Duplicate username prevention
        - Input validation
        
        Args:
            params: Dictionary containing username and password
        """
        username = params.get('username', [''])[0].strip()
        password = params.get('password', [''])[0]
        
        # Input validation
        if not username or not password:
            self._set_headers('application/json', 400)
            response = json.dumps({
                'success': False,
                'message': 'Username and password are required'
            })
            self.wfile.write(response.encode('utf-8'))
            print(f"✗ Registration failed: Missing credentials")
            return
        
        # Username length validation
        if len(username) < 3:
            self._set_headers('application/json', 400)
            response = json.dumps({
                'success': False,
                'message': 'Username must be at least 3 characters long'
            })
            self.wfile.write(response.encode('utf-8'))
            return
        
        # Password length validation
        if len(password) < 6:
            self._set_headers('application/json', 400)
            response = json.dumps({
                'success': False,
                'message': 'Password must be at least 6 characters long'
            })
            self.wfile.write(response.encode('utf-8'))
            return
        
        # Load existing users
        users = load_users()
        
        # Check if username already exists
        if username in users:
            self._set_headers('application/json', 400)
            response = json.dumps({
                'success': False,
                'message': 'Username already exists. Please choose a different username.'
            })
            self.wfile.write(response.encode('utf-8'))
            print(f"✗ Registration failed: Username '{username}' already exists")
            return
        
        # Hash the password using SHA-256
        hashed_password = hash_password(password)
        
        # Store the new user
        users[username] = hashed_password
        save_users(users)
        
        # Success response
        self._set_headers('application/json')
        response = json.dumps({
            'success': True,
            'message': 'Registration successful! You can now login with your credentials.'
        })
        self.wfile.write(response.encode('utf-8'))
        print(f"✓ New user registered: '{username}'")
        print(f"  Password hash: {hashed_password[:32]}...")
    
    def handle_login(self, params):
        """
        Handle user login with secure password verification
        
        Security Features:
        - Password hash comparison
        - No plain-text password storage
        - Generic error messages to prevent user enumeration
        
        Args:
            params: Dictionary containing username and password
        """
        username = params.get('username', [''])[0].strip()
        password = params.get('password', [''])[0]
        
        # Input validation
        if not username or not password:
            self._set_headers('application/json', 400)
            response = json.dumps({
                'success': False,
                'message': 'Username and password are required'
            })
            self.wfile.write(response.encode('utf-8'))
            return
        
        # Load existing users
        users = load_users()
        
        # Check if user exists
        if username not in users:
            self._set_headers('application/json', 401)
            response = json.dumps({
                'success': False,
                'message': 'Invalid username or password'
            })
            self.wfile.write(response.encode('utf-8'))
            print(f"✗ Login failed: User '{username}' not found")
            return
        
        # Hash the provided password
        hashed_password = hash_password(password)
        
        # Verify password by comparing hashes
        if users[username] == hashed_password:
            self._set_headers('application/json')
            response = json.dumps({
                'success': True,
                'message': f'Welcome back, {username}! Login successful.'
            })
            self.wfile.write(response.encode('utf-8'))
            print(f"✓ User '{username}' logged in successfully")
        else:
            self._set_headers('application/json', 401)
            response = json.dumps({
                'success': False,
                'message': 'Invalid username or password'
            })
            self.wfile.write(response.encode('utf-8'))
            print(f"✗ Login failed: Invalid password for user '{username}'")
    
    def log_message(self, format, *args):
        """Override to customize server logs"""
        # Suppress default server logs, we're using custom prints
        pass


def hash_password(password):
    """
    Hash password using SHA-256 algorithm
    
    SHA-256 is a cryptographic hash function that:
    - Produces a 256-bit (32-byte) hash value
    - Is deterministic (same input = same output)
    - Is one-way (cannot reverse the hash)
    - Has avalanche effect (small change = completely different hash)
    
    Args:
        password: Plain-text password string
        
    Returns:
        64-character hexadecimal hash string
        
    Example:
        >>> hash_password("mypassword")
        '89e01536ac207279409d4de1e5253e01f4a1769e696db0d6062ca9b8f56767c8'
    """
    return hashlib.sha256(password.encode('utf-8')).hexdigest()


def load_users():
    """
    Load user credentials from JSON file
    
    Returns:
        Dictionary with username as key and hashed password as value
        Returns empty dict if file doesn't exist or is corrupted
    """
    if os.path.exists(USERS_FILE):
        try:
            with open(USERS_FILE, 'r', encoding='utf-8') as f:
                users = json.load(f)
                print(f"✓ Loaded {len(users)} user(s) from {USERS_FILE}")
                return users
        except json.JSONDecodeError:
            print(f"✗ Warning: {USERS_FILE} is corrupted. Starting with empty user database.")
            return {}
    else:
        print(f"ℹ {USERS_FILE} not found. Will be created on first registration.")
        return {}


def save_users(users):
    """
    Save user credentials to JSON file
    
    Args:
        users: Dictionary with username as key and hashed password as value
    """
    try:
        with open(USERS_FILE, 'w', encoding='utf-8') as f:
            json.dump(users, f, indent=2, ensure_ascii=False)
        print(f"✓ User database saved to {USERS_FILE}")
    except Exception as e:
        print(f"✗ Error saving users: {e}")


def run_server(port=SERVER_PORT):
    """
    Start the HTTP server
    
    Args:
        port: Port number to run the server on (default: 8000)
    """
    server_address = ('', port)
    httpd = HTTPServer(server_address, LoginHandler)
    
    print("\n" + "="*60)
    print("🔐 SECURE LOGIN SYSTEM - SERVER STARTED")
    print("="*60)
    print(f"📍 Server running on: http://localhost:{port}")
    print(f"📁 User database: {USERS_FILE}")
    print(f"🔒 Security: SHA-256 Password Hashing")
    print("\n⌨️  Press Ctrl+C to stop the server")
    print("="*60 + "\n")
    
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        print("\n\n" + "="*60)
        print("🛑 Server stopped by user")
        print("="*60)
        httpd.server_close()


if __name__ == '__main__':
    # Start the server
    run_server()