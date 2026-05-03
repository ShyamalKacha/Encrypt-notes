import os
import re
import json
import hashlib
import time
import secrets
from functools import wraps
from flask import Flask, render_template, request, jsonify, session, redirect, url_for, g
from werkzeug.security import generate_password_hash, check_password_hash
from flask_limiter import Limiter
from flask_limiter.util import get_remote_address
from bleach import clean
from dotenv import load_dotenv
import portalocker

load_dotenv()

app = Flask(__name__)
# Load SECRET_KEY from environment, generate new if not found
secret_key = os.environ.get('SECRET_KEY')
if not secret_key:
    secret_key = secrets.token_hex(32)
    print("WARNING: No SECRET_KEY in environment, generated new one")
app.secret_key = secret_key



limiter = Limiter(
    app=app,
    key_func=get_remote_address,
    default_limits=["200 per day", "50 per hour"],
    storage_uri="memory://"
)

# Account lockout tracking (reset on successful login)
failed_login_attempts = {}
LOCKOUT_THRESHOLD = 5
LOCKOUT_DURATION = 300  # 5 minutes

# Configuration
DATA_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), 'data')
USERS_DIR = os.path.join(DATA_DIR, 'users')
NOTES_DIR = os.path.join(DATA_DIR, 'notes')

# Ensure data directories exist
os.makedirs(USERS_DIR, exist_ok=True)
os.makedirs(NOTES_DIR, exist_ok=True)

# Only set secure cookie in production (HTTPS required)
# For local development, set SECURE_COOKIE=false in .env
app.config['SESSION_COOKIE_SECURE'] = os.environ.get('SECURE_COOKIE', 'false').lower() == 'true'
app.config['SESSION_COOKIE_HTTPONLY'] = True
app.config['SESSION_COOKIE_SAMESITE'] = 'Lax'
app.config['PERMANENT_SESSION_LIFETIME'] = 3600  # 1 hour session lifetime

# Disable rate limiting for now - may be causing issues
limiter.enabled = True  # Enable rate limiting
app.config['WTF_CSRF_ENABLED'] = True
app.config['WTF_CSRF_TIME_LIMIT'] = 3600
app.config['SECRET_KEY'] = app.secret_key
app.config['MAX_CONTENT_LENGTH'] = 5 * 1024 * 1024  # 5MB limit to prevent DoS

CSRF_TOKEN_NAME = '_csrf'

def generate_csrf_token():
    if CSRF_TOKEN_NAME not in session:
        session[CSRF_TOKEN_NAME] = secrets.token_hex(32)
    return session[CSRF_TOKEN_NAME]

def get_csrf_token():
    return session.get(CSRF_TOKEN_NAME, '')

def validate_csrf_token(token):
    if not token or CSRF_TOKEN_NAME not in session:
        return False
    stored_token = session.get(CSRF_TOKEN_NAME)
    if not stored_token:
        return False
    return secrets.compare_digest(token, stored_token)

def csrf_protected(f):
    @wraps(f)
    def decorated_function(*args, **kwargs):
        if request.method in ['POST', 'PUT', 'DELETE']:
            # Check form, then JSON, then header
            token = request.form.get('csrf_token')
            if not token and request.is_json:
                token = request.json.get('csrf_token')
            if not token:
                token = request.headers.get('X-CSRF-Token')
            
            if not validate_csrf_token(token):
                if request.is_json:
                    return jsonify({"error": "Invalid CSRF token"}), 403
                return render_template('login.html', error="Invalid request"), 400
        return f(*args, **kwargs)
    return decorated_function

@app.context_processor
def inject_csrf():
    return dict(csrf_token=generate_csrf_token, nonce=lambda: getattr(g, 'nonce', ''))

@app.before_request
def generate_nonce():
    g.nonce = secrets.token_urlsafe(16)

@app.before_request
def check_session_timeout():
    if 'username' in session:
        last_activity = session.get('last_activity')
        if last_activity and (time.time() - last_activity) > 1800:
            session.clear()
            return redirect(url_for('login'))
        session['last_activity'] = time.time()

def get_user_file(username):
    """Returns the path to the user's data file."""
    safe_name = hashlib.sha256(username.encode()).hexdigest()
    return os.path.join(USERS_DIR, f"{safe_name}.json")

def get_note_file(note_id):
    """Returns the path to the note's data file."""
    # sanitize note_id to be safe
    safe_id = "".join([c for c in note_id if c.isalnum() or c in ('-','_')])
    return os.path.join(NOTES_DIR, f"{safe_id}.json")

def load_user_data(username):
    filepath = get_user_file(username)
    if not os.path.exists(filepath):
        return None
    try:
        with open(filepath, 'r') as f:
            portalocker.lock(f, portalocker.LOCK_SH)
            data = json.load(f)
            portalocker.unlock(f)
            return data
    except (json.JSONDecodeError, IOError):
        return None

def save_user_data(username, data):
    filepath = get_user_file(username)
    # Use r+ mode - open for read/write without truncating, then lock, truncate, write
    fd = os.open(filepath, os.O_RDWR | os.O_CREAT)
    try:
        with os.fdopen(fd, 'r+') as f:
            portalocker.lock(f, portalocker.LOCK_EX)
            f.seek(0)
            f.truncate()
            json.dump(data, f, indent=4)
            f.flush()
            os.fsync(f.fileno())
            portalocker.unlock(f)
    except Exception:
        os.close(fd)
        raise

def login_required(f):
    @wraps(f)
    def decorated_function(*args, **kwargs):
        if 'username' not in session:
            return redirect(url_for('login'))
        session['last_activity'] = time.time()
        return f(*args, **kwargs)
    return decorated_function

def sanitize_html(content):
    if not content:
        return ""
    # More restrictive for note titles
    allowed_tags = []
    allowed_attributes = {}
    return clean(content, tags=allowed_tags, attributes=allowed_attributes, strip=True)

# Routes

@app.route('/')
def index():
    if 'username' in session:
        return redirect(url_for('dashboard'))
    return redirect(url_for('login'))

@app.route('/login', methods=['GET', 'POST'])
@limiter.limit("20 per minute")
def login():
    generate_csrf_token()  # Ensure token exists for form
    
    if request.method == 'POST':
        token = request.form.get('csrf_token')
        if not token or not validate_csrf_token(token):
            time.sleep(0.5)
            return render_template('login.html', error="Invalid request")
        
        username = request.form.get('username', '').strip()
        password = request.form.get('password', '')
        
        if not username or not password:
            time.sleep(0.5)
            return render_template('login.html', error="Invalid credentials")
        
        if not re.match(r'^[a-zA-Z0-9_-]{3,50}$', username):
            time.sleep(0.5)
            return render_template('login.html', error="Username must be 3-50 alphanumeric characters")
        
        # Check account lockout
        if username in failed_login_attempts:
            attempt_data = failed_login_attempts[username]
            if attempt_data['count'] >= LOCKOUT_THRESHOLD:
                if time.time() - attempt_data['last_attempt'] < LOCKOUT_DURATION:
                    time.sleep(0.5)
                    return render_template('login.html', error="Account temporarily locked due to too many failed attempts. Try again later.")
                else:
                    failed_login_attempts[username] = {'count': 0, 'last_attempt': 0}
        
        user_data = load_user_data(username)
        
        if user_data and check_password_hash(user_data['password_hash'], password):
            # Clear failed attempts on successful login
            if username in failed_login_attempts:
                del failed_login_attempts[username]
            session.clear()
            # Generate and set CSRF token BEFORE other values
            csrf_token = secrets.token_hex(32)
            session[CSRF_TOKEN_NAME] = csrf_token
            session['username'] = username
            session['last_activity'] = time.time()
            session.permanent = True
            session.modified = True
            return redirect(url_for('dashboard'))
        
        # Track failed login attempt
        if username not in failed_login_attempts:
            failed_login_attempts[username] = {'count': 0, 'last_attempt': 0}
        failed_login_attempts[username]['count'] += 1
        failed_login_attempts[username]['last_attempt'] = time.time()
        
        time.sleep(0.5)
        return render_template('login.html', error="Invalid credentials")
    
    return render_template('login.html')

@app.route('/register', methods=['GET', 'POST'])
@limiter.limit("10 per minute")
def register():
    generate_csrf_token()
    
    if request.method == 'POST':
        token = request.form.get('csrf_token')
        if not token or not validate_csrf_token(token):
            time.sleep(0.5)
            return render_template('login.html', register_error="Invalid request")
        
        username = request.form.get('username', '').strip()
        password = request.form.get('password', '')
        
        if not username or not password:
            time.sleep(0.5)
            return render_template('login.html', register_error="All fields required")
        
        if not re.match(r'^[a-zA-Z0-9_-]{3,50}$', username):
            time.sleep(0.5)
            return render_template('login.html', register_error="Username must be 3-50 alphanumeric characters")
            
        if load_user_data(username):
            # Mitigate username enumeration - always render login page with same message
            time.sleep(0.5)
            return render_template('login.html', 
                error="Account created. Please log in to access your vault.",
                title="Create Account", 
                subtitle="Start your secure journey")
            
        new_user = {
            "username": username,
            "password_hash": generate_password_hash(password),
            "notes": []
        }
        save_user_data(username, new_user)
        # Same response for both success and existing user - attacker can't distinguish
        time.sleep(0.5)
        return render_template('login.html', 
            error="Account created. Please log in to access your vault.",
            title="Create Account", 
            subtitle="Start your secure journey")
        
    return render_template('login.html', 
                         show_register=True, 
                         title="Create Account", 
                         subtitle="Start your secure journey")

@app.route('/logout', methods=['POST'])
@login_required
@csrf_protected
def logout():
    session.clear()
    return redirect(url_for('login'))

@app.route('/dashboard')
@login_required
def dashboard():
    username = session['username']
    user_data = load_user_data(username)
    if CSRF_TOKEN_NAME not in session:
        session[CSRF_TOKEN_NAME] = secrets.token_hex(32)
    return render_template('dashboard.html', notes=user_data['notes'],
                         page_csrf_token=session[CSRF_TOKEN_NAME])

@app.route('/api/refresh_csrf', methods=['POST'])
@login_required
@csrf_protected
def refresh_csrf():
    session[CSRF_TOKEN_NAME] = secrets.token_hex(32)
    return jsonify({"status": "success", "token": session[CSRF_TOKEN_NAME]})

@app.route('/api/get_note/<note_id>', methods=['GET'])
@login_required
def get_note(note_id):
    username = session['username']
    user_data = load_user_data(username)
    
    note_meta = next((n for n in user_data['notes'] if n['id'] == note_id), None)
    if not note_meta:
        return jsonify({"error": "Note not found or access denied"}), 404
        
    note_path = get_note_file(note_id)
    if not os.path.exists(note_path):
        return jsonify({"error": "Data integrity error"}), 500
        
    try:
        with open(note_path, 'r') as f:
            portalocker.lock(f, portalocker.LOCK_SH)
            stored_data = json.load(f)
            portalocker.unlock(f)
    except (json.JSONDecodeError, IOError):
        return jsonify({"error": "Failed to read data"}), 500
    
    if stored_data.get('id') != note_id:
        return jsonify({"error": "Access denied"}), 403
        
    note_content = stored_data
    
    note_type = note_meta.get('type', 'normal')
    
    if note_type == 'calendar':
        return jsonify({
            "id": note_id,
            "title": note_meta['title'],
            "type": "calendar",
            "entries": note_content.get('entries', {}),
            "updated_at": note_meta['updated_at']
        })
    
    return jsonify({
        "id": note_id,
        "title": note_meta['title'],
        "type": "normal",
        "encrypted_content": note_content.get('encrypted_content'),
        "iv": note_content.get('iv'),
        "salt": note_content.get('salt'),
        "updated_at": note_meta['updated_at']
    })

@app.route('/api/save_note', methods=['POST'])
@limiter.limit("10 per minute")
@login_required
@csrf_protected
def save_note():
    username = session['username']
    data = request.json
    
    note_id = data.get('id')
    # Basic validation of note_id format (UUID = 36 chars with dashes)
    if not note_id or not re.match(r'^[a-zA-Z0-9-]{36}$', str(note_id)):
         return jsonify({"error": "Invalid Note ID"}), 400

    note_path = get_note_file(note_id)
    
    # Check ownership BEFORE saving - only for existing notes
    note_exists = os.path.exists(note_path)
    if note_exists:
        # Note file exists - verify ownership before allowing update
        user_data_check = load_user_data(username)
        user_owns_note = any(n['id'] == note_id for n in user_data_check['notes'])
        if not user_owns_note:
            return jsonify({"error": "Access denied"}), 403
    
    encrypted_content = data.get('encrypted_content')
    iv = data.get('iv')
    salt = data.get('salt')
    title = sanitize_html(data.get('title', 'Untitled'))
    note_type = data.get('type', 'normal')
    note_date = data.get('date')
    timestamp = data.get('timestamp')

    existing_data = {}
    
    # Save the encrypted note file (lock during save)
    fd = os.open(note_path, os.O_RDWR | os.O_CREAT)
    try:
        with os.fdopen(fd, 'r+') as f:
            portalocker.lock(f, portalocker.LOCK_EX)
            note_exists = os.path.exists(note_path)
            if note_exists:
                try:
                    existing_data = json.load(f)
                except json.JSONDecodeError:
                    existing_data = {}
                f.seek(0)
                f.truncate()
                
            if note_type == 'calendar' and note_date:
                if 'entries' not in existing_data:
                    existing_data['entries'] = {}
                
                existing_data['entries'][note_date] = {
                    "encrypted_content": encrypted_content,
                    "iv": iv,
                    "salt": salt
                }
                existing_data['id'] = note_id
            else:
                existing_data = {
                    "id": note_id,
                    "encrypted_content": encrypted_content,
                    "iv": iv,
                    "salt": salt
                }
            
            json.dump(existing_data, f)
            f.flush()
            os.fsync(f.fileno())
            portalocker.unlock(f)
    except Exception:
        return jsonify({"error": "Failed to save note data"}), 500

    # Atomic update of user metadata - load and save in single locked operation
    user_filepath = get_user_file(username)
    with open(user_filepath, 'r+') as f:
        portalocker.lock(f, portalocker.LOCK_EX)
        user_data = json.load(f)
        
        note_updated = False
        for note in user_data['notes']:
            if note['id'] == note_id:
                note['title'] = title
                note['type'] = note_type
                note['updated_at'] = timestamp
                note_updated = True
                break
        
        if not note_updated:
            user_data['notes'].append({
                'id': note_id,
                'title': title,
                'type': note_type,
                'created_at': timestamp,
                'updated_at': timestamp
            })
            
        f.seek(0)
        f.truncate()
        json.dump(user_data, f, indent=4)
        f.flush()
        os.fsync(f.fileno())
        portalocker.unlock(f)

    return jsonify({"status": "success"})

@app.route('/api/delete_note', methods=['POST'])
@login_required
@csrf_protected
def delete_note():
    username = session['username']
    note_id = request.json.get('id')
    
    # Validate note_id format
    if not note_id or not re.match(r'^[a-zA-Z0-9-]{36}$', str(note_id)):
        return jsonify({"error": "Invalid Note ID"}), 400
    
    # Verify ownership
    user_data = load_user_data(username)
    user_owns_note = any(n['id'] == note_id for n in user_data['notes'])
    if not user_owns_note:
        return jsonify({"error": "Note not found"}), 404
    
    user_filepath = get_user_file(username)
    note_deleted_from_meta = False
    
    with open(user_filepath, 'r+') as f:
        portalocker.lock(f, portalocker.LOCK_EX)
        user_data = json.load(f)
        
        initial_count = len(user_data['notes'])
        user_data['notes'] = [n for n in user_data['notes'] if n['id'] != note_id]
        
        if len(user_data['notes']) < initial_count:
            f.seek(0)
            f.truncate()
            json.dump(user_data, f, indent=4)
            f.flush()
            os.fsync(f.fileno())
            note_deleted_from_meta = True
        
        portalocker.unlock(f)
    
    if note_deleted_from_meta:
        # Delete the actual file - ensures file is closed before removal
        note_path = get_note_file(note_id)
        if os.path.exists(note_path):
            try:
                os.remove(note_path)
            except OSError:
                # Handle cases where file might be locked by another process temporarily
                pass
            
        return jsonify({"status": "success"})
    return jsonify({"status": "error", "message": "Note not found"}), 404

@app.route('/editor_view')
@login_required
def editor_view():
    if CSRF_TOKEN_NAME not in session:
        session[CSRF_TOKEN_NAME] = secrets.token_hex(32)
    return render_template('editor.html', page_csrf_token=session[CSRF_TOKEN_NAME])

@app.after_request
def add_security_headers(response):
    nonce = getattr(g, 'nonce', '')
    response.headers['Content-Security-Policy'] = (
        f"default-src 'self'; "
        f"script-src 'self' https://cdnjs.cloudflare.com 'nonce-{nonce}'; "
        f"style-src 'self' 'unsafe-inline'; "
        f"font-src 'self';"
    )
    response.headers['X-Frame-Options'] = 'DENY'
    response.headers['X-Content-Type-Options'] = 'nosniff'
    response.headers['Strict-Transport-Security'] = 'max-age=31536000; includeSubDomains'
    
    # Anti-caching headers
    response.headers['Cache-Control'] = 'no-cache, no-store, must-revalidate, proxy-revalidate'
    response.headers['Pragma'] = 'no-cache'
    response.headers['Expires'] = '0'
    
    return response

if __name__ == '__main__':
    # Debug mode is always FALSE for security - never enable in production
    app.run(debug=False, host='127.0.0.1', port=int(os.environ.get('PORT', 5001)))
