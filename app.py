import os
import re
import json
import uuid
import hashlib
import time
import secrets
from functools import wraps
from flask import Flask, render_template, request, jsonify, session, redirect, url_for
from werkzeug.security import generate_password_hash, check_password_hash
from flask_limiter import Limiter
from flask_limiter.util import get_remote_address
from bleach import clean

app = Flask(__name__)
app.secret_key = os.environ.get('SECRET_KEY') or os.urandom(32)

limiter = Limiter(
    app=app,
    key_func=get_remote_address,
    default_limits=["200 per day", "50 per hour"],
    storage_uri="memory://"
)

# Configuration
DATA_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), 'data')
USERS_DIR = os.path.join(DATA_DIR, 'users')
NOTES_DIR = os.path.join(DATA_DIR, 'notes')

# Ensure data directories exist
os.makedirs(USERS_DIR, exist_ok=True)
os.makedirs(NOTES_DIR, exist_ok=True)

app.config['SESSION_COOKIE_SECURE'] = os.environ.get('FLASK_ENV') != 'development'
app.config['SESSION_COOKIE_HTTPONLY'] = True
app.config['SESSION_COOKIE_SAMESITE'] = 'Lax'

# Disable rate limiting for now - may be causing issues
limiter.enabled = True  # Enable rate limiting
app.config['WTF_CSRF_ENABLED'] = True
app.config['WTF_CSRF_TIME_LIMIT'] = 3600
app.config['SECRET_KEY'] = app.secret_key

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
    return secrets.compare_digest(token, session[CSRF_TOKEN_NAME])

def csrf_protected(f):
    @wraps(f)
    def decorated_function(*args, **kwargs):
        if request.method in ['POST', 'PUT', 'DELETE']:
            token = request.form.get('csrf_token')
            if not validate_csrf_token(token):
                return render_template('login.html', error="Invalid request"), 400
        return f(*args, **kwargs)
    return decorated_function

@app.context_processor
def inject_csrf():
    return dict(csrf_token=generate_csrf_token)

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
    with open(filepath, 'r') as f:
        return json.load(f)

def save_user_data(username, data):
    filepath = get_user_file(username)
    with open(filepath, 'w') as f:
        json.dump(data, f, indent=4)

def login_required(f):
    @wraps(f)
    def decorated_function(*args, **kwargs):
        if 'username' not in session:
            return redirect(url_for('login'))
        session['last_activity'] = time.time()
        return f(*args, **kwargs)
    return decorated_function

def sanitize_html(content):
    allowed_tags = ['b', 'i', 'u', 'ul', 'ol', 'li', 'br', 'p', 'strong', 'em']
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
        # FIX: Add CSRF validation on login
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
        
        if len(password) < 8:
            time.sleep(0.5)
            return render_template('login.html', error="Password must be at least 8 characters")
        
        user_data = load_user_data(username)
        
        if user_data and check_password_hash(user_data['password_hash'], password):
            session.clear()
            session['username'] = username
            session['last_activity'] = time.time()
            session.permanent = True
            return redirect(url_for('dashboard'))
        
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
        
        if len(password) < 8:
            time.sleep(0.5)
            return render_template('login.html', register_error="Password must be at least 8 characters")
            
        if load_user_data(username):
            time.sleep(0.5)
            return render_template('login.html', register_error="User already exists")
            
        new_user = {
            "username": username,
            "password_hash": generate_password_hash(password),
            "notes": []
        }
        save_user_data(username, new_user)
        session.clear()
        session['username'] = username
        session['last_activity'] = time.time()
        session.permanent = True
        return redirect(url_for('dashboard'))
        
    return render_template('login.html', show_register=True)

@app.route('/logout')
def logout():
    session.pop('username', None)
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
def refresh_csrf():
    session[CSRF_TOKEN_NAME] = secrets.token_hex(32)
    return jsonify({"status": "success", "token": session[CSRF_TOKEN_NAME]})

@app.route('/api/get_csrf', methods=['GET'])
def get_csrf():
    generate_csrf_token()
    return jsonify({"csrf_token": session.get(CSRF_TOKEN_NAME, '')})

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
        return jsonify({"error": "Data integrity error: Note file missing"}), 500
        
    with open(note_path, 'r') as f:
        stored_data = json.load(f)
    
    if stored_data.get('id') != note_id:
        return jsonify({"error": "Access denied - ID mismatch"}), 403
        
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
@login_required
def save_note():
    csrf_token = request.headers.get('X-CSRF-Token') or request.json.get('csrf_token')
    if not validate_csrf_token(csrf_token):
        return jsonify({"error": "Invalid CSRF token"}), 403
    
    username = session['username']
    user_data = load_user_data(username)
    data = request.json
    
    note_id = data.get('id')
    note_path = get_note_file(note_id)
    
    # FIX IDOR: If note exists, verify ownership. If it's new, allow creation.
    note_exists = os.path.exists(note_path)
    user_owns_note = any(n['id'] == note_id for n in user_data['notes'])
    
    if note_exists and not user_owns_note:
        return jsonify({"error": "Access denied"}), 403
    
    encrypted_content = data.get('encrypted_content')
    iv = data.get('iv')
    salt = data.get('salt')
    title = data.get('title')
    note_type = data.get('type', 'normal')
    note_date = data.get('date')
    timestamp = data.get('timestamp')

    note_path = get_note_file(note_id)
    existing_data = {}
    
    if os.path.exists(note_path):
        with open(note_path, 'r') as f:
            existing_data = json.load(f)
    
    if note_type == 'calendar' and note_date:
        if 'entries' not in existing_data:
            existing_data['entries'] = {}
        
        existing_data['entries'][note_date] = {
            "encrypted_content": encrypted_content,
            "iv": iv,
            "salt": salt
        }
    else:
        existing_data = {
            "id": note_id,
            "encrypted_content": encrypted_content,
            "iv": iv,
            "salt": salt
        }
    
    with open(note_path, 'w') as f:
        json.dump(existing_data, f)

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
        
    save_user_data(username, user_data)
    return jsonify({"status": "success"})

@app.route('/api/delete_note', methods=['POST'])
@login_required
def delete_note():
    csrf_token = request.headers.get('X-CSRF-Token') or request.json.get('csrf_token')
    if not validate_csrf_token(csrf_token):
        return jsonify({"error": "Invalid CSRF token"}), 403
    
    username = session['username']
    note_id = request.json.get('id')
    
    user_data = load_user_data(username)
    initial_count = len(user_data['notes'])
    user_data['notes'] = [n for n in user_data['notes'] if n['id'] != note_id]
    
    if len(user_data['notes']) < initial_count:
        save_user_data(username, user_data)
        
        # Delete the actual file
        note_path = get_note_file(note_id)
        if os.path.exists(note_path):
            os.remove(note_path)
            
        return jsonify({"status": "success"})
    return jsonify({"status": "error", "message": "Note not found"}), 404

@app.route('/editor_view')
@login_required
def editor_view():
    if CSRF_TOKEN_NAME not in session:
        session[CSRF_TOKEN_NAME] = secrets.token_hex(32)
    return render_template('editor.html', page_csrf_token=session[CSRF_TOKEN_NAME])

if __name__ == '__main__':
    # Use env variable FLASK_DEBUG for safe production deployment
    # Set FLASK_DEBUG=1 for development, leave unset for production
    debug_mode = os.environ.get('FLASK_DEBUG', '').lower() in ('1', 'true', 'yes')
    app.run(debug=False, host='0.0.0.0', port=5001)
