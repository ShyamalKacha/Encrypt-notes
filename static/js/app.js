// Secure Diary Crypto & App Logic

// Utility to buffer to hex
function buf2hex(buffer) {
    return [...new Uint8Array(buffer)]
        .map(x => x.toString(16).padStart(2, '0'))
        .join('');
}

// Utility hex to buffer
function hex2buf(hexString) {
    const bytes = new Uint8Array(Math.ceil(hexString.length / 2));
    for (let i = 0; i < bytes.length; i++) bytes[i] = parseInt(hexString.substr(i * 2, 2), 16);
    return bytes.buffer;
}

// Convert string to bytes
function str2buf(str) {
    return new TextEncoder().encode(str);
}

// Convert bytes to string
function buf2str(buf) {
    return new TextDecoder().decode(buf);
}

// --- Encryption Core ---

// Derive a Key from Password and Salt using PBKDF2
async function deriveKey(password, salt) {
    const enc = new TextEncoder();
    const keyMaterial = await window.crypto.subtle.importKey(
        "raw",
        enc.encode(password),
        { name: "PBKDF2" },
        false,
        ["deriveKey"]
    );

    // If salt is string hex, convert to buffer, else valid buffer
    const saltBuffer = typeof salt === 'string' ? Uint8Array.from(salt.match(/.{1,2}/g).map((byte) => parseInt(byte, 16))) : salt;

    return window.crypto.subtle.deriveKey(
        {
            name: "PBKDF2",
            salt: saltBuffer,
            iterations: 600000,
            hash: "SHA-256"
        },
        keyMaterial,
        { name: "AES-GCM", length: 256 },
        true,
        ["encrypt", "decrypt"]
    );
}

// Encrypt Content
async function encryptData(content, password) {
    const salt = window.crypto.getRandomValues(new Uint8Array(16));
    const iv = window.crypto.getRandomValues(new Uint8Array(12));
    const key = await deriveKey(password, salt);

    const encrypted = await window.crypto.subtle.encrypt(
        {
            name: "AES-GCM",
            iv: iv
        },
        key,
        str2buf(content)
    );

    return {
        encrypted_content: buf2hex(encrypted),
        iv: buf2hex(iv),
        salt: buf2hex(salt)
    };
}

// Decrypt Content
async function decryptData(encryptedHex, ivHex, saltHex, password) {
    try {
        const salt = Uint8Array.from(saltHex.match(/.{1,2}/g).map((byte) => parseInt(byte, 16)));
        const iv = Uint8Array.from(ivHex.match(/.{1,2}/g).map((byte) => parseInt(byte, 16)));
        const encrypted = Uint8Array.from(encryptedHex.match(/.{1,2}/g).map((byte) => parseInt(byte, 16)));

        const key = await deriveKey(password, salt);

        const decrypted = await window.crypto.subtle.decrypt(
            {
                name: "AES-GCM",
                iv: iv
            },
            key,
            encrypted
        );

        return buf2str(decrypted);
    } catch (e) {
        console.error("Decryption failed", e);
        throw new Error("Invalid Key or Corrupted Data");
    }
}

// --- UI Logic ---

function getCsrfToken() {
    return document.querySelector('input[name="csrf_token"]')?.value || '';
}

async function secureFetch(url, options = {}) {
    const csrfToken = getCsrfToken();
    options.headers = {
        ...options.headers,
        'X-CSRF-Token': csrfToken
    };
    return fetch(url, options);
}

// --- UI Utilities ---

function showToast(message, type = 'success') {
    const container = document.getElementById('toast-container');
    if (!container) return; // Should exist in base layout

    const toast = document.createElement('div');
    toast.className = `toast toast-${type}`;

    let icon = type === 'success' ? 'fa-check-circle' : 'fa-exclamation-circle';

    toast.innerHTML = `
        <i class="fas ${icon} toast-icon"></i>
        <span>${message}</span>
    `;

    container.appendChild(toast);

    // Remove after animation
    setTimeout(() => {
        toast.style.opacity = '0';
        toast.style.transform = 'translateY(20px)';
        setTimeout(() => toast.remove(), 300);
    }, 3000);
}

function showLoader(text = "Processing...") {
    const loader = document.getElementById('loader-overlay');
    if (loader) {
        loader.querySelector('.loader-text').innerText = text;
        loader.classList.add('active');
    }
}

function hideLoader() {
    const loader = document.getElementById('loader-overlay');
    if (loader) loader.classList.remove('active');
}

// --- App Logic ---

document.addEventListener('DOMContentLoaded', async () => {

    // Login/Register Toggle
    const loginForm = document.getElementById('login-form');
    const registerForm = document.getElementById('register-form');
    const toggleLinks = document.querySelectorAll('.toggle-auth');

    if (toggleLinks.length > 0) {
        toggleLinks.forEach(link => {
            link.addEventListener('click', (e) => {
                e.preventDefault();
                const target = link.dataset.target;
                if (target === 'register') {
                    loginForm.style.display = 'none';
                    registerForm.style.display = 'block';
                    document.querySelector('.auth-title').innerText = 'Create Account';
                    document.querySelector('.auth-subtitle').innerText = 'Start your secure journey';
                } else {
                    registerForm.style.display = 'none';
                    loginForm.style.display = 'block';
                    document.querySelector('.auth-title').innerText = 'Welcome Back';
                    document.querySelector('.auth-subtitle').innerText = 'Enter your details to access your vault';
                }
            });
        });
    }

    // Dashboard: Create Note Modal
    const createBtn = document.getElementById('create-note-btn');
    const createModal = document.getElementById('create-modal');
    if (createBtn) {
        createBtn.addEventListener('click', () => {
            createModal.classList.add('active');
            document.getElementById('note-title').focus();
        });

        createModal.addEventListener('click', (e) => {
            if (e.target === createModal) createModal.classList.remove('active');
        });
    }

    // Dashboard: Handle New Note Creation (Client side encryption start)
    const newNoteForm = document.getElementById('new-note-form');
    if (newNoteForm) {
        newNoteForm.addEventListener('submit', async (e) => {
            e.preventDefault();
            const title = document.getElementById('note-title').value;
            const password = document.getElementById('note-password').value;

            // Initial empty content encryption
            const initialContent = "Start writing here...";

            try {
                showLoader("Creating Secure Note...");
                const cryptoData = await encryptData(initialContent, password);

                // Send to backend
                const noteType = document.querySelector('input[name="note_type"]:checked')?.value || 'normal';
                const payload = {
                    id: crypto.randomUUID(),
                    title: title,
                    type: noteType,
                    encrypted_content: cryptoData.encrypted_content,
                    iv: cryptoData.iv,
                    salt: cryptoData.salt,
                    timestamp: new Date().toISOString()
                };

                const res = await secureFetch('/api/save_note', {
                    method: 'POST',
                    headers: { 'Content-Type': 'application/json' },
                    body: JSON.stringify(payload)
                });

                if (res.ok) {
                    showToast("Note Created Successfully");
                    setTimeout(() => window.location.reload(), 800);
                } else {
                    showToast("Failed to create note", "error");
                    hideLoader();
                }
            } catch (err) {
                console.error(err);
                showToast("Encryption Failed", "error");
                hideLoader();
            }
        });
    }

    // Dashboard: Unlock Note
    const unlockModal = document.getElementById('unlock-modal');
    // Global var to store current note ID to unlock
    let currentNoteId = null;
    let currentNoteTitle = null;

    // Delegate event listener for better performance
    const projectGrid = document.querySelector('.project-grid');
    if (projectGrid) {
        projectGrid.addEventListener('click', (e) => {
            if (e.target.closest('.open-note-btn')) {
                const btn = e.target.closest('.open-note-btn');
                currentNoteId = btn.dataset.id;
                currentNoteTitle = btn.dataset.title;
                unlockModal.classList.add('active');
                document.getElementById('unlock-pass').value = '';
                document.getElementById('unlock-error').innerText = '';
                document.getElementById('unlock-pass').focus();
            }
        });
    }

    if (unlockModal) {
        unlockModal.addEventListener('click', (e) => {
            if (e.target === unlockModal) unlockModal.classList.remove('active');
        });

        document.getElementById('unlock-btn').addEventListener('click', async () => {
            const password = document.getElementById('unlock-pass').value;
            const errorMsg = document.getElementById('unlock-error');
            const unlockBtn = document.getElementById('unlock-btn');

            if (!password) {
                errorMsg.innerText = "Password required";
                return;
            }

            try {
                showLoader("Decrypting Vault...");

                // 1. Fetch the encrypted content from the server
                const res = await fetch(`/api/get_note/${currentNoteId}`);
                if (!res.ok) throw new Error("Failed to load note data");
                const noteData = await res.json();

                sessionStorage.setItem('current_note_type', noteData.type || 'normal');

                // Store ENCRYPTED content only (never plaintext in sessionStorage)
                if (noteData.type === 'calendar') {
                    sessionStorage.setItem('current_note_entries', JSON.stringify(noteData.entries || {}));
                    const today = new Date().toISOString().split('T')[0];
                    const entries = noteData.entries || {};
                    
                    if (entries[today]) {
                        // Store encrypted data, decrypt in memory later
                        sessionStorage.setItem('current_encrypted', entries[today].encrypted_content);
                        sessionStorage.setItem('current_iv', entries[today].iv);
                        sessionStorage.setItem('current_salt', entries[today].salt);
                    } else {
                        sessionStorage.setItem('current_encrypted', '');
                    }
                } else {
                    // Store encrypted data only for normal notes
                    sessionStorage.setItem('current_encrypted', noteData.encrypted_content);
                    sessionStorage.setItem('current_iv', noteData.iv);
                    sessionStorage.setItem('current_salt', noteData.salt);
                }

                sessionStorage.setItem('current_note_id', noteData.id);
                sessionStorage.setItem('current_note_title', noteData.title);
                sessionStorage.setItem('current_encryption_key', password);

                window.location.href = '/editor_view';

            } catch (err) {
                hideLoader();
                errorMsg.innerText = "Incorrect Password";
                showToast("Decryption Failed: Wrong Key?", "error");
                console.error(err);
            }
        });
    }

    // Editor Logic
    const editorArea = document.getElementById('secure-editor');
    if (editorArea) {
        // Read key from sessionStorage (not URL hash)
        const noteKey = sessionStorage.getItem('current_encryption_key');
        sessionStorage.removeItem('current_encryption_key'); // Clear immediately
        
        const noteId = sessionStorage.getItem('current_note_id');
        const noteType = sessionStorage.getItem('current_note_type') || 'normal';
        const noteEntries = JSON.parse(sessionStorage.getItem('current_note_entries') || '{}');
        let currentDate = sessionStorage.getItem('current_date') || new Date().toISOString().split('T')[0];
        
        // Decrypt content in memory (never stored in sessionStorage)
        const encrypted = sessionStorage.getItem('current_encrypted');
        const iv = sessionStorage.getItem('current_iv');
        const salt = sessionStorage.getItem('current_salt');
        
        let initialContent = '';
        if (encrypted && iv && salt) {
            try {
                initialContent = await decryptData(encrypted, iv, salt, noteKey);
            } catch (e) {
                console.error('Decryption error:', e);
            }
        }
        const noteTitle = sessionStorage.getItem('current_note_title');

        if (!noteId || !noteKey) {
            window.location.href = '/dashboard';
            return;
        }

        document.getElementById('editor-title').innerText = noteTitle || 'Untitled';
        const sanitizedContent = DOMPurify.sanitize(initialContent || '', {
            ALLOWED_TAGS: ['b', 'i', 'u', 'ul', 'ol', 'li', 'br', 'p', 'strong', 'em'],
            ALLOWED_ATTR: []
        });
        editorArea.innerHTML = sanitizedContent;

        // Calendar Date Navigation
        if (noteType === 'calendar') {
            const dateBar = document.getElementById('calendar-date-bar');
            const dateDisplay = document.getElementById('date-display');
            const datePicker = document.getElementById('date-picker');
            const prevBtn = document.getElementById('prev-date');
            const nextBtn = document.getElementById('next-date');
            const calBtn = document.getElementById('calendar-picker-btn');
            
            if (!dateBar || !dateDisplay || !prevBtn || !nextBtn || !calBtn) {
                console.error('Calendar elements not found');
            } else {
                const formatDate = function(dateStr) {
                    const date = new Date(dateStr + 'T00:00:00');
                    return date.toLocaleDateString('en-US', { month: 'short', day: 'numeric', year: 'numeric' });
                };
                
                const updateDateContent = async function(newDate) {
                    currentDate = newDate;
                    dateDisplay.innerText = formatDate(newDate);
                    datePicker.value = newDate;
                    sessionStorage.setItem('current_date', newDate);
                    
                    const entries = JSON.parse(sessionStorage.getItem('current_note_entries') || '{}');
                    if (entries[newDate]) {
                        const decrypted = await decryptData(
                            entries[newDate].encrypted_content,
                            entries[newDate].iv,
                            entries[newDate].salt,
                            noteKey
                        );
                        editorArea.innerHTML = DOMPurify.sanitize(decrypted, {
                            ALLOWED_TAGS: ['b', 'i', 'u', 'ul', 'ol', 'li', 'br', 'p', 'strong', 'em'],
                            ALLOWED_ATTR: []
                        });
                    } else {
                        editorArea.innerHTML = '';
                    }
                };
                
                dateBar.style.display = 'flex';
                dateDisplay.innerText = formatDate(currentDate);
                datePicker.value = currentDate;
                
                // Remove old onclick to prevent stacking
                prevBtn.onclick = null;
                nextBtn.onclick = null;
                
                const saveCurrentDate = async function() {
                    const content = editorArea.innerHTML;
                    if (content && content.trim()) {
                        const cryptoData = await encryptData(content, noteKey);
                        const entries = JSON.parse(sessionStorage.getItem('current_note_entries') || '{}');
                        entries[currentDate] = {
                            encrypted_content: cryptoData.encrypted_content,
                            iv: cryptoData.iv,
                            salt: cryptoData.salt
                        };
                        sessionStorage.setItem('current_note_entries', JSON.stringify(entries));
                        
                        const payload = {
                            id: noteId,
                            title: noteTitle,
                            type: 'calendar',
                            date: currentDate,
                            encrypted_content: cryptoData.encrypted_content,
                            iv: cryptoData.iv,
                            salt: cryptoData.salt,
                            timestamp: new Date().toISOString()
                        };
                        await secureFetch('/api/save_note', {
                            method: 'POST',
                            headers: { 'Content-Type': 'application/json' },
                            body: JSON.stringify(payload)
                        });
                    }
                };
                
                prevBtn.onclick = async function() {
                    await saveCurrentDate();
                    const parts = currentDate.split('-');
                    const year = parseInt(parts[0]);
                    const month = parseInt(parts[1]) - 1;
                    const day = parseInt(parts[2]) - 1;
                    const newDate = new Date(year, month, day);
                    const yyyy = newDate.getFullYear();
                    const mm = String(newDate.getMonth() + 1).padStart(2, '0');
                    const dd = String(newDate.getDate()).padStart(2, '0');
                    updateDateContent(yyyy + '-' + mm + '-' + dd);
                };
                
                nextBtn.onclick = async function() {
                    await saveCurrentDate();
                    const parts = currentDate.split('-');
                    const year = parseInt(parts[0]);
                    const month = parseInt(parts[1]) - 1;
                    const day = parseInt(parts[2]) + 1;
                    const newDate = new Date(year, month, day);
                    const yyyy = newDate.getFullYear();
                    const mm = String(newDate.getMonth() + 1).padStart(2, '0');
                    const dd = String(newDate.getDate()).padStart(2, '0');
                    updateDateContent(yyyy + '-' + mm + '-' + dd);
                };
                
                calBtn.onclick = function() {
                    datePicker.showPicker();
                };
                
                datePicker.onchange = async function(e) {
                    if (e.target.value) {
                        await saveCurrentDate();
                        updateDateContent(e.target.value);
                    }
                };
            }
        }

        // Save Functionality
        const saveBtn = document.getElementById('save-btn');
        const statusSpan = document.getElementById('save-status');

        saveBtn.addEventListener('click', async () => {
            statusSpan.innerText = "Saving...";
            const content = editorArea.innerHTML;

            try {
                const cryptoData = await encryptData(content, noteKey);

                const payload = {
                    id: noteId,
                    title: noteTitle,
                    type: noteType,
                    date: noteType === 'calendar' ? currentDate : null,
                    encrypted_content: cryptoData.encrypted_content,
                    iv: cryptoData.iv,
                    salt: cryptoData.salt,
                    timestamp: new Date().toISOString()
                };

                const res = await secureFetch('/api/save_note', {
                    method: 'POST',
                    headers: { 'Content-Type': 'application/json' },
                    body: JSON.stringify(payload)
                });

                if (res.ok) {
                    statusSpan.innerText = "Saved";
                    showToast("Note Saved Securely");
                    
                    if (noteType === 'calendar') {
                        const entries = JSON.parse(sessionStorage.getItem('current_note_entries') || '{}');
                        entries[currentDate] = {
                            encrypted_content: cryptoData.encrypted_content,
                            iv: cryptoData.iv,
                            salt: cryptoData.salt
                        };
                        sessionStorage.setItem('current_note_entries', JSON.stringify(entries));
                    }
                    
                    setTimeout(() => statusSpan.innerText = "", 2000);
                } else {
                    statusSpan.innerText = "Error";
                    showToast("Save Failed!", "error");
                }
            } catch (err) {
                console.error(err);
                statusSpan.innerText = "Error";
                showToast("Encryption Error During Save", "error");
            }
        });

        // Back Button
        document.getElementById('back-btn').addEventListener('click', () => {
            sessionStorage.clear(); // Clear sensitive data
            window.location.href = '/dashboard';
        });

        // Delete Button
        document.getElementById('delete-btn').addEventListener('click', async () => {
            if (confirm('Are you sure you want to delete this note permanently? This cannot be undone.')) {
                showLoader("Deleting...");
                const res = await secureFetch('/api/delete_note', {
                    method: 'POST',
                    headers: { 'Content-Type': 'application/json' },
                    body: JSON.stringify({ id: noteId })
                });

                if (res.ok) {
                    sessionStorage.clear();
                    showToast("Note Deleted");
                    setTimeout(() => window.location.href = '/dashboard', 500);
                } else {
                    hideLoader();
                    showToast("Delete Failed", "error");
                }
            }
        });

        // Formatting tools
        document.querySelectorAll('[data-cmd]').forEach(btn => {
            btn.addEventListener('click', (e) => {
                e.preventDefault();
                const cmd = btn.dataset.cmd;
                if (cmd === 'bold') {
                    document.execCommand('bold', false, null);
                } else if (cmd === 'italic') {
                    document.execCommand('italic', false, null);
                } else if (cmd === 'underline') {
                    document.execCommand('underline', false, null);
                } else if (cmd === 'insertUnorderedList') {
                    document.execCommand('insertUnorderedList', false, null);
                } else if (cmd === 'insertOrderedList') {
                    document.execCommand('insertOrderedList', false, null);
                }
                editorArea.focus();
            });
        });
    }
});
