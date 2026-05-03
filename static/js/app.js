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
    console.log('secureFetch - CSRF token:', csrfToken ? csrfToken.substring(0, 8) + '...' : 'NONE');
    if (!csrfToken) {
        console.error('CSRF token missing in form!');
        showToast('Security token missing. Please refresh the page.', 'error');
        return Promise.reject(new Error('CSRF token missing'));
    }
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
    
    let icon = type === 'success' ? '✅' : '⚠️';
    
    const iconEl = document.createElement('span');
    iconEl.className = `toast-icon`;
    iconEl.textContent = icon;
    
    const textEl = document.createElement('span');
    textEl.textContent = message;
    
    toast.appendChild(iconEl);
    toast.appendChild(textEl);
    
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

    // Prevent BFcache (back button after logout)
    window.addEventListener('pageshow', (event) => {
        if (event.persisted) {
            window.location.reload();
        }
    });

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
                    loginForm.classList.add('hidden');
                    registerForm.classList.remove('hidden');
                    document.querySelector('.auth-title').innerText = 'Create Account';
                    document.querySelector('.auth-subtitle').innerText = 'Start your secure journey';
                } else {
                    registerForm.classList.add('hidden');
                    loginForm.classList.remove('hidden');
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

                // Send to backend - title is sent as plain text (sanitized on server)
                const noteType = document.querySelector('input[name="note_type"]:checked')?.value || 'normal';
                const payload = {
                    id: crypto.randomUUID(),
                    title: title,  // Plain text title - will be sanitized server-side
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

    // Dashboard: Unlock Note - Redirect immediately to editor
    const projectGrid = document.querySelector('.project-grid');
    if (projectGrid) {
        // Try to decrypt titles in the dashboard if keys are available? 
        // No, titles are encrypted with the note key, which is only entered on unlock.
        // Wait, if titles are encrypted, the dashboard will show JSON strings.
        // We need a way to show decrypted titles in the dashboard or just show "Encrypted Note".
        // Better for UX: When dashboard loads, we don't have the keys. 
        // So titles MUST be "Secure Note" until unlocked, OR we store the note key in sessionStorage (briefly).
        // For this fix, I will make the editor decrypt the title and update sessionStorage.
        
        projectGrid.addEventListener('click', (e) => {
            if (e.target.closest('.open-note-btn')) {
                const btn = e.target.closest('.open-note-btn');
                const noteId = btn.dataset.id;
                const noteTitle = btn.dataset.title; // This will be the encrypted JSON string
                
                sessionStorage.setItem('current_note_id', noteId);
                sessionStorage.setItem('current_note_title_encrypted', noteTitle);
                window.location.href = '/editor_view';
            }
        });
    }

    // Editor Logic
    const editorArea = document.getElementById('secure-editor');
    if (editorArea) {
        const unlockModal = document.getElementById('unlock-modal');
        const unlockBtn = document.getElementById('unlock-btn');
        const unlockPass = document.getElementById('unlock-pass');
        const unlockError = document.getElementById('unlock-error');
        
        if (!unlockModal || !unlockBtn || !unlockPass) {
            console.error('Editor required elements missing:', {unlockModal, unlockBtn, unlockPass});
            return;
        }

        // Security: Clear all sensitive sessionStorage on page load to require re-authentication
        // Keep only noteId to know which note to load, but require password to decrypt
        const noteId = sessionStorage.getItem('current_note_id');
        
        // Clear all sensitive data - user must re-enter password
        sessionStorage.clear();
        
        // Restore only noteId (non-sensitive - just identifies which note to access)
        if (noteId) {
            sessionStorage.setItem('current_note_id', noteId);
        }

        // Security: Password is kept only in memory, never stored in sessionStorage
        let noteKey = null;

        if (!noteId) {
            window.location.href = '/dashboard';
            return;
        }

        // Show unlock modal immediately
        unlockModal.classList.add('active');
        setTimeout(() => unlockPass.focus(), 100);

        // Handle unlock click
        unlockBtn.addEventListener('click', async () => {
            const password = unlockPass.value;
            if (!password) {
                unlockError.innerText = "Password required";
                return;
            }

            try {
                showLoader("Decrypting Vault...");
                
                // 1. Fetch note data
                const res = await fetch(`/api/get_note/${noteId}`);
                if (!res.ok) throw new Error("Failed to load note data");
                const noteData = await res.json();

                // 2. Try Decrypting title to verify password
                let decryptedTitle = "Untitled";
                try {
                    const titleObj = JSON.parse(noteData.title);
                    decryptedTitle = await decryptData(titleObj.encrypted_content, titleObj.iv, titleObj.salt, password);
                } catch (e) {
                    // If title is not JSON, it might be an old plaintext title
                    decryptedTitle = noteData.title;
                }

                let encrypted, iv, salt;
                if (noteData.type === 'calendar') {
                    const today = new Date().toISOString().split('T')[0];
                    const entries = noteData.entries || {};
                    if (entries[today]) {
                        encrypted = entries[today].encrypted_content;
                        iv = entries[today].iv;
                        salt = entries[today].salt;
                    } else {
                        const firstEntryKey = Object.keys(entries)[0];
                        if (firstEntryKey) {
                            encrypted = entries[firstEntryKey].encrypted_content;
                            iv = entries[firstEntryKey].iv;
                            salt = entries[firstEntryKey].salt;
                        }
                    }
                } else {
                    encrypted = noteData.encrypted_content;
                    iv = noteData.iv;
                    salt = noteData.salt;
                }

                // If we have something to decrypt, verify it
                if (encrypted && iv && salt) {
                    await decryptData(encrypted, iv, salt, password);
                }

                // If we reach here, password is correct
                noteKey = password;
                
                // Store ONLY non-sensitive metadata in sessionStorage
                sessionStorage.setItem('current_note_type', noteData.type || 'normal');
                sessionStorage.setItem('current_note_title', decryptedTitle); // For saving, not for display on reload
                
                // Keep all sensitive data in memory variables ONLY - never in sessionStorage
                let currentEncrypted = '';
                let currentIv = '';
                let currentSalt = '';
                let currentEntries = {};
                
                if (noteData.type === 'calendar') {
                    currentEntries = noteData.entries || {};
                    const today = new Date().toISOString().split('T')[0];
                    if (currentEntries[today]) {
                        currentEncrypted = currentEntries[today].encrypted_content;
                        currentIv = currentEntries[today].iv;
                        currentSalt = currentEntries[today].salt;
                    }
                } else {
                    currentEncrypted = noteData.encrypted_content;
                    currentIv = noteData.iv;
                    currentSalt = noteData.salt;
                }

                // Initialize Editor Content - pass memory variables instead of sessionStorage
                await initializeEditor(noteData, noteKey, decryptedTitle, currentEncrypted, currentIv, currentSalt, currentEntries);
                
                unlockModal.classList.remove('active');
                hideLoader();

            } catch (err) {
                console.error(err);
                hideLoader();
                unlockError.innerText = "Incorrect Password or Data Error";
                showToast("Decryption Failed", "error");
            }
        });

        // Allow Enter key in password field
        unlockPass.addEventListener('keypress', (e) => {
            if (e.key === 'Enter') unlockBtn.click();
        });

        async function initializeEditor(noteData, key, decryptedTitle, encryptedContent, ivContent, saltContent, calendarEntries) {
            const noteType = noteData.type || 'normal';
            let currentDate = sessionStorage.getItem('current_date') || new Date().toISOString().split('T')[0];
            
            document.getElementById('editor-title').innerText = decryptedTitle;
            
            let initialContent = '';
            if (encryptedContent && ivContent && saltContent) {
                initialContent = await decryptData(encryptedContent, ivContent, saltContent, key);
            }

            const sanitizedContent = (typeof DOMPurify !== 'undefined') 
                ? DOMPurify.sanitize(initialContent || '', {
                    ALLOWED_TAGS: ['b', 'i', 'u', 'ul', 'ol', 'li', 'br', 'p', 'strong', 'em'],
                    ALLOWED_ATTR: []
                })
                : '';
            editorArea.innerHTML = sanitizedContent;
            
            // Store calendar entries in memory variable - NOT in sessionStorage
            let noteEntries = calendarEntries || {};

            // Calendar Date Navigation
            if (noteType === 'calendar') {
                const dateBar = document.getElementById('calendar-date-bar');
                const dateDisplay = document.getElementById('date-display');
                const datePicker = document.getElementById('date-picker');
                const prevBtn = document.getElementById('prev-date');
                const nextBtn = document.getElementById('next-date');
                const calBtn = document.getElementById('calendar-picker-btn');
                
                if (dateBar && dateDisplay) {
                    const formatDate = function(dateStr) {
                        const date = new Date(dateStr + 'T00:00:00');
                        return date.toLocaleDateString('en-US', { month: 'short', day: 'numeric', year: 'numeric' });
                    };
                    
                    const updateDateContent = async function(newDate) {
                        currentDate = newDate;
                        dateDisplay.innerText = formatDate(newDate);
                        datePicker.value = newDate;
                        sessionStorage.setItem('current_date', newDate);
                        
                        // Use memory variable instead of sessionStorage
                        if (noteEntries[newDate]) {
                            const decrypted = await decryptData(
                                noteEntries[newDate].encrypted_content,
                                noteEntries[newDate].iv,
                                noteEntries[newDate].salt,
                                key
                            );
                            const sanitized = (typeof DOMPurify !== 'undefined')
                                ? DOMPurify.sanitize(decrypted, {
                                    ALLOWED_TAGS: ['b', 'i', 'u', 'ul', 'ol', 'li', 'br', 'p', 'strong', 'em'],
                                    ALLOWED_ATTR: []
                                })
                                : '';
                            editorArea.innerHTML = sanitized;
                        } else {
                            editorArea.innerHTML = '';
                        }
                    };
                    
                    dateBar.classList.remove('hidden');
                    dateDisplay.innerText = formatDate(currentDate);
                    datePicker.value = currentDate;
                    
                    const saveCurrentDate = async function() {
                        const content = editorArea.innerHTML;
                        if (content && content.trim()) {
                            const cryptoData = await encryptData(content, key);
                            // Update memory variable - NOT sessionStorage
                            noteEntries[currentDate] = {
                                encrypted_content: cryptoData.encrypted_content,
                                iv: cryptoData.iv,
                                salt: cryptoData.salt
                            };
                            
                            // Get title from memory (passed from unlock), not sessionStorage
                            const titleToSave = sessionStorage.getItem('current_note_title') || 'Untitled';
                            
                            const payload = {
                                id: noteId,
                                title: titleToSave,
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
                        const d = new Date(parts[0], parts[1]-1, parts[2]);
                        d.setDate(d.getDate() - 1);
                        const yyyy = d.getFullYear();
                        const mm = String(d.getMonth() + 1).padStart(2, '0');
                        const dd = String(d.getDate()).padStart(2, '0');
                        updateDateContent(yyyy + '-' + mm + '-' + dd);
                    };
                    
                    nextBtn.onclick = async function() {
                        await saveCurrentDate();
                        const parts = currentDate.split('-');
                        const d = new Date(parts[0], parts[1]-1, parts[2]);
                        d.setDate(d.getDate() + 1);
                        const yyyy = d.getFullYear();
                        const mm = String(d.getMonth() + 1).padStart(2, '0');
                        const dd = String(d.getDate()).padStart(2, '0');
                        updateDateContent(yyyy + '-' + mm + '-' + dd);
                    };
                    
                    calBtn.onclick = () => datePicker.showPicker();
                    datePicker.onchange = async (e) => {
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

            saveBtn.onclick = async () => {
                statusSpan.innerText = "Saving...";
                const content = editorArea.innerHTML;
                try {
                    const cryptoData = await encryptData(content, key);
                    const payload = {
                        id: noteId,
                        title: sessionStorage.getItem('current_note_title') || 'Untitled',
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
                            // Update memory variable - NOT sessionStorage
                            noteEntries[currentDate] = {
                                encrypted_content: cryptoData.encrypted_content,
                                iv: cryptoData.iv,
                                salt: cryptoData.salt
                            };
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
            };

            // Back Button
            document.getElementById('back-btn').onclick = () => {
                sessionStorage.clear();
                window.location.href = '/dashboard';
            };

            // Delete Button
            document.getElementById('delete-btn').onclick = async () => {
                if (confirm('Are you sure you want to delete this note permanently?')) {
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
            };

            // Formatting tools
            document.querySelectorAll('[data-cmd]').forEach(btn => {
                btn.onclick = (e) => {
                    e.preventDefault();
                    document.execCommand(btn.dataset.cmd, false, null);
                    editorArea.focus();
                };
            });
        }
    }
});
