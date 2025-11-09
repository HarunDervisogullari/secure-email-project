import sqlite3
import base64
import os
from flask import Flask, render_template, request, redirect, url_for, flash, session
from argon2 import PasswordHasher
from argon2.exceptions import VerifyMismatchError
from cryptography.hazmat.primitives.asymmetric import rsa, padding
from cryptography.hazmat.primitives import serialization, hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.exceptions import InvalidSignature

app = Flask(__name__)
app.secret_key = 'cok-gizli-bir-anahtar-buraya'
DATABASE = 'secure_email.db'

def get_db():
    conn = sqlite3.connect(DATABASE)
    conn.row_factory = sqlite3.Row
    return conn

def generate_keys():
    private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    public_key = private_key.public_key()
    pem_private_key = private_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption()
    ).decode('utf-8')
    pem_public_key = public_key.public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo
    ).decode('utf-8')
    return pem_public_key, pem_private_key

ph = PasswordHasher()

@app.route('/')
def index():
    if 'user_id' in session:
        return redirect(url_for('dashboard'))
    return redirect(url_for('login'))

@app.route('/register', methods=['GET', 'POST'])
def register():
    if request.method == 'POST':
        username = request.form['username']
        password = request.form['password']
        db = get_db()
        cursor = db.cursor()
        user = cursor.execute('SELECT * FROM users WHERE username = ?', (username,)).fetchone()
        
        if user:
            db.close()
            flash('Bu kullanici adi zaten alinmiş!', 'error')
            return redirect(url_for('register'))

        password_hash = ph.hash(password)
        public_key, private_key = generate_keys()
        
        cursor.execute(
            'INSERT INTO users (username, password_hash, public_key, private_key) VALUES (?, ?, ?, ?)',
            (username, password_hash, public_key, private_key)
        )
        db.commit()
        db.close()
        
        flash('Başariyla kayit oldunuz! Lütfen giriş yapin.', 'success')
        return redirect(url_for('login'))

    return render_template('register.html')

@app.route('/login', methods=['GET', 'POST'])
def login():
    if request.method == 'POST':
        username = request.form['username']
        password = request.form['password']
        db = get_db()
        user = db.execute('SELECT * FROM users WHERE username = ?', (username,)).fetchone()
        if not user:
            db.close()
            flash('Kullanici adi veya parola hatali!', 'error')
            return redirect(url_for('login'))
        try:
            ph.verify(user['password_hash'], password)
            session.clear()
            session['user_id'] = user['id']
            session['username'] = user['username']
            db.close()
            return redirect(url_for('dashboard'))
        except VerifyMismatchError:
            db.close()
            flash('Username or password is incorrect!', 'error')
            return redirect(url_for('login'))
    return render_template('login.html')

@app.route('/dashboard')
def dashboard():
    if 'user_id' not in session:
        flash('You must log in to view this page.', 'error')
        return redirect(url_for('login'))
    
    db = get_db()
    emails = db.execute('''
        SELECT 
            emails.id, 
            emails.timestamp, 
            users.username AS sender_username
        FROM emails
        JOIN users ON emails.sender_id = users.id
        WHERE emails.recipient_id = ?
        ORDER BY emails.timestamp DESC
    ''', (session['user_id'],)).fetchall()
    db.close()
    
    return render_template('dashboard.html', emails=emails)

@app.route('/compose', methods=['GET', 'POST'])
def compose():
    if 'user_id' not in session:
        return redirect(url_for('login'))

    if request.method == 'POST':
        recipient_username = request.form['recipient']
        message_body = request.form['message']
        
        db = get_db()
        recipient = db.execute('SELECT * FROM users WHERE username = ?', (recipient_username,)).fetchone()
        if not recipient:
            db.close()
            flash('Alici kullanici bulunamadi!', 'error')
            return redirect(url_for('compose'))
        
        sender_id = session['user_id']
        sender = db.execute('SELECT * FROM users WHERE id = ?', (sender_id,)).fetchone()
        
        try:
            aes_key = AESGCM.generate_key(bit_length=128)
            aesgcm = AESGCM(aes_key)
            nonce = os.urandom(12)
            
            encrypted_payload = aesgcm.encrypt(nonce, message_body.encode('utf-8'), None)
            encrypted_message = nonce + encrypted_payload
            
            recipient_public_key = serialization.load_pem_public_key(recipient['public_key'].encode('utf-8'))
            encrypted_key = recipient_public_key.encrypt(
                aes_key,
                padding.OAEP(mgf=padding.MGF1(algorithm=hashes.SHA256()), algorithm=hashes.SHA256(), label=None)
            )
            
            sender_private_key = serialization.load_pem_private_key(sender['private_key'].encode('utf-8'), password=None)
            message_hash = hashes.Hash(hashes.SHA256())
            message_hash.update(message_body.encode('utf-8'))
            digest = message_hash.finalize()
            
            signature = sender_private_key.sign(
                digest,
                padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=padding.PSS.MAX_LENGTH),
                hashes.SHA256()
            )

            db.execute(
                'INSERT INTO emails (sender_id, recipient_id, encrypted_message, encrypted_key, signature) VALUES (?, ?, ?, ?, ?)',
                (sender_id, recipient['id'], base64.b64encode(encrypted_message), base64.b64encode(encrypted_key), base64.b64encode(signature))
            )
            db.commit()
            db.close()
            
            flash('Your email has been sent securely!', 'success')
            return redirect(url_for('dashboard'))

        except Exception as e:
            db.close()
            flash('An error occurred while sending the email.', 'error')
            print(f"ERROR: {e}") 
            return redirect(url_for('compose'))

    return render_template('compose.html')

@app.route('/email/<int:email_id>')
def view_email(email_id):
    if 'user_id' not in session:
        return redirect(url_for('login'))
    
    db = get_db()
    
    email = db.execute('''
        SELECT 
            e.*, 
            s.username AS sender_username, s.public_key AS sender_public_key,
            r.private_key AS recipient_private_key
        FROM emails e
        JOIN users s ON e.sender_id = s.id
        JOIN users r ON e.recipient_id = r.id
        WHERE e.id = ? AND e.recipient_id = ?
    ''', (email_id, session['user_id'])).fetchone()

    if not email:
        db.close()
        flash('The email was not found or you do not have permission to view this email.', 'error')
        return redirect(url_for('dashboard'))

    try:
        recipient_private_key = serialization.load_pem_private_key(
            email['recipient_private_key'].encode('utf-8'),
            password=None
        )
        encrypted_key = base64.b64decode(email['encrypted_key'])
        aes_key = recipient_private_key.decrypt(
            encrypted_key,
            padding.OAEP(mgf=padding.MGF1(algorithm=hashes.SHA256()), algorithm=hashes.SHA256(), label=None)
        )
        
        encrypted_message = base64.b64decode(email['encrypted_message'])
        nonce = encrypted_message[:12] 
        ciphertext = encrypted_message[12:]
        
        aesgcm = AESGCM(aes_key)
        decrypted_message = aesgcm.decrypt(nonce, ciphertext, None).decode('utf-8')
        
        sender_public_key = serialization.load_pem_public_key(email['sender_public_key'].encode('utf-8'))
        signature = base64.b64decode(email['signature'])
        
        message_hash = hashes.Hash(hashes.SHA256())
        message_hash.update(decrypted_message.encode('utf-8'))
        digest = message_hash.finalize()
        
        sender_public_key.verify(
            signature,
            digest,
            padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=padding.PSS.MAX_LENGTH),
            hashes.SHA256()
        )
        
        signature_status = "Valid (Message integrity and sender identity verified)"
        
    except InvalidSignature:
        decrypted_message = "--- SIGNATURE COULD NOT BE VERIFIED! MESSAGE MAY HAVE BEEN CHANGED! ---"
        signature_status = "INVALID! THIS MESSAGE IS NOT RELIABLE!"
    except Exception as e:
        print(f"Email decryption error: {e}")
        decrypted_message = "--- THIS MESSAGE COULD NOT BE DECIphered! ---"
        signature_status = "Could not be verified"
        
    db.close()

    return render_template('view_email.html', email=email, message=decrypted_message, signature_status=signature_status)

@app.route('/logout')
def logout():
    session.clear()
    flash('You have successfully logged out.', 'success')
    return redirect(url_for('login'))

if __name__ == '__main__':
    app.run(debug=True)