# app.py
from flask import Flask, render_template, request, redirect, url_for, session, flash
import secrets
import random
import math
import base64

app = Flask(__name__)
# Replace with a secure random secret in production:
app.secret_key = secrets.token_hex(16)

# -------------------
# RSA helper functions
# -------------------

def egcd(a, b):
    """Extended gcd: returns (g, x, y) such that ax + by = g = gcd(a,b)."""
    if b == 0:
        return a, 1, 0
    g, x1, y1 = egcd(b, a % b)
    return g, y1, x1 - (a // b) * y1

def modinv(a, m):
    """Modular inverse of a mod m."""
    g, x, y = egcd(a, m)
    if g != 1:
        raise Exception('modular inverse does not exist')
    return x % m

def is_probable_prime(n, k=8):
    """Miller-Rabin probabilistic primality test."""
    if n < 2:
        return False
    # small primes quick check
    small_primes = [2,3,5,7,11,13,17,19,23,29]
    for p in small_primes:
        if n % p == 0:
            return n == p
    # write n-1 as d * 2^s
    d = n - 1
    s = 0
    while d % 2 == 0:
        d //= 2
        s += 1
    for _ in range(k):
        a = random.randrange(2, n - 1)
        x = pow(a, d, n)
        if x == 1 or x == n - 1:
            continue
        for _ in range(s - 1):
            x = pow(x, 2, n)
            if x == n - 1:
                break
        else:
            return False
    return True

def generate_prime(bits=512):
    """Generate a probable prime with the given bit length."""
    while True:
        # ensure highest bit set and odd
        p = secrets.randbits(bits) | (1 << (bits - 1)) | 1
        if is_probable_prime(p):
            return p

def generate_rsa_keys(bits=512):
    """
    Generate RSA keys. bits = bits per prime (so modulus ~ 2*bits).
    Returns dict {p, q, n, e, d}.
    WARNING: this is educational/demo code — not for production.
    """
    p = generate_prime(bits)
    q = generate_prime(bits)
    while q == p:
        q = generate_prime(bits)
    n = p * q
    phi = (p - 1) * (q - 1)
    e = 65537
    if math.gcd(e, phi) != 1:
        # fallback if e and phi not coprime
        e = 3
        while math.gcd(e, phi) != 1:
            e += 2
    d = modinv(e, phi)
    return {'p': p, 'q': q, 'n': n, 'e': e, 'd': d}

def int_from_text(text: str) -> int:
    return int.from_bytes(text.encode('utf-8'), byteorder='big')

def text_from_int(i: int) -> str:
    try:
        length = (i.bit_length() + 7) // 8
        return i.to_bytes(length, byteorder='big').decode('utf-8')
    except Exception:
        return '<decoding error>'

def encrypt_int(m: int, e: int, n: int) -> int:
    return pow(m, e, n)

def decrypt_int(c: int, d: int, n: int) -> int:
    return pow(c, d, n)

# -------------------
# Flask routes
# -------------------

@app.route('/', methods=['GET', 'POST'])
def index():
    """
    Note: we DO NOT pre-create session['keys'] here.
    If keys were generated earlier they will exist in session (cookie).
    Use the 'clear' action to remove saved keys.
    """
    if request.method == 'POST':
        action = request.form.get('action')

        if action == 'generate':
            bits = int(request.form.get('bits', 512))
            flash('Generating keys — this may take a few seconds for larger sizes.', 'info')
            keys = generate_rsa_keys(bits=bits)
            # store only the public/private numeric components in session as strings
            # (NOTE: do NOT store p/q in production; here it's shown for transparency)
            session['keys'] = {
                'n': str(keys['n']),
                'e': str(keys['e']),
                'd': str(keys['d']),
            }
            return redirect(url_for('index'))

        elif action == 'encrypt':
            # Require that session contains keys and that 'n' exists
            if not session.get('keys') or not session['keys'].get('n'):
                flash('Generate keys first.', 'error')
                return redirect(url_for('index'))

            message = request.form.get('message', '')
            if message == '':
                flash('Message is empty.', 'error')
                return redirect(url_for('index'))

            n = int(session['keys']['n'])
            e = int(session['keys']['e'])
            m_int = int_from_text(message)

            if m_int >= n:
                flash('Message too long for current key size. Use larger key or shorter message.', 'error')
                return redirect(url_for('index'))

            c_int = encrypt_int(m_int, e, n)
            # convert ciphertext int -> bytes -> base64 for safe transport/display
            c_b64 = base64.b64encode(
                c_int.to_bytes((c_int.bit_length() + 7) // 8, 'big')
            ).decode('utf-8')

            return render_template('result.html',
                                   title='Encryption Result',
                                   ciphertext=c_b64,
                                   keys=session['keys'])

        elif action == 'decrypt':
            if not session.get('keys') or not session['keys'].get('n'):
                flash('Generate keys first.', 'error')
                return redirect(url_for('index'))

            cipher_b64 = request.form.get('ciphertext', '')
            if cipher_b64 == '':
                flash('Ciphertext is empty.', 'error')
                return redirect(url_for('index'))

            try:
                c_bytes = base64.b64decode(cipher_b64)
                c_int = int.from_bytes(c_bytes, 'big')
                n = int(session['keys']['n'])
                d = int(session['keys']['d'])
                m_int = decrypt_int(c_int, d, n)
                plaintext = text_from_int(m_int)

                return render_template('result.html',
                                       title='Decryption Result',
                                       plaintext=plaintext,
                                       keys=session['keys'])
            except Exception as e:
                flash('Decryption failed: ' + str(e), 'error')
                return redirect(url_for('index'))

        elif action == 'clear':
            # Remove keys from session (useful for testing)
            session.pop('keys', None)
            flash('Keys cleared from session.', 'info')
            return redirect(url_for('index'))

    # GET request
    return render_template('index.html', keys=session.get('keys'))

if __name__ == '__main__':
    # debug=True helps while developing; turn off in production
    app.run(debug=True)
