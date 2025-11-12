# app.py
from flask import Flask, render_template, request, redirect, url_for, session, flash
import secrets, random, math, base64

app = Flask(__name__)
app.secret_key = secrets.token_hex(16)

# ---------- RSA helpers (educational) ----------
def egcd(a, b):
    if b == 0:
        return a, 1, 0
    g, x1, y1 = egcd(b, a % b)
    return g, y1, x1 - (a // b) * y1

def modinv(a, m):
    g, x, y = egcd(a, m)
    if g != 1:
        raise Exception('modular inverse does not exist')
    return x % m

def is_probable_prime(n, k=8):
    if n < 2:
        return False
    small_primes = [2,3,5,7,11,13,17,19,23,29]
    for p in small_primes:
        if n % p == 0:
            return n == p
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
    while True:
        p = secrets.randbits(bits) | (1 << (bits - 1)) | 1
        if is_probable_prime(p):
            return p

def generate_rsa_keys(bits=512):
    p = generate_prime(bits)
    q = generate_prime(bits)
    while q == p:
        q = generate_prime(bits)
    n = p * q
    phi = (p - 1) * (q - 1)
    e = 65537
    if math.gcd(e, phi) != 1:
        e = 3
        while math.gcd(e, phi) != 1:
            e += 2
    d = modinv(e, phi)
    return {'p': p, 'q': q, 'n': n, 'e': e, 'd': d, 'phi': phi}

# text/bytes/int helpers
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

# ---------- Flask routes ----------
@app.route('/', methods=['GET'])
def index():
    keys = session.get('keys')  # may be None
    return render_template('index.html', keys=keys)

@app.route('/', methods=['POST'])
def index_post():
    action = request.form.get('action')
    if action == 'clear':
        session.pop('keys', None)
        flash('Cleared keys from session.', 'info')
        return redirect(url_for('index'))

    if action == 'generate':
        bits = int(request.form.get('bits', 512))
        flash('Generating RSA key pair ...', 'info')
        keys = generate_rsa_keys(bits=bits)
        # store numeric strings in session
        session['keys'] = {
            'p': str(keys['p']),
            'q': str(keys['q']),
            'n': str(keys['n']),
            'e': str(keys['e']),
            'd': str(keys['d'])
        }
        # prepare animation steps (strings)
        key_steps = {
            'p': str(keys['p']),
            'q': str(keys['q']),
            'n': str(keys['n']),
            'phi': str(keys['phi']),
            'e': str(keys['e']),
            'd': str(keys['d'])
        }
        # Render result page that will animate the keygen steps, then show keys
        return render_template('result.html', title='Key generation', key_steps=key_steps, keys=session['keys'])

    if action == 'encrypt':
        if not session.get('keys'):
            flash('Generate keys first.', 'error')
            return redirect(url_for('index'))
        message = request.form.get('message', '')
        if message == '':
            flash('Message empty.', 'error')
            return redirect(url_for('index'))

        n = int(session['keys']['n'])
        e = int(session['keys']['e'])
        m_int = int_from_text(message)
        if m_int >= n:
            flash('Message too long for current key. Use shorter message or larger key.', 'error')
            return redirect(url_for('index'))

        c_int = encrypt_int(m_int, e, n)
        c_bytes = c_int.to_bytes((c_int.bit_length() + 7)//8, 'big') if c_int != 0 else b'\x00'
        c_b64 = base64.b64encode(c_bytes).decode('utf-8')

        enc_steps = {
            'plaintext': message,
            'bytes': list(message.encode('utf-8')),
            'm_int': str(m_int),
            'c_int': str(c_int),
            'c_b64': c_b64,
            'n': str(n),
            'e': str(e)
        }
        return render_template('result.html', title='Encryption', enc_steps=enc_steps, keys=session['keys'])

    if action == 'decrypt':
        if not session.get('keys'):
            flash('Generate keys first.', 'error')
            return redirect(url_for('index'))
        cipher_b64 = request.form.get('ciphertext', '')
        if cipher_b64 == '':
            flash('Ciphertext empty.', 'error')
            return redirect(url_for('index'))

        try:
            c_bytes = base64.b64decode(cipher_b64)
            c_int = int.from_bytes(c_bytes, 'big')
            n = int(session['keys']['n'])
            d = int(session['keys']['d'])
            m_int = decrypt_int(c_int, d, n)
            plaintext = text_from_int(m_int)

            dec_steps = {
                'cipher_b64': cipher_b64,
                'c_bytes': list(c_bytes),
                'c_int': str(c_int),
                'm_int': str(m_int),
                'plaintext': plaintext,
                'n': str(n),
                'd': str(d)
            }
            return render_template('result.html', title='Decryption', dec_steps=dec_steps, keys=session['keys'])
        except Exception as e:
            flash('Decryption failed: ' + str(e), 'error')
            return redirect(url_for('index'))

    flash('Unknown action', 'error')
    return redirect(url_for('index'))

if __name__ == '__main__':
    app.run(debug=True)
