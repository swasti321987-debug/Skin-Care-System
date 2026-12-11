
import os
import sqlite3
from pathlib import Path
from flask import Flask, render_template, request, redirect, session
from werkzeug.security import generate_password_hash, check_password_hash

app = Flask(__name__)

app.secret_key = os.environ.get("SECRET_KEY", "local-development-key-change-me")

# ---------------- DATABASE ----------------

BASE_DIR = Path(__file__).resolve().parent
DATABASE = Path(os.environ.get("DATABASE_PATH", str(BASE_DIR / "database.db")))


def get_db():
    conn = sqlite3.connect(DATABASE)
    conn.row_factory = sqlite3.Row
    return conn


def init_db():
    conn = get_db()
    cur = conn.cursor()

    cur.execute("""
        CREATE TABLE IF NOT EXISTS users(
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT UNIQUE,
            password TEXT
        )
    """)

    conn.commit()
    conn.close()


init_db()


# ---------------- HOME ----------------

@app.route('/')
def home():
    if 'user' in session:
        return render_template('index.html', user=session['user'])
    return redirect('/login')


# ---------------- REGISTER ----------------

@app.route('/register', methods=['GET', 'POST'])
def register():
    if request.method == 'POST':
        u = request.form['username'].strip()
        p = request.form['password']

        if not u or not p:
            return "Username and password are required."

        hashed_password = generate_password_hash(p)

        conn = get_db()
        try:
            conn.execute(
                "INSERT INTO users(username, password) VALUES(?, ?)",
                (u, hashed_password)
            )
            conn.commit()
        except sqlite3.IntegrityError:
            conn.close()
            return "Username already exists."
        conn.close()

        return redirect('/login')

    return render_template('register.html')


# ---------------- LOGIN ----------------

@app.route('/login', methods=['GET', 'POST'])
def login():
    if request.method == 'POST':
        u = request.form['username'].strip()
        p = request.form['password']

        conn = get_db()
        user = conn.execute(
            "SELECT * FROM users WHERE username = ?", (u,)
        ).fetchone()
        conn.close()

        if user:
            stored_password = user['password']

            if stored_password.startswith(('pbkdf2:', 'scrypt:')):
                valid = check_password_hash(stored_password, p)
            else:
                # Support existing accounts with old plain-text passwords.
                valid = stored_password == p

                if valid:
                    # Upgrade the old password to a secure hash.
                    conn = get_db()
                    conn.execute(
                        "UPDATE users SET password = ? WHERE id = ?",
                        (generate_password_hash(p), user['id'])
                    )
                    conn.commit()
                    conn.close()

            if valid:
                session['user'] = u
                return redirect('/')

        return "Invalid Login"

    return render_template('login.html')


# ---------------- LOGOUT ----------------

@app.route('/logout')
def logout():
    session.pop('user', None)
    return redirect('/login')


# ---------------- RESULT ----------------

@app.route('/result', methods=['POST'])
def result():
    if 'user' not in session:
        return redirect('/login')

    skin = request.form['skin_type']
    concern = request.form['concern']

    if skin == "Oily" and concern == "Acne":
        rec = "Use salicylic acid cleanser + oil-free moisturizer"
    elif skin == "Dry":
        rec = "Use hydrating cleanser + thick moisturizer"
    else:
        rec = "Use gentle cleanser + sunscreen daily"

    return render_template(
        'result.html',
        recommendation=rec,
        user=session['user']
    )


# ---------------- PRODUCTS ----------------

@app.route('/products')
def products():
    return render_template('products.html')


# ---------------- PAYMENT ----------------

@app.route('/payment', methods=['GET', 'POST'])
def payment():
    if 'user' not in session:
        return redirect('/login')

    if request.method == 'POST':
        return render_template('success.html')

    return render_template('payment.html')


# ---------------- RUN ----------------

if __name__ == "__main__":
    app.run(
        host="0.0.0.0",
        port=int(os.environ.get("PORT", 5000)),
        debug=False
    )
