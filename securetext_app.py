import streamlit as st
import base64
import os
import hashlib
from cryptography.hazmat.primitives.ciphers.aead import AESGCM, ChaCha20Poly1305
from cryptography.hazmat.primitives.asymmetric import rsa, padding
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC

# ─── Page config ────────────────────────────────────────────────────────────
st.set_page_config(
    page_title="SecureText",
    page_icon="🔐",
    layout="centered",
    initial_sidebar_state="collapsed",
)

# ─── Custom CSS ─────────────────────────────────────────────────────────────
st.markdown("""
<style>
@import url('https://fonts.googleapis.com/css2?family=Space+Mono:wght@400;700&family=DM+Sans:wght@300;400;500&display=swap');

html, body, [class*="css"] { font-family: 'DM Sans', sans-serif; }

.brand {
    font-family: 'Space Mono', monospace;
    font-size: 2rem;
    font-weight: 700;
    letter-spacing: -1px;
    margin-bottom: 0;
}
.brand span { opacity: 0.45; font-weight: 400; }

.subtitle {
    font-size: 0.9rem;
    opacity: 0.55;
    margin-top: -4px;
    margin-bottom: 1.5rem;
}

.result-box {
    background: #f7f7f5;
    border: 1px solid #e5e5e0;
    border-radius: 8px;
    padding: 14px 16px;
    font-family: 'Space Mono', monospace;
    font-size: 0.78rem;
    word-break: break-all;
    line-height: 1.6;
    color: #1a1a1a;
    margin-top: 8px;
}

.badge {
    display: inline-block;
    background: #f0f0ec;
    border: 1px solid #e0e0d8;
    border-radius: 4px;
    padding: 2px 10px;
    font-size: 0.75rem;
    font-family: 'Space Mono', monospace;
    font-weight: 700;
    color: #555;
    margin-right: 6px;
}

.stat-row {
    display: flex;
    gap: 12px;
    margin-top: 12px;
}
.stat {
    flex: 1;
    background: #f7f7f5;
    border: 1px solid #e5e5e0;
    border-radius: 8px;
    padding: 10px 14px;
    text-align: center;
}
.stat-val {
    font-family: 'Space Mono', monospace;
    font-size: 1.1rem;
    font-weight: 700;
}
.stat-label {
    font-size: 0.72rem;
    opacity: 0.55;
    text-transform: uppercase;
    letter-spacing: 0.5px;
}

.warn-box {
    background: #fff8e6;
    border: 1px solid #f0d080;
    border-radius: 8px;
    padding: 10px 14px;
    font-size: 0.82rem;
    color: #7a5a00;
    margin-top: 8px;
}

.section-title {
    font-size: 0.72rem;
    text-transform: uppercase;
    letter-spacing: 1px;
    opacity: 0.45;
    font-weight: 500;
    margin-bottom: 4px;
}
</style>
""", unsafe_allow_html=True)

# ─── Header ─────────────────────────────────────────────────────────────────
st.markdown('<div class="brand">🔐 Secure<span>Text</span></div>', unsafe_allow_html=True)
st.markdown('<div class="subtitle">Text encryption using AES-256, RSA-2048, ChaCha20 & SHA algorithms</div>', unsafe_allow_html=True)
st.divider()

# ─── Helper functions ────────────────────────────────────────────────────────

SALT = b"SecureTextSalt2024"

def derive_key(passphrase: str, length: int = 32) -> bytes:
    kdf = PBKDF2HMAC(algorithm=hashes.SHA256(), length=length, salt=SALT, iterations=100_000)
    return kdf.derive(passphrase.encode())

def aes_encrypt(plaintext: str, passphrase: str) -> str:
    key = derive_key(passphrase, 32)
    nonce = os.urandom(12)
    aesgcm = AESGCM(key)
    ct = aesgcm.encrypt(nonce, plaintext.encode(), None)
    return base64.b64encode(nonce + ct).decode()

def aes_decrypt(b64_ct: str, passphrase: str) -> str:
    data = base64.b64decode(b64_ct)
    nonce, ct = data[:12], data[12:]
    key = derive_key(passphrase, 32)
    aesgcm = AESGCM(key)
    return aesgcm.decrypt(nonce, ct, None).decode()

def chacha_encrypt(plaintext: str, passphrase: str) -> str:
    key = derive_key(passphrase, 32)
    nonce = os.urandom(12)
    cc = ChaCha20Poly1305(key)
    ct = cc.encrypt(nonce, plaintext.encode(), None)
    return base64.b64encode(nonce + ct).decode()

def chacha_decrypt(b64_ct: str, passphrase: str) -> str:
    data = base64.b64decode(b64_ct)
    nonce, ct = data[:12], data[12:]
    key = derive_key(passphrase, 32)
    cc = ChaCha20Poly1305(key)
    return cc.decrypt(nonce, ct, None).decode()

def rsa_generate_keys():
    private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    pub_pem = private_key.public_key().public_bytes(
        serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
    ).decode()
    priv_pem = private_key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.TraditionalOpenSSL,
        serialization.NoEncryption()
    ).decode()
    return pub_pem, priv_pem

def rsa_encrypt(plaintext: str, pub_pem: str) -> str:
    pub_key = serialization.load_pem_public_key(pub_pem.encode())
    ct = pub_key.encrypt(
        plaintext.encode(),
        padding.OAEP(mgf=padding.MGF1(algorithm=hashes.SHA256()), algorithm=hashes.SHA256(), label=None)
    )
    return base64.b64encode(ct).decode()

def rsa_decrypt(b64_ct: str, priv_pem: str) -> str:
    priv_key = serialization.load_pem_private_key(priv_pem.encode(), password=None)
    pt = priv_key.decrypt(
        base64.b64decode(b64_ct),
        padding.OAEP(mgf=padding.MGF1(algorithm=hashes.SHA256()), algorithm=hashes.SHA256(), label=None)
    )
    return pt.decode()

def compute_hash(text: str, algo: str) -> str:
    algos = {"SHA-256": hashlib.sha256, "SHA-512": hashlib.sha512, "SHA-1": hashlib.sha1, "MD5": hashlib.md5}
    return algos[algo](text.encode()).hexdigest()

def gen_passphrase(length=24):
    chars = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789!@#$%^&*"
    return "".join(chars[b % len(chars)] for b in os.urandom(length))

# ─── Tabs ────────────────────────────────────────────────────────────────────
tab_enc, tab_dec, tab_hash, tab_rsa = st.tabs(["🔒 Encrypt", "🔓 Decrypt", "🔏 Hash", "🗝️ RSA Keys"])

# ════════════════════════════════════════════════════════
# ENCRYPT TAB
# ════════════════════════════════════════════════════════
with tab_enc:
    st.markdown("#### Encrypt plaintext")

    algo_enc = st.radio("Algorithm", ["AES-256-GCM", "ChaCha20-Poly1305"], horizontal=True, key="algo_enc")

    plaintext = st.text_area("Plaintext", placeholder="Enter the text you want to encrypt…", height=130, key="enc_plain")

    col1, col2 = st.columns([4, 1])
    with col1:
        passphrase = st.text_input("Passphrase / Key", type="password", placeholder="Enter a strong passphrase…", key="enc_pass")
    with col2:
        st.markdown("<div style='height:28px'></div>", unsafe_allow_html=True)
        if st.button("⟳ Generate", key="gen_pass"):
            st.session_state["enc_pass"] = gen_passphrase()
            st.rerun()

    if st.button("🔒 Encrypt", type="primary", use_container_width=True):
        if not plaintext:
            st.error("Please enter text to encrypt.")
        elif not passphrase:
            st.error("Please enter a passphrase.")
        else:
            try:
                with st.spinner("Encrypting…"):
                    if algo_enc == "AES-256-GCM":
                        result = aes_encrypt(plaintext, passphrase)
                    else:
                        result = chacha_encrypt(plaintext, passphrase)

                st.success("Encrypted successfully!")
                st.markdown('<div class="section-title">Ciphertext (Base64)</div>', unsafe_allow_html=True)
                st.code(result, language=None)
                st.markdown(f"""
                <div class="stat-row">
                  <div class="stat"><div class="stat-val">{algo_enc.split('-')[0]}-{algo_enc.split('-')[1]}</div><div class="stat-label">Algorithm</div></div>
                  <div class="stat"><div class="stat-val">{len(plaintext.encode())}</div><div class="stat-label">Input bytes</div></div>
                  <div class="stat"><div class="stat-val">{len(base64.b64decode(result))}</div><div class="stat-label">Cipher bytes</div></div>
                  <div class="stat"><div class="stat-val">{len(result)}</div><div class="stat-label">Base64 chars</div></div>
                </div>""", unsafe_allow_html=True)
            except Exception as e:
                st.error(f"Encryption failed: {e}")

# ════════════════════════════════════════════════════════
# DECRYPT TAB
# ════════════════════════════════════════════════════════
with tab_dec:
    st.markdown("#### Decrypt ciphertext")

    algo_dec = st.radio("Algorithm", ["AES-256-GCM", "ChaCha20-Poly1305"], horizontal=True, key="algo_dec")
    ciphertext = st.text_area("Ciphertext (Base64)", placeholder="Paste the encrypted Base64 ciphertext here…", height=130, key="dec_cipher")
    passphrase_dec = st.text_input("Passphrase / Key", type="password", placeholder="Same key used to encrypt…", key="dec_pass")

    if st.button("🔓 Decrypt", type="primary", use_container_width=True):
        if not ciphertext:
            st.error("Please paste the ciphertext.")
        elif not passphrase_dec:
            st.error("Please enter the passphrase.")
        else:
            try:
                with st.spinner("Decrypting…"):
                    if algo_dec == "AES-256-GCM":
                        result = aes_decrypt(ciphertext.strip(), passphrase_dec)
                    else:
                        result = chacha_decrypt(ciphertext.strip(), passphrase_dec)

                st.success("Decrypted successfully!")
                st.markdown('<div class="section-title">Recovered plaintext</div>', unsafe_allow_html=True)
                st.code(result, language=None)
            except Exception as e:
                st.error("Decryption failed — wrong key or corrupted ciphertext.")

# ════════════════════════════════════════════════════════
# HASH TAB
# ════════════════════════════════════════════════════════
with tab_hash:
    st.markdown("#### Compute cryptographic hash")

    algo_hash = st.radio("Hash algorithm", ["SHA-256", "SHA-512", "SHA-1", "MD5"], horizontal=True)
    hash_input = st.text_area("Input text", placeholder="Enter text to hash…", height=130, key="hash_in")

    if algo_hash in ("SHA-1", "MD5"):
        st.markdown('<div class="warn-box">⚠️ <strong>SHA-1</strong> and <strong>MD5</strong> are cryptographically broken and should not be used for security-sensitive applications. Shown here for educational/legacy comparison only.</div>', unsafe_allow_html=True)

    if st.button("🔏 Compute Hash", type="primary", use_container_width=True):
        if not hash_input:
            st.error("Please enter text to hash.")
        else:
            digest = compute_hash(hash_input, algo_hash)
            bits = {"SHA-256": 256, "SHA-512": 512, "SHA-1": 160, "MD5": 128}
            st.success("Hash computed!")
            st.markdown('<div class="section-title">Hex digest</div>', unsafe_allow_html=True)
            st.code(digest, language=None)
            st.markdown(f"""
            <div class="stat-row">
              <div class="stat"><div class="stat-val">{algo_hash}</div><div class="stat-label">Algorithm</div></div>
              <div class="stat"><div class="stat-val">{bits[algo_hash]}</div><div class="stat-label">Digest bits</div></div>
              <div class="stat"><div class="stat-val">{len(digest)}</div><div class="stat-label">Hex chars</div></div>
              <div class="stat"><div class="stat-val">{bits[algo_hash]//8}</div><div class="stat-label">Bytes</div></div>
            </div>""", unsafe_allow_html=True)

# ════════════════════════════════════════════════════════
# RSA KEYS TAB
# ════════════════════════════════════════════════════════
with tab_rsa:
    st.markdown("#### RSA-2048 asymmetric encryption")
    st.caption("Generate a key pair, then use the public key to encrypt and the private key to decrypt.")

    if st.button("⚙️ Generate RSA-2048 Key Pair", type="primary", use_container_width=True):
        with st.spinner("Generating 2048-bit RSA key pair…"):
            pub, priv = rsa_generate_keys()
            st.session_state["rsa_pub"] = pub
            st.session_state["rsa_priv"] = priv

    if "rsa_pub" in st.session_state:
        col_a, col_b = st.columns(2)
        with col_a:
            st.markdown("**Public key** (share this)")
            st.code(st.session_state["rsa_pub"], language=None)
        with col_b:
            st.markdown("**Private key** (keep this secret!)")
            st.code(st.session_state["rsa_priv"], language=None)

        st.divider()
        st.markdown("**Encrypt with public key**")
        rsa_plain = st.text_area("Plaintext", placeholder="Text to encrypt with RSA…", height=100, key="rsa_plain")
        if st.button("🔒 RSA Encrypt", use_container_width=True):
            if rsa_plain:
                try:
                    ct = rsa_encrypt(rsa_plain, st.session_state["rsa_pub"])
                    st.session_state["rsa_ct"] = ct
                    st.success("Encrypted with public key!")
                    st.code(ct, language=None)
                except Exception as e:
                    st.error(f"RSA encryption failed: {e}")

        if "rsa_ct" in st.session_state:
            st.divider()
            st.markdown("**Decrypt with private key**")
            if st.button("🔓 RSA Decrypt", use_container_width=True):
                try:
                    pt = rsa_decrypt(st.session_state["rsa_ct"], st.session_state["rsa_priv"])
                    st.success("Decrypted successfully!")
                    st.code(pt, language=None)
                except Exception as e:
                    st.error(f"RSA decryption failed: {e}")

# ─── Footer ──────────────────────────────────────────────────────────────────
st.divider()
st.markdown(
    "<div style='text-align:center; font-size:0.75rem; opacity:0.4; font-family:Space Mono,monospace'>"
    "SecureText · All encryption runs locally · No data is transmitted"
    "</div>",
    unsafe_allow_html=True
)
