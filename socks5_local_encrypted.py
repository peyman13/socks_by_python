#!/usr/bin/env python3
"""
socks5_local_encrypted.py

Local SOCKS5 -> Encrypted tunnel client.

Usage:
  python socks5_local_encrypted.py --listen 127.0.0.1:1080 --server REMOTE_HOST:PORT --psk "your-shared-passphrase"
"""
import socket, threading, struct, os, argparse, hashlib
from Crypto.Cipher import AES

BUF = 65536

# ---------- Crypto helpers ----------
def hkdf_derive(psk_bytes: bytes, salt: bytes, length=32):
    # Simple PBKDF2-based derivation (slow but acceptable for session keys)
    return hashlib.pbkdf2_hmac("sha256", psk_bytes, salt, 150_000, dklen=length)

def aesgcm_encrypt(key: bytes, base_nonce: bytes, counter: int, plaintext: bytes, aad=b""):
    # base_nonce: 8 bytes; we append 4-byte counter to get 12-byte nonce
    nonce = base_nonce + struct.pack(">I", counter & 0xffffffff)
    cipher = AES.new(key, AES.MODE_GCM, nonce=nonce)
    if aad:
        cipher.update(aad)
    ct, tag = cipher.encrypt_and_digest(plaintext)
    return ct, tag

def aesgcm_decrypt(key: bytes, base_nonce: bytes, counter: int, ciphertext: bytes, tag: bytes, aad=b""):
    nonce = base_nonce + struct.pack(">I", counter & 0xffffffff)
    cipher = AES.new(key, AES.MODE_GCM, nonce=nonce)
    if aad:
        cipher.update(aad)
    return cipher.decrypt_and_verify(ciphertext, tag)

# Frame helpers: [4-byte len][ciphertext][tag(16)]
def send_encrypted_frame(sock, key, base_nonce, ctr_obj, plaintext):
    ciphertext, tag = aesgcm_encrypt(key, base_nonce, ctr_obj["send"], plaintext)
    ctr_obj["send"] += 1
    L = len(ciphertext)
    sock.sendall(struct.pack(">I", L) + ciphertext + tag)

def recv_encrypted_frame(sock, key, base_nonce, ctr_obj):
    # read 4-byte length
    data = recvall(sock, 4)
    if not data:
        return None
    L = struct.unpack(">I", data)[0]
    ct = recvall(sock, L)
    if ct is None:
        return None
    tag = recvall(sock, 16)
    if tag is None:
        return None
    try:
        pt = aesgcm_decrypt(key, base_nonce, ctr_obj["recv"], ct, tag)
    except Exception as e:
        raise
    ctr_obj["recv"] += 1
    return pt

def recvall(sock, n):
    buf = b""
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            return None
        buf += chunk
    return buf

# ---------- SOCKS5 handling + tunneling ----------
def handle_local_client(local_conn, server_host, server_port, psk_bytes):
    try:
        # 1) Local SOCKS5 handshake (no auth)
        ver = local_conn.recv(1)
        if not ver:
            local_conn.close(); return
        nmethods = local_conn.recv(1)[0]
        _ = local_conn.recv(nmethods)  # methods
        local_conn.sendall(b"\x05\x00")  # no auth

        # 2) Read SOCKS5 request (we will forward raw request bytes to remote inside encrypted tunnel)
        header = recvall(local_conn, 4)
        if not header:
            local_conn.close(); return
        ver, cmd, rsv, atyp = header
        # read rest of address part (unknown length) + port
        if atyp == 1:
            addr_part = recvall(local_conn, 4)
            host = socket.inet_ntoa(addr_part)
        elif atyp == 3:
            alen = recvall(local_conn, 1)[0]
            addr_part = recvall(local_conn, alen)
            host = addr_part.decode()
        elif atyp == 4:
            addr_part = recvall(local_conn, 16)
            host = socket.inet_ntop(socket.AF_INET6, addr_part)
        else:
            local_conn.close(); return
        port_bytes = recvall(local_conn, 2)
        port = struct.unpack(">H", port_bytes)[0]

        # Reconstruct full request bytes (header + address bytes + port)
        # We already read header and the address/port parts into variables; but easiest is to rebuild:
        req_bytes = header
        if atyp == 1:
            req_bytes += addr_part
        elif atyp == 3:
            req_bytes += bytes([len(addr_part)]) + addr_part
        elif atyp == 4:
            req_bytes += addr_part
        req_bytes += port_bytes

        # 3) Establish encrypted connection to remote server and handshake
        s = socket.create_connection((server_host, server_port))
        # handshake: client -> send magic + salt(16) + base_nonce_c2s(8)
        salt = os.urandom(16)
        base_nonce_c2s = os.urandom(8)
        s.sendall(b"CTUN" + salt + base_nonce_c2s)
        # server responds with base_nonce_s2c(8) or error code (we expect 8 bytes)
        resp = recvall(s, 8)
        if not resp:
            s.close(); local_conn.close(); return
        base_nonce_s2c = resp
        # derive session key
        session_key = hkdf_derive(psk_bytes, salt, 32)

        # counters for framed AES-GCM
        ctr = {"send": 0, "recv": 0}
        # 4) send the full SOCKS5 request to the server (encrypted)
        send_encrypted_frame(s, session_key, base_nonce_c2s, ctr, req_bytes)

        # 5) get server's SOCKS5 reply (encrypted)
        reply = recv_encrypted_frame(s, session_key, base_nonce_s2c, ctr)
        if not reply:
            s.close(); local_conn.close(); return
        # Server replies must follow SOCKS5 reply format; pass directly to local client
        local_conn.sendall(reply)

        # If reply indicates success (VER=5, REP=0), start piping data
        if len(reply) >= 2 and reply[1] == 0x00:
            # start two threads:
            # local -> encrypted -> remote
            threading.Thread(target=pipe_local_to_remote_encrypted,
                             args=(local_conn, s, session_key, base_nonce_c2s, ctr),
                             daemon=True).start()
            # encrypted -> local
            threading.Thread(target=pipe_remote_encrypted_to_local,
                             args=(local_conn, s, session_key, base_nonce_s2c, ctr),
                             daemon=True).start()
        else:
            # failed - close sockets
            s.close()
            local_conn.close()
    except Exception as e:
        try: local_conn.close()
        except: pass

def pipe_local_to_remote_encrypted(local_conn, enc_sock, key, base_nonce_send, ctr_obj):
    try:
        while True:
            data = local_conn.recv(BUF)
            if not data:
                break
            # send encrypted frames (we can chunk big data)
            offset = 0
            while offset < len(data):
                chunk = data[offset: offset + 16384]
                send_encrypted_frame(enc_sock, key, base_nonce_send, ctr_obj, chunk)
                offset += len(chunk)
    except Exception:
        pass
    finally:
        try: enc_sock.shutdown(socket.SHUT_WR)
        except: pass
        try: local_conn.close()
        except: pass

def pipe_remote_encrypted_to_local(local_conn, enc_sock, key, base_nonce_recv, ctr_obj):
    try:
        while True:
            pt = recv_encrypted_frame(enc_sock, key, base_nonce_recv, ctr_obj)
            if pt is None:
                break
            local_conn.sendall(pt)
    except Exception:
        pass
    finally:
        try: local_conn.shutdown(socket.SHUT_RD)
        except: pass
        try: enc_sock.close()
        except: pass

# ---------- server for local usage ----------
def main():
    p = argparse.ArgumentParser()
    p.add_argument("--listen", default="127.0.0.1:1080")
    p.add_argument("--server", required=True, help="remote server address host:port")
    p.add_argument("--psk", required=True, help="pre-shared passphrase")
    args = p.parse_args()

    lhost, lport = args.listen.split(":"); lport = int(lport)
    server_host, server_port = args.server.split(":"); server_port = int(server_port)
    psk_bytes = args.psk.encode()

    s = socket.socket()
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind((lhost, lport))
    s.listen(64)
    print(f"Local encrypted SOCKS5 listening on {lhost}:{lport}, forwarding via {server_host}:{server_port}")

    try:
        while True:
            conn, addr = s.accept()
            threading.Thread(target=handle_local_client,
                             args=(conn, server_host, server_port, psk_bytes),
                             daemon=True).start()
    except KeyboardInterrupt:
        print("exiting")
    finally:
        s.close()

if __name__ == "__main__":
    main()
