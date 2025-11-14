#!/usr/bin/env python3
"""
remote_forwarder_encrypted.py

Remote side of the encrypted tunnel.

Usage:
  python remote_forwarder_encrypted.py --listen 0.0.0.0:8443 --psk "your-shared-passphrase"
"""
import socket, threading, struct, os, argparse, hashlib
from Crypto.Cipher import AES

BUF = 65536

# ---------- same crypto helpers as client ----------
def hkdf_derive(psk_bytes: bytes, salt: bytes, length=32):
    return hashlib.pbkdf2_hmac("sha256", psk_bytes, salt, 150_000, dklen=length)

def aesgcm_encrypt(key: bytes, base_nonce: bytes, counter: int, plaintext: bytes, aad=b""):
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

def send_encrypted_frame(sock, key, base_nonce, ctr_obj, plaintext):
    ciphertext, tag = aesgcm_encrypt(key, base_nonce, ctr_obj["send"], plaintext)
    ctr_obj["send"] += 1
    L = len(ciphertext)
    sock.sendall(struct.pack(">I", L) + ciphertext + tag)

def recv_encrypted_frame(sock, key, base_nonce, ctr_obj):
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
    pt = aesgcm_decrypt(key, base_nonce, ctr_obj["recv"], ct, tag)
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

# ---------- server-side logic ----------
def handle_encrypted_client(conn, addr, psk_bytes):
    try:
        # Read handshake prefix "CTUN" + salt(16) + base_nonce_c2s(8)
        hdr = recvall(conn, 4 + 16 + 8)
        if not hdr or len(hdr) < 28:
            conn.close(); return
        if not hdr.startswith(b"CTUN"):
            conn.close(); return
        salt = hdr[4:20]
        base_nonce_c2s = hdr[20:28]
        # choose server base nonce
        base_nonce_s2c = os.urandom(8)
        # send back base_nonce_s2c
        conn.sendall(base_nonce_s2c)
        # derive session key
        session_key = hkdf_derive(psk_bytes, salt, 32)
        ctr = {"send": 0, "recv": 0}

        # Next encrypted frame should contain the SOCKS5 request bytes (from client)
        req = recv_encrypted_frame(conn, session_key, base_nonce_c2s, ctr)
        if req is None:
            conn.close(); return

        # Parse SOCKS5 request from req bytes
        # Expect: VER(1)=5, CMD(1)=1 (CONNECT), RSV(1), ATYP(1), DST.ADDR, DST.PORT(2)
        if len(req) < 4:
            conn.close(); return
        ver, cmd, rsv, atyp = req[0], req[1], req[2], req[3]
        if ver != 5 or cmd != 1:
            # send back a SOCKS5 "command not supported"
            conn.sendall(b"\x05\x07\x00\x01" + b"\x00"*6)
            conn.close(); return

        # parse address
        offset = 4
        if atyp == 1:  # IPv4
            addr_bytes = req[offset:offset+4]; offset += 4
            dst_host = socket.inet_ntoa(addr_bytes)
        elif atyp == 3:  # domain
            alen = req[offset]; offset += 1
            addr_bytes = req[offset:offset+alen]; offset += alen
            dst_host = addr_bytes.decode()
        elif atyp == 4:  # IPv6
            addr_bytes = req[offset:offset+16]; offset += 16
            dst_host = socket.inet_ntop(socket.AF_INET6, addr_bytes)
        else:
            conn.sendall(b"\x05\x08\x00\x01" + b"\x00"*6)
            conn.close(); return
        dst_port = struct.unpack(">H", req[offset:offset+2])[0]

        # try to connect to destination
        try:
            remote = socket.create_connection((dst_host, dst_port))
        except Exception:
            # connection refused
            # send SOCKS5 reply (encrypted) with REP=5
            reply = b"\x05\x05\x00\x01" + b"\x00"*6
            send_encrypted_frame(conn, session_key, base_nonce_s2c, ctr, reply)
            conn.close(); return

        # success - send SOCKS5 reply with REP=0 (success)
        reply = b"\x05\x00\x00\x01" + b"\x00"*6
        send_encrypted_frame(conn, session_key, base_nonce_s2c, ctr, reply)

        # now pipe data:
        # - thread A: read encrypted frames from conn (client->server) and write to remote socket
        # - thread B: read from remote socket, send encrypted frames (server->client)
        threading.Thread(target=pipe_encrypted_to_remote,
                         args=(conn, remote, session_key, base_nonce_c2s, ctr),
                         daemon=True).start()
        threading.Thread(target=pipe_remote_to_encrypted,
                         args=(conn, remote, session_key, base_nonce_s2c, ctr),
                         daemon=True).start()

    except Exception:
        try: conn.close()
        except: pass

def pipe_encrypted_to_remote(enc_sock, remote_sock, key, base_nonce_recv, ctr_obj):
    try:
        while True:
            data = recv_encrypted_frame(enc_sock, key, base_nonce_recv, ctr_obj)
            if data is None:
                break
            remote_sock.sendall(data)
    except Exception:
        pass
    finally:
        try: remote_sock.shutdown(socket.SHUT_WR)
        except: pass
        try: enc_sock.close()
        except: pass

def pipe_remote_to_encrypted(enc_sock, remote_sock, key, base_nonce_send, ctr_obj):
    try:
        while True:
            data = remote_sock.recv(BUF)
            if not data:
                break
            offset = 0
            while offset < len(data):
                chunk = data[offset: offset + 16384]
                send_encrypted_frame(enc_sock, key, base_nonce_send, ctr_obj, chunk)
                offset += len(chunk)
    except Exception:
        pass
    finally:
        try: enc_sock.shutdown(socket.SHUT_RD)
        except: pass
        try: remote_sock.close()
        except: pass

def main():
    p = argparse.ArgumentParser()
    p.add_argument("--listen", default="0.0.0.0:8443")
    p.add_argument("--psk", required=True, help="pre-shared passphrase")
    args = p.parse_args()

    host, port = args.listen.split(":"); port = int(port)
    psk_bytes = args.psk.encode()

    s = socket.socket()
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind((host, port))
    s.listen(128)
    print(f"Remote encrypted forwarder listening on {host}:{port}")

    try:
        while True:
            conn, addr = s.accept()
            threading.Thread(target=handle_encrypted_client,
                             args=(conn, addr, psk_bytes),
                             daemon=True).start()
    except KeyboardInterrupt:
        print("exiting")
    finally:
        s.close()

if __name__ == "__main__":
    main()
