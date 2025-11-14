#!/usr/bin/env python3
"""
A simple remote SOCKS5 proxy server (TCP CONNECT only)
No authentication.
"""

import socket
import threading
import struct

BUF = 65536


def pipe(a, b):
    """Bidirectional copying of packets."""
    try:
        while True:
            data = a.recv(BUF)
            if not data:
                break
            b.sendall(data)
    except:
        pass
    finally:
        try: a.close()
        except: pass
        try: b.close()
        except: pass


def handle_client(conn, addr):
    try:
        # ---- SOCKS5 handshake ----
        ver = conn.recv(1)
        if not ver:
            conn.close()
            return
        nmethods = conn.recv(1)[0]
        methods = conn.recv(nmethods)

        # reply: version 5, no authentication
        conn.sendall(b"\x05\x00")

        # ---- SOCKS5 request ----
        header = conn.recv(4)
        ver, cmd, rsv, atyp = header

        # only CONNECT supported
        if cmd != 1:
            conn.sendall(b"\x05\x07\x00\x01" + b"\x00"*6)
            return

        # Parse target address
        if atyp == 1:   # IPv4
            host = socket.inet_ntoa(conn.recv(4))
        elif atyp == 3: # domain name
            length = conn.recv(1)[0]
            host = conn.recv(length).decode()
        elif atyp == 4: # IPv6
            host = socket.inet_ntop(socket.AF_INET6, conn.recv(16))
        else:
            return

        port = struct.unpack(">H", conn.recv(2))[0]

        # connect to target
        try:
            remote = socket.create_connection((host, port))
        except Exception:
            conn.sendall(b"\x05\x05\x00\x01" + b"\x00"*6)  # connection refused
            return

        # send success response
        conn.sendall(b"\x05\x00\x00\x01" + b"\x00"*6)

        # start piping data
        threading.Thread(target=pipe, args=(conn, remote), daemon=True).start()
        threading.Thread(target=pipe, args=(remote, conn), daemon=True).start()

    except Exception:
        pass


def main():
    import argparse
    p = argparse.ArgumentParser()
    p.add_argument("--listen", default="0.0.0.0:1080", help="listen host:port (default: 0.0.0.0:1080)")
    args = p.parse_args()

    host, port = args.listen.split(":")
    port = int(port)

    s = socket.socket()
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind((host, port))
    s.listen(128)

    print(f"Remote SOCKS5 proxy running on {host}:{port}")

    while True:
        conn, addr = s.accept()
        threading.Thread(target=handle_client, args=(conn, addr), daemon=True).start()


if __name__ == "__main__":
    main()
