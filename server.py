#!/usr/bin/env python3
"""
server.py

Usage:
    python server.py --listen 0.0.0.0:8443 --target TARGET_HOST:TARGET_PORT --cert server.crt --key server.key

Behavior:
  - Accepts incoming TLS connections from clients.
  - For each client connection, connects to TARGET_HOST:TARGET_PORT (plain TCP)
    and pipes data both ways until closed.
"""
import socket
import ssl
import threading
import argparse

BUF = 16 * 1024

def pipe(a, b):
    try:
        while True:
            data = a.recv(BUF)
            if not data:
                break
            b.sendall(data)
    except Exception:
        pass
    finally:
        try: a.shutdown(socket.SHUT_RD)
        except Exception: pass

def handle_client(ssl_conn, target_host, target_port):
    try:
        remote = socket.create_connection((target_host, target_port))
    except Exception as e:
        print("Failed to connect to target:", e)
        ssl_conn.close()
        return

    t1 = threading.Thread(target=pipe, args=(ssl_conn, remote), daemon=True)
    t2 = threading.Thread(target=pipe, args=(remote, ssl_conn), daemon=True)
    t1.start(); t2.start()
    t1.join(); t2.join()
    try: ssl_conn.close()
    except: pass
    try: remote.close()
    except: pass

def main():
    p = argparse.ArgumentParser()
    p.add_argument('--listen', required=True, help='host:port to listen for TLS clients, e.g. 0.0.0.0:8443')
    p.add_argument('--target', required=True, help='target host:port to forward to, e.g. example.com:80')
    p.add_argument('--cert', required=True, help='server certificate (PEM)')
    p.add_argument('--key', required=True, help='server private key (PEM)')
    args = p.parse_args()

    host, port = args.listen.split(':')
    port = int(port)
    t_host, t_port = args.target.split(':')
    t_port = int(t_port)

    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(certfile=args.cert, keyfile=args.key)
    # In production set strong options:
    context.options |= ssl.OP_NO_TLSv1 | ssl.OP_NO_TLSv1_1

    bindsock = socket.socket()
    bindsock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    bindsock.bind((host, port))
    bindsock.listen(8)
    print(f"Listening for TLS on {host}:{port}, forwarding to {t_host}:{t_port}")

    try:
        while True:
            client_sock, addr = bindsock.accept()
            try:
                ssl_conn = context.wrap_socket(client_sock, server_side=True)
            except ssl.SSLError as e:
                print("TLS handshake failed:", e)
                client_sock.close()
                continue
            print("Client connected:", addr)
            thr = threading.Thread(target=handle_client, args=(ssl_conn, t_host, t_port), daemon=True)
            thr.start()
    except KeyboardInterrupt:
        print("Shutting down")
    finally:
        bindsock.close()

if __name__ == '__main__':
    main()
