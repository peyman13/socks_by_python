#!/usr/bin/env python3
"""
client.py

Usage:
  python client.py --listen 127.0.0.1:8080 --server SERVER_HOST:8443 --cafile server.crt

Behavior:
  - Accepts local connections on --listen (e.g. 127.0.0.1:8080).
  - For each local connection it creates a TLS connection to SERVER_HOST:PORT,
    then sends/receives raw bytes through that TLS tunnel. The server will
    forward that to the final destination.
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

def handle_local(conn, server_host, server_port, context):
    try:
        tls = socket.create_connection((server_host, server_port))
        tls = context.wrap_socket(tls, server_hostname=server_host)
    except Exception as e:
        print("Failed to connect to server:", e)
        conn.close()
        return

    t1 = threading.Thread(target=pipe, args=(conn, tls), daemon=True)
    t2 = threading.Thread(target=pipe, args=(tls, conn), daemon=True)
    t1.start(); t2.start()
    t1.join(); t2.join()
    try: conn.close()
    except: pass
    try: tls.close()
    except: pass

def main():
    p = argparse.ArgumentParser()
    p.add_argument('--listen', required=True, help='local listen host:port, e.g. 127.0.0.1:8080')
    p.add_argument('--server', required=True, help='server host:port, e.g. myserver.example.com:8443')
    p.add_argument('--cafile', required=True, help='CA file or server cert to verify server')
    args = p.parse_args()

    lhost, lport = args.listen.split(':'); lport = int(lport)
    shost, sport = args.server.split(':'); sport = int(sport)

    context = ssl.create_default_context(ssl.Purpose.SERVER_AUTH, cafile=args.cafile)
    # optionally require server hostname match - provided by wrap_socket with server_hostname
    context.check_hostname = False  # set True if using cert with proper CN/SAN and host matches

    sock = socket.socket()
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    sock.bind((lhost, lport))
    sock.listen(8)
    print(f"Listening locally on {lhost}:{lport}, tunneling to {shost}:{sport}")

    try:
        while True:
            conn, addr = sock.accept()
            print("Local client:", addr)
            threading.Thread(target=handle_local, args=(conn, shost, sport, context), daemon=True).start()
    except KeyboardInterrupt:
        print("Exiting")
    finally:
        sock.close()

if __name__ == '__main__':
    main()
