# Remote Forwarder (Encrypted)

A Python-based encrypted remote port forwarding tool that securely forwards network traffic between clients and servers using pre-shared key (PSK) authentication.

## Overview

`remote_forwarder_encrypted.py` creates an encrypted tunnel that listens for incoming connections and forwards traffic to a remote destination. All communication is encrypted using a pre-shared key for authentication and secure data transmission.

## Installation

### Requirements

- Python 3.7 or higher
- Dependencies (install via pip):
  ```bash
  pip install -r requirements.txt
  ```

## Server Configuration

### TLS Encrypted Port Forwarder

For forwarding traffic through a TLS/SSL encrypted tunnel:

```bash
python server.py --listen 0.0.0.0:8443 --target 127.0.0.1:80 --cert server.crt --key server.key
```

#### TLS Server Parameters

- `--listen <address>:<port>`: Server listening address and port
  - `<address>`: IP address to bind to (e.g., `0.0.0.0` for all interfaces, `localhost` for local only)
  - `<port>`: Port number to listen on (e.g., `8443`)

- `--target <address>:<port>`: Target destination to forward traffic to
  - `<address>`: IP address or hostname of the target server
  - `<port>`: Port number of the target service

- `--cert <path>`: Path to the TLS certificate file (.crt file)
  - Must be a valid X.509 certificate

- `--key <path>`: Path to the TLS private key file (.key file)
  - Keep this file secure and never commit to version control

#### TLS Server Example

```bash
python server.py --listen 0.0.0.0:8443 --target 127.0.0.1:80 --cert server.crt --key server.key
```

This creates a TLS-encrypted listener on all interfaces port `8443` that forwards connections to a local HTTP server on port `80`.

---

## Remote Forwarder (Encrypted PSK)

```bash
python remote_forwarder_encrypted.py --listen <address>:<port> --psk "<password>"
```

### Parameters

- `--listen <address>:<port>`: The address and port to listen on
  - `<address>`: IP address to bind to (e.g., `0.0.0.0` for all interfaces, `localhost` for local only)
  - `<port>`: Port number to listen on (e.g., `8443`)
  
- `--psk "<password>"`: Pre-shared key for authentication and encryption
  - Use a strong, secure passphrase
  - Keep this secret and never commit it to version control

### Example

```bash
python remote_forwarder_encrypted.py --listen 0.0.0.0:8443 --psk "CorrectHorseBatteryStaple"
```

This starts a listener on all network interfaces (`0.0.0.0`) on port `8443` with the given pre-shared key.

## Configuration

### Listening Addresses

- `0.0.0.0` - Accept connections from any network interface
- `localhost` or `127.0.0.1` - Accept connections only from the local machine
- `<specific-ip>` - Accept connections on a specific network interface

### Port Selection

- Ports 1-1023 require administrator/root privileges
- Use ports 1024-65535 for unprivileged users
- Avoid commonly used ports to prevent conflicts

### Pre-Shared Key (PSK)

- Choose a strong passphrase with a mix of upper/lowercase, numbers, and symbols
- Minimum recommended length: 16 characters
- Both server and client must use the identical PSK to communicate
- Treat the PSK like a password—don't share it insecurely

## Security Considerations

1. **Keep PSK Secret**: Never share your pre-shared key over insecure channels
2. **Use Strong Passphrases**: Avoid dictionary words and simple patterns
3. **Network Restrictions**: Consider using firewall rules to restrict access to the listening port
4. **TLS/Certificate Validation**: Ensure the implementation properly validates encryption certificates
5. **Audit Logs**: Monitor connections for unauthorized access attempts

## Troubleshooting

### Connection Refused
- Verify the server is running
- Confirm the correct port is being used
- Check firewall rules allow traffic on the specified port
- Ensure the binding address is correct

### Authentication Failed
- Verify the PSK matches exactly on both client and server (including spaces and case)
- Check for typos in the password

### Port Already in Use
- Check if another process is using the same port: `lsof -i :<port>` (Unix/Linux) or `netstat -ano | findstr :<port>` (Windows)
- Try a different port number

### Permission Denied
- Ports under 1024 require root/administrator privileges
- Use `sudo` on Linux/macOS or run as administrator on Windows
- Or switch to a port above 1024

## Certificate Generation

If you don't have TLS certificates, generate self-signed certificates for testing:

```bash
openssl req -x509 -newkey rsa:4096 -keyout server.key -out server.crt -days 365 -nodes
```

This generates:
- `server.crt` - Certificate file (365-day validity)
- `server.key` - Private key file

For production, use certificates from a trusted Certificate Authority (CA).

---

## Client Configuration

### Simple Remote SOCKS5 (Unencrypted)

For basic SOCKS5 proxy functionality without encryption:

```bash
python3 simple_remote_socks5.py --listen 0.0.0.0:1080
```

#### Simple SOCKS5 Parameters

- `--listen <address>:<port>`: SOCKS5 proxy address and port
  - `<address>`: IP address to bind to (e.g., `0.0.0.0` for all interfaces, `127.0.0.1` for local only)
  - `<port>`: Port number for SOCKS5 proxy (default SOCKS5 port is `1080`)

#### Simple SOCKS5 Example

```bash
python3 simple_remote_socks5.py --listen 0.0.0.0:1080
```

This creates a SOCKS5 proxy on all network interfaces on port `1080`.

**Note**: This version provides no encryption. Use only on trusted networks or for non-sensitive traffic.

---

### SOCKS5 Encrypted Proxy

To connect to a remote encrypted forwarder, use the SOCKS5 client:

```bash
python socks5_local_encrypted.py --listen 127.0.0.1:1080 --server your.remote.ip:8443 --psk "CorrectHorseBatteryStaple"
```

#### SOCKS5 Parameters

- `--listen <address>:<port>`: Local SOCKS5 proxy address and port
  - `<address>`: IP address to bind to (typically `127.0.0.1` for local-only access)
  - `<port>`: Port number for SOCKS5 proxy (default SOCKS5 port is `1080`)

- `--server <remote-ip>:<port>`: Remote forwarder server address and port
  - `<remote-ip>`: IP address or hostname of the remote forwarder server
  - `<port>`: Port the remote forwarder is listening on (e.g., `8443`)

- `--psk "<password>"`: Pre-shared key (must match the server's PSK exactly)

#### SOCKS5 Example

```bash
python socks5_local_encrypted.py --listen 127.0.0.1:1080 --server 203.0.113.50:8443 --psk "CorrectHorseBatteryStaple"
```

This creates a local SOCKS5 proxy on `127.0.0.1:1080` that tunnels through an encrypted connection to the remote forwarder at `203.0.113.50:8443`.

#### Using the SOCKS5 Proxy

Once the SOCKS5 client is running, configure your application to use:
- **SOCKS5 Proxy Host**: `127.0.0.1`
- **SOCKS5 Proxy Port**: `1080`

### Setup Workflow

1. Start the remote forwarder on your server:
   ```bash
   python remote_forwarder_encrypted.py --listen 0.0.0.0:8443 --psk "CorrectHorseBatteryStaple"
   ```

2. Start the SOCKS5 client on your local machine (or intermediate host):
   ```bash
   python socks5_local_encrypted.py --listen 127.0.0.1:1080 --server your.remote.ip:8443 --psk "CorrectHorseBatteryStaple"
   ```

3. Configure your applications to use the SOCKS5 proxy at `127.0.0.1:1080`

## Examples

### Remote Forwarder - Listen on localhost only (secure for local testing)
```bash
python remote_forwarder_encrypted.py --listen localhost:8443 --psk "MySecurePassword123!"
```

### Remote Forwarder - Listen on all interfaces with a different port
```bash
python remote_forwarder_encrypted.py --listen 0.0.0.0:9000 --psk "AnotherStrongKey456#"
```

### Remote Forwarder - Listen on a specific network interface
```bash
python remote_forwarder_encrypted.py --listen 192.168.1.100:8443 --psk "YetAnotherKey789$"
```

### SOCKS5 Client - Connect to remote forwarder with default settings
```bash
python socks5_local_encrypted.py --listen 127.0.0.1:1080 --server 192.168.1.100:8443 --psk "YetAnotherKey789$"
```

### TLS Server - Forward local HTTP to encrypted port
```bash
python server.py --listen 0.0.0.0:8443 --target 127.0.0.1:80 --cert server.crt --key server.key
```

### TLS Server - Forward to remote service
```bash
python server.py --listen 0.0.0.0:8443 --target example.com:443 --cert server.crt --key server.key
```

### TLS Server - Use custom port
```bash
python server.py --listen 0.0.0.0:9443 --target 192.168.1.100:8080 --cert server.crt --key server.key
```

## License

[Include appropriate license information]

## Support

For issues or questions, please refer to the project documentation or contact the development team.