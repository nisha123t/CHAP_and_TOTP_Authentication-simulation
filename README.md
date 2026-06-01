# Network Authentication System - Computer Networks Project

## Overview
This is a secure client-server authentication system implementing multiple security protocols and authentication mechanisms. It combines CHAP (Challenge Handshake Authentication Protocol), mini-NTP (Network Time Protocol), and TOTP (Time-based One-Time Password) for robust user authentication and time synchronization.

## Features

### 1. **CHAP Authentication**
- Challenge Handshake Authentication Protocol for secure password verification
- Server sends a random challenge to the client
- Client responds with MD5 hash of challenge + password
- Server validates the response without transmitting the password in plaintext

### 2. **Mini-NTP Implementation**
- Timestamps at three critical points:
  - `t1`: Client sends request to server
  - `t2`: Server receives client's request
  - `t3`: Server replies to client
- Enables time synchronization and network delay measurement
- Uses 64-bit unsigned integers for microsecond precision

### 3. **TOTP Authentication**
- RFC 6238 compliant Time-based One-Time Password generation
- HMAC-SHA1 based authentication
- Base32 decoding for secret key handling
- 30-second time window for OTP validity
- Additional 2FA layer for enhanced security

### 4. **MySQL Database Integration**
- Stores user credentials and TOTP secrets
- Server-side database for credential validation
- Supports persistent user management

## Technical Stack

- **Language**: C
- **Protocols**: TCP/IP sockets, CHAP, NTP, TOTP
- **Cryptography**: OpenSSL (MD5, HMAC-SHA1)
- **Database**: MySQL
- **Platform**: Linux/Unix

## Prerequisites

### Required Libraries
- OpenSSL development libraries (`libssl-dev`)
- MySQL development libraries (`libmysqlclient-dev`)
- GCC compiler
- Standard C library

### Installation (Ubuntu/Debian)
```bash
sudo apt-get install libssl-dev libmysqlclient-dev gcc
```

### Database Setup
1. Create MySQL database:
```sql
CREATE DATABASE project;
USE project;

CREATE TABLE users (
    id INT PRIMARY KEY AUTO_INCREMENT,
    username VARCHAR(50) UNIQUE,
    password_hash VARCHAR(32),
    totp_secret VARCHAR(32)
);
```

2. Update credentials in `server.c`:
```c
#define DB_HOST "localhost"
#define DB_USER "root"
#define DB_PASS "root"
#define DB_NAME "project"
```

## Compilation

### Compile Server
```bash
gcc server.c -o server -lcrypto -lmysqlclient
```

### Compile Client
```bash
gcc client.c -o client -lcrypto -lmysqlclient
```

## Usage

### Start Server
```bash
./server
```
The server will:
- Connect to MySQL database
- Listen on port `3435`
- Accept client connections
- Perform CHAP authentication
- Verify TOTP tokens

### Connect Client
```bash
./client <server_ip>
```

**Example:**
```bash
./client 127.0.0.1
```

The client will:
- Connect to server on port `3435`
- Send username and TOTP token
- Perform CHAP challenge-response
- Measure NTP timestamps
- Display authentication result

## Network Communication Flow

```
CLIENT                              SERVER
   |                                  |
   |-- Connect (TCP) ----------------->|
   |                                  |
   |<-- Challenge (random string) ----|
   |                                  |
   |-- Response (CHAP hash) --------->|
   |                                  |
   |-- Username + TOTP Token -------->|
   |                                  |
   |<-- Auth Result + NTP Timestamps -|
```

## Configuration

### Port Number
```c
#define PORT 3435
```
Change in both `client.c` and `server.c` to use a different port.

### Buffer Size
```c
#define MAX 2048
```
Adjust maximum message buffer size as needed.

## Security Features

✅ **Challenge-Response Authentication**: Prevents password sniffing  
✅ **TOTP 2FA**: Time-based one-time passwords for additional security  
✅ **MD5 Hashing**: Password hashing and challenge verification  
✅ **HMAC-SHA1**: Cryptographically secure token generation  
✅ **Random Challenges**: Cryptographically random using `/dev/urandom`  
✅ **Time Synchronization**: NTP for accurate timestamp validation  

## Key Functions

### Server (`server.c`)
- `md5_hash()`: Generate MD5 hash of input
- `generate_challenge()`: Create random challenge using `/dev/urandom`
- `base32_decode()`: Decode TOTP secret key
- `generate_totp()`: Generate time-based one-time password (RFC 6238)

### Client (`client.c`)
- `base32_decode()`: Decode TOTP secret
- `generate_totp()`: Generate OTP for authentication
- `md5_hash()`: Hash challenge with password
- NTP timestamp tracking for network timing

## Database Schema

```
users table:
├── id (INT, PK)
├── username (VARCHAR 50, UNIQUE)
├── password_hash (VARCHAR 32) - MD5 hash of password
└── totp_secret (VARCHAR 32) - Base32 encoded secret key
```

## Error Handling

The system handles:
- Connection failures
- Database connection errors
- Invalid credentials
- TOTP token expiration
- Socket communication errors
- File access errors for random generation

## Limitations & Future Improvements

- Single-threaded server (handles one client at a time)
- MD5 hash (considered weak; consider SHA-256 for production)
- Hardcoded database credentials
- No encryption on communication channel (consider TLS/SSL)
- No session management

## Testing

1. Verify MySQL is running
2. Insert test user in database:
```sql
INSERT INTO users (username, password_hash, totp_secret)
VALUES ('testuser', MD5('password123'), 'JBSWY3DPEBLW64TMMQ======');
```

3. Start server: `./server`
4. Run client: `./client 127.0.0.1`
5. Verify authentication messages

## References

- [RFC 6238 - TOTP](https://tools.ietf.org/html/rfc6238)
- [RFC 1994 - CHAP](https://tools.ietf.org/html/rfc1994)
- [RFC 5905 - NTP](https://tools.ietf.org/html/rfc5905)
- [OpenSSL Documentation](https://www.openssl.org/)
- [MySQL C API](https://dev.mysql.com/doc/c-api/8.0/en/)

## Author
Nisha T
Computer Networks Sem-3 Project

## License
Educational Use Only
