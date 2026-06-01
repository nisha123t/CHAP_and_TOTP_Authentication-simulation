// server.c
// Compile: gcc server.c -o server -lcrypto -lmysqlclient
// Simple CHAP + mini-NTP + TOTP verify

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <time.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <openssl/md5.h>
#include <mysql/mysql.h>
#include <stdint.h>
#include <sys/time.h>
#include <openssl/hmac.h>
#include <fcntl.h>
#include <ctype.h>

#define PORT 3435
#define DB_HOST "localhost"
#define DB_USER "root"
#define DB_PASS "root"
#define DB_NAME "project"

typedef struct { uint64_t t1, t2, t3; } ntp;

// md5 helper
void md5_hash(const char *input, char *output_hex) {
    unsigned char digest[MD5_DIGEST_LENGTH];
    MD5((unsigned char*)input, strlen(input), digest);
    for (int i = 0; i < MD5_DIGEST_LENGTH; ++i) sprintf(output_hex + i * 2, "%02x", digest[i]);
    output_hex[32] = '\0';
}

// random challenge
void generate_challenge(char *out, size_t out_len) {
    const char charset[] = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789";
    int fd = open("/dev/urandom", O_RDONLY);
    if (fd < 0) { perror("open /dev/urandom"); exit(1); }
    unsigned char buf[256];
    ssize_t r = read(fd, buf, out_len - 1);
    if (r < 0) { perror("read urandom"); close(fd); exit(1); }
    for (size_t i = 0; i < out_len - 1; ++i) out[i] = charset[buf[i] % (sizeof(charset) - 1)];
    out[out_len - 1] = '\0';
    close(fd);
}

// base32 decode
int base32_decode(const char *encoded, unsigned char *result, int bufSize) {
    const char *base32_chars = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
    int buffer = 0, bitsLeft = 0, count = 0;
    for (const char *ptr = encoded; *ptr && count < bufSize; ++ptr) {
        char ch = toupper((unsigned char)*ptr);
        if (ch == ' ' || ch == '\t' || ch == '\n' || ch == '\r' || ch == '-') continue;
        const char *p = strchr(base32_chars, ch);
        if (!p) {
            if (ch == '=') break;
            continue;
        }
        buffer = (buffer << 5) | (p - base32_chars);
        bitsLeft += 5;
        if (bitsLeft >= 8) {
            result[count++] = (buffer >> (bitsLeft - 8)) & 0xFF;
            bitsLeft -= 8;
        }
    }
    return count;
}

// generate TOTP
uint32_t generate_totp(const char *secret, uint64_t time_sec) {
    unsigned char key[128]; memset(key,0,sizeof(key));
    int key_len = base32_decode(secret, key, sizeof(key));
    uint64_t timestep = time_sec / 30;
    unsigned char msg[8];
    for (int i = 7; i >= 0; --i) { msg[i] = timestep & 0xFF; timestep >>= 8; }
    unsigned char hash[EVP_MAX_MD_SIZE]; unsigned int hash_len = 0;
    HMAC(EVP_sha1(), key, key_len, msg, 8, hash, &hash_len);
    int offset = hash[hash_len - 1] & 0x0F;
    uint32_t bin = ((hash[offset] & 0x7F) << 24) |
                   ((hash[offset+1] & 0xFF) << 16) |
                   ((hash[offset+2] & 0xFF) << 8) |
                   (hash[offset+3] & 0xFF);
    return bin % 1000000;
}

int main() {
    MYSQL *conn = mysql_init(NULL);
    if (!mysql_real_connect(conn, DB_HOST, DB_USER, DB_PASS, DB_NAME, 0, NULL, 0)) {
        fprintf(stderr, "DB connect fail: %s\n", mysql_error(conn));
        return 1;
    }
    printf("[SERVER] Connected to MySQL '%s'.\n", DB_NAME);

    int sockfd = socket(AF_INET, SOCK_STREAM, 0);
    if (sockfd < 0) { perror("socket"); return 1; }
    struct sockaddr_in servaddr; memset(&servaddr,0,sizeof(servaddr));
    servaddr.sin_family = AF_INET; servaddr.sin_port = htons(PORT); servaddr.sin_addr.s_addr = INADDR_ANY;
    if (bind(sockfd, (struct sockaddr*)&servaddr, sizeof(servaddr)) < 0) { perror("bind"); return 1; }
    listen(sockfd, 5);
    printf("[SERVER] Listening on %d\n", PORT);

    while (1) {
        struct sockaddr_in cli; socklen_t len = sizeof(cli);
        int cfd = accept(sockfd, (struct sockaddr*)&cli, &len);
        if (cfd < 0) { perror("accept"); continue; }
        printf("\n[SERVER] Client connected from %s:%d\n", inet_ntoa(cli.sin_addr), ntohs(cli.sin_port));

        write(cfd, "SEND_ID", 8);
        char idbuf[64]; memset(idbuf,0,sizeof(idbuf));
        if (read(cfd, idbuf, sizeof(idbuf)-1) <= 0) { close(cfd); continue; }
        int uid = atoi(idbuf);
        printf("[SERVER] Received ID: %d\n", uid);

        char q[256]; snprintf(q,sizeof(q),"SELECT chap, totp FROM users WHERE id=%d LIMIT 1;", uid);
        if (mysql_query(conn, q)) { printf("MySQL query error: %s\n", mysql_error(conn)); write(cfd,"NO_USER",8); close(cfd); continue; }
        MYSQL_RES *res = mysql_store_result(conn);
        if (!res) { printf("MySQL store result fail\n"); write(cfd,"NO_USER",8); close(cfd); continue; }
        MYSQL_ROW row = mysql_fetch_row(res);
        if (!row) { printf("[SERVER] No such user %d\n", uid); write(cfd,"NO_USER",8); mysql_free_result(res); close(cfd); continue; }

        char dbchap[256]; char totp_secret[256];
        strncpy(dbchap, row[0] ? row[0] : "", sizeof(dbchap)-1);
        strncpy(totp_secret, row[1] ? row[1] : "", sizeof(totp_secret)-1);
        mysql_free_result(res);

        char challenge[33]; generate_challenge(challenge, sizeof(challenge));
        write(cfd, challenge, strlen(challenge)+1);
        printf("[SERVER] Sent challenge: %s\n", challenge);

        char resp[256]; memset(resp,0,sizeof(resp));
        if (read(cfd, resp, sizeof(resp)-1) <= 0) { close(cfd); continue; }
        char combo[512], expected[33]; snprintf(combo,sizeof(combo),"%s%s",challenge,dbchap);
        md5_hash(combo, expected);

        if (strcmp(expected, resp) != 0) {
            write(cfd, "CHAP_FAIL", 10);
            printf("[SERVER] CHAP FAIL for id %d\n", uid);
            close(cfd);
            continue;
        }

        write(cfd, "CHAP_OK", 8);
        printf("[SERVER] CHAP OK for id %d\n", uid);

        ntp pkt; memset(&pkt,0,sizeof(pkt));
        if (read(cfd, &pkt, sizeof(pkt)) != sizeof(pkt)) { close(cfd); continue; }
        struct timeval tv; gettimeofday(&tv, NULL);
        pkt.t2 = (uint64_t)tv.tv_sec * 1000000ULL + tv.tv_usec;
        gettimeofday(&tv, NULL);
        pkt.t3 = (uint64_t)tv.tv_sec * 1000000ULL + tv.tv_usec;
        write(cfd, &pkt, sizeof(pkt));

        char client_totp[32]; memset(client_totp,0,sizeof(client_totp));
        if (read(cfd, client_totp, sizeof(client_totp)-1) <= 0) { close(cfd); continue; }
        printf("[SERVER] Received client TOTP: '%s'\n", client_totp);

        time_t nowt; time(&nowt);
        printf("[SERVER] Server local time: %s", ctime(&nowt));

        int matched = 0;
        unsigned char key[64];
        int key_len = base32_decode(totp_secret, key, sizeof(key));

        if (key_len <= 0) {
            printf("[SERVER] Error decoding TOTP secret.\n");
        } else {
            for (int step = -1; step <= 1; ++step) {
                time_t tcheck = nowt + (step * 30);
                uint32_t code = generate_totp((const char*)totp_secret, (uint64_t)tcheck);
                uint32_t server_code = generate_totp((const char*)totp_secret, (uint64_t)tcheck);
                char code_str[16];
                snprintf(code_str, sizeof(code_str), "%06u", server_code);

                printf("[SERVER] Window %d => Server TOTP: %s\n", step, code_str);

                if (strcmp(code_str, client_totp) == 0) {
                    matched = 1;
                    printf("[SERVER] ✅ MATCH FOUND (window %d)\n", step);
                    break;
                }
            }
        }

        if (matched) {
            write(cfd, "TOTP_OK", 8);
            printf("[SERVER] Sent: TOTP_OK\n");
        } else {
            write(cfd, "TOTP_FAIL", 10);
            printf("[SERVER] Sent: TOTP_FAIL\n");
        }

        if (matched) {
            write(cfd, "TOTP_OK", 8);
            printf("TOTP_OK");
        }
        else {
            write(cfd, "TOTP_FAIL", 10);
            printf("TOTP_FAIL");
        }

        close(cfd);
    }

    mysql_close(conn);
    close(sockfd);
    return 0;
}
