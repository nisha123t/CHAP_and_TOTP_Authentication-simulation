// client.c
// Compile: gcc client.c -o client -lcrypto -lmysqlclient
// Usage: ./client <server_ip>

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <openssl/md5.h>
#include <stdint.h>               //for fixed width integer
#include <sys/time.h>           //gettimeofday()
#include <time.h>
#include <mysql/mysql.h>
#include <openssl/hmac.h>
#include <openssl/buffer.h>     //buffer handling in OpenSSL
#include <ctype.h>

#define PORT 3435
#define MAX 2048

typedef struct {
    uint64_t t1;       //client sends request to server
    uint64_t t2;       //server receives client’s request
    uint64_t t3;       //server replies to client
} ntp_packet;      //defining a packet for out mini-ntp implementation


//why uint64_t? unsigned 64-bit integer cus time in microseconds can get very large

// simple base32 decode for TOTP secret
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

// TOTP generation (RFC 6238)
uint32_t generate_totp(const char *secret, uint64_t time_sec) {
    unsigned char key[64];
    int key_len = base32_decode(secret, key, sizeof(key));
    uint64_t timestep = time_sec / 30;
    unsigned char msg[8];
    for (int i = 7; i >= 0; i--) { msg[i] = timestep & 0xFF; timestep >>= 8; }

    unsigned char hash[EVP_MAX_MD_SIZE];
    unsigned int hash_len;
    HMAC(EVP_sha1(), key, key_len, msg, 8, hash, &hash_len);

    int offset = hash[hash_len - 1] & 0x0F;
    uint32_t binary = ((hash[offset] & 0x7F) << 24) |
                      ((hash[offset + 1] & 0xFF) << 16) |
                      ((hash[offset + 2] & 0xFF) << 8) |
                      (hash[offset + 3] & 0xFF);
    return binary % 1000000;
}

void md5_hash(const char *input, char *output_hex) {
    unsigned char digest[MD5_DIGEST_LENGTH];
    MD5((unsigned char*)input, strlen(input), digest);
    for (int i = 0; i < MD5_DIGEST_LENGTH; ++i)
        sprintf(output_hex + i * 2, "%02x", digest[i]);
    output_hex[32] = '\0';
}

int main(int argc, char *argv[]) {
    if (argc != 2) { printf("Usage: %s <server_ip>\n", argv[0]); return 1; }

    int sockfd;
    struct sockaddr_in serv;
    char buffer[MAX];
    MYSQL *conn;
    MYSQL_RES *res;
    MYSQL_ROW row;

    sockfd = socket(AF_INET, SOCK_STREAM, 0);
    if (sockfd < 0) { perror("socket"); exit(1); }

    serv.sin_family = AF_INET;
    serv.sin_port = htons(PORT);
    serv.sin_addr.s_addr = inet_addr(argv[1]);

    if (connect(sockfd, (struct sockaddr*)&serv, sizeof(serv)) < 0) {
        perror("Connection failed"); exit(1);
    }
    printf("[CLIENT] Connected to server\n");

    memset(buffer, 0, sizeof(buffer));
    read(sockfd, buffer, sizeof(buffer)-1);
    printf("[CLIENT] Server: %s\n", buffer);

    if (strcmp(buffer,"SEND_ID")==0) {
        char id[32];
        printf("Enter your ID: ");
        fgets(id,sizeof(id),stdin);
        id[strcspn(id,"\n")]=0;
        write(sockfd,id,strlen(id)+1);

        memset(buffer,0,sizeof(buffer));
        read(sockfd,buffer,sizeof(buffer)-1);
        if(strcmp(buffer,"NO_USER")==0){printf("No such user\n");close(sockfd);return 0;}
        printf("[CLIENT] Challenge: %s\n",buffer);
        char challenge[256]; strcpy(challenge,buffer);
        char pass[256]; printf("Enter password: ");
        fgets(pass,sizeof(pass),stdin);
        pass[strcspn(pass,"\n")]=0;
        char combo[512],hash_hex[33];
        sprintf(combo,"%s%s",challenge,pass);
        md5_hash(combo,hash_hex);
        write(sockfd,hash_hex,strlen(hash_hex)+1);

        memset(buffer,0,sizeof(buffer));
        read(sockfd,buffer,sizeof(buffer)-1);
        if(strcmp(buffer,"CHAP_OK")==0){
            printf("[CLIENT] CHAP OK\n");

            // ---- FIXED NTP SYNC SECTION ----
            struct timeval now;
            ntp_packet pkt;
            gettimeofday(&now, NULL);
            pkt.t1 = (uint64_t)now.tv_sec * 1000000ULL + now.tv_usec;

            write(sockfd, &pkt, sizeof(pkt)); // send t1
            read(sockfd, &pkt, sizeof(pkt));  // get t2,t3

            gettimeofday(&now, NULL);
            uint64_t t4 = (uint64_t)now.tv_sec * 1000000ULL + now.tv_usec;

            double offset_us = ((double)((int64_t)pkt.t2 - (int64_t)pkt.t1) +
                                (double)((int64_t)pkt.t3 - (int64_t)t4)) / 2.0;

            uint64_t corrected_server_time_us = (uint64_t)((double)t4 + offset_us);
            time_t server_time_s = corrected_server_time_us / 1000000ULL;
            printf("[NTP] Estimated server time: %s", ctime(&server_time_s));
            // ---- END FIX ----

            // connect to db and get TOTP secret
            conn=mysql_init(NULL);
            if(!mysql_real_connect(conn,"localhost","root","root","project",0,NULL,0)){
                printf("DB conn fail\n");return 1;
            }
            char q[256]; sprintf(q,"SELECT totp FROM users WHERE id=%d;",atoi(id));
            if(mysql_query(conn,q)){printf("query fail\n");mysql_close(conn);return 1;}
            res=mysql_store_result(conn);
            row=mysql_fetch_row(res);
            if(!row){printf("No totp found\n");mysql_close(conn);return 1;}
            char secret[128]; strcpy(secret,row[0]);
            mysql_free_result(res);
            mysql_close(conn);

            // generate TOTP
            uint32_t totp=generate_totp(secret,server_time_s);
            printf("[CLIENT] Generated TOTP: %06u\n",totp);
            char totpstr[16]; sprintf(totpstr,"%06u",totp);
            write(sockfd,totpstr,strlen(totpstr)+1);

            memset(buffer,0,sizeof(buffer));
            read(sockfd,buffer,sizeof(buffer)-1);
            printf("[CLIENT] Server: %s\n",buffer);
        } else printf("[CLIENT] CHAP FAIL\n");
    }
    close(sockfd);
    return 0;
}
