#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <sys/socket.h>
#include <sys/types.h>
#include <signal.h>
#include <errno.h>
#include <time.h>
#include <pthread.h>
#include <openssl/ssl.h>
#include <openssl/err.h>
#include <openssl/x509.h>
#include <openssl/pem.h>
#include <openssl/bio.h>
#include <openssl/sha.h>
#include <openssl/crypto.h>
#include <json-c/json.h>  // Required for JSON handling

// Server settings
#define SERVER_PORT 8880
#ifndef CERT_FILE
#define CERT_FILE "server.crt"
#endif

#ifndef KEY_FILE
#define KEY_FILE "server.key"
#endif
#define MAX_CLIENTS 10
#define BUFFER_SIZE 4096

// User database (simplified for demo)
typedef struct {
    char username[64];
    char password_hash[65]; // SHA-256 hex string (64 chars + null)
    time_t created_at;
} User;

typedef struct {
    char device_id[64];
    char public_key[2048];
    char user_id[64];
    time_t last_login;
} Device;

User users[100];
Device devices[100];
int user_count = 0;
int device_count = 0;
pthread_mutex_t db_mutex = PTHREAD_MUTEX_INITIALIZER;

// Forward declarations
void handle_client(SSL* ssl, int client_fd);
void handle_login(SSL* ssl, json_object* request);
void handle_register(SSL* ssl, json_object* request);
void handle_status(SSL* ssl);
void send_response(SSL* ssl, const char* response);
char* get_cert_fingerprint(X509* cert);
void hash_password(const char* password, char* output);
int verify_password(const char* password, const char* hash);
void init_server(void);
void cleanup_server(void);
void error_exit(const char* message);

// Global SSL context
SSL_CTX* ssl_ctx;

int main(int argc, char** argv) {
    int server_fd, client_fd;
    struct sockaddr_in server_addr, client_addr;
    socklen_t client_len = sizeof(client_addr);
    SSL* ssl;
    pthread_t tid;

    // Initialize server
    init_server();

    // Create socket
    server_fd = socket(AF_INET, SOCK_STREAM, 0);
    if (server_fd < 0) {
        error_exit("Error creating socket");
    }

    // Set socket options
    int opt = 1;
    if (setsockopt(server_fd, SOL_SOCKET, SO_REUSEADDR, &opt, sizeof(opt)) < 0) {
        error_exit("Error setting socket options");
    }

    // Configure server address
    memset(&server_addr, 0, sizeof(server_addr));
    server_addr.sin_family = AF_INET;
    server_addr.sin_addr.s_addr = INADDR_ANY;
    server_addr.sin_port = htons(SERVER_PORT);

    // Bind socket
    if (bind(server_fd, (struct sockaddr*)&server_addr, sizeof(server_addr)) < 0) {
        error_exit("Error binding socket");
    }

    // Listen for connections
    if (listen(server_fd, MAX_CLIENTS) < 0) {
        error_exit("Error listening on socket");
    }

    printf("Server started on port %d\n", SERVER_PORT);
    printf("Using OpenSSL %s\n", OpenSSL_version(OPENSSL_VERSION));
    printf("Waiting for connections...\n");

    // Main server loop
    while (1) {
        // Accept client connection
        client_fd = accept(server_fd, (struct sockaddr*)&client_addr, &client_len);
        if (client_fd < 0) {
            perror("Error accepting connection");
            continue;
        }

        printf("Client connected from %s:%d\n",
               inet_ntoa(client_addr.sin_addr), ntohs(client_addr.sin_port));

        // Create new SSL connection
        ssl = SSL_new(ssl_ctx);
        if (!ssl) {
            fprintf(stderr, "Error creating SSL structure\n");
            close(client_fd);
            continue;
        }

        // Associate SSL with socket
        SSL_set_fd(ssl, client_fd);

        // Perform TLS handshake
        if (SSL_accept(ssl) <= 0) {
            fprintf(stderr, "SSL handshake failed\n");
            ERR_print_errors_fp(stderr);
            SSL_free(ssl);
            close(client_fd);
            continue;
        }

        printf("SSL connection using %s\n", SSL_get_cipher(ssl));

        // Create thread to handle client
        struct client_args {
            SSL* ssl;
            int client_fd;
        } *args = malloc(sizeof(struct client_args));
        args->ssl = ssl;
        args->client_fd = client_fd;

        pthread_create(&tid, NULL, (void* (*)(void*))handle_client, args);
        pthread_detach(tid);
    }

    // Cleanup (never reached in this example)
    close(server_fd);
    cleanup_server();

    return 0;
}

void init_server(void) {
    // Initialize OpenSSL
    SSL_library_init();
    OpenSSL_add_all_algorithms();
    SSL_load_error_strings();
    ERR_load_crypto_strings();

    // Create SSL context - TLS only
    ssl_ctx = SSL_CTX_new(TLS_server_method());
    if (!ssl_ctx) {
        error_exit("Error creating SSL context");
    }

    // Set OpenSSL options
    SSL_CTX_set_options(ssl_ctx, SSL_OP_NO_SSLv2 | SSL_OP_NO_SSLv3 | SSL_OP_NO_TLSv1 |
                         SSL_OP_NO_TLSv1_1 | SSL_OP_NO_TLSv1_2);

    // Force TLS 1.3 only
    if (SSL_CTX_set_min_proto_version(ssl_ctx, TLS1_3_VERSION) != 1) {
        error_exit("Error setting minimum TLS version");
    }

    // Set the key and cert
    if (SSL_CTX_use_certificate_file(ssl_ctx, CERT_FILE, SSL_FILETYPE_PEM) <= 0) {
        error_exit("Error loading certificate");
    }

    if (SSL_CTX_use_PrivateKey_file(ssl_ctx, KEY_FILE, SSL_FILETYPE_PEM) <= 0) {
        error_exit("Error loading private key");
    }

    // Verify private key
    if (!SSL_CTX_check_private_key(ssl_ctx)) {
        error_exit("Private key does not match certificate");
    }

    // Set cipher list (TLS 1.3 ciphers)
    if (!SSL_CTX_set_ciphersuites(ssl_ctx, "TLS_AES_256_GCM_SHA384:TLS_CHACHA20_POLY1305_SHA256:TLS_AES_128_GCM_SHA256")) {
        error_exit("Error setting cipher suites");
    }

    printf("Server initialized with TLS 1.3 only\n");
}

void cleanup_server(void) {
    // Free the SSL context
    if (ssl_ctx) {
        SSL_CTX_free(ssl_ctx);
    }

    // Cleanup OpenSSL
    EVP_cleanup();
    CRYPTO_cleanup_all_ex_data();
    ERR_free_strings();
}

void error_exit(const char* message) {
    perror(message);
    ERR_print_errors_fp(stderr);
    exit(EXIT_FAILURE);
}

void handle_client(SSL* ssl, int client_fd) {
    char buffer[BUFFER_SIZE];
    int bytes;

    // Read request
    bytes = SSL_read(ssl, buffer, sizeof(buffer) - 1);
    if (bytes <= 0) {
        fprintf(stderr, "Error reading from client\n");
        goto cleanup;
    }

    // Ensure null termination
    buffer[bytes] = '\0';

    // Parse HTTP request
    char* method = strtok(buffer, " ");
    char* path = strtok(NULL, " ");

    if (!method || !path) {
        fprintf(stderr, "Invalid HTTP request\n");
        goto cleanup;
    }

    printf("Received %s request for %s\n", method, path);

    // Find content length
    int content_length = 0;
    char* content = NULL;
    char* header = strstr(buffer, "Content-Length: ");
    if (header) {
        sscanf(header, "Content-Length: %d", &content_length);

        // Find the request body
        content = strstr(buffer, "\r\n\r\n");
        if (content) {
            content += 4; // Move past \r\n\r\n

            // If we don't have the complete body yet, read more
            int body_bytes = bytes - (content - buffer);
            if (body_bytes < content_length) {
                // Read remaining bytes
                char* temp_buffer = malloc(content_length - body_bytes + 1);
                int remaining = SSL_read(ssl, temp_buffer, content_length - body_bytes);
                if (remaining > 0) {
                    temp_buffer[remaining] = '\0';
                    strcat(content, temp_buffer);
                }
                free(temp_buffer);
            }
        }
    }

    // Handle different endpoints
    if (strcmp(method, "GET") == 0 && strcmp(path, "/api/status") == 0) {
        handle_status(ssl);
    } else if (strcmp(method, "POST") == 0 && strcmp(path, "/api/login") == 0) {
        if (content && content_length > 0) {
            // Parse JSON request
            json_object* request = json_tokener_parse(content);
            if (request) {
                handle_login(ssl, request);
                json_object_put(request); // Free JSON object
            } else {
                // Invalid JSON
                const char* response = "HTTP/1.1 400 Bad Request\r\n"
                                     "Content-Type: application/json\r\n"
                                     "Connection: close\r\n\r\n"
                                     "{\"message\":\"Invalid JSON request\"}";
                send_response(ssl, response);
            }
        } else {
            // No request body
            const char* response = "HTTP/1.1 400 Bad Request\r\n"
                                 "Content-Type: application/json\r\n"
                                 "Connection: close\r\n\r\n"
                                 "{\"message\":\"Request body required\"}";
            send_response(ssl, response);
        }
    } else if (strcmp(method, "POST") == 0 && strcmp(path, "/api/register") == 0) {
        if (content && content_length > 0) {
            // Parse JSON request
            json_object* request = json_tokener_parse(content);
            if (request) {
                handle_register(ssl, request);
                json_object_put(request); // Free JSON object
            } else {
                // Invalid JSON
                const char* response = "HTTP/1.1 400 Bad Request\r\n"
                                     "Content-Type: application/json\r\n"
                                     "Connection: close\r\n\r\n"
                                     "{\"message\":\"Invalid JSON request\"}";
                send_response(ssl, response);
            }
        } else {
            // No request body
            const char* response = "HTTP/1.1 400 Bad Request\r\n"
                                 "Content-Type: application/json\r\n"
                                 "Connection: close\r\n\r\n"
                                 "{\"message\":\"Request body required\"}";
            send_response(ssl, response);
        }
    } else {
        // Endpoint not found
        const char* response = "HTTP/1.1 404 Not Found\r\n"
                             "Content-Type: application/json\r\n"
                             "Connection: close\r\n\r\n"
                             "{\"message\":\"Endpoint not found\"}";
        send_response(ssl, response);
    }

cleanup:
    // Cleanup
    SSL_shutdown(ssl);
    SSL_free(ssl);
    close(client_fd);
}

void handle_login(SSL* ssl, json_object* request) {
    json_object* username_obj = NULL;
    json_object* password_obj = NULL;
    json_object* device_id_obj = NULL;
    json_object* public_key_obj = NULL;

    // Extract fields from request
    if (!json_object_object_get_ex(request, "username", &username_obj) ||
        !json_object_object_get_ex(request, "password", &password_obj) ||
        !json_object_object_get_ex(request, "deviceId", &device_id_obj)) {

        // Missing required fields
        const char* response = "HTTP/1.1 400 Bad Request\r\n"
                             "Content-Type: application/json\r\n"
                             "Connection: close\r\n\r\n"
                             "{\"message\":\"Missing required fields\"}";
        send_response(ssl, response);
        return;
    }

    const char* username = json_object_get_string(username_obj);
    const char* password = json_object_get_string(password_obj);
    const char* device_id = json_object_get_string(device_id_obj);

    // Check if public key is provided
    const char* public_key = NULL;
    if (json_object_object_get_ex(request, "publicKey", &public_key_obj)) {
        public_key = json_object_get_string(public_key_obj);
    }

    // Lock database for thread safety
    pthread_mutex_lock(&db_mutex);

    // Find user
    int found = 0;
    int user_index = -1;

    for (int i = 0; i < user_count; i++) {
        if (strcmp(users[i].username, username) == 0) {
            found = 1;
            user_index = i;
            break;
        }
    }

    if (!found || !verify_password(password, users[user_index].password_hash)) {
        pthread_mutex_unlock(&db_mutex);

        // Invalid credentials
        const char* response = "HTTP/1.1 401 Unauthorized\r\n"
                             "Content-Type: application/json\r\n"
                             "Connection: close\r\n\r\n"
                             "{\"message\":\"Invalid credentials\"}";
        send_response(ssl, response);
        return;
    }

    // Find or register device
    int device_found = 0;
    int device_index = -1;

    for (int i = 0; i < device_count; i++) {
        if (strcmp(devices[i].user_id, username) == 0 &&
            strcmp(devices[i].device_id, device_id) == 0) {
            device_found = 1;
            device_index = i;
            break;
        }
    }

    if (!device_found) {
        // Register new device
        if (device_count < 100) {
            strcpy(devices[device_count].user_id, username);
            strcpy(devices[device_count].device_id, device_id);

            if (public_key) {
                strcpy(devices[device_count].public_key, public_key);
            } else {
                strcpy(devices[device_count].public_key, "");
            }

            devices[device_count].last_login = time(NULL);
            device_index = device_count;
            device_count++;

            printf("New device registered for %s: %.8s...\n", username, device_id);
        }
    } else {
        // Update existing device
        devices[device_index].last_login = time(NULL);

        if (public_key && strcmp(devices[device_index].public_key, public_key) != 0) {
            strcpy(devices[device_index].public_key, public_key);
            printf("Updated public key for device: %.8s...\n", device_id);
        }
    }

    pthread_mutex_unlock(&db_mutex);

    // Generate simple token (in a real app, use JWT)
    char token[128];
    snprintf(token, sizeof(token), "%s-%s-%ld", username, device_id, time(NULL));

    // Build JSON response
    json_object* response_obj = json_object_new_object();
    json_object_object_add(response_obj, "token", json_object_new_string(token));
    json_object_object_add(response_obj, "username", json_object_new_string(username));

    const char* json_response = json_object_to_json_string(response_obj);

    // Build HTTP response
    char http_response[BUFFER_SIZE];
    snprintf(http_response, sizeof(http_response),
            "HTTP/1.1 200 OK\r\n"
            "Content-Type: application/json\r\n"
            "Connection: close\r\n"
            "Content-Length: %zu\r\n\r\n"
            "%s", strlen(json_response), json_response);

    send_response(ssl, http_response);

    json_object_put(response_obj); // Free JSON object

    printf("User logged in: %s\n", username);
}

void handle_register(SSL* ssl, json_object* request) {
    json_object* username_obj = NULL;
    json_object* password_obj = NULL;
    json_object* device_id_obj = NULL;
    json_object* public_key_obj = NULL;

    // Extract fields from request
    if (!json_object_object_get_ex(request, "username", &username_obj) ||
        !json_object_object_get_ex(request, "password", &password_obj) ||
        !json_object_object_get_ex(request, "deviceId", &device_id_obj)) {

        // Missing required fields
        const char* response = "HTTP/1.1 400 Bad Request\r\n"
                             "Content-Type: application/json\r\n"
                             "Connection: close\r\n\r\n"
                             "{\"message\":\"Missing required fields\"}";
        send_response(ssl, response);
        return;
    }

    const char* username = json_object_get_string(username_obj);
    const char* password = json_object_get_string(password_obj);
    const char* device_id = json_object_get_string(device_id_obj);

    // Check if public key is provided
    const char* public_key = NULL;
    if (json_object_object_get_ex(request, "publicKey", &public_key_obj)) {
        public_key = json_object_get_string(public_key_obj);
    }

    // Lock database for thread safety
    pthread_mutex_lock(&db_mutex);

    // Check if username already exists
    for (int i = 0; i < user_count; i++) {
        if (strcmp(users[i].username, username) == 0) {
            pthread_mutex_unlock(&db_mutex);

            // Username already taken
            const char* response = "HTTP/1.1 400 Bad Request\r\n"
                                 "Content-Type: application/json\r\n"
                                 "Connection: close\r\n\r\n"
                                 "{\"success\":false,\"message\":\"Username already exists\"}";
            send_response(ssl, response);
            return;
        }
    }

    // Check if we can add more users
    if (user_count >= 100) {
        pthread_mutex_unlock(&db_mutex);

        // User limit reached
        const char* response = "HTTP/1.1 503 Service Unavailable\r\n"
                             "Content-Type: application/json\r\n"
                             "Connection: close\r\n\r\n"
                             "{\"success\":false,\"message\":\"User limit reached\"}";
        send_response(ssl, response);
        return;
    }

    // Create new user
    strcpy(users[user_count].username, username);
    hash_password(password, users[user_count].password_hash);
    users[user_count].created_at = time(NULL);

    // Register device
    strcpy(devices[device_count].user_id, username);
    strcpy(devices[device_count].device_id, device_id);

    if (public_key) {
        strcpy(devices[device_count].public_key, public_key);
    } else {
        strcpy(devices[device_count].public_key, "");
    }

    devices[device_count].last_login = time(NULL);

    user_count++;
    device_count++;

    pthread_mutex_unlock(&db_mutex);

    // Build response
    const char* response = "HTTP/1.1 201 Created\r\n"
                         "Content-Type: application/json\r\n"
                         "Connection: close\r\n\r\n"
                         "{\"success\":true,\"message\":\"Registration successful\"}";
    send_response(ssl, response);

    printf("User registered: %s\n", username);
    printf("Device registered for %s: %.8s...\n", username, device_id);
}

void handle_status(SSL* ssl) {
    // Get SSL session
    SSL_SESSION* session = SSL_get_session(ssl);

    // Get peer certificate
    X509* cert = SSL_get_certificate(ssl);
    char* fingerprint = get_cert_fingerprint(cert);

    // Get protocol and cipher
    const char* protocol = SSL_get_version(ssl);
    const char* cipher = SSL_get_cipher(ssl);

    // Get current time
    time_t now = time(NULL);
    char time_str[64];
    strftime(time_str, sizeof(time_str), "%Y-%m-%dT%H:%M:%SZ", gmtime(&now));

    // Build JSON response
    json_object* response_obj = json_object_new_object();
    json_object_object_add(response_obj, "status", json_object_new_string("online"));
    json_object_object_add(response_obj, "serverTime", json_object_new_string(time_str));

    // Add TLS information
    json_object* tls_obj = json_object_new_object();
    json_object_object_add(tls_obj, "protocol", json_object_new_string(protocol));
    json_object_object_add(tls_obj, "cipher", json_object_new_string(cipher));

    // Add certificate info if available
    if (fingerprint) {
        json_object_object_add(tls_obj, "certificateFingerprint", json_object_new_string(fingerprint));
        free(fingerprint);
    }

    json_object_object_add(response_obj, "tls", tls_obj);

    const char* json_response = json_object_to_json_string(response_obj);

    // Build HTTP response
    char http_response[BUFFER_SIZE];
    snprintf(http_response, sizeof(http_response),
            "HTTP/1.1 200 OK\r\n"
            "Content-Type: application/json\r\n"
            "Connection: close\r\n"
            "Content-Length: %zu\r\n\r\n"
            "%s", strlen(json_response), json_response);

    send_response(ssl, http_response);

    json_object_put(response_obj); // Free JSON object
}

void send_response(SSL* ssl, const char* response) {
    int len = strlen(response);
    int total = 0;
    int sent;

    // Send all data
    while (total < len) {
        sent = SSL_write(ssl, response + total, len - total);
        if (sent <= 0) {
            // Handle error
            fprintf(stderr, "Error sending response\n");
            break;
        }
        total += sent;
    }
}

char* get_cert_fingerprint(X509* cert) {
    if (!cert) {
        return NULL;
    }

    unsigned char md[EVP_MAX_MD_SIZE];
    unsigned int n;

    if (!X509_digest(cert, EVP_sha256(), md, &n)) {
        return NULL;
    }

    char* fingerprint = malloc(n * 3);
    if (!fingerprint) {
        return NULL;
    }

    for (unsigned int i = 0; i < n; i++) {
        sprintf(fingerprint + i * 3, "%02X:", md[i]);
    }
    fingerprint[n * 3 - 1] = '\0'; // Replace last ':' with null terminator

    return fingerprint;
}

void hash_password(const char* password, char* output) {
    unsigned char hash[SHA256_DIGEST_LENGTH];
    SHA256_CTX sha256;
    SHA256_Init(&sha256);
    SHA256_Update(&sha256, password, strlen(password));
    SHA256_Final(hash, &sha256);

    for (int i = 0; i < SHA256_DIGEST_LENGTH; i++) {
        sprintf(output + (i * 2), "%02x", hash[i]);
    }
    output[64] = '\0';
}

int verify_password(const char* password, const char* hash) {
    char password_hash[65];
    hash_password(password, password_hash);
    return strcmp(password_hash, hash) == 0;
}