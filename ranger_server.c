#include "database.h"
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
#include <openssl/provider.h>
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
#define BUFFER_SIZE 8192

#define REDIS_HOST "127.0.0.1"
#define REDIS_PORT 6379
#define REDIS_PASSWORD NULL

/** \brief The initialization function of oqsprovider. */
extern OSSL_provider_init_fn oqs_provider_init;

/** \brief Name of the oqsprovider. */
static const char *kOQSProviderName = "oqsprovider";

#define maxUsernameLen 50
#define maxUUIDLen 50
typedef struct {
    SSL* ssl;
    int client_fd;
    char username[maxUsernameLen];
    char deviceID[maxUUIDLen];

} Client_args;

// Forward declarations
void* handle_protocol_client(void* arg);
json_object* handle_protocol_status(Client_args* args, json_object* request);
json_object* handle_protocol_login(Client_args* args, json_object* request);
json_object* handle_protocol_register(Client_args* args, json_object* request);
json_object* handle_protocol_register_prekeys(Client_args* args, json_object* request);
json_object* handle_protocol_get_prekeys(Client_args* args, json_object* request);
json_object* handle_protocol_send_message(Client_args* args, json_object* request);
json_object* handle_protocol_get_prekey_count(Client_args* args, json_object* request);
json_object* handle_protocol_get_messages(Client_args* args, json_object* request);
char* get_cert_fingerprint(X509* cert);
void hash_password(const char* password, char* output);
int verify_password(const char* password, const char* hash);
void init_server(void);
void cleanup_server(void);
void error_exit(const char* message);

// Global SSL context
OSSL_LIB_CTX *lib_ctx;
SSL_CTX* ssl_ctx;

static int load_oqs_provider(OSSL_LIB_CTX *libctx)
{
    OSSL_PROVIDER *provider;
    int ret;

    ret = OSSL_PROVIDER_available(libctx, kOQSProviderName);
    if (ret != 0) {
        fprintf(stderr,
                "`OSSL_PROVIDER_available` returned %i, but 0 was expected\n",
                ret);
        return -1;
    }

    ret = OSSL_PROVIDER_add_builtin(libctx, kOQSProviderName,
                                    oqs_provider_init);
    if (ret != 1) {
        fprintf(stderr,
                "`OSSL_PROVIDER_add_builtin` failed with returned code %i\n",
                ret);
        return -1;
    }

    provider = OSSL_PROVIDER_load(libctx, kOQSProviderName);
    if (provider == NULL) {
        fputs("`OSSL_PROVIDER_load` failed\n", stderr);
        return -1;
    }

    ret = OSSL_PROVIDER_available(libctx, kOQSProviderName);
    if (ret != 1) {
        fprintf(stderr,
                "`OSSL_PROVIDER_available` returned %i, but 0 was expected\n",
                ret);
        return -1;
    }

    return 0;
}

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

        printf("Client connecting from %s:%d\n",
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
        Client_args *args = malloc(sizeof(Client_args));
        args->ssl = ssl;
        args->client_fd = client_fd;

        pthread_create(&tid, NULL, (void* (*)(void*))handle_protocol_client, args);
        pthread_detach(tid);
    }

    // Cleanup (never reached in this example)
    close(server_fd);
    cleanup_server();

    return 0;
}
void init_server(void) {
    // Initialize OpenSSL
    lib_ctx = OSSL_LIB_CTX_new();
    if (lib_ctx == NULL) {
        error_exit("OSSL_LIB_CTX_new` failed. Cannot initialize OpenSSL.");
    }

    if (load_oqs_provider(lib_ctx) != 0) {
        error_exit("`load_oqs_provider` failed. Dumping OpenSSL error queue.");
    }
    // SSL_library_init();
    // OpenSSL_add_all_algorithms();
    // SSL_load_error_strings();
    // ERR_load_crypto_strings();

    // Create SSL context - TLS only
    ssl_ctx = SSL_CTX_new_ex(lib_ctx,NULL,TLS_server_method());
    if (!ssl_ctx) {
        error_exit("Error creating SSL context");
    }

    if (SSL_CTX_set1_groups_list(ssl_ctx, "p384_mlkem768") != 1) {
        error_exit("Error setting groups list for key exchange");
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

    if (!SSL_CTX_set_ciphersuites(ssl_ctx, "TLS_AES_256_GCM_SHA384")) {
        error_exit("Error setting cipher suites");
    }

    printf("Server initialized with TLS 1.3 only\n");

    // Initialize database connection
    if (!db_init(REDIS_HOST, REDIS_PORT, REDIS_PASSWORD)) {
        fprintf(stderr, "Database connection error: %s\n", db_get_last_error());
        exit(EXIT_FAILURE);
    }

    printf("Connected to database server at %s:%d\n", REDIS_HOST, REDIS_PORT);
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

    // Close database connection
    db_cleanup();
}


void error_exit(const char* message) {
    perror(message);
    ERR_print_errors_fp(stderr);
    exit(EXIT_FAILURE);
}

/**
 * Verify an ECDSA signature using a public key stored in memory
 *
 * @param data              Pointer to the data that was signed
 * @param data_len          Length of the data
 * @param signature_b64     Base64-encoded signature string
 * @param public_key_b64    Base64-encoded public key as a C string (null-terminated)
 *
 * @return                  1 if signature valid, 0 if invalid, -1 on error
 */
int verify_ecdsa_signature(const char *data, size_t data_len,
                           const char *signature_b64, const char *public_key_b64) {
    int result = -1;
    EVP_PKEY *pkey = NULL;
    EVP_MD_CTX *md_ctx = NULL;
    unsigned char *decoded_sig = NULL;
    unsigned char *decoded_key = NULL;
    size_t decoded_sig_len = 0;
    size_t decoded_key_len = 0;
    BIO *bio = NULL;

    // Decode base64 public key
    decoded_key = OPENSSL_malloc(EVP_DECODE_LENGTH(strlen(public_key_b64)));
    if (!decoded_key) {
        fprintf(stderr, "Memory allocation error for key\n");
        goto cleanup;
    }

    EVP_ENCODE_CTX *key_decode_ctx = EVP_ENCODE_CTX_new();
    int key_decoded_len = 0, key_final_len = 0;

    EVP_DecodeInit(key_decode_ctx);
    EVP_DecodeUpdate(key_decode_ctx, decoded_key, &key_decoded_len,
                   (const unsigned char*)public_key_b64, strlen(public_key_b64));
    EVP_DecodeFinal(key_decode_ctx, decoded_key + key_decoded_len, &key_final_len);
    EVP_ENCODE_CTX_free(key_decode_ctx);

    decoded_key_len = key_decoded_len + key_final_len;

    // Create BIO from decoded key data
    bio = BIO_new_mem_buf(decoded_key, decoded_key_len);
    if (!bio) {
        fprintf(stderr, "Error creating BIO: %s\n",
                ERR_error_string(ERR_get_error(), NULL));
        goto cleanup;
    }

    // Create a public key from the decoded data
    pkey = d2i_PUBKEY_bio(bio, NULL);
    if (!pkey) {
        fprintf(stderr, "Error reading public key: %s\n",
                ERR_error_string(ERR_get_error(), NULL));
        goto cleanup;
    }
    // Decode base64 signature
    decoded_sig = OPENSSL_malloc(EVP_DECODE_LENGTH(strlen(signature_b64)));
    if (!decoded_sig) {
        fprintf(stderr, "Memory allocation error\n");
        goto cleanup;
    }

    EVP_ENCODE_CTX *decode_ctx = EVP_ENCODE_CTX_new();
    int decoded_len = 0, final_len = 0;

    EVP_DecodeInit(decode_ctx);
    EVP_DecodeUpdate(decode_ctx, decoded_sig, &decoded_len,
                    (const unsigned char*)signature_b64, strlen(signature_b64));
    EVP_DecodeFinal(decode_ctx, decoded_sig + decoded_len, &final_len);
    EVP_ENCODE_CTX_free(decode_ctx);

    decoded_sig_len = decoded_len + final_len;

    // Create verification context
    md_ctx = EVP_MD_CTX_new();
    if (!md_ctx) {
        fprintf(stderr, "Error creating verification context\n");
        goto cleanup;
    }

    // Initialize verification
    if (EVP_DigestVerifyInit(md_ctx, NULL, EVP_sha256(), NULL, pkey) != 1) {
        fprintf(stderr, "Error initializing verification: %s\n",
                ERR_error_string(ERR_get_error(), NULL));
        goto cleanup;
    }

    // Update with data
    if (EVP_DigestVerifyUpdate(md_ctx, data, data_len) != 1) {
        fprintf(stderr, "Error updating verification: %s\n",
                ERR_error_string(ERR_get_error(), NULL));
        goto cleanup;
    }

    // Verify signature
    int verify_result = EVP_DigestVerifyFinal(md_ctx, decoded_sig, decoded_sig_len);
    if (verify_result == 1) {
        // Signature is valid
        result = 1;
    } else if (verify_result == 0) {
        // Signature is invalid
        result = 0;
    } else {
        // Error during verification
        fprintf(stderr, "Error verifying signature: %s\n",
                ERR_error_string(ERR_get_error(), NULL));
        result = -1;
    }

cleanup:
    if (bio) BIO_free(bio);
    if (pkey) EVP_PKEY_free(pkey);
    if (md_ctx) EVP_MD_CTX_free(md_ctx);
    if (decoded_sig) OPENSSL_free(decoded_sig);
    if (decoded_key) OPENSSL_free(decoded_key);
    return result;
}

// Example usage with your JSON verification
int verify_json_with_ecdsa(json_object *request, const char *public_key_b64) {


    json_object *signature_obj;
    if (!json_object_object_get_ex(request, "signature", &signature_obj)) {
        return -1; // Missing signature field
    }
    const char *signature = json_object_get_string(signature_obj);
    json_object *duplicate_obj = NULL;
    // Create a deep copy
    int rc = json_object_deep_copy(request, &duplicate_obj, NULL);
    if (rc != 0 || duplicate_obj == NULL) {
        // Error handling
        fprintf(stderr, "Failed to create duplicate JSON object\n");
        return -1;
    }
    json_object_object_del(duplicate_obj, "signature");
    // Convert data to string
    const char *verify_data = json_object_to_json_string_ext(duplicate_obj, JSON_C_TO_STRING_PLAIN);

    // Verify signature
    int result = verify_ecdsa_signature(verify_data, strlen(verify_data), signature, public_key_b64);

    if (result != 1) {
        fprintf(stderr, "Failed to verify signature with code %d \n", result);
    }
    json_object_put(duplicate_obj);
    return result;
}
json_object* read_protocol_message(SSL* ssl) {
    unsigned char length_buffer[4];
    int bytes_read = 0;
    // fprintf(stderr, "Reading...\n");
    // Read message length (4 bytes)
    while (bytes_read < 4) {
        int result = SSL_read(ssl, length_buffer + bytes_read, 4 - bytes_read);
        if (result <= 0) {
            int ssl_err = SSL_get_error(ssl, result);


            if (ssl_err == SSL_ERROR_WANT_READ || ssl_err == SSL_ERROR_WANT_WRITE) {
                // Non-blocking operation would block, try again
                fprintf(stderr, "SSL operation would block, retrying...\n");
                usleep(10000); // Sleep 10ms before retrying
                continue;
            }
            if (ssl_err == SSL_ERROR_ZERO_RETURN) {
                fprintf(stderr, "Client closed connection.\n");
                SSL_shutdown(ssl);
                SSL_free(ssl);
                return NULL;
            }
            // For other errors, get detailed information
            unsigned long error_code = ERR_get_error();
            char error_string[256];
            ERR_error_string_n(error_code, error_string, sizeof(error_string));
            fprintf(stderr, "Error reading message length: %d\n", ssl_err);
            fprintf(stderr, "Detailed SSL error: %s\n", error_string);

            // Before giving up, try to reset SSL error queue
            ERR_clear_error();

            return NULL;
        }

        bytes_read += result;
    }

    // Convert bytes to integer (big-endian)
    uint32_t message_length = (length_buffer[0] << 24) | (length_buffer[1] << 16) |
                             (length_buffer[2] << 8) | length_buffer[3];

    if (message_length > 65536) {  // Arbitrary limit to prevent overflow
        fprintf(stderr, "Message too large: %u bytes\n", message_length);
        return NULL;
    }

    // Allocate buffer for message
    char* message_buffer = (char*)malloc(message_length + 1);
    if (!message_buffer) {
        fprintf(stderr, "Failed to allocate memory for message\n");
        return NULL;
    }

    // Read the message
    bytes_read = 0;
    while (bytes_read < message_length) {
        int result = SSL_read(ssl, message_buffer + bytes_read, message_length - bytes_read);
        if (result <= 0) {
            int ssl_err = SSL_get_error(ssl, result);
            fprintf(stderr, "Error reading message: %d\n", ssl_err);
            free(message_buffer);
            return NULL;
        }
        bytes_read += result;
    }

    // Null-terminate the string
    message_buffer[message_length] = '\0';

    // Parse JSON
    struct json_tokener* tokener = json_tokener_new();
    json_object* message = json_tokener_parse_ex(tokener, message_buffer, message_length);

    enum json_tokener_error err = json_tokener_get_error(tokener);
    if (err != json_tokener_success) {
        fprintf(stderr, "Error parsing JSON: %s\n", json_tokener_error_desc(err));
        json_tokener_free(tokener);
        free(message_buffer);
        return NULL;
    }

    json_tokener_free(tokener);
    free(message_buffer);
    fprintf(stdout, "%s\n", json_object_to_json_string(message));
    return message;
}

int send_protocol_message(SSL* ssl, json_object* message) {
    const char* message_str = json_object_to_json_string(message);
    uint32_t message_length = strlen(message_str);
    // fprintf(stderr, "Sending...\n");
    // Prepare length buffer (big-endian)
    unsigned char length_buffer[4];
    length_buffer[0] = (message_length >> 24) & 0xFF;
    length_buffer[1] = (message_length >> 16) & 0xFF;
    length_buffer[2] = (message_length >> 8) & 0xFF;
    length_buffer[3] = message_length & 0xFF;

    // Send length prefix
    int result = SSL_write(ssl, length_buffer, 4);
    if (result <= 0) {
        int ssl_err = SSL_get_error(ssl, result);
        fprintf(stderr, "Error sending message length: %d\n", ssl_err);
        return -1;
    }

    // Send message
    int bytes_sent = 0;
    while (bytes_sent < message_length) {
        result = SSL_write(ssl, message_str + bytes_sent, message_length - bytes_sent);
        if (result <= 0) {
            int ssl_err = SSL_get_error(ssl, result);
            fprintf(stderr, "Error sending message: %d\n", ssl_err);
            return -1;
        }
        bytes_sent += result;
    }
    // fprintf(stdout, "%s\n", json_object_to_json_string(message));
    return 0;
}

json_object* create_error_response(const char* request_id, int code, const char* message) {
    json_object* response = json_object_new_object();
    json_object_object_add(response, "type", json_object_new_string("error"));
    json_object_object_add(response, "id", json_object_new_string(request_id));

    json_object* data = json_object_new_object();
    json_object_object_add(data, "code", json_object_new_int(code));
    json_object_object_add(data, "message", json_object_new_string(message));

    json_object_object_add(response, "data", data);

    return response;
}
json_object* create_response(const char* request_id, const char* operation, json_object* data) {
    json_object* response = json_object_new_object();
    json_object_object_add(response, "type", json_object_new_string("response"));
    json_object_object_add(response, "operation", json_object_new_string(operation));
    json_object_object_add(response, "id", json_object_new_string(request_id));
    json_object_object_add(response, "data", data);

    return response;
}
void* handle_protocol_client(void* arg) {
    Client_args* args = arg;
    SSL* ssl = args->ssl;
    int client_fd = args->client_fd;

    while (1) {
        // Read message from client
        json_object* request = read_protocol_message(ssl);
        if (!request) {
            free(args);
            break;  // Error or client disconnected
        }

        // Extract message fields
        json_object* type_obj;
        json_object* operation_obj;
        json_object* id_obj;

        if (!json_object_object_get_ex(request, "type", &type_obj) ||
            !json_object_object_get_ex(request, "operation", &operation_obj) ||
            !json_object_object_get_ex(request, "id", &id_obj)) {

            fprintf(stderr, "Invalid message format: missing required fields\n");
            json_object_put(request);
            break;
        }

        const char* type = json_object_get_string(type_obj);
        const char* operation = json_object_get_string(operation_obj);
        const char* id = json_object_get_string(id_obj);
        // Only handle request types
        if (strcmp(type, "request") != 0) {
            fprintf(stderr, "Invalid message type: %s\n", type);
            json_object_put(request);
            continue;
        }

        // Handle different operations
        json_object* response = NULL;

        if (strcmp(operation, "status") == 0) {
            response = handle_protocol_status(args, request);
        } else if (strcmp(operation, "login") == 0) {
            response = handle_protocol_login(args, request);
        } else if (strcmp(operation, "register") == 0) {
            response = handle_protocol_register(args, request);
        } else if (strcmp(operation, "register_prekeys") == 0) {
            response = handle_protocol_register_prekeys(args, request);
        } else if (strcmp(operation, "get_prekeys") == 0) {
            response = handle_protocol_get_prekeys(args, request);
        } else if (strcmp(operation, "send_message") == 0) {
            response = handle_protocol_send_message(args, request);
        } else if (strcmp(operation, "get_prekey_count") == 0) {
            response = handle_protocol_get_prekey_count(args, request);
        } else if (strcmp(operation, "get_messages") == 0) {
            response = handle_protocol_get_messages(args, request);
        } else {
            // Unknown operation
            response = create_error_response(id, 400, "Unknown operation");
        }

        // Add request ID to response
        if (response) {
            // ID should already be set in the response creator functions
            send_protocol_message(ssl, response);
            json_object_put(response);
        }

        json_object_put(request);
    }
}

json_object* handle_protocol_status(Client_args* args, json_object* request) {
    json_object* id_obj;
    if (!json_object_object_get_ex(request, "id", &id_obj)) {
        return create_error_response("0", 900, "Missing request ID");
    }
    const char* request_id = json_object_get_string(id_obj);

    // Get SSL session
    SSL* ssl = args->ssl;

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

    // Build response data
    json_object* data = json_object_new_object();
    json_object_object_add(data, "status", json_object_new_string("online"));
    json_object_object_add(data, "serverTime", json_object_new_string(time_str));

    // Add TLS information
    json_object* tls_obj = json_object_new_object();
    json_object_object_add(tls_obj, "protocol", json_object_new_string(protocol));
    json_object_object_add(tls_obj, "cipher", json_object_new_string(cipher));

    // Add certificate info if available
    if (fingerprint) {
        json_object_object_add(tls_obj, "certificateFingerprint", json_object_new_string(fingerprint));
        free(fingerprint);
    }

    json_object_object_add(data, "tls", tls_obj);

    return create_response(request_id, "status", data);
}

json_object* handle_protocol_login(Client_args* args, json_object* request) {
    json_object* id_obj;
    if (!json_object_object_get_ex(request, "id", &id_obj)) {
        return create_error_response("0", 900, "Missing request ID");
    }
    const char* request_id = json_object_get_string(id_obj);

    // Extract data fields
    json_object* data_obj;
    if (!json_object_object_get_ex(request, "data", &data_obj)) {
        return create_error_response(request_id, 903, "Missing data field");
    }

    json_object* username_obj;
    json_object* password_obj;
    json_object* device_id_obj;
    json_object* public_key_obj;
    json_object* pq_public_key_obj;

    if (!json_object_object_get_ex(data_obj, "username", &username_obj) ||
        !json_object_object_get_ex(data_obj, "password", &password_obj) ||
        !json_object_object_get_ex(data_obj, "deviceid", &device_id_obj) ||
        !json_object_object_get_ex(data_obj, "publicKey", &public_key_obj) ||
        !json_object_object_get_ex(data_obj, "pqPublicKey", &pq_public_key_obj)) {
        return create_error_response(request_id, 400, "Missing required data fields");
    }

    const char* username = json_object_get_string(username_obj);
    const char* password = json_object_get_string(password_obj);
    const char* device_id = json_object_get_string(device_id_obj);
    const char* public_key = json_object_get_string(public_key_obj);
    const char* pq_public_key = json_object_get_string(pq_public_key_obj);

    if (strlen(username) > maxUsernameLen) {
        return create_error_response(request_id, 500, "Invalid username length");
    }
    if (strlen(device_id) > maxUUIDLen) {
        return create_error_response(request_id, 500, "Invalid device id length");
    }
    // Verify user credentials
    if (!db_verify_credentials(username, password)) {
        return create_error_response(request_id, 101, "Invalid credentials");
    }

    // Find device
    db_device_t device;
    db_error_t err = db_find_device(device_id, &device);

    if (err == DB_ERROR_NOT_FOUND) {
        // Register new device
        err = db_register_device(device_id, username, public_key, pq_public_key);
        if (err != DB_SUCCESS) {
            return create_error_response(request_id, 500, "Error registering device");
        }
        printf("New device registered for %s: %.8s...\n", username, device_id);
    } else if (err == DB_SUCCESS) {
        // Update existing device
        err = db_update_device_login(device_id, username, public_key, pq_public_key);
        if (err != DB_SUCCESS) {
            return create_error_response(request_id, 500, "Error updating device");
        }

        if (strcmp(device.user_id, username) != 0) {
            db_reset_user_device(device.user_id);
            printf("Device %s ownership transferred to %s\n", device_id, username);
        }

        if (public_key || pq_public_key) {
            printf("Updated public keys for device: %.8s...\n", device_id);
        }
    } else {
        // Database error
        return create_error_response(request_id, 500, "Database error");
    }

    json_object* response_data = json_object_new_object();
    json_object_object_add(response_data, "success", json_object_new_boolean(1));
    json_object_object_add(response_data, "username", json_object_new_string(username));
    strcpy(args->username, username);
    strcpy(args->deviceID, device_id);

    return create_response(request_id, "login", response_data);
}
json_object* handle_protocol_register(Client_args* args, json_object* request) {
    json_object* id_obj;
    if (!json_object_object_get_ex(request, "id", &id_obj)) {
        return create_error_response("0", 900, "Missing request ID");
    }
    const char* request_id = json_object_get_string(id_obj);

    // Extract data fields
    json_object* data_obj;
    if (!json_object_object_get_ex(request, "data", &data_obj)) {
        return create_error_response(request_id, 903, "Missing data field");
    }

    json_object* username_obj;
    json_object* password_obj;

    if (!json_object_object_get_ex(data_obj, "username", &username_obj) ||
        !json_object_object_get_ex(data_obj, "password", &password_obj)) {
        return create_error_response(request_id, 400, "Missing required fields");
    }

    const char* username = json_object_get_string(username_obj);
    const char* password = json_object_get_string(password_obj);

    // Create user
    db_error_t err = db_create_user(username, password);

    if (err == DB_ERROR_DUPLICATE) {
        return create_error_response(request_id, 201, "Username already exists");
    } else if (err != DB_SUCCESS) {
        return create_error_response(request_id, 500, "Error creating user");
    }

    printf("User registered: %s\n", username);

    json_object* response_data = json_object_new_object();
    json_object_object_add(response_data, "success", json_object_new_boolean(1));
    json_object_object_add(response_data, "username", json_object_new_string(username));

    return create_response(request_id, "register", response_data);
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

json_object* handle_protocol_register_prekeys(Client_args* args, json_object* request) {
    json_object* id_obj;
    if (!json_object_object_get_ex(request, "id", &id_obj)) {
        return create_error_response("0", 900, "Missing request ID");
    }
    const char* request_id = json_object_get_string(id_obj);

    json_object* device_id_obj;
    if (!json_object_object_get_ex(request, "deviceid", &device_id_obj)) {
        return create_error_response(request_id, 901, "Missing deviceid field");
    }
    // Extract data fields
    json_object* data_obj;
    if (!json_object_object_get_ex(request, "data", &data_obj)) {
        return create_error_response(request_id, 903, "Missing data field");
    }

    json_object* prekeys_obj;
    if (!json_object_object_get_ex(data_obj, "preKeys", &prekeys_obj)) {
        return create_error_response(request_id, 400, "Missing required data fields");
    }
    if (json_object_get_type(prekeys_obj) != json_type_array) {
        return create_error_response(request_id, 400, "preKeys must be an array");
    }
    const char* device_id = json_object_get_string(device_id_obj);
    if (strcmp(device_id, args->deviceID) != 0) {
        return create_error_response(request_id, 400, "Device verification failed");
    }
    db_device_t device;
    if (db_find_device(device_id, &device) != DB_SUCCESS) {
        return create_error_response(request_id, 905, "db_find_device error");
    }

    // Process each prekey
    int prekey_count = json_object_array_length(prekeys_obj);
    int stored_count = 0;

    for (int i = 0; i < prekey_count; i++) {
        json_object* prekey_obj = json_object_array_get_idx(prekeys_obj, i);

        json_object* pre_key_obj;
        json_object* type_obj;

        if (!json_object_object_get_ex(prekey_obj, "prekey", &pre_key_obj) ||
            !json_object_object_get_ex(prekey_obj, "type", &type_obj)) {
            continue;  // Skip invalid prekey
        }

        const char* prekey = json_object_get_string(pre_key_obj);
        int key_type = json_object_get_int(type_obj);

        // Determine the key type string based on the numeric type
        const char* key_type_str = NULL;
        switch (key_type) {
            case 1:
                key_type_str = "sprekey";
                break;
            case 2:
                key_type_str = "oprekey";
                break;
            case 3:
                key_type_str = "pqsprekey";
                break;
            case 4:
                key_type_str = "pqoprekey";
                break;
            default:
                continue;  // Skip unknown key type
        }

        // Store prekey in database
        db_error_t err = db_store_prekey_with_type(device_id, prekey, key_type_str);

        // For signed prekeys, also store the signatures if provided
        if ((key_type == 1 || key_type == 3) && err == DB_SUCCESS) {
            json_object* sig_obj = NULL;
            json_object* pqsig_obj = NULL;

            json_object_object_get_ex(prekey_obj, "signature", &sig_obj);
            json_object_object_get_ex(prekey_obj, "pqsignature", &pqsig_obj);

            if (sig_obj != NULL) {
                const char* sig = json_object_get_string(sig_obj);
                char sig_type[64];
                snprintf(sig_type, sizeof(sig_type), "%s_sig", key_type_str);
                db_store_prekey_with_type(device_id, sig, sig_type);
            }

            if (pqsig_obj != NULL) {
                const char* pqsig = json_object_get_string(pqsig_obj);
                char pqsig_type[64];
                snprintf(pqsig_type, sizeof(pqsig_type), "%s_pqsig", key_type_str);
                db_store_prekey_with_type(device_id, pqsig, pqsig_type);
            }
        }

        if (err == DB_SUCCESS) {
            stored_count++;
        }
    }

    // Build response
    json_object* response_data = json_object_new_object();
    json_object_object_add(response_data, "success", json_object_new_boolean(1));
    json_object_object_add(response_data, "storedCount", json_object_new_int(stored_count));
    json_object_object_add(response_data, "totalCount", json_object_new_int(prekey_count));

    return create_response(request_id, "register_prekeys", response_data);
}
json_object* handle_protocol_get_prekeys(Client_args* args, json_object* request) {
    json_object* id_obj;
    if (!json_object_object_get_ex(request, "id", &id_obj)) {
        return create_error_response("0", 900, "Missing request ID");
    }
    const char* request_id = json_object_get_string(id_obj);
    json_object* device_id_obj;
    if (!json_object_object_get_ex(request, "deviceid", &device_id_obj)) {
        return create_error_response(request_id, 901, "Missing deviceid field");
    }
    // Extract data fields
    json_object* data_obj;
    if (!json_object_object_get_ex(request, "data", &data_obj)) {
        return create_error_response(request_id, 903, "Missing data field");
    }

    json_object* user_id_obj;
    if (!json_object_object_get_ex(data_obj, "userId", &user_id_obj)) {
        return create_error_response(request_id, 300, "Missing userId field");
    }

    const char* device_id = json_object_get_string(device_id_obj);
    if (strcmp(device_id,args->deviceID)!=0) {
        return create_error_response(request_id, 400, "Device verification failed");
    }
    db_device_t device;
    if (db_find_device(device_id, &device) != DB_SUCCESS) {
        return create_error_response(request_id, 905, "db_find_device error");
    }

    const char* user_id = json_object_get_string(user_id_obj);
    char device_ids[1][64];
    int device_count = 0;
    if (db_get_user_devices(user_id, device_ids, 1, &device_count) != DB_SUCCESS) {
        return create_error_response(request_id, 400, "db_get_user_devices error");
    }

    json_object* prekeys_array = json_object_new_array();
    // Iterate through each device and get its prekey
    for (int i = 0; i < device_count; i++) {
        char sprekey[8192] = {0};
        char pqsprekey[8192] = {0};
        char oprekey[8192] = {0};
        char pqoprekey[8192] = {0};
        char sprekey_sig[8192] = {0};
        char pqsprekey_sig[8192] = {0};
        char sprekey_pqsig[8192] = {0};
        char pqsprekey_pqsig[8192] = {0};

        // Get device info to retrieve identity key
        if (db_find_device(device_ids[i], &device) != DB_SUCCESS) {
            return create_error_response(request_id, 905, "db_find_device error");
        }

        // Get prekeys for the device
        if (db_get_prekey(device_ids[i], "sprekey", sprekey) != DB_SUCCESS ||
            db_get_prekey(device_ids[i], "pqsprekey", pqsprekey) != DB_SUCCESS) {
            char error_msg[256];
            snprintf(error_msg, sizeof(error_msg), "Failed to get required prekeys for device %s", device_ids[i]);
            return create_error_response(request_id, 400, error_msg);
        }

        // Get signatures
        if (db_get_prekey(device_ids[i], "sprekey_sig", sprekey_sig) != DB_SUCCESS ||
            db_get_prekey(device_ids[i], "pqsprekey_sig", pqsprekey_sig) != DB_SUCCESS ||
            db_get_prekey(device_ids[i], "sprekey_pqsig", sprekey_pqsig) != DB_SUCCESS ||
            db_get_prekey(device_ids[i], "pqsprekey_pqsig", pqsprekey_pqsig) != DB_SUCCESS) {
            char error_msg[256];
            snprintf(error_msg, sizeof(error_msg), "Failed to get signatures for device %s", device_ids[i]);
            return create_error_response(request_id, 400, error_msg);
        }
        // Try to get optional one-time prekeys
        db_get_prekey(device_ids[i], "oprekey", oprekey);
        db_get_prekey(device_ids[i], "pqoprekey", pqoprekey);

        // Create a JSON object for this device's prekey
        json_object* prekey_obj = json_object_new_object();

        // Add device_id and prekey to the object
        json_object_object_add(prekey_obj, "deviceid", json_object_new_string(device_ids[i]));
        json_object_object_add(prekey_obj, "identitykey", json_object_new_string(device.public_key));
        json_object_object_add(prekey_obj, "pqidentitykey", json_object_new_string(device.pq_public_key));
        json_object_object_add(prekey_obj, "sprekey", json_object_new_string(sprekey));
        json_object_object_add(prekey_obj, "pqsprekey", json_object_new_string(pqsprekey));
        json_object_object_add(prekey_obj, "sprekey_sig", json_object_new_string(sprekey_sig));
        json_object_object_add(prekey_obj, "pqsprekey_sig", json_object_new_string(pqsprekey_sig));
        json_object_object_add(prekey_obj, "sprekey_pqsig", json_object_new_string(sprekey_pqsig));
        json_object_object_add(prekey_obj, "pqsprekey_pqsig", json_object_new_string(pqsprekey_pqsig));

        // Add optional one-time prekeys if available
        if (strlen(oprekey) > 0) {
            json_object_object_add(prekey_obj, "oprekey", json_object_new_string(oprekey));
        }
        if (strlen(pqoprekey) > 0) {
            json_object_object_add(prekey_obj, "pqoprekey", json_object_new_string(pqoprekey));
        }

        // Add this object to the prekeys array
        json_object_array_add(prekeys_array, prekey_obj);
    }

    // Build response
    json_object* response_data = json_object_new_object();
    json_object_object_add(response_data, "userId", json_object_new_string(user_id));
    json_object_object_add(response_data, "keys", prekeys_array);

    return create_response(request_id, "get_prekeys", response_data);
}

json_object* handle_protocol_send_message(Client_args* args, json_object* request) {
    json_object* id_obj;
    if (!json_object_object_get_ex(request, "id", &id_obj)) {
        return create_error_response("0", 900, "Missing request ID");
    }
    const char* request_id = json_object_get_string(id_obj);

    // Extract data fields
    json_object* data_obj;
    if (!json_object_object_get_ex(request, "data", &data_obj)) {
        return create_error_response(request_id, 903, "Missing data field");
    }

    json_object* device_id_obj;
    if (!json_object_object_get_ex(request, "deviceid", &device_id_obj)) {
        return create_error_response(request_id, 901, "Missing deviceid field");
    }
    json_object* target_device_id_obj;
    if (!json_object_object_get_ex(request, "targetdeviceid", &target_device_id_obj)) {
        return create_error_response(request_id, 901, "Missing targetdeviceid field");
    }
    const char* device_id = json_object_get_string(device_id_obj);
    if (strcmp(device_id,args->deviceID)!=0) {
        return create_error_response(request_id, 400, "Device verification failed");
    }
    db_device_t device;
    if (db_find_device(device_id, &device) != DB_SUCCESS) {
        return create_error_response(request_id, 905, "db_find_device error");
    }
    const char* target_device_id = json_object_get_string(target_device_id_obj);
    const char* data_str = json_object_to_json_string_ext(data_obj, JSON_C_TO_STRING_PLAIN);

    // Store message in database
    db_error_t err = db_store_message(device_id, device.user_id, target_device_id, data_str);

    if (err != DB_SUCCESS) {
        return create_error_response(request_id, 500, "Failed to store message");
    }

    json_object* response_data = json_object_new_object();
    json_object_object_add(response_data, "success", json_object_new_boolean(1));

    return create_response(request_id, "send_message", response_data);
}

json_object* handle_protocol_get_prekey_count(Client_args* args, json_object* request) {
    json_object* id_obj;
    if (!json_object_object_get_ex(request, "id", &id_obj)) {
        return create_error_response("0", 900, "Missing request ID");
    }
    const char* request_id = json_object_get_string(id_obj);

    // Extract device ID
    json_object* device_id_obj;
    if (!json_object_object_get_ex(request, "deviceid", &device_id_obj)) {
        return create_error_response(request_id, 901, "Missing deviceid field");
    }
    const char* device_id = json_object_get_string(device_id_obj);

    // Verify signature
    // json_object* signature_obj;
    // if (!json_object_object_get_ex(request, "signature", &signature_obj)) {
    //     return create_error_response(request_id, 902, "Missing signature field");
    // }

    // Find device and validate signature
    db_device_t device;
    if (strcmp(device_id,args->deviceID)!=0) {
        return create_error_response(request_id, 400, "Device verification failed");
    }
    if (db_find_device(device_id, &device) != DB_SUCCESS) {
        return create_error_response(request_id, 404, "Device not found");
    }

    // Get pre-key count
    int count = 0;
    db_error_t err = db_get_prekey_count(device_id, &count);
    if (err != DB_SUCCESS) {
        return create_error_response(request_id, 500, "Failed to retrieve pre-key count");
    }

    // Build response
    json_object* response_data = json_object_new_object();
    json_object_object_add(response_data, "count", json_object_new_int(count));

    return create_response(request_id, "get_prekey_count", response_data);
}

// Handler for retrieving pending messages
json_object* handle_protocol_get_messages(Client_args* args, json_object* request) {
    json_object* id_obj;
    if (!json_object_object_get_ex(request, "id", &id_obj)) {
        return create_error_response("0", 900, "Missing request ID");
    }
    const char* request_id = json_object_get_string(id_obj);

    // Extract device ID
    json_object* device_id_obj;
    if (!json_object_object_get_ex(request, "deviceid", &device_id_obj)) {
        return create_error_response(request_id, 901, "Missing deviceid field");
    }
    const char* device_id = json_object_get_string(device_id_obj);

    // Verify signature
    // json_object* signature_obj;
    // if (!json_object_object_get_ex(request, "signature", &signature_obj)) {
    //     return create_error_response(request_id, 902, "Missing signature field");
    // }

    // Find device and validate signature
    db_device_t device;
    if (strcmp(device_id,args->deviceID)!=0) {
        return create_error_response(request_id, 400, "Device verification failed");
    }
    if (db_find_device(device_id, &device) != DB_SUCCESS) {
        return create_error_response(request_id, 404, "Device not found");
    }


    // Get message count
    int count = 0;
    db_error_t err = db_get_pending_messages_count(device_id, &count);
    if (err != DB_SUCCESS) {
        return create_error_response(request_id, 500, "Failed to retrieve message count");
    }

    // Build response with message array
    json_object* messages_array = json_object_new_array();

    // Retrieve all pending messages
    for (int i = 0; i < count; i++) {
        char sender_id[64] = {0};
        char sender_user_id[64] = {0};
        char message[8192] = {0};

        // Get next message
        err = db_get_pending_message(device_id, sender_id, sender_user_id, message);

        if (err != DB_SUCCESS) {
            // If error occurs, stop retrieving messages
            if (err == DB_ERROR_NOT_FOUND) {
                // No more messages, this is normal
                break;
            } else {
                // Log the error but continue with the messages we have
                fprintf(stderr, "Error retrieving message %d: %d\n", i, err);
                continue;
            }
        }

        // Add message to response array
        json_object* message_obj = json_object_new_object();
        json_object_object_add(message_obj, "sender_id", json_object_new_string(sender_id));
        json_object_object_add(message_obj, "sender_user_id", json_object_new_string(sender_user_id));
        json_object_object_add(message_obj, "data", json_tokener_parse(message));

        json_object_array_add(messages_array, message_obj);
    }

    // Finalize response
    json_object* response_data = json_object_new_object();
    json_object_object_add(response_data, "messages", messages_array);
    json_object_object_add(response_data, "count", json_object_new_int(json_object_array_length(messages_array)));

    return create_response(request_id, "get_messages", response_data);
}