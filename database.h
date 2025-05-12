#ifndef DATABASE_H
#define DATABASE_H

#include <stdbool.h>
#include <time.h>

/**
 * Database error codes
 */
typedef enum {
    DB_SUCCESS = 0,
    DB_ERROR_CONNECTION = 1,
    DB_ERROR_QUERY = 2,
    DB_ERROR_NOT_FOUND = 3,
    DB_ERROR_DUPLICATE = 4,
    DB_ERROR_AUTH = 5,
    DB_ERROR_BUFFER_TOO_SMALL = 6,
    DB_ERROR_UNKNOWN = 99
} db_error_t;

/**
 * Database user structure
 */
typedef struct {
    char username[64];
    char password_hash[65]; // SHA-256 hex string (64 chars + null)
    time_t created_at;
} db_user_t;

/**
 * Database device structure
 */
typedef struct {
    char device_id[64];
    char public_key[4096];      // Classical ECDSA public key
    char pq_public_key[8192];   // Post-quantum ML-DSA public key
    char user_id[64];
    time_t last_login;
} db_device_t;
/**
 * Initialize the database connection
 *
 * @param host The database host (e.g., "127.0.0.1")
 * @param port The database port (e.g., 6379 for Redis)
 * @param password The database password (NULL if no password)
 * @return true if connection was successful, false otherwise
 */
bool db_init(const char* host, int port, const char* password);

/**
 * Close the database connection and release resources
 */
void db_cleanup(void);

/**
 * Check if the database connection is alive
 *
 * @return true if connected, false otherwise
 */
bool db_ping(void);

/**
 * Find a user by username
 *
 * @param username The username to look for
 * @param user Pointer to user structure to fill (if found)
 * @return error code (DB_SUCCESS if found)
 */
db_error_t db_find_user(const char* username, db_user_t* user);

/**
 * Verify user credentials
 *
 * @param username The username
 * @param password The password (plaintext)
 * @return true if credentials are valid, false otherwise
 */
bool db_verify_credentials(const char* username, const char* password);

/**
 * Get all devices belonging to a user
 *
 * @param username The username
 * @param device_ids Array to store device IDs (should be pre-allocated)
 * @param max_devices Maximum number of devices to retrieve
 * @param count Pointer to store the actual number of devices retrieved
 * @return error code (DB_SUCCESS if successful)
 */
db_error_t db_get_user_devices(const char* username, char device_ids[][64], int max_devices, int* count);

/**
 * Clears all devices for a user
 * @param username The username
 * @return error code (DB_SUCCESS if successful)
 */
db_error_t db_reset_user_device(const char* username);

/**
 * Create a new user
 *
 * @param username The username
 * @param password The password (plaintext)
 * @return error code (DB_SUCCESS if user was created)
 */
db_error_t db_create_user(const char* username, const char* password);

/**
 * Find a device by device ID
 *
 * @param device_id The device ID to look for
 * @param device Pointer to device structure to fill (if found)
 * @return error code (DB_SUCCESS if found)
 */
db_error_t db_find_device(const char* device_id, db_device_t* device);

/**
 * Update device login information
 *
 * @param device_id The device ID
 * @param username The username of the device owner
 * @param public_key The public key (can be NULL)
 * @return error code (DB_SUCCESS if device was updated)
 */
db_error_t db_update_device_login(const char* device_id, const char* username, const char* public_key, const char* pq_public_key);

/**
 * Register a new device
 *
 * @param device_id The device ID
 * @param username The username of the device owner
 * @param public_key The public key (can be NULL)
 * @return error code (DB_SUCCESS if device was registered)
 */
db_error_t db_register_device(const char* device_id, const char* username, const char* public_key, const char* pq_public_key);

/**
 * Get the last database error message
 *
 * @return The error message string
 */
const char* db_get_last_error(void);

/**
 * Store a PreKey for a device
 *
 * @param device_id The device ID
 * @param prekey The pre-key to store
 * @return error code (DB_SUCCESS if successful)
 */
db_error_t db_store_prekey(const char* device_id, const char* prekey);

/**
 * Get the count of available PreKeys for a device
 *
 * @param device_id The device ID
 * @param count Pointer to store the count
 * @return error code (DB_SUCCESS if successful)
 */
db_error_t db_get_prekey_count(const char* device_id, int* count);

/**
 * Get an unused PreKey for a device
 *
 * @param device_id The device ID
 * @param prekey Buffer to store the prekey (must be pre-allocated)
 * @return error code (DB_SUCCESS if successful)
 */
db_error_t db_get_prekey(const char* device_id, const char* key_type, char* prekey);

/**
 * Store a PreKey with a specific type
 *
 * @param device_id The device ID
 * @param prekey The pre-key to store
 * @param key_type The type of key (e.g., "sprekey", "pqsprekey", etc.)
 * @return error code (DB_SUCCESS if successful)
 */
db_error_t db_store_prekey_with_type(const char* device_id, const char* prekey, const char* key_type);

/**
 * Store a message
 *
 * @param sender_id The sender device ID
 * @param sender_user_id The sender user ID verified by the server
 * @param recipient_id The recipient device ID
 * @param messagebody The request data
 * @return error code (DB_SUCCESS if successful)
 */
db_error_t db_store_message(const char* sender_id, const char* sender_user_id, const char* recipient_id, const char* messagebody);

/**
 * Get the count of pending messages for a device
 *
 * @param device_id The device ID
 * @param count Pointer to store the count
 * @return error code (DB_SUCCESS if successful)
 */
db_error_t db_get_pending_messages_count(const char* device_id, int* count);

/**
 * Get a pending message for a device
 *
 * @param device_id The device ID
 * @param sender_id Buffer to store the sender ID (must be pre-allocated)
 * @param sender_user_id Buffer to store the sender username ID (must be pre-allocated)
 * @param messagebody Buffer to store the message body (must be pre-allocated)
 * @return error code (DB_SUCCESS if successful)
 */
db_error_t db_get_pending_message(const char* device_id, char* sender_id, char* sender_user_id, char* messagebody);

#endif /* DATABASE_H */