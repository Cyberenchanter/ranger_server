#include "database.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <pthread.h>
#include <hiredis/hiredis.h>
#include <openssl/sha.h>

// Private Redis connection
static redisContext *redis = NULL;
static pthread_mutex_t redis_mutex = PTHREAD_MUTEX_INITIALIZER;
static char last_error[256] = {0};

// Private functions
static void hash_password(const char* password, char* output);
static redisReply* safe_redis_command(const char* format, ...);

// Initialize database connection
bool db_init(const char* host, int port, const char* password) {
    pthread_mutex_lock(&redis_mutex);
    
    // Clean up any existing connection
    if (redis) {
        redisFree(redis);
        redis = NULL;
    }
    
    // Connect to Redis
    redis = redisConnect(host, port);
    if (redis == NULL || redis->err) {
        if (redis) {
            snprintf(last_error, sizeof(last_error), "Redis connection error: %s", redis->errstr);
            redisFree(redis);
            redis = NULL;
        } else {
            snprintf(last_error, sizeof(last_error), "Redis connection error: can't allocate redis context");
        }
        pthread_mutex_unlock(&redis_mutex);
        return false;
    }
    
    // Authenticate if needed
    if (password) {
        redisReply *reply = redisCommand(redis, "AUTH %s", password);
        if (reply == NULL || reply->type == REDIS_REPLY_ERROR) {
            snprintf(last_error, sizeof(last_error), "Redis authentication failed");
            if (reply) freeReplyObject(reply);
            redisFree(redis);
            redis = NULL;
            pthread_mutex_unlock(&redis_mutex);
            return false;
        }
        freeReplyObject(reply);
    }
    pthread_mutex_unlock(&redis_mutex);
    return true;
}

// Clean up database connection
void db_cleanup(void) {
    pthread_mutex_lock(&redis_mutex);
    if (redis) {
        redisFree(redis);
        redis = NULL;
    }
    pthread_mutex_unlock(&redis_mutex);
}

// Check if database is connected
bool db_ping(void) {
    redisReply *reply = safe_redis_command("PING");
    bool result = false;
    
    if (reply && reply->type == REDIS_REPLY_STATUS && 
        strcmp(reply->str, "PONG") == 0) {
        result = true;
    }
    
    if (reply) freeReplyObject(reply);
    return result;
}

// Find user in the database
db_error_t db_find_user(const char* username, db_user_t* user) {
    if (!username || !user) {
        return DB_ERROR_UNKNOWN;
    }
    
    redisReply *reply = safe_redis_command("HGETALL user:%s", username);
    if (!reply) {
        return DB_ERROR_QUERY;
    }
    
    // If reply is not an array or array is empty, user doesn't exist
    if (reply->type != REDIS_REPLY_ARRAY || reply->elements == 0) {
        freeReplyObject(reply);
        return DB_ERROR_NOT_FOUND;
    }
    
    // Clear user struct
    memset(user, 0, sizeof(db_user_t));
    
    // Copy username
    strncpy(user->username, username, sizeof(user->username) - 1);
    
    // Parse reply fields and values
    for (size_t i = 0; i < reply->elements; i += 2) {
        const char *field = reply->element[i]->str;
        const char *value = reply->element[i+1]->str;
        
        if (strcmp(field, "password_hash") == 0) {
            strncpy(user->password_hash, value, sizeof(user->password_hash) - 1);
        } else if (strcmp(field, "created_at") == 0) {
            user->created_at = atol(value);
        }
    }
    
    freeReplyObject(reply);
    return DB_SUCCESS;
}

// Verify user credentials
bool db_verify_credentials(const char* username, const char* password) {
    if (!username || !password) {
        return false;
    }
    
    // Get password hash from Redis
    redisReply *reply = safe_redis_command("HGET user:%s password_hash", username);
    
    if (reply == NULL || reply->type == REDIS_REPLY_NIL) {
        if (reply) freeReplyObject(reply);
        return false;
    }
    
    // Calculate hash of provided password
    char password_hash[65];
    hash_password(password, password_hash);
    
    // Compare hashes
    bool result = (strcmp(password_hash, reply->str) == 0);
    freeReplyObject(reply);
    
    return result;
}

// Create a new user
db_error_t db_create_user(const char* username, const char* password) {
    if (!username || !password) {
        return DB_ERROR_UNKNOWN;
    }
    
    // Check if username already exists
    redisReply *reply = safe_redis_command("EXISTS user:%s", username);
    if (reply && reply->integer) {
        freeReplyObject(reply);
        return DB_ERROR_DUPLICATE;
    }
    if (reply) freeReplyObject(reply);
    
    // Hash the password
    char password_hash[65];
    hash_password(password, password_hash);
    
    // Get current time
    time_t now = time(NULL);
    char created_at[32];
    snprintf(created_at, sizeof(created_at), "%ld", now);
    
    // Save user to Redis
    reply = safe_redis_command(
        "HMSET user:%s password_hash %s created_at %s", 
        username, password_hash, created_at);
    
    if (reply == NULL) {
        return DB_ERROR_QUERY;
    }
    freeReplyObject(reply);
    
    // Add to users set
    reply = safe_redis_command("SADD users %s", username);
    if (reply) freeReplyObject(reply);
    
    return DB_SUCCESS;
}

// Find device in the database
db_error_t db_find_device(const char* device_id, db_device_t* device) {
    if (!device_id || !device) {
        return DB_ERROR_UNKNOWN;
    }
    
    redisReply *reply = safe_redis_command("HGETALL device:%s", device_id);
    if (!reply) {
        return DB_ERROR_QUERY;
    }
    
    // If reply is not an array or array is empty, device doesn't exist
    if (reply->type != REDIS_REPLY_ARRAY || reply->elements == 0) {
        freeReplyObject(reply);
        return DB_ERROR_NOT_FOUND;
    }
    
    // Clear device struct
    memset(device, 0, sizeof(db_device_t));
    
    // Copy device_id
    strncpy(device->device_id, device_id, sizeof(device->device_id) - 1);
    
    // Parse reply fields and values
    for (size_t i = 0; i < reply->elements; i += 2) {
        const char *field = reply->element[i]->str;
        const char *value = reply->element[i+1]->str;
        
        if (strcmp(field, "user_id") == 0) {
            strncpy(device->user_id, value, sizeof(device->user_id) - 1);
        } else if (strcmp(field, "public_key") == 0) {
            strncpy(device->public_key, value, sizeof(device->public_key) - 1);
        } else if (strcmp(field, "pq_public_key") == 0) {
            strncpy(device->pq_public_key, value, sizeof(device->pq_public_key) - 1);
        } else if (strcmp(field, "last_login") == 0) {
            device->last_login = atol(value);
        }
    }
    
    freeReplyObject(reply);
    return DB_SUCCESS;
}

db_error_t db_reset_user_device(const char* username) {
    if (!username) {
        return DB_ERROR_UNKNOWN;
    }
    redisReply *reply = safe_redis_command("DEL user:%s:devices", username);

    if (!reply) {
        return DB_ERROR_QUERY;
    }
    freeReplyObject(reply);
    return DB_SUCCESS;
}

db_error_t db_get_user_devices(const char* username, char device_ids[][64], int max_devices, int* count) {
    if (!username || !device_ids || !count) {
        return DB_ERROR_UNKNOWN;
    }

    // Initialize count
    *count = 0;

    // Get all devices for the user
    redisReply *reply = safe_redis_command("SMEMBERS user:%s:devices", username);
    if (!reply) {
        return DB_ERROR_QUERY;
    }

    // Check if reply is an array
    if (reply->type != REDIS_REPLY_ARRAY) {
        freeReplyObject(reply);
        return DB_ERROR_QUERY;
    }

    // Copy device IDs to the output array
    for (size_t i = 0; i < reply->elements && i < max_devices; i++) {
        strncpy(device_ids[i], reply->element[i]->str, 63);
        device_ids[i][63] = '\0'; // Ensure null termination
        (*count)++;
    }

    freeReplyObject(reply);
    return DB_SUCCESS;
}
// Update device login information
db_error_t db_update_device_login(const char* device_id, const char* username,
                                  const char* public_key, const char* pq_public_key) {
    if (!device_id || !username) {
        return DB_ERROR_UNKNOWN;
    }

    // Get current time
    time_t now = time(NULL);
    char login_time[32];
    snprintf(login_time, sizeof(login_time), "%ld", now);

    // Update device info
    redisReply *reply = safe_redis_command(
        "HMSET device:%s user_id %s last_login %s",
        device_id, username, login_time);

    if (!reply) {
        return DB_ERROR_QUERY;
    }
    freeReplyObject(reply);

    // Update public key if changed
    reply = safe_redis_command("HGET device:%s public_key", device_id);
    if (!reply) {
        return DB_ERROR_QUERY;
    }
    if (reply->type != REDIS_REPLY_STRING) {
        freeReplyObject(reply);
        return DB_ERROR_QUERY;
    }

    if (public_key && strcmp(reply->str, public_key) != 0) {
        freeReplyObject(reply);
        reply = safe_redis_command(
            "HSET device:%s public_key %s",
            device_id, public_key);
    }
    if (reply) freeReplyObject(reply);

    // Update PQ public key if changed
    reply = safe_redis_command("HGET device:%s pq_public_key", device_id);
    if (!reply) {
        return DB_ERROR_QUERY;
    }

    if (pq_public_key && (reply->type == REDIS_REPLY_NIL ||
        (reply->type == REDIS_REPLY_STRING && strcmp(reply->str, pq_public_key) != 0))) {
        freeReplyObject(reply);
        reply = safe_redis_command(
            "HSET device:%s pq_public_key %s",
            device_id, pq_public_key);
    }
    if (reply) freeReplyObject(reply);

    // Ensure device is in user's devices set
    // for now we only allow one device per user
    if (db_reset_user_device(username) != DB_SUCCESS) {
        return DB_ERROR_QUERY;
    }

    reply = safe_redis_command("SADD user:%s:devices %s", username, device_id);
    if (reply) freeReplyObject(reply);

    return DB_SUCCESS;
}

// Register a new device
db_error_t db_register_device(const char* device_id, const char* username,
                             const char* public_key, const char* pq_public_key) {
    if (!device_id || !username) {
        return DB_ERROR_UNKNOWN;
    }

    // Get current time
    time_t now = time(NULL);
    char created_at[32];
    snprintf(created_at, sizeof(created_at), "%ld", now);

    // Save device to Redis
    redisReply *reply = safe_redis_command(
        "HMSET device:%s user_id %s public_key %s pq_public_key %s last_login %s pre_count 0 msg_count 0",
        device_id, username,
        public_key ? public_key : "",
        pq_public_key ? pq_public_key : "",
        created_at);

    if (!reply) {
        return DB_ERROR_QUERY;
    }
    freeReplyObject(reply);

    // Add to devices set
    reply = safe_redis_command("SADD devices %s", device_id);
    if (reply) freeReplyObject(reply);

    // Add to user's devices set
    if (db_reset_user_device(username) != DB_SUCCESS) {
        return DB_ERROR_QUERY;
    }
    reply = safe_redis_command("SADD user:%s:devices %s", username, device_id);
    if (reply) freeReplyObject(reply);
    
    return DB_SUCCESS;
}

// Get the last database error
const char* db_get_last_error(void) {
    return last_error;
}

// Private function to hash passwords
static void hash_password(const char* password, char* output) {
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

// Private function to execute Redis commands safely
static redisReply* safe_redis_command(const char* format, ...) {
    va_list ap;
    redisReply *reply = NULL;
    
    pthread_mutex_lock(&redis_mutex);
    
    // Check connection and try to reconnect if needed
    if (redis == NULL || redis->err) {
        if (redis) {
            snprintf(last_error, sizeof(last_error), "Redis error: %s", redis->errstr);
            redisFree(redis);
            redis = NULL;
        } else {
            snprintf(last_error, sizeof(last_error), "Redis error: not connected");
        }
        
        pthread_mutex_unlock(&redis_mutex);
        return NULL;
    }
    
    // Execute command
    va_start(ap, format);
    reply = redisvCommand(redis, format, ap);
    va_end(ap);
    
    // Check for errors
    if (reply == NULL) {
        snprintf(last_error, sizeof(last_error), "Redis command error: %s", 
                redis->err ? redis->errstr : "unknown error");
    }
    
    pthread_mutex_unlock(&redis_mutex);
    return reply;
}

db_error_t db_store_prekey(const char* device_id, const char* prekey) {
    if (!device_id || !prekey) {
        return DB_ERROR_UNKNOWN;
    }
    redisReply *reply = safe_redis_command("HGET device:%s pre_count", device_id);
    if (!reply) {
        return DB_ERROR_QUERY;
    }
    int key_id = atoi(reply->str) + 1;
    freeReplyObject(reply);
    // Store prekey in Redis
    reply = safe_redis_command(
        "HSET prekey:%s:%d prekey %s",
        device_id, key_id, prekey);

    if (!reply) {
        return DB_ERROR_QUERY;
    }
    freeReplyObject(reply);

    // Add to device's prekeys set
    reply = safe_redis_command("HSET device:%s pre_count %d", device_id, key_id);
    if (reply) freeReplyObject(reply);

    return DB_SUCCESS;
}

db_error_t db_store_prekey_with_type(const char* device_id, const char* prekey, const char* key_type) {
    if (!device_id || !prekey || !key_type) {
        return DB_ERROR_UNKNOWN;
    }
    redisReply *reply = NULL;
    if (key_type == "sprekey"){
        //clear the old prekey
        reply = safe_redis_command("HDEL prekeys:%s %s", device_id, "sprekey");
        if (reply) freeReplyObject(reply);
        reply = safe_redis_command("HDEL prekeys:%s %s", device_id, "sprekey_sig");
        if (reply) freeReplyObject(reply);
        reply = safe_redis_command("HDEL prekeys:%s %s", device_id, "sprekey_pqsig");
        if (reply) freeReplyObject(reply);
    }
    if (key_type == "pqsprekey"){
        //clear the old prekey
        reply = safe_redis_command("HDEL prekeys:%s %s", device_id, "pqsprekey");
        if (reply) freeReplyObject(reply);
        reply = safe_redis_command("HDEL prekeys:%s %s", device_id, "pqsprekey_sig");
        if (reply) freeReplyObject(reply);
        reply = safe_redis_command("HDEL prekeys:%s %s", device_id, "pqsprekey_pqsig");
        if (reply) freeReplyObject(reply);
    }
    // Store prekey in Redis with the specified type
    reply = safe_redis_command(
        "HSET prekeys:%s %s %s",
        device_id, key_type, prekey);

    if (!reply) {
        return DB_ERROR_QUERY;
    }
    freeReplyObject(reply);

    return DB_SUCCESS;
}
db_error_t db_get_prekey(const char* device_id, const char* key_type, char* prekey) {
    if (!device_id || !key_type || !prekey) {
        return DB_ERROR_UNKNOWN;
    }

    redisReply *reply = safe_redis_command("HGET prekeys:%s %s", device_id, key_type);
    if (!reply) {
        return DB_ERROR_QUERY;
    }

    if (reply->type == REDIS_REPLY_NIL) {
        freeReplyObject(reply);
        prekey[0] = '\0';  // Empty string if not found
        return DB_ERROR_NOT_FOUND;
    }

    int len = strlen(reply->str);
    strncpy(prekey, reply->str, len);
    prekey[len] = '\0';
    freeReplyObject(reply);

    // Mark the key as used if it's a one-time key
    if (strcmp(key_type, "oprekey") == 0 || strcmp(key_type, "pqoprekey") == 0) {
        reply = safe_redis_command("HDEL prekeys:%s %s", device_id, key_type);
        if (reply) freeReplyObject(reply);
    }

    return DB_SUCCESS;
}

db_error_t db_store_message(const char* sender_id, const char* sender_user_id, const char* recipient_id, const char* messagebody) {
    redisReply *reply = safe_redis_command("HGET device:%s msg_count", recipient_id);
    if (!reply) {
        return DB_ERROR_QUERY;
    }
    int msg_id = atoi(reply->str) + 1;
    freeReplyObject(reply);
    // Store message in Redis
    reply = safe_redis_command("HSET msg:%s:%d sender %s sender_username %s msg %s", recipient_id, msg_id, sender_id, sender_user_id, messagebody);
    if (!reply) {
        return DB_ERROR_QUERY;
    }
    freeReplyObject(reply);

    // Add to device's prekeys set
    reply = safe_redis_command("HSET device:%s msg_count %d", recipient_id, msg_id);
    if (reply) freeReplyObject(reply);

    return DB_SUCCESS;
}

db_error_t db_get_pending_message(const char* device_id, char* sender_id, char* sender_user_id, char* messagebody) {
    redisReply *reply = safe_redis_command("HGET device:%s msg_count", device_id);
    if (!reply) {
        return DB_ERROR_QUERY;
    }

    int msg_id = atoi(reply->str);
    freeReplyObject(reply);
    if (msg_id < 1) {
        return DB_ERROR_NOT_FOUND;
    }
    reply = safe_redis_command("HGET msg:%s:%d sender", device_id, msg_id);
    if (!reply) {
        return DB_ERROR_QUERY;
    }
    strncpy(sender_id, reply->str, strlen(reply->str));
    freeReplyObject(reply);
    reply = safe_redis_command("HGET msg:%s:%d sender_username", device_id, msg_id);
    if (!reply) {
        return DB_ERROR_QUERY;
    }
    strncpy(sender_user_id, reply->str, strlen(reply->str));
    freeReplyObject(reply);
    reply = safe_redis_command("HGET msg:%s:%d msg", device_id, msg_id);
    if (!reply) {
        return DB_ERROR_QUERY;
    }
    strncpy(messagebody, reply->str, strlen(reply->str));
    freeReplyObject(reply);
    reply = safe_redis_command("HSET device:%s msg_count %d", device_id, msg_id - 1);
    if (reply) freeReplyObject(reply);
    else return DB_ERROR_QUERY;
    reply = safe_redis_command("DEL msg:%s:%d", device_id, msg_id);
    if (reply) freeReplyObject(reply);
    else return DB_ERROR_QUERY;
    return DB_SUCCESS;
}

db_error_t db_get_prekey_count(const char* device_id, int* count) {
    if (!device_id || !count) {
        return DB_ERROR_UNKNOWN;
    }

    redisReply *reply = safe_redis_command("HGET device:%s pre_count", device_id);
    if (!reply) {
        return DB_ERROR_QUERY;
    }

    if (reply->type == REDIS_REPLY_NIL) {
        freeReplyObject(reply);
        *count = 0;
        return DB_SUCCESS;
    }

    *count = atoi(reply->str);
    freeReplyObject(reply);

    return DB_SUCCESS;
}

db_error_t db_get_pending_messages_count(const char* device_id, int* count) {
    if (!device_id || !count) {
        return DB_ERROR_UNKNOWN;
    }

    redisReply *reply = safe_redis_command("HGET device:%s msg_count", device_id);
    if (!reply) {
        return DB_ERROR_QUERY;
    }

    if (reply->type == REDIS_REPLY_NIL) {
        freeReplyObject(reply);
        *count = 0;
        return DB_SUCCESS;
    }

    *count = atoi(reply->str);
    freeReplyObject(reply);

    return DB_SUCCESS;
}