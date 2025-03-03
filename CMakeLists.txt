cmake_minimum_required(VERSION 3.25)
project(ranger_server C)

set(CMAKE_C_STANDARD 11)

set(CMAKE_EXE_LINKER_FLAGS "${CMAKE_EXE_LINKER_FLAGS} -static")

include_directories(
        /usr/local/include/openssl
        /usr/include/json-c
        /usr/include/hiredis
)

# Link directories
link_directories(
        /usr/local/lib
        /usr/local/lib64
)
add_executable(ranger_server ranger_server.c
        database.c
        database.h)

target_link_libraries(ranger_server
        /usr/lib/x86_64-linux-gnu/libhiredis.a
        /usr/local/lib/liboqsprovider.a
        /usr/local/lib/liboqs.a
        /usr/local/lib64/libssl.a
        /usr/local/lib64/libcrypto.a
        /usr/lib/x86_64-linux-gnu/libjson-c.a

)

set(CERT_FILE "${CMAKE_CURRENT_BINARY_DIR}/server.crt")
set(KEY_FILE "${CMAKE_CURRENT_BINARY_DIR}/server.key")

# Pass certificate paths to the code
target_compile_definitions(ranger_server PRIVATE
        CERT_FILE="${CERT_FILE}"
        KEY_FILE="${KEY_FILE}"
)

# Create a target to generate certificates if they don't exist
add_custom_command(
        OUTPUT ${CERT_FILE} ${KEY_FILE}
        COMMAND openssl req -x509 -newkey rsa:4096
        -keyout ${KEY_FILE}
        -out ${CERT_FILE}
        -days 365
        -nodes
        -subj "/CN=localhost"
        COMMENT "Generating self-signed SSL certificate"
)

# Add a custom target that depends on the certificates
add_custom_target(generate_certs DEPENDS ${CERT_FILE} ${KEY_FILE})

# Make sure certificates are generated before building the server
add_dependencies(ranger_server generate_certs)

# Install target
install(TARGETS ranger_server DESTINATION bin)
install(FILES ${CERT_FILE} ${KEY_FILE} DESTINATION etc/ranger_server)

# Add an option to regenerate certificates
option(REGEN_CERTS "Force regeneration of SSL certificates" OFF)
if(REGEN_CERTS)
    file(REMOVE ${CERT_FILE} ${KEY_FILE})
endif()