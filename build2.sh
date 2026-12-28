#!/bin/bash
echo "$(date '+%d/%m/%Y %H:%M:%S')"

REMOTE_HOST=rdibella@178.79.147.254

# Test both configurations locally first
gcc main.c -O3 -g -DMAIN_MODE=CLIENT -lssl -lcrypto -o /tmp/tmp_client.out
if [[ $? -ne 0 ]]; then
    echo "Error: Client mode compilation failed."
    exit 1
fi
rm /tmp/tmp_client.out
echo "Client compilation OK"

gcc main.c -O3 -g -DMAIN_MODE=SERVER -lssl -lcrypto -o /tmp/tmp_server.out
if [[ $? -ne 0 ]]; then
    echo "Error: Server mode compilation failed."
    exit 1
fi
rm /tmp/tmp_server.out
echo "Server compilation OK"

if [[ "$1" == "--local" ]]; then
    gcc main.c -O3 -g -DMAIN_MODE=SERVER -DLOCAL_SERVER -lssl -lcrypto -o server.out
    if [[ $? -ne 0 ]]; then
        echo "Error: Failed to compile server."
        exit 1
    fi
    gcc main.c -O3 -g -DMAIN_MODE=CLIENT -DLOCAL_SERVER -lssl -lcrypto -o client.out
    if [[ $? -ne 0 ]]; then
        echo "Error: Failed to compile client."
        exit 1
    fi
    exit 0
fi

# Remote: build both client and server on the same machine
scp main.c $REMOTE_HOST:/home/rdibella
if [[ $? -ne 0 ]]; then
    echo "Error: Failed to copy main.c."
    exit 1
fi

ssh $REMOTE_HOST 'gcc main.c -O3 -g -DMAIN_MODE=CLIENT -lssl -lcrypto -o client.out'
if [[ $? -ne 0 ]]; then
    echo "Error: Failed to compile client."
    exit 1
fi

ssh $REMOTE_HOST 'gcc main.c -O3 -g -DMAIN_MODE=SERVER -lssl -lcrypto -o server.out'
if [[ $? -ne 0 ]]; then
    echo "Error: Failed to compile server."
    exit 1
fi

echo "client.out and server.out built on $REMOTE_HOST"