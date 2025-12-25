#!/bin/bash

# ===============================================
# CONFIGURATION
# ===============================================
IFACE="lo"
SERVER_SCRIPT="server.py"
CLIENT1_SCRIPT="client.py"
CLIENT2_SCRIPT="client2.py"
TEST_DURATION=60
TEST_NAME="Baseline_Two_Clients"
SERVER_PORT=5005

# ===============================================
# UTILITY FUNCTIONS
# ===============================================
cleanup() {
    echo -e "\n--- Cleaning up ---"
    sudo tc qdisc del dev $IFACE root 2>/dev/null
}
trap cleanup EXIT

kill_if_running() {
    if ps -p $1 > /dev/null; then
        kill -SIGINT $1 2>/dev/null
    fi
}

# ===============================================
# EXECUTION
# ===============================================
echo "--- Starting $TEST_NAME (Interface: $IFACE, Port: $SERVER_PORT) ---"

# Logging directory
LOG_DIR="./results/$TEST_NAME/$(date +%Y%m%d_%H%M%S)"
mkdir -p "$LOG_DIR"
PCAP_FILE="$LOG_DIR/${TEST_NAME}_trace.pcap"

# --- 1. Start Server ---
echo "Starting server..."
python3 -u "$SERVER_SCRIPT" > "$LOG_DIR/server_output.txt" 2>&1 &
SERVER_PID=$!
sleep 1

# --- 2. Start tcpdump (capture all UDP to server port) ---
if command -v tcpdump &> /dev/null; then
    echo "Starting packet capture..."
    sudo tcpdump -i $IFACE -s 0 -w $PCAP_FILE udp port $SERVER_PORT &
    TCPDUMP_PID=$!
    sleep 1
else
    echo "tcpdump not found, skipping capture"
    TCPDUMP_PID=0
fi

# --- 3. Start Clients ---
echo "Starting client 1..."
python3 "$CLIENT1_SCRIPT" > "$LOG_DIR/client1_output.txt" 2>&1 &
CLIENT1_PID=$!

echo "Starting client 2..."
python3 "$CLIENT2_SCRIPT" > "$LOG_DIR/client2_output.txt" 2>&1 &
CLIENT2_PID=$!

# --- 4. Run for TEST_DURATION seconds ---
echo "Running baseline test for $TEST_DURATION seconds..."
sleep $TEST_DURATION

# --- 5. Stop all processes gracefully ---
echo -e "\nStopping clients and server..."
kill_if_running $CLIENT1_PID
kill_if_running $CLIENT2_PID
kill_if_running $SERVER_PID
wait $CLIENT1_PID $CLIENT2_PID $SERVER_PID 2>/dev/null

# --- 6. Stop tcpdump ---
if [ $TCPDUMP_PID -ne 0 ]; then
    echo "Stopping packet capture..."
    sudo kill $TCPDUMP_PID
    wait $TCPDUMP_PID 2>/dev/null
fi

# --- 7. Move server log ---
SERVER_LOG="server_log.csv"
if [ -f "$SERVER_LOG" ]; then
    mv "$SERVER_LOG" "$LOG_DIR/server_log_$TEST_NAME.csv"
    echo "Server log saved to: $LOG_DIR/server_log_$TEST_NAME.csv"
else
    echo "ERROR: $SERVER_LOG not found — check server_output.txt for errors."
fi

echo -e "\n=============================================="
echo "TEST FINISHED. Review logs in: $LOG_DIR"
echo "=============================================="
