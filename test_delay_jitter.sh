#!/bin/bash

# ===============================================
# CONFIGURATION
# ===============================================
IFACE="lo"
SERVER_SCRIPT="server.py"

CLIENT1_SCRIPT="client.py"
CLIENT2_SCRIPT="client2.py"

TEST_DURATION=60
TEST_NAME="Delay_100ms_Jitter_10ms_lo_Two_Clients"
SERVER_PORT=5005

# ===============================================
# UTILITY FUNCTIONS
# ===============================================

# Ensure netem rules are removed on exit
cleanup_netem() {
    echo -e "\n--- Cleaning up netem rules on $IFACE ---"
    sudo tc qdisc del dev "$IFACE" root 2>/dev/null
}
trap cleanup_netem EXIT

# Kill process safely if running
kill_if_running() {
    if ps -p "$1" > /dev/null 2>&1; then
        kill -SIGINT "$1" 2>/dev/null
    fi
}

# ===============================================
# EXECUTION
# ===============================================

echo -e "--- Starting $TEST_NAME Test (Interface: $IFACE, Port: $SERVER_PORT) ---"

# Create logging directory
LOG_DIR="./results/$TEST_NAME/$(date +%Y%m%d_%H%M%S)"
mkdir -p "$LOG_DIR"
PCAP_FILE="$LOG_DIR/${TEST_NAME}_trace.pcap"

# ------------------------------------------------
# 1. Start Server
# ------------------------------------------------
echo "Starting server..."
python3 "$SERVER_SCRIPT" > "$LOG_DIR/server_output.txt" 2>&1 &
SERVER_PID=$!

# Give server time to bind
sleep 1

# ------------------------------------------------
# 2. Apply netem (TBF + Delay/Jitter)
# ------------------------------------------------
echo "Applying netem rules on $IFACE: Delay 100ms ±10ms..."
sudo tc qdisc add dev "$IFACE" root handle 1: tbf rate 1gbit burst 32k latency 1ms
sudo tc qdisc add dev "$IFACE" parent 1:1 netem delay 100ms 10ms

# ------------------------------------------------
# 3. Start tcpdump
# ------------------------------------------------
echo "Starting packet capture..."
if command -v tcpdump &> /dev/null; then
    sudo tcpdump -i "$IFACE" -s 0 -w "$PCAP_FILE" udp port "$SERVER_PORT" &
    TCPDUMP_PID=$!
    sleep 1
else
    echo "Warning: tcpdump not found."
    TCPDUMP_PID=0
fi

# ------------------------------------------------
# 4. Start Clients
# ------------------------------------------------
echo "Starting client 1..."
python3 "$CLIENT1_SCRIPT" > "$LOG_DIR/client1_output.txt" 2>&1 &
CLIENT1_PID=$!

echo "Starting client 2..."
python3 "$CLIENT2_SCRIPT" > "$LOG_DIR/client2_output.txt" 2>&1 &
CLIENT2_PID=$!

# ------------------------------------------------
# 5. Run Test
# ------------------------------------------------
sleep "$TEST_DURATION"

# ------------------------------------------------
# 6. Stop Processes Gracefully
# ------------------------------------------------
echo -e "\nStopping processes gracefully..."
kill_if_running "$CLIENT1_PID"
kill_if_running "$CLIENT2_PID"
kill_if_running "$SERVER_PID"

wait "$CLIENT1_PID" "$CLIENT2_PID" "$SERVER_PID" 2>/dev/null

# ------------------------------------------------
# 7. Stop tcpdump
# ------------------------------------------------
if [ "$TCPDUMP_PID" -ne 0 ]; then
    echo "Stopping packet capture..."
    sudo kill "$TCPDUMP_PID"
    wait "$TCPDUMP_PID" 2>/dev/null
fi

# ------------------------------------------------
# 8. Collect Logs
# ------------------------------------------------
if [ -f "server_log.csv" ]; then
    mv server_log.csv "$LOG_DIR/server_log_${TEST_NAME}.csv"
else
    echo "ERROR: server_log.csv not found."
fi

echo -e "\n=============================================="
echo "TEST FINISHED"
echo "Logs available in: $LOG_DIR"
echo "=============================================="
